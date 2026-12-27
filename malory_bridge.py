"""Malory optional tools bridge. The original Reroll memscan scanner is NEVER replaced.
GPL-3.0-or-later; 2026 Malory experimental integration.
"""
import asyncio
import json
import os
import re
from pathlib import Path

_ALLOWED = {
    'ping', 'processes', 'select', 'session_get', 'session_reset', 'maps', 'read',
    'disasm', 'disasm_bytes', 'debug_attach', 'debug_detach',
    'debug_pause', 'debug_continue', 'debug_step', 'debug_step_over',
    'debug_regs', 'debug_poll', 'debug_events', 'debug_state',
    'break_set', 'break_remove', 'watch_set', 'watch_remove',
    'patch_apply', 'patch_restore', 'patches',
    'code_patch_apply', 'code_patch_restore',
    'code_instruction_preview', 'code_instruction_patch', 'code_cave_apply',
    'cheat_set', 'cheats', 'cheat_delete', 'freeze_start', 'freeze_stop', 'freeze_status',
    'profile_save', 'profile_load', 'profile_names',
    'pointer_resolve', 'pointer_scan', 'pointer_chain_scan', 'pointer_chain_verify',
    'pointer_chain_start', 'pointer_chain_status', 'pointer_chain_cancel',
    'pointer_chain_filter', 'pointer_chain_candidates',   # alpha.72: restart filter over the saved candidates
    'call',   # 0.9.4-alpha.43: N64 live edits run mupen64plus's own CoreAddCheat inside RMG (used internally only)
}


class MaloryBridge:
    """On-demand isolated Go helper for optional debugging/cheat tools.

    Scanner requests are deliberately absent from _ALLOWED. All scanning is
    exclusively delegated to Kayon's original memscan.so via original Reroll.
    """
    def __init__(self, binary_path, settings_dir):
        self.binary_path = str(binary_path)
        self.settings_dir = Path(settings_dir)
        self.proc = None
        self.lock = asyncio.Lock()
        self.sequence = 0

    async def _start(self):
        if self.proc is not None and self.proc.returncode is None:
            return
        self.proc = await asyncio.create_subprocess_exec(
            self.binary_path,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            close_fds=True,
            limit=16 << 20,   # alpha.38: debug_events with hundreds of watch hits (registers each) exceed 64 KiB
        )

    async def _call(self, action, args):
        self.sequence += 1
        n = self.sequence
        self.proc.stdin.write((json.dumps({'id':n,'action':action,'args':args}) + '\n').encode())
        await asyncio.wait_for(self.proc.stdin.drain(), 4)
        # Large but bounded pointer scans can take longer on slower games.
        # If an earlier scan timed out, skip its late response instead of
        # mistaking it for the response to this request.
        timeout = 75 if action == 'pointer_chain_scan' else 60 if action == 'pointer_chain_filter' else 12
        for _ in range(8):
            raw = await asyncio.wait_for(self.proc.stdout.readline(), timeout)
            if not raw:
                raise RuntimeError('Malory tools helper exited unexpectedly')
            response = json.loads(raw)
            if response.get('id') == n:
                return response
            if not isinstance(response.get('id'), int) or response['id'] > n:
                raise RuntimeError('Malory helper protocol response mismatch')
        raise RuntimeError('too many stale tool replies')

    async def request(self, action, args=None):
        if action not in _ALLOWED:
            return {'ok':False,'error':'Unsupported Malory tool action; use original Reroll for memory scanning'}
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return {'ok':False,'error':'Invalid arguments'}
        if action in ('profile_save','profile_load'):
            # Do not allow UI to choose an arbitrary filesystem destination.
            name = args.get('name', 'default')
            if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,60}', name):
                return {'ok':False,'error':'Invalid profile name'}
            directory = self.settings_dir / 'malory-profiles'
            directory.mkdir(parents=True, exist_ok=True)
            args = {'path': str(directory / (name + '.json'))}
        async with self.lock:
            try:
                await self._start()
                return await self._call(action, args)
            except (OSError, ValueError, RuntimeError, asyncio.TimeoutError) as exc:
                return {'ok':False,'error':str(exc)}

    async def close(self):
        async with self.lock:
            if self.proc is None or self.proc.returncode is not None:
                return
            # Release ptrace targets on normal shutdown.  For abnormal kill,
            # kernel detaches ptrace; the program may still need resuming.
            try:
                await asyncio.wait_for(self._call('debug_detach', {}), 3)
            except (OSError, RuntimeError, ValueError, asyncio.TimeoutError):
                pass
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), 3)
            except asyncio.TimeoutError:
                self.proc.kill()
                await self.proc.wait()
            self.proc = None
