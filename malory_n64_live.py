"""N64 live code edits and patches in RMG's Dynamic Recompiler (0.9.4-alpha.43), RMG's default CPU mode.

The recompiler keeps running its compiled copy of the code, so writing new code into RAM changes nothing. mupen64plus's
own cheat engine does what is needed (src/main/cheat.c upstream): its 80 / 81 writes call
invalidate_r4300_cached_code, so the recompiler drops the changed code, and a cheat switched off has its original
values put back. RMG exports the engine's API (Probe: CoreAddCheat / CoreCheatEnabled in .dynsym), so Malory calls it
inside RMG through RegLatch's ``call`` (one thread runs it, the others stay stopped for that instant).

- Live edit: cheat "Malory live <address>" with one 81 (16-bit) code per halfword; undo = switch it off (RMG puts the
  original back on the next frame). The engine rewrites ON cheats every frame, as with any GameShark code.
- Saved patch: cheat "Malory patch <id>" added whenever its game runs and its original code is in RAM (checked every
  2 s, so it follows game restarts and code loaded later); OFF / deleted = switched off.
In the interpreters everything stays as before (direct write + code-change table, malory_n64_code).
"""
from __future__ import annotations

import asyncio
import struct
import time

import malory_n64_cpu as cpu
import malory_rmg as rmg

HANDLED = ('live_apply', 'live_undo', 'live_undo_all', 'patch_save', 'patch_toggle', 'patch_delete')
API = ('CoreAddCheat', 'CoreCheatEnabled')
SETTLE = 0.6          # seconds to see a cheat written (or taken out) by RMG: several frames


def cheat_codes(offset, data):
    """GameShark 81 codes (16-bit writes, 0x80000000-based 24-bit address) for N64-order bytes at an offset."""
    return [(0x81000000 | ((offset + i) & 0xFFFFFF), int.from_bytes(data[i:i + 2], 'big'))
            for i in range(0, len(data), 2)]


def pack_codes(codes):
    """m64p_cheat_code[] = {unsigned int address; int value;}."""
    return b''.join(struct.pack('<Ii', a, v) for a, v in codes)


class N64Live:
    def __init__(self, service, bridge, lock=None, offload=None):
        self.service, self.bridge = service, bridge
        self.lock = lock or asyncio.Lock()
        self.offload = offload or asyncio.to_thread
        self._api = {}               # (pid, started) -> {name: address}
        self.registered = {}         # (pid, started) -> {patch id}
        self._task = None
        self._edit_lock = asyncio.Lock()

    # -------------------------------------------------------------- RMG's cheat API, called inside RMG
    def _resolve(self, inst):
        key = (inst.pid, inst.started)
        if key not in self._api:
            rows = self.service.maps_fn(inst.pid)
            library = cpu.core_library(inst.pid, rows)
            if not library or not library[1]:
                raise rmg.RmgError('RMG\'s mupen64plus core could not be read, so live edits cannot reach it.')
            symbols = cpu.elf_symbols(library[1], API)
            if any(name not in symbols for name in API):
                raise rmg.RmgError('This RMG core does not export CoreAddCheat / CoreCheatEnabled, which Malory needs '
                                   'for live edits in the Dynamic Recompiler. Use RMG\'s Cached Interpreter instead.')
            self._api[key] = {name: library[2] + symbols[name][0] for name in API}
        return self._api[key]

    async def _call(self, inst, name, args, blobs):
        api = await self.offload(self._resolve, inst)
        async with self.lock:
            state = await self.bridge.request('debug_state', {})
            if not state.get('ok'):
                raise rmg.RmgError(str(state.get('error') or 'RegLatch did not answer'))
            attached = (state.get('result') or {}).get('pid') or 0
            if attached and attached != inst.pid:
                raise rmg.RmgError('RegLatch is tracing another process (a PC watch?). Stop it first.')
            if not attached:
                for action, a in (('select', {'pid': inst.pid, 'starttime': inst.started}), ('debug_attach', {})):
                    reply = await self.bridge.request(action, a)
                    if not reply.get('ok'):
                        raise rmg.RmgError(f'Could not reach RMG: {reply.get("error")}')
            try:
                reply = await self.bridge.request('call', {'address': f'0x{api[name]:X}', 'args': args,
                                                           'blobs': [b.hex() for b in blobs]})
            finally:
                if not attached:
                    await self.bridge.request('debug_detach', {})
        if not reply.get('ok'):
            raise rmg.RmgError(f'RMG\'s {name} could not be called: {reply.get("error")}')
        result = int(str(reply['result']['rax']), 16) & 0xFFFFFFFF
        if result:
            raise rmg.RmgError(f'RMG\'s {name} refused (error {result}).')
        return result

    async def add_cheat(self, inst, name, codes):
        await self._call(inst, 'CoreAddCheat', [{'blob': 0}, {'blob': 1}, len(codes)],
                         [name.encode() + b'\0', pack_codes(codes)])

    async def enable_cheat(self, inst, name, on):
        await self._call(inst, 'CoreCheatEnabled', [{'blob': 0}, 1 if on else 0], [name.encode() + b'\0'])

    async def _wait(self, inst, offset, want):
        end = time.monotonic() + SETTLE
        while time.monotonic() < end:
            if await self.offload(self.service.code.read, inst, offset, len(want)) == want:
                return True
            await asyncio.sleep(0.03)
        return False

    # -------------------------------------------------------------- requests
    def _mode(self):
        inst = self.service.instance()
        return inst, self.service.code.mode(inst)

    async def request(self, action, args):
        args = args if isinstance(args, dict) else {}
        try:
            async with self._edit_lock:
                if action in HANDLED and not args.get('serial'):
                    inst, mode = await self.offload(self._mode)
                    if mode == 'recompiler':
                        return {'ok': True, 'result': await getattr(self, '_' + action)(inst, args)}
                elif action in ('patch_toggle', 'patch_delete') and args.get('serial'):
                    return await self._library(action, args)
                return await self.offload(self.service.request, action, args)
        except (rmg.RmgError, ValueError, OSError, rmg.DirectUnavailable) as exc:
            return {'ok': False, 'error': str(exc)}

    async def _live_apply(self, inst, args):
        plan = await self.offload(self.service.code.plan_live, args)
        offset, address, data = plan['offset'], plan['address'], plan['data']
        if plan['inst'].session != inst.session:
            raise rmg.RmgError('RMG changed game while preparing the edit. Refresh Code and try again.')
        name = f'Malory live {rmg.n64_address(offset)}'
        edits = self.service.code.live
        span = list(range(offset, offset + len(data), 4))
        overlap = [o for o in span if o in edits and edits[o]['session'] == inst.session]
        if overlap:
            old_name = edits[overlap[0]]['cheat']
            group = sorted(o for o, edit in edits.items()
                           if edit['session'] == inst.session and edit['cheat'] == old_name)
            if not old_name or group != span or any(
                    edits[o].get('undo_pending') for o in group):
                raise rmg.RmgError('An earlier live edit covers these bytes. Undo that edit before applying this range.')
            original = b''.join(edits[o]['before'] for o in group)
            previous = b''.join(edits[o]['after'] for o in group)
            await self.enable_cheat(inst, old_name, False)
            try:
                if not await self._wait(inst, offset, original):
                    raise rmg.RmgError('RMG has not restored the original instructions. Resume the game and try again.')
                await self.add_cheat(inst, name, cheat_codes(offset, data))
            except (rmg.RmgError, OSError, rmg.DirectUnavailable):
                if not await self._wait(inst, offset, original):
                    await self.enable_cheat(inst, old_name, True)
                else:
                    await self.add_cheat(inst, old_name, cheat_codes(offset, previous))
                raise
        else:
            await self.add_cheat(inst, name, cheat_codes(offset, data))
        await self.offload(self.service.code.record_live, plan, name)
        seen = await self._wait(inst, offset, data)
        rows = '; '.join(r['text'] for r in __import__('malory_n64_code').rows_of(data, address))
        note = (f'RAM updated at 0x{address:08X}: {rows}, through RMG\'s cheat engine. '
                f'A running compiled block may still use the old instructions until execution leaves it.' if seen else
                f'Sent to RMG\'s cheat engine, but not in RAM yet: is the game paused? It applies on the next frame.')
        return {'note': note, 'live': await self.offload(self.service.code.live_view, inst), 'mode': 'recompiler'}

    async def _undo(self, inst, args, everything):
        selected = await self.offload(self.service.code.live_cheats, args, everything)
        names = {name for _offset, name in selected if name}
        edits = self.service.code.live
        restored = []
        for name in names:
            group = sorted(o for o, edit in edits.items()
                           if edit['session'] == inst.session and edit['cheat'] == name)
            await self.enable_cheat(inst, name, False)
            for offset in group:
                edits[offset]['undo_pending'] = True
            if await self._wait(inst, group[0], b''.join(edits[o]['before'] for o in group)):
                await self.offload(self.service.code.drop_live, group)
                restored.extend(group)
        if any(edit.get('undo_pending') and edit['session'] == inst.session for edit in edits.values()):
            note = 'Undo pending. Resume the game and retry Undo to confirm that RMG restored the original code.'
        elif restored:
            note = f'Undid {len(restored)} instruction edit(s). RMG put the original code back.'
        else:
            note = 'No live edit there.'
        return {'note': note, 'live': await self.offload(self.service.code.live_view, inst)}

    async def _live_undo(self, inst, args):
        return await self._undo(inst, args, False)

    async def _live_undo_all(self, inst, args):
        return await self._undo(inst, args, True)

    async def _patch_save(self, inst, args):
        live = []
        if args.get('live'):                                 # its live cheat comes out first: the patch's own
            live = await self.offload(self.service.code.live_cheats, args)   # cheat must see the original code
            for offset, name in live:
                if name:
                    await self.enable_cheat(inst, name, False)
                    await self._wait(inst, offset, self.service.code.live[offset]['before'])
        reply = await self.offload(self.service.request, 'patch_save', args)
        if not reply.get('ok'):
            raise rmg.RmgError(reply.get('error'))
        result = reply['result']
        if live:
            await self.offload(self.service.code.drop_live, [o for o, _n in live])
        await self._register(inst, result['patch'])
        result['note'] = ('Saved. RMG\'s cheat engine applies it now and whenever this game runs in RMG (Dynamic '
                          'Recompiler).')
        return result

    async def _patch_toggle(self, inst, args):
        reply = await self.offload(self.service.request, 'patch_toggle', args)
        if not reply.get('ok'):
            raise rmg.RmgError(reply.get('error'))
        patch = next((p for p in reply['result']['patches'] if p.get('id') == args.get('id')), None)
        if patch and patch.get('enabled'):
            await self._register(inst, patch)
        elif patch:
            await self._unregister(inst, patch['id'])
        return reply['result']

    async def _patch_delete(self, inst, args):
        reply = await self.offload(self.service.request, 'patch_delete', args)
        if not reply.get('ok'):
            raise rmg.RmgError(reply.get('error'))
        await self._unregister(inst, args.get('id'))
        return reply['result']

    async def _library(self, action, args):
        """Library › All (by game, no game needed): the store changes; if that game is running in the recompiler its
        cheat follows."""
        reply = await self.offload(self.service.request, action, args)
        try:
            inst, mode = await self.offload(self._mode)
            if reply.get('ok') and mode == 'recompiler' and inst.game_id == args.get('serial'):
                patch = next((p for p in reply['result'].get('patches', []) if p.get('id') == args.get('id')), None)
                if patch and patch.get('enabled'):
                    await self._register(inst, patch)
                else:
                    await self._unregister(inst, args.get('id'))
        except (rmg.RmgError, OSError, rmg.DirectUnavailable):
            pass
        return reply

    # -------------------------------------------------------------- saved patches as RMG cheats
    async def _register(self, inst, patch):
        offset = rmg.n64_offset(patch['address'], inst.size, 4)
        after = bytes.fromhex(patch['after'])
        await self.add_cheat(inst, f'Malory patch {patch["id"]}', cheat_codes(offset, after))
        self.registered.setdefault((inst.pid, inst.started), set()).add(patch['id'])
        await self._wait(inst, offset, after)

    async def _unregister(self, inst, patch_id):
        """Switch the patch's cheat off (also one added by an earlier Malory run: RMG keeps cheats while the game
        runs; RMG refusing because it has no such cheat is fine)."""
        try:
            await self.enable_cheat(inst, f'Malory patch {patch_id}', False)
        except rmg.RmgError as exc:
            if 'refused' not in str(exc):
                raise
        self.registered.get((inst.pid, inst.started), set()).discard(patch_id)

    async def keep_patches(self):
        """Once: every ON patch of the running game is an RMG cheat, if its original code is in RAM."""
        try:
            inst, mode = await self.offload(self._mode)
        except (rmg.RmgError, OSError, rmg.DirectUnavailable):
            return
        if mode != 'recompiler' or not inst.game_id:
            return
        done = self.registered.setdefault((inst.pid, inst.started), set())
        try:
            patches = [p for p in await self.offload(self.service.code.load, inst.game_id) if p.get('enabled')]
        except rmg.RmgError:
            return
        for patch in patches:
            if patch['id'] in done:
                continue
            try:
                offset = rmg.n64_offset(patch['address'], inst.size, 4)
                before, after = bytes.fromhex(patch['before']), bytes.fromhex(patch['after'])
                now = await self.offload(self.service.code.read, inst, offset, len(before))
                if now == before:
                    await self._register(inst, patch)
                elif now == after:
                    done.add(patch['id'])        # already in (a cheat from an earlier Malory run)
            except (rmg.RmgError, ValueError, OSError, rmg.DirectUnavailable):
                continue

    async def run(self, every=2.0):
        while True:
            try:
                async with self._edit_lock:
                    await self.keep_patches()
            except Exception:  # noqa: BLE001 - the background keeper must never die
                pass
            await asyncio.sleep(every)

    def start(self):
        if self._task is None or self._task.done():
            self._task = asyncio.get_event_loop().create_task(self.run())

    async def close(self):
        if self._task:
            self._task.cancel()
            self._task = None
