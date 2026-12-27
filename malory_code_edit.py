"""Classic Tools x86 instruction edits through Keystone and /proc/PID/mem (0.9.5-alpha.24).

The classic Debug screen sent code_instruction_preview / code_instruction_patch / code_patch_restore to RegLatch,
which assembles with its own small Go encoder (a fixed list of forms, one instruction) and writes through ptrace, so
the debugger stayed attached and the game lagged. These three actions are now answered here: Keystone (the same
bundled assembler as Debug › Code; several instructions separated by ';'), NOP-padded to the original size, written
without stopping the game and read back. Edits RegLatch already holds still go to RegLatch.
"""
from __future__ import annotations

import os

from malory_pc_debug import PcDebugError, assemble_x86, decode_x86, fit_patch, hex_address


def mem_read(pid, address, size):
    with open(f'/proc/{pid}/mem', 'rb', buffering=0) as mem:
        mem.seek(address)
        return mem.read(size)


_PTRACE_PEEKDATA, _PTRACE_POKEDATA, _PTRACE_ATTACH, _PTRACE_DETACH = 2, 5, 16, 17
_WALL = 0x40000000


def _ptrace_write(pid, address, data):
    """Fallback when the kernel refuses /proc/PID/mem writes to read-only code (kernels built with
    PROC_MEM_FORCE_PTRACE / PROC_MEM_NO_FORCE, Linux 6.12+). Stops ONE thread (the main thread) for the few
    word writes, then lets it go; the other threads keep running. POKEDATA writes the shared address space."""
    import ctypes
    import errno as errno_mod
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.restype = ctypes.c_long
    libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
    if libc.ptrace(_PTRACE_ATTACH, pid, None, None) != 0:
        err = ctypes.get_errno()
        hint = ' (another debugger, e.g. Malory\'s RegLatch, is attached: Detach first)' if err == errno_mod.EPERM else ''
        raise OSError(err, f'ptrace attach for the code write failed: {os.strerror(err)}{hint}')
    try:
        status = ctypes.c_int()
        os.waitpid(pid, _WALL)
        start = address & ~7
        end = (address + len(data) + 7) & ~7
        for word in range(start, end, 8):
            ctypes.set_errno(0)
            old = libc.ptrace(_PTRACE_PEEKDATA, pid, ctypes.c_void_p(word), None)
            if old == -1 and ctypes.get_errno():
                raise OSError(ctypes.get_errno(), f'ptrace read at {hex(word)} failed')
            buf = bytearray((old & 0xFFFFFFFFFFFFFFFF).to_bytes(8, 'little'))
            for i in range(8):
                at = word + i
                if address <= at < address + len(data):
                    buf[i] = data[at - address]
            value = int.from_bytes(buf, 'little', signed=True)
            if libc.ptrace(_PTRACE_POKEDATA, pid, ctypes.c_void_p(word), ctypes.c_void_p(value & 0xFFFFFFFFFFFFFFFF)) != 0:
                raise OSError(ctypes.get_errno(), f'ptrace write at {hex(word)} failed')
    finally:
        libc.ptrace(_PTRACE_DETACH, pid, None, None)


def mem_write(pid, address, data, force_ptrace=False):
    """Write game code without leaving a debugger attached: /proc/PID/mem first (no thread stopped); if the kernel
    refuses it, a brief ptrace poke from one stopped thread. Read back either way."""
    tried = ''
    if not force_ptrace:
        try:
            with open(f'/proc/{pid}/mem', 'r+b', buffering=0) as mem:
                mem.seek(address)
                mem.write(data)
        except OSError as exc:
            tried = f'/proc/PID/mem refused ({exc.strerror or exc}); '
            force_ptrace = True
    if force_ptrace:
        try:
            _ptrace_write(pid, address, data)
        except OSError as exc:
            raise PcDebugError(f'{hex_address(address)}: {tried}{exc.strerror or exc}') from exc
    back = mem_read(pid, address, len(data))
    if back != data:
        raise PcDebugError(f'{hex_address(address)}: wrote {data.hex().upper()} but read back {back.hex().upper()} '
                           f'({tried or "via /proc/PID/mem"})')
    return 'ptrace' if force_ptrace else 'mem'


def _address(text):
    value = str(text or '').strip()
    if not value:
        raise ValueError('Missing address')
    return int(value, 16) if value.lower().startswith('0x') else int(value, 16)


def _key_address(key):
    key = str(key or '')
    if key.startswith('asm_0x') or key.startswith('asm_0X'):
        try:
            return int(key[6:], 16)
        except ValueError:
            return None
    return None


class CodeEdits:
    """Classic screen front end on the shared CodeStore (0.9.5-alpha.27)."""

    def __init__(self, store, start_of):
        self.store = store
        self.start_of = start_of          # pid -> process start time (str)

    def _ids(self, pid):
        start = str(self.start_of(pid))
        return pid, start

    def preview(self, pid, args):
        address = _address(args.get('address'))
        pid, start = self._ids(pid)
        edits = self.store.edits(pid, start)
        held = edits.get(address)
        pristine = self.store.pristine(pid, start, address, 15)
        rows = decode_x86(pristine, address, limit=1)
        if not rows:
            raise PcDebugError('Cannot decode an instruction at this address; use another address')
        original = bytes.fromhex(rows[0]['bytes'])
        if not held and any(address < a < address + len(original) or a <= address < a + len(d)
                            for a, d in edits.items() if a != address):
            raise PcDebugError('An earlier live edit overlaps this instruction: Restore it first, then edit here')
        current = mem_read(pid, address, len(original))
        text = str(args.get('text') or '')
        if args.get('mode') == 'hex':
            new = bytes.fromhex(text.replace(' ', ''))
        else:
            new = assemble_x86(text, address)          # Keystone
        new = fit_patch(new, len(original))
        return {'address': hex_address(address), 'before': current.hex(), 'after': new.hex(),
                'mnemonic': rows[0].get('text', ''), 'size': len(original), 'assembler': 'keystone'}

    def patch(self, pid, args):
        address = _address(args.get('address'))
        pid, start = self._ids(pid)
        before = bytes.fromhex(str(args.get('before') or ''))
        after = bytes.fromhex(str(args.get('after') or ''))
        if not after or len(before) != len(after):
            raise PcDebugError('Preview the change first')
        if mem_read(pid, address, len(before)) != before:
            raise PcDebugError('The game code changed since the preview; preview again')
        via = self.store.apply(pid, start, address, after)
        return {'address': hex_address(address), 'before': before.hex(), 'after': after.hex(), 'verified': True,
                'debugger': False, 'via': via, 'pid': pid}

    def holds(self, pid, key):
        address = _key_address(key)
        pid, start = self._ids(pid)
        return address is not None and address in self.store.edits(pid, start)

    def restore(self, pid, key):
        address = _key_address(key)
        pid, start = self._ids(pid)
        via = self.store.restore(pid, start, address)
        return {'address': hex_address(address), 'verified': True, 'via': via}
