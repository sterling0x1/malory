"""GDB-free Switch ARM64 memory inspection and patch preparation.

This adapter deliberately does not pretend that an x86-64 host RIP is a Switch
guest PC. Eden's verified fastmem aliases provide a conservative guest virtual
address -> host memory mapping; no GDB socket, injected code or ptrace stop is
used here. Guest tracing/stepping requires an actual JIT translation bridge.

The patch recipe is a *proposal* for a code cheat, not a live JIT patch. It
never writes game memory or assumes a game's NSO base without user input.
"""
from __future__ import annotations

import re
import struct

from malory_eden import FASTMEM_BYTES, EdenUnavailable, discover
from malory_eden_guest import _decode_arm64, _assemble_arm64_patch, GuestDebuggerError
from malory_mgba_direct import DirectUnavailable


class NativeArm64Error(ValueError):
    pass


def _hex_address(value, label):
    if not isinstance(value, str) or not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', value):
        raise NativeArm64Error(f'{label} must be a hexadecimal address starting 0x')
    return int(value, 16)


def _instruction_word(value, address):
    """One ARM64 instruction, shared with the live GDB instruction editor."""
    if not isinstance(value, str):
        raise NativeArm64Error('Enter an ARM64 instruction or eight hexadecimal digits')
    raw = value.strip().lower().replace('_', '')
    mode = 'hex' if re.fullmatch(r'(?:0x)?[a-f0-9]{8}', raw) else 'asm'
    try:
        return struct.unpack('<I', _assemble_arm64_patch(mode, value, address))[0]
    except GuestDebuggerError as exc:
        raise NativeArm64Error(str(exc)) from exc


class NativeArm64Engine:
    """Bounded independent guest-memory tooling for one selected Eden process."""

    def __init__(self, eden):
        self.eden = eden

    def _lookup(self):
        pid, stamp, info = self.eden._inspect()
        if not info['confirmed'] or info['base'] is None:
            raise NativeArm64Error(
                'Eden guest fastmem mapping is not verified. Native ARM64 addresses cannot be guessed.')
        return pid, stamp, info

    def _read(self, pid, stamp, info, guest_addr, size):
        if guest_addr < 0 or size <= 0 or guest_addr + size > FASTMEM_BYTES:
            raise NativeArm64Error('Guest address outside verified Switch virtual range')
        host_addr = info['base'] + guest_addr
        # Require the *entire* read to fit an actual HostMemory-backed fastmem
        # alias. The surrounding 512-GiB reservation is not real guest RAM.
        region = next((region for region in info['regions']
                       if region.start <= host_addr and host_addr + size <= region.end), None)
        if region is None:
            raise NativeArm64Error('Guest address is not backed by a verified readable fastmem alias')
        backing_offset = region.offset + host_addr - region.start
        try:
            payload = self.eden.read_fn(pid, host_addr, size)
        except (DirectUnavailable, OSError) as exc:
            raise NativeArm64Error('Cannot read Eden guest memory: ' + str(exc)) from exc
        if len(payload) != size:
            raise NativeArm64Error('Short guest memory read')
        # Re-check process lifetime and HostMemory identity after any I/O.
        fresh = discover(self.eden.maps_fn(pid))
        if (self.eden.start_fn(pid) != stamp or not fresh['confirmed'] or
                fresh['base'] != info['base'] or
                self.eden._identity(pid, stamp, fresh) !=
                self.eden._identity(pid, stamp, info) or
                not any(current.start <= host_addr and host_addr + size <= current.end
                        and current.offset + host_addr - current.start == backing_offset
                        for current in fresh['regions'])):
            raise NativeArm64Error('Eden process or memory changed during read; results discarded')
        return payload

    def _resolve(self, pid, stamp, info, args):
        offset_text = args.get('backing_offset', '')
        if not isinstance(offset_text, str) or not re.fullmatch(r'\+0x[0-9a-fA-F]{1,16}', offset_text):
            raise NativeArm64Error('Choose an Eden HostMemory +0x scan hit')
        offset = int(offset_text[1:], 16)
        raw = args.get('live_raw_hex')
        if not isinstance(raw, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,8}', raw):
            raise NativeArm64Error('A fresh 1–8 byte scan value is required to verify the alias')
        expected = bytes.fromhex(raw)
        if offset + len(expected) > info['backing'].size:
            raise NativeArm64Error('Scan offset exceeds HostMemory backing')
        # The X result menu captured these bytes at a particular instant.
        # A reward/HP value can change while the user navigates to Debug.
        # Check the authoritative physical backing before attempting guest
        # aliases, and report this common case explicitly.
        try:
            current = self.eden.read_fn(pid, info['backing'].start + offset, len(expected))
        except (DirectUnavailable, OSError) as exc:
            raise NativeArm64Error('Cannot reread the selected HostMemory value: ' + str(exc)) from exc
        if len(current) != len(expected):
            raise NativeArm64Error('Short read of the selected HostMemory value')
        if current != expected:
            raise NativeArm64Error(
                'The selected value changed since the X menu was opened '
                f'(captured {expected.hex().upper()}, now {current.hex().upper()}). '
                'Refine your search or reopen this result to capture fresh bytes.')
        results = []
        covered = 0
        read_errors = []
        mismatches = 0
        for region in info['regions']:
            if region.offset > offset or offset + len(expected) > region.offset + region.size:
                continue
            covered += 1
            guest_addr = region.start + offset - region.offset - info['base']
            if guest_addr < 0 or guest_addr + len(expected) > FASTMEM_BYTES:
                continue
            try:
                live_alias = self._read(pid, stamp, info, guest_addr, len(expected))
            except NativeArm64Error as exc:
                read_errors.append(str(exc))
                continue
            if live_alias != expected:
                mismatches += 1
                continue
            name = f'0x{guest_addr:X}'
            if name not in results:
                results.append(name)
            if len(results) >= 16:
                break
        if not results:
            if read_errors:
                raise NativeArm64Error('Guest alias read could not be verified: ' + read_errors[0])
            if mismatches:
                raise NativeArm64Error(
                    'Guest alias bytes differ from HostMemory backing. Eden may have remapped '
                    'the guest pages; retry with a freshly selected scan result.')
            if not covered:
                raise NativeArm64Error(
                    'The selected HostMemory offset currently has no readable guest fastmem alias. '
                    'Try another scan result or repeat after the value is accessed in-game.')
            raise NativeArm64Error('No independently verified guest alias matches these live bytes')
        return {'addresses': results, 'verified': True, 'mapping': 'Linux HostMemory fastmem',
                'note': 'Multiple virtual aliases can refer to the same physical backing bytes.'}

    def _disassemble(self, pid, stamp, info, args):
        address = _hex_address(args.get('address'), 'Guest instruction address')
        if address % 4:
            raise NativeArm64Error('ARM64 instruction addresses must be aligned to four bytes')
        count = args.get('count', 30)
        if type(count) is not int or not 1 <= count <= 64:
            raise NativeArm64Error('Request between 1 and 64 ARM64 instructions')
        blob = self._read(pid, stamp, info, address, count * 4)
        decoded, engine = _decode_arm64(blob, address)
        return {'address': f'0x{address:X}', 'instructions': decoded, 'decoder': engine,
                'source': 'verified guest fastmem (GDB disabled)', 'read_only': True}

    def _recipe(self, pid, stamp, info, args):
        addr = _hex_address(args.get('address'), 'Guest instruction address')
        main_base = _hex_address(args.get('main_base'), 'Main NSO base')
        if addr % 4 or main_base % 4:
            raise NativeArm64Error('ARM64 patch address and Main NSO base must be four-byte aligned')
        offset = addr - main_base
        if offset < 0 or offset > 0xffffffff:
            raise NativeArm64Error('Instruction must be within 4 GiB of the supplied Main NSO base')
        original = self._read(pid, stamp, info, addr, 4)
        expected = args.get('expected')
        if not isinstance(expected, str) or not re.fullmatch(r'[a-fA-F0-9]{8}', expected):
            raise NativeArm64Error('Re-select the current instruction before generating a patch')
        if original.hex().upper() != expected.upper():
            raise NativeArm64Error('ARM64 instruction changed; refresh Code before preparing a patch')
        word = _instruction_word(args.get('new_instruction'), addr)
        candidate = struct.pack('<I', word)
        before, _ = _decode_arm64(original, addr)
        after, _ = _decode_arm64(candidate, addr)
        # Atmosphere's 0x0 cheat format: 4-byte store relative to Main NSO.
        # The user must verify module base/build ID externally; this routine
        # does NOT install or automatically apply an unverified cheat.
        cheat = '[Malory ARM64 code patch]\n04000000 %08X %08X' % (offset, word)
        return {'address': f'0x{addr:X}', 'main_base': f'0x{main_base:X}',
                'main_offset': f'0x{offset:X}', 'before': before[0], 'after': after[0],
                'cheat': cheat, 'applied': False,
                'warning': 'PREVIEW ONLY. Main NSO base was provided manually, not independently verified. '
                           'Verify game build ID, module base, and instruction before importing this cheat. '
                           'No executable memory or JIT cache was modified.'}

    def request(self, action, args):
        args = args if isinstance(args, dict) else {}
        if action not in ('status', 'resolve', 'disassemble', 'patch_recipe'):
            return {'ok': False, 'error': 'Unsupported native ARM64 operation'}
        try:
            with self.eden.lock:
                pid, stamp, info = self._lookup()
                if action == 'status':
                    result = {'pid': pid, 'starttime': str(stamp),
                              'fastmem_base': f'0x{info["base"]:X}', 'gdb_required': False,
                              'disassembler': True, 'guest_memory': True,
                              'guest_watchpoints': False, 'guest_registers': False,
                              'guest_stepping': False, 'live_code_patch': False,
                              'host_watchpoints': True,
                              'note': 'Native inspection ready; true ARM64 tracing requires emulator JIT integration.'}
                elif action == 'resolve':
                    result = self._resolve(pid, stamp, info, args)
                elif action == 'disassemble':
                    result = self._disassemble(pid, stamp, info, args)
                else:
                    result = self._recipe(pid, stamp, info, args)
            return {'ok': True, 'result': result}
        except (NativeArm64Error, EdenUnavailable, DirectUnavailable, OSError, ValueError) as exc:
            return {'ok': False, 'error': str(exc)}
