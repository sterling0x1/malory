"""Live code patches and register edits for melonDS with the JIT on. GPL-3.0-or-later.

A host-side write to guest RAM is invisible to melonDS's JIT: compiled blocks are only invalidated when the *emulated*
bus sees a store. So the store has to be performed by the emulated CPU itself. This module parks the emulation thread
at a clean block boundary (malory_melonds_boundary), writes a tiny position-independent stub into an unused,
all-zero piece of guest RAM, points the chosen CPU at it, and lets the game run. The stub

    saves r0-r2 on the guest stack, performs the requested 8/16/32-bit stores (these go through melonDS's bus, which
    invalidates every compiled block that overlapped them), sets a completion flag, and returns to the exact
    instruction the CPU was about to execute with r0-r2 restored (flags and every other register are untouched).

Nothing in the emulator is modified; no symbols are needed.
"""
from __future__ import annotations

import struct
import time

from malory_melonds_boundary import Boundary, BoundaryError

MAX_UNITS = 8
SLOT = 160                      # bytes reserved per stub (code + literals + flag), 16-aligned
MIN_RUN = 1024                  # smallest all-zero run we are willing to borrow


class InjectError(RuntimeError):
    pass


class LiveWriteConflict(InjectError):
    pass


def split_units(address, data):
    """Split bytes into aligned 4/2/1-byte stores: [(address, width, value)]."""
    units, pos = [], 0
    while pos < len(data):
        left, at = len(data) - pos, address + pos
        width = 4 if at % 4 == 0 and left >= 4 else 2 if at % 2 == 0 and left >= 2 else 1
        units.append((at, width, int.from_bytes(data[pos:pos + width], 'little')))
        pos += width
    return units


def _arm(base, units, resume, flag):
    words, lits = [0xE92D0007], []                 # stmfd sp!, {r0-r2}

    def ldr(reg, value):
        words.append(('ldr', reg, len(lits)))
        lits.append(value)
    for at, width, value in units:
        ldr(0, at)
        ldr(1, value)
        words.append({4: 0xE5801000, 2: 0xE1C010B0, 1: 0xE5C01000}[width])      # str/strh/strb r1, [r0]
    ldr(0, resume)
    words.append(0xE58D0008)                       # str r0, [sp, #8]
    ldr(0, flag)
    words.append(0xE3A01001)                       # mov r1, #1
    words.append(0xE5801000)                       # str r1, [r0]
    words.append(0xE8BD8003)                       # ldmfd sp!, {r0, r1, pc}
    pool = base + len(words) * 4
    out = []
    for i, word in enumerate(words):
        if isinstance(word, tuple):
            _, reg, index = word
            offset = pool + index * 4 - (base + i * 4 + 8)
            word = 0xE59F0000 | (reg << 12) | offset
        out.append(word)
    return struct.pack(f'<{len(out)}I', *out) + struct.pack(f'<{len(lits)}I', *lits)


def _thumb(base, units, resume, flag):
    halves, lits = [0xB407], []                    # push {r0, r1, r2}

    def ldr(reg, value):
        halves.append(('ldr', reg, len(lits)))
        lits.append(value)
    for at, width, value in units:
        ldr(0, at)
        ldr(1, value)
        halves.append({4: 0x6001, 2: 0x8001, 1: 0x7001}[width])                  # str/strh/strb r1, [r0]
    ldr(0, resume | 1)
    halves.append(0x9002)                          # str r0, [sp, #8]
    ldr(0, flag)
    ldr(1, 1)                                   # LDR does not clobber N/Z/C/V; MOVS #1 would
    halves.append(0x6001)                          # str r1, [r0]
    halves.append(0xBD03)                          # pop {r0, r1, pc}
    if len(halves) % 2:
        halves.append(0x46C0)                      # nop, so the literal pool is word aligned
    pool = base + len(halves) * 2
    out = []
    for i, half in enumerate(halves):
        if isinstance(half, tuple):
            _, reg, index = half
            target = pool + index * 4
            at = base + i * 2
            delta = target - ((at + 4) & ~3)
            if delta < 0 or delta > 1020 or delta % 4:
                raise InjectError('Stub literal out of range')
            half = 0x4800 | (reg << 8) | (delta >> 2)
        out.append(half)
    return struct.pack(f'<{len(out)}H', *out) + struct.pack(f'<{len(lits)}I', *lits)


def build_stub(base, units, resume, flag, thumb):
    """Machine code for the stub placed at ``base`` (4-aligned), ending with its literal pool."""
    if not 1 <= len(units) <= MAX_UNITS:
        raise InjectError(f'A live patch can change at most {MAX_UNITS} aligned words ({MAX_UNITS * 4} bytes)')
    image = (_thumb if thumb else _arm)(base, units, resume, flag)
    if len(image) > SLOT:
        raise InjectError('Stub too large')
    return image


def sp_usable(sp):
    # A stack that merely lies inside the broad DS address range could still
    # point into an unmapped hole. The stub pushes three words immediately.
    return sp % 4 == 0 and any(lo + 0x100 <= sp <= hi for lo, hi in (
        (0x02000000, 0x03000000),  # main RAM (4 MiB mirrored through the 16 MiB 0x02 window)
        (0x03000000, 0x03008000),  # shared WRAM
        (0x03800000, 0x03810000),  # ARM7 internal WRAM
    ))


class CavePicker:
    """Hands out never-reused 16-aligned slots inside all-zero runs of a RAM region."""

    def __init__(self):
        self.used = set()

    def pick(self, snapshot, guest_base, reject=()):
        import re
        runs = sorted(((m.start(), m.end()) for m in re.finditer(rb'\x00{%d,}' % MIN_RUN, snapshot)),
                      key=lambda r: r[0] - r[1])
        for start, end in runs:
            lo = (start + (end - start) // 4 + 15) & ~15
            for at in range(lo, end - SLOT - 64, SLOT):
                guest = guest_base + at
                if guest not in self.used and not any(r[0] <= guest < r[1] for r in reject):
                    self.used.add(guest)
                    return guest
        raise InjectError('No unused all-zero RAM was found to run the patch from')


def live_write(pid, block_host, region, picker, writes, *, read_fn, write_fn, timeout=2.0,
               checks=(), direct_writes=None):
    """Perform ``writes`` ([(guest_address, bytes)]) through the emulated bus of the CPU whose register file is at
    ``block_host``. ``region`` = (guest_base, host_base, size) of the RAM the stub may borrow from.
    Returns a dict describing what happened (``done`` is False when the CPU never reached the stub in time)."""
    units = []
    for address, data in writes:
        units += split_units(address, bytes(data))
    if not units:
        raise InjectError('Nothing to write')
    guest_base, host_base, size = region
    snapshot = b''.join(read_fn(pid, host_base + at, min(1 << 19, size - at)) for at in range(0, size, 1 << 19))
    cave = picker.pick(snapshot, guest_base, reject=[(u[0], u[0] + u[1]) for u in units])
    boundary = Boundary(pid, block_host + 60, read_fn=read_fn, write_fn=write_fn)
    result = {'cave': cave}

    def host(guest):
        return host_base + (guest - guest_base)

    def guard(parked):
        for at, expected in checks:
            if parked.read(at, len(expected)) != expected:
                raise LiveWriteConflict('Code changed at the write boundary; refusing to overwrite it')

    def action(parked):
        guard(parked)
        words = list(struct.unpack('<17I', parked.read(block_host, 68)))
        cpsr, thumb = words[16], bool(words[16] & 0x20)
        if (cpsr & 0x1F) not in (0x10, 0x11, 0x12, 0x13, 0x17, 0x1B, 0x1F):
            raise InjectError('The CPU is in an unusual mode; not injecting')
        if not sp_usable(words[13]):
            raise InjectError(f'The CPU\'s stack pointer (0x{words[13]:08X}) is not in RAM; refusing to run a stub')
        resume = (words[15] - (2 if thumb else 4)) & 0xFFFFFFFF
        flag = cave + SLOT - 4
        image = build_stub(cave, units, resume, flag, thumb)
        if parked.read(host(cave), SLOT) != bytes(SLOT):
            raise InjectError('The borrowed RAM is no longer empty')
        parked.write(host(cave), image)
        parked.write(block_host + 60, struct.pack('<I', (cave + (2 if thumb else 4)) & 0xFFFFFFFF))
        result.update(thumb=thumb, resume=resume)
        parked.release()
        end = time.monotonic() + timeout
        result['done'] = False
        result['reclaimed'] = False
        # The completion flag is written BEFORE the stub's final return. Do
        # not erase its instructions immediately when the flag becomes 1: the
        # CPU may still be executing the tail of the block. Observe the saved
        # guest PC leaving the slot first, and only reclaim bytes that still
        # match our own stub/flag. On uncertainty, leave the reserved slot
        # untouched (CavePicker never reuses it for this process).
        expected = bytearray(SLOT)
        expected[:len(image)] = image
        expected[-4:] = (1).to_bytes(4, 'little')
        while time.monotonic() < end:
            if parked.read(host(flag), 4) != b'\0\0\0\0':
                result['done'] = True
                break
            time.sleep(0.003)
        if result['done']:
            while time.monotonic() < end:
                saved_pc = struct.unpack('<I', parked.read(block_host + 60, 4))[0]
                if not cave <= saved_pc < cave + SLOT + 4:
                    if parked.read(host(cave), SLOT) == expected:
                        parked.write(host(cave), bytes(SLOT))
                        result['reclaimed'] = True
                    else:
                        result['cleanup_note'] = 'Guest RAM changed after stub execution; not clearing that slot.'
                    break
                time.sleep(0.003)
            if not result['reclaimed'] and 'cleanup_note' not in result:
                result['cleanup_note'] = 'Stub return was not observed; reserved guest RAM was left untouched.'
        return result
    def interpreter(parked):
        guard(parked)
        for at, data in direct_writes:
            parked.write(at, data)
            if parked.read(at, len(data)) != data:
                raise InjectError('Interpreter code write did not verify')
        return {'done': True, 'via': 'interpreter'}

    return boundary.run(action, interpreter_action=interpreter) if direct_writes is not None else boundary.run(action)


def set_registers(pid, block_host, values, *, read_fn, write_fn):
    """Change r0-r12/sp/lr/pc/cpsr-flags while the thread is parked. ``values`` = {index: value} with index 0-15 or 16.
    Returns the registers read back before the thread was released."""
    boundary = Boundary(pid, block_host + 60, read_fn=read_fn, write_fn=write_fn)

    def action(parked):
        words = list(struct.unpack('<17I', parked.read(block_host, 68)))
        thumb = bool(words[16] & 0x20)
        for index, value in values.items():
            if index == 15:
                value = (value + (2 if thumb else 4)) & 0xFFFFFFFF
            elif index == 16:
                value = (words[16] & ~0xF80000C0) | (value & 0xF80000C0)
            words[index] = value & 0xFFFFFFFF
        parked.write(block_host, struct.pack('<17I', *words))
        back = list(struct.unpack('<17I', parked.read(block_host, 68)))
        if back != words:
            raise InjectError('The register write did not stick')
        return back
    return boundary.run(action)
