"""PS1 conditional patch for a shared store (0.9.4-alpha.67).

Crash (and other script-driven games) set every object field through one MIPS store, e.g. 0x8003A3D8 `sw v1,(v0)` in
the delay slot of `b 0x8003a06c`. NOPing it breaks the whole game. This patch changes the store ONLY when it targets
the address the user watched:

    B:    j stub                (was: b T - an always-taken jump/branch)
    B+4:  nop                   (was: the store S, moved into the stub)
    stub  (skip):  lui R,hi(C) ; ori R,R,lo(C) ; beq base,R,out ; nop ; S ; out: j T ; nop
    stub  (set):   S ; lui R,hi(C) ; ori R,R,lo(C) ; bne base,R,out ; nop ; <R = value> ; s{b,h,w} R,(W-C)(base) ;
                   out: j T ; nop

C is the base register value for which S writes the watched word (ea - imm), W the watched address. R is a scratch
register proven dead at T (written before it is read in the straight-line code there), so the game never sees the
change. Interrupts save and restore it, so unlike k0/k1 it cannot be clobbered between the compare and its use.
"""
from __future__ import annotations

from malory_mips import mem_access, written_regs

NOP = 0
SCRATCH = (1, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25)     # at, t0-t7, t8, t9 (never s*, sp, fp, ra, k0/k1)
LOOKAHEAD = 32


def _i(op, rs, rt, imm):
    return (op << 26) | (rs << 21) | (rt << 16) | (imm & 0xFFFF)


def j(target):
    return (2 << 26) | ((target >> 2) & 0x03FFFFFF)


def read_regs(word):
    """General registers a MIPS-I instruction reads."""
    op, rs, rt = word >> 26, (word >> 21) & 31, (word >> 16) & 31
    funct = word & 0x3F
    if word == 0:
        return set()
    if op == 0:
        if funct in (0, 2, 3):                       # sll srl sra: rt only
            return {rt} - {0}
        if funct in (0x10, 0x12, 0x0C, 0x0D):        # mfhi mflo syscall break
            return set()
        if funct in (8, 9, 0x11, 0x13):              # jr jalr mthi mtlo
            return {rs} - {0}
        return {rs, rt} - {0}
    if op in (2, 3):
        return set()
    if op in (4, 5):
        return {rs, rt} - {0}
    if op in (1, 6, 7) or 8 <= op <= 14:
        return {rs} - {0}
    if op == 15:
        return set()
    if op in (0x10, 0x11, 0x12, 0x13):
        return {rt} - {0} if ((word >> 21) & 31) in (4, 6) else set()     # mtc / ctc read rt
    if 0x20 <= op <= 0x26 or op in (0x32,):
        regs = {rs} - {0}
        return regs | ({rt} - {0} if op in (0x22, 0x26) else set())        # lwl/lwr merge into rt
    if 0x28 <= op <= 0x2E or op == 0x3A:
        return {rs, rt} - {0} if op != 0x3A else {rs} - {0}
    return {rs, rt} - {0}


def is_transfer(word):
    op, funct = word >> 26, word & 0x3F
    return (op == 0 and funct in (8, 9)) or 1 <= op <= 7


def scratch_register(read_word, target, exclude):
    """A register from SCRATCH that is dead at `target`: written before being read in the straight-line code there
    (a jump/branch ends the walk after its delay slot; reaching it without a write means 'unknown' = not dead)."""
    for reg in SCRATCH:
        if reg in exclude:
            continue
        at, dead = target, None
        for n in range(LOOKAHEAD):
            word = read_word(at)
            if word is None:
                break
            if reg in read_regs(word):
                dead = False
                break
            if reg in written_regs(word):
                dead = True
                break
            if is_transfer(word):
                follow = read_word(at + 4)          # its delay slot runs too
                if follow is not None and reg not in read_regs(follow) and reg in written_regs(follow):
                    dead = True
                break
            at += 4
        if dead:
            return reg
    return None


def _load_constant(reg, value):
    value &= 0xFFFFFFFF
    if value <= 0xFFFF:
        return [_i(0xD, 0, reg, value)]                                # ori reg, zero, value
    return [_i(0xF, 0, reg, value >> 16), _i(0xD, reg, reg, value & 0xFFFF)]


def plan(store_word, ea, watched, length, mode, value, target, scratch):
    """Stub words for the conditional patch. store_word = S; ea = the address S writes when it hits the watch;
    watched/length = the user's bytes (inside S's span); mode 'skip' | 'set'; value for 'set'."""
    info = mem_access(store_word)
    if not info or info['kind'] != 'store' or info['partial'] or info['op'] not in (0x28, 0x29, 0x2B):
        raise ValueError('Only sb / sh / sw stores can be patched this way')
    base, rt = (store_word >> 21) & 31, (store_word >> 16) & 31
    if scratch in (base, rt, 0):
        raise ValueError('Scratch register clashes with the store')
    imm = ((store_word & 0xFFFF) ^ 0x8000) - 0x8000
    c = (ea - imm) & 0xFFFFFFFF                                       # base register value for the watched store
    if not (ea <= watched and watched + length <= ea + info['width']):
        raise ValueError('The watched bytes are not inside this store')
    compare = [_i(0xF, 0, scratch, c >> 16), _i(0xD, scratch, scratch, c & 0xFFFF)]
    tail = [j(target), NOP]
    if mode == 'skip':
        words = compare + [_i(4, base, scratch, 2), NOP, store_word] + tail
        return words
    if mode != 'set':
        raise ValueError('Mode is skip or set')
    if length not in (1, 2, 4) or watched % length:
        raise ValueError('Set needs an aligned 1, 2 or 4-byte value')
    limit = 1 << (8 * length)
    if not 0 <= value < limit:
        raise ValueError(f'The value must be 0..{limit - 1} for {length} byte(s)')
    offset = watched - c
    if not -0x8000 <= offset <= 0x7FFF:
        raise ValueError('The watched bytes are too far from the store address')
    put = _load_constant(scratch, value) + [_i({1: 0x28, 2: 0x29, 4: 0x2B}[length], base, scratch, offset)]
    body = put
    words = [store_word] + compare + [_i(5, base, scratch, len(body) + 1), NOP] + body + tail
    return words
