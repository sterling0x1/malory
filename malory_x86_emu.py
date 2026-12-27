"""Evaluate a small x86-64 function of a libretro core against a live process (RetroArch stage 1).

Why: RetroArch loads a core (`*_libretro.so`) and asks it where the console RAM is with
`retro_get_memory_data(id)` / `retro_get_memory_size(id)`. Malory cannot call into RetroArch, but it can run
those two short functions itself: decode the core's machine code with Capstone and emulate it, taking every
memory read from the running RetroArch process (/proc/PID/mem). The result is the same pointer RetroArch got,
for any core build, without Network Commands, symbols or pinned offsets.

Scope is deliberately small: the integer instructions these getters use (mov/lea/arith/compare/branch/jump
tables/call/ret/push/pop and friends). Anything else, a call leaving the core image, or more than STEP_LIMIT
instructions stops the evaluation with EmuError. It never writes to the target.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'vendor'))
from capstone import Cs, CS_ARCH_X86, CS_MODE_64  # noqa: E402
from capstone import x86 as X  # noqa: E402

STEP_LIMIT = 4000
MASK = (1 << 64) - 1
STACK_TOP = 0x7FFF_0000_0000_0000          # private emulated stack, never read from the target
RETURN_SENTINEL = 0xDEAD_0000_0000_0000
FS_CANARY = STACK_TOP - 0x80000               # inside the private stack, holds zeroes


class EmuError(Exception):
    pass


_GPR = ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp'] + [f'r{i}' for i in range(8, 16)]
_ALIASES = {}
for _full, _d, _w, _l, _h in (('rax', 'eax', 'ax', 'al', 'ah'), ('rbx', 'ebx', 'bx', 'bl', 'bh'),
                              ('rcx', 'ecx', 'cx', 'cl', 'ch'), ('rdx', 'edx', 'dx', 'dl', 'dh'),
                              ('rsi', 'esi', 'si', 'sil', None), ('rdi', 'edi', 'di', 'dil', None),
                              ('rbp', 'ebp', 'bp', 'bpl', None), ('rsp', 'esp', 'sp', 'spl', None)):
    _ALIASES[_full] = (_full, 8, 0)
    _ALIASES[_d] = (_full, 4, 0)
    _ALIASES[_w] = (_full, 2, 0)
    _ALIASES[_l] = (_full, 1, 0)
    if _h:
        _ALIASES[_h] = (_full, 1, 8)
for _i in range(8, 16):
    _ALIASES[f'r{_i}'] = (f'r{_i}', 8, 0)
    _ALIASES[f'r{_i}d'] = (f'r{_i}', 4, 0)
    _ALIASES[f'r{_i}w'] = (f'r{_i}', 2, 0)
    _ALIASES[f'r{_i}b'] = (f'r{_i}', 1, 0)


def _signed(value, size):
    bits = size * 8
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


class Emulator:
    """One function evaluation. `read(address, size) -> bytes` reads the target process."""

    def __init__(self, read, image_start, image_end):
        self.read_target = read
        self.lo, self.hi = image_start, image_end
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self.cs.detail = True
        self.regs = {name: 0 for name in _GPR}
        self.regs['rsp'] = STACK_TOP - 0x1000
        self.stack = {}
        self.overlay = {}
        self.flags = {'zf': False, 'sf': False, 'cf': False, 'of': False}
        self.cache = {}

    # ---- memory
    def _read(self, address, size):
        address &= MASK
        if STACK_TOP - 0x100000 <= address < STACK_TOP:
            return bytes(self.stack.get(address + i, 0) for i in range(size))
        data = self.read_target(address, size)
        if len(data) != size:
            raise EmuError(f'unreadable target memory at {address:#x}')
        if self.overlay:
            data = bytes(self.overlay.get(address + i, b) for i, b in enumerate(data))
        return data

    def _write(self, address, size, value):
        address &= MASK
        # Writes never reach the target: stack writes go to the private stack, anything else (a reference
        # count bump, a cached static) to a private overlay that later reads of this evaluation see.
        store = self.stack if STACK_TOP - 0x100000 <= address < STACK_TOP else self.overlay
        if store is self.overlay and len(self.overlay) > 4096:
            raise EmuError('too many writes to target memory')
        for i, b in enumerate((value & ((1 << (8 * size)) - 1)).to_bytes(size, 'little')):
            store[address + i] = b

    def _code(self, address):
        if not self.lo <= address < self.hi:
            raise EmuError(f'execution left the core image at {address:#x}')
        hit = self.cache.get(address)
        if hit is None:
            data = self._read(address, 16)
            hit = next(self.cs.disasm(data, address, 1), None)
            if hit is None:
                raise EmuError(f'undecodable instruction at {address:#x}')
            self.cache[address] = hit
        return hit

    # ---- registers
    def _reg_get(self, name):
        full, size, shift = _ALIASES[name]
        return (self.regs[full] >> shift) & ((1 << (8 * size)) - 1)

    def _reg_set(self, name, value):
        full, size, shift = _ALIASES[name]
        if size == 8:
            self.regs[full] = value & MASK
        elif size == 4:
            self.regs[full] = value & 0xFFFFFFFF            # 32-bit writes zero the upper half
        else:
            mask = ((1 << (8 * size)) - 1) << shift
            self.regs[full] = (self.regs[full] & ~mask & MASK) | ((value << shift) & mask)

    # ---- operands
    def _ea(self, insn, op):
        mem = op.mem
        address = mem.disp
        if mem.base:
            base = insn.reg_name(mem.base)
            address += insn.address + insn.size if base == 'rip' else self._reg_get(base)
        if mem.index:
            address += self._reg_get(insn.reg_name(mem.index)) * mem.scale
        if mem.segment:
            # fs:[0x28] is the stack-protector canary: it is only stored and compared with itself, so any
            # constant works. Other thread-local reads are refused.
            if insn.reg_name(mem.segment) == 'fs' and not mem.base and not mem.index and mem.disp == 0x28:
                return FS_CANARY
            raise EmuError(f'segment access at {insn.address:#x}')
        return address & MASK

    def _get(self, insn, op, size=None):
        size = size or op.size
        if op.type == X.X86_OP_REG:
            return self._reg_get(insn.reg_name(op.reg))
        if op.type == X.X86_OP_IMM:
            return op.imm & ((1 << (8 * size)) - 1)
        if op.type == X.X86_OP_MEM:
            return int.from_bytes(self._read(self._ea(insn, op), size), 'little')
        raise EmuError(f'operand type at {insn.address:#x}')

    def _set(self, insn, op, value):
        if op.type == X.X86_OP_REG:
            self._reg_set(insn.reg_name(op.reg), value)
        elif op.type == X.X86_OP_MEM:
            self._write(self._ea(insn, op), op.size, value)
        else:
            raise EmuError(f'bad destination at {insn.address:#x}')

    # ---- flags
    def _logic(self, result, size):
        result &= (1 << (8 * size)) - 1
        self.flags = {'zf': result == 0, 'sf': bool(result >> (8 * size - 1)), 'cf': False, 'of': False}
        return result

    def _sub(self, a, b, size):
        bits = 8 * size
        mask = (1 << bits) - 1
        result = (a - b) & mask
        self.flags = {'zf': result == 0, 'sf': bool(result >> (bits - 1)), 'cf': (a & mask) < (b & mask),
                      'of': ((_signed(a, size) - _signed(b, size)) != _signed(result, size))}
        return result

    def _add(self, a, b, size):
        bits = 8 * size
        mask = (1 << bits) - 1
        total = (a & mask) + (b & mask)
        result = total & mask
        self.flags = {'zf': result == 0, 'sf': bool(result >> (bits - 1)), 'cf': total > mask,
                      'of': ((_signed(a, size) + _signed(b, size)) != _signed(result, size))}
        return result

    def _cond(self, cc):
        f = self.flags
        return {
            'e': f['zf'], 'z': f['zf'], 'ne': not f['zf'], 'nz': not f['zf'],
            'b': f['cf'], 'c': f['cf'], 'nae': f['cf'], 'ae': not f['cf'], 'nb': not f['cf'], 'nc': not f['cf'],
            'be': f['cf'] or f['zf'], 'na': f['cf'] or f['zf'], 'a': not (f['cf'] or f['zf']),
            'nbe': not (f['cf'] or f['zf']),
            's': f['sf'], 'ns': not f['sf'], 'o': f['of'], 'no': not f['of'],
            'l': f['sf'] != f['of'], 'nge': f['sf'] != f['of'], 'ge': f['sf'] == f['of'], 'nl': f['sf'] == f['of'],
            'le': f['zf'] or f['sf'] != f['of'], 'ng': f['zf'] or f['sf'] != f['of'],
            'g': not f['zf'] and f['sf'] == f['of'], 'nle': not f['zf'] and f['sf'] == f['of'],
        }[cc]

    def _push(self, value):
        self.regs['rsp'] = (self.regs['rsp'] - 8) & MASK
        self._write(self.regs['rsp'], 8, value)

    def _pop(self):
        value = int.from_bytes(self._read(self.regs['rsp'], 8), 'little')
        self.regs['rsp'] = (self.regs['rsp'] + 8) & MASK
        return value

    # ---- run
    def call(self, address, *args):
        for name, value in zip(('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'), args):
            self.regs[name] = value & MASK
        self._push(RETURN_SENTINEL)
        rip = address
        for _ in range(STEP_LIMIT):
            if rip == RETURN_SENTINEL:
                return self.regs['rax']
            insn = self._code(rip)
            rip = self._step(insn)
        raise EmuError('step limit reached')

    def _step(self, insn):
        m = insn.mnemonic
        if m.startswith('lock '):
            m = m[5:]
        ops = insn.operands
        nxt = insn.address + insn.size
        if m in ('nop', 'endbr64') or m.startswith('nop') or m in ('pause',):
            return nxt
        if m in ('mov', 'movabs'):
            self._set(insn, ops[0], self._get(insn, ops[1], ops[0].size))
        elif m == 'lea':
            self._set(insn, ops[0], self._ea(insn, ops[1]))
        elif m in ('movzx',):
            self._set(insn, ops[0], self._get(insn, ops[1]))
        elif m in ('movsx', 'movsxd'):
            self._set(insn, ops[0], _signed(self._get(insn, ops[1]), ops[1].size) & MASK)
        elif m in ('cdqe',):
            self.regs['rax'] = _signed(self.regs['rax'], 4) & MASK
        elif m in ('add', 'sub', 'cmp', 'and', 'or', 'xor', 'test'):
            size = ops[0].size
            a = self._get(insn, ops[0])
            b = self._get(insn, ops[1], size)
            if ops[1].type == X.X86_OP_IMM:
                b = _signed(ops[1].imm, 8) & ((1 << (8 * size)) - 1)
            if m == 'add':
                self._set(insn, ops[0], self._add(a, b, size))
            elif m in ('sub', 'cmp'):
                result = self._sub(a, b, size)
                if m == 'sub':
                    self._set(insn, ops[0], result)
            else:
                result = self._logic({'and': a & b, 'test': a & b, 'or': a | b, 'xor': a ^ b}[m], size)
                if m in ('and', 'or', 'xor'):
                    self._set(insn, ops[0], result)
        elif m in ('sbb', 'adc'):
            size = ops[0].size
            carry = 1 if self.flags['cf'] else 0
            a = self._get(insn, ops[0])
            b = self._get(insn, ops[1], size)
            if ops[1].type == X.X86_OP_IMM:
                b = _signed(ops[1].imm, 8) & ((1 << (8 * size)) - 1)
            mask = (1 << (8 * size)) - 1
            if m == 'sbb':
                result = (a - b - carry) & mask
                cf = a < b + carry
            else:
                total = a + b + carry
                result, cf = total & mask, total > mask
            self._logic(result, size)
            self.flags['cf'] = cf
            self._set(insn, ops[0], result)
        elif m == 'xadd':
            size = ops[0].size
            a, b = self._get(insn, ops[0]), self._get(insn, ops[1])
            self._set(insn, ops[1], a)
            self._set(insn, ops[0], self._add(a, b, size))
        elif m == 'xchg':
            a, b = self._get(insn, ops[0]), self._get(insn, ops[1])
            self._set(insn, ops[0], b)
            self._set(insn, ops[1], a)
        elif m in ('inc', 'dec'):
            size = ops[0].size
            cf = self.flags['cf']
            result = (self._add if m == 'inc' else self._sub)(self._get(insn, ops[0]), 1, size)
            self.flags['cf'] = cf
            self._set(insn, ops[0], result)
        elif m in ('shl', 'sal', 'shr', 'sar'):
            size = ops[0].size
            count = (self._get(insn, ops[1]) if len(ops) > 1 else 1) & 0x3F
            a = self._get(insn, ops[0])
            if m in ('shl', 'sal'):
                result = a << count
            elif m == 'shr':
                result = a >> count
            else:
                result = _signed(a, size) >> count
            self._set(insn, ops[0], self._logic(result, size))
        elif m == 'imul' and len(ops) == 3:
            size = ops[0].size
            self._set(insn, ops[0], self._logic(_signed(self._get(insn, ops[1]), size) *
                                                _signed(ops[2].imm, 8), size))
        elif m == 'neg':
            size = ops[0].size
            self._set(insn, ops[0], self._sub(0, self._get(insn, ops[0]), size))
        elif m.startswith('cmov'):
            if self._cond(m[4:]):
                self._set(insn, ops[0], self._get(insn, ops[1], ops[0].size))
            elif ops[0].size == 4:
                self._set(insn, ops[0], self._get(insn, ops[0]))
        elif m.startswith('set'):
            self._set(insn, ops[0], 1 if self._cond(m[3:]) else 0)
        elif m == 'push':
            self._push(self._get(insn, ops[0], 8))
        elif m == 'pop':
            self._set(insn, ops[0], self._pop())
        elif m == 'leave':
            self.regs['rsp'] = self.regs['rbp']
            self.regs['rbp'] = self._pop()
        elif m in ('ret', 'retq'):
            return self._pop()
        elif m == 'jmp':
            return self._get(insn, ops[0], 8) if ops[0].type != X.X86_OP_IMM else ops[0].imm
        elif m.startswith('j') and m[1:] in ('e', 'z', 'ne', 'nz', 'b', 'c', 'nae', 'ae', 'nb', 'nc', 'be', 'na',
                                               'a', 'nbe', 's', 'ns', 'o', 'no', 'l', 'nge', 'ge', 'nl', 'le',
                                               'ng', 'g', 'nle'):
            return ops[0].imm if self._cond(m[1:]) else nxt
        elif m == 'call':
            target = ops[0].imm if ops[0].type == X.X86_OP_IMM else self._get(insn, ops[0], 8)
            if not self.lo <= target < self.hi:
                raise EmuError(f'call leaves the core image ({target:#x})')
            self._push(nxt)
            return target
        else:
            raise EmuError(f'unsupported instruction {m} {insn.op_str} at {insn.address:#x}')
        return nxt


# ---------------------------------------------------------------------------------------------------------------
# ELF dynamic symbols of the core file (no execution, no loading)

def dynamic_symbols(path, wanted):
    """{name: st_value} for exported functions in `wanted` from an ELF64 shared object."""
    import struct
    with open(path, 'rb') as f:
        data = f.read()
    if data[:4] != b'\x7fELF' or data[4] != 2:
        raise EmuError('not an ELF64 file')
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum = struct.unpack_from('<HH', data, 0x3A)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    found = {}
    for sec in sections:
        if sec[1] != 11:                                          # SHT_DYNSYM
            continue
        strtab = sections[sec[6]]
        for i in range(sec[5] // 24):
            name_off, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', data, sec[4] + i * 24)
            if not shndx or not value:
                continue
            end = data.index(b'\0', strtab[4] + name_off)
            name = data[strtab[4] + name_off:end].decode('ascii', 'replace')
            if name in wanted:
                found[name] = value
    return found


def first_load_vaddr(path):
    """p_vaddr of the first PT_LOAD (0 for normal shared objects)."""
    import struct
    with open(path, 'rb') as f:
        head = f.read(64)
        phoff, = struct.unpack_from('<Q', head, 0x20)
        phentsize, phnum = struct.unpack_from('<HH', head, 0x36)
        f.seek(phoff)
        table = f.read(phentsize * phnum)
    for i in range(phnum):
        p_type, _, p_offset, p_vaddr = struct.unpack_from('<IIQQ', table, i * phentsize)
        if p_type == 1:
            return p_vaddr - p_offset if p_offset else p_vaddr
    return 0
