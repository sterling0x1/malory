"""PS3 (PPU) registers from a stock RPCS3, read from the outside. GPL-3.0-or-later.

RPCS3 has no debugger interface for registers, so they are read where RPCS3 keeps them: in each PPU thread's
``ppu_thread`` object. Its layout is not documented and changes between builds, so it is worked out the same way as
the live-edit "current address" field (malory_rpcs3_live.cia_evidence):

  * compiled PS3 code reaches the PowerPC registers as 8-byte fields of the thread object ([thread + D], thread = rbp
    in RPCS3's GHC convention). The 32 general registers are the run of 32 consecutive 8-byte slots that compiled code
    uses most; the floating-point registers are the next 32 slots, used through SSE registers.
  * LR and CTR are the 8-byte fields loaded right before an indirect jump (returns through LR, bctr through CTR),
    outside the register arrays.
  * At run time the choice is checked: r1, the PS3 stack pointer, must point into the PPU stack area
    (0xD0000000-0xDFFFFFFF) in every thread sampled.

Values can lag inside a compiled block: PPU LLVM keeps some registers in x86 registers and writes them back to the
thread object at block boundaries. A thread waiting in RPCS3 (not running compiled code) has exact values.
"""
from __future__ import annotations

import collections
import re
import struct

from malory_azahar_gdb import _capstone
from malory_mgba_direct import DirectUnavailable

SAMPLE_CHUNKS = 800
SAMPLE_BYTES = 384
STACK = (0xD0000000, 0xE0000000)
CONTEXT_BYTES = 0x1000
RBP_INDEX = 4
_COPY = re.compile(r'^(r[a-z0-9]+), (r[a-z0-9]+)$')
_QWORD = re.compile(r'qword ptr \[(r[a-z0-9]+)(?: \+ (0x[0-9a-f]+|\d+))?\]')
_INDIRECT = re.compile(r'^(?:jmp|call)$')


def _indirect(mnemonic, ops):
    return bool(_INDIRECT.match(mnemonic)) and not ops.startswith('0x')


def register_evidence(code_map, read_fn, pid, cia=None):
    """{'gpr': [candidate offsets, best first], 'fpr': offset or None, 'lr': offset or None, 'ctr': offset or None,
    'counts': ..., 'detail': str} from sampled compiled code."""
    cs, _ = _capstone()
    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    general, sse, before_jump = collections.Counter(), collections.Counter(), collections.Counter()
    hosts = code_map.hosts
    step = max(1, len(hosts) // SAMPLE_CHUNKS)
    for i in range(0, len(hosts), step):
        size = SAMPLE_BYTES if i + 1 >= len(hosts) else max(16, min(SAMPLE_BYTES, hosts[i + 1] - hosts[i]))
        try:
            code = read_fn(pid, hosts[i], size)
        except (OSError, DirectUnavailable):
            continue
        insns = [(x.mnemonic, x.op_str) for x in engine.disasm(code, hosts[i])]
        thread = {'rbp'}
        for n, (mnemonic, ops) in enumerate(insns):
            copy = _COPY.match(ops) if mnemonic == 'mov' else None
            if copy:
                (thread.add if copy.group(2) in thread else thread.discard)(copy.group(1))
                continue
            for m in _QWORD.finditer(ops):
                if m.group(1) not in thread:
                    continue
                offset = int(m.group(2) or '0', 0)
                if offset % 8 or offset >= 0x4000:
                    continue
                if 'xmm' in ops:
                    sse[offset] += 1
                else:
                    general[offset] += 1
                    if (mnemonic == 'mov' and ops.index('qword') > 0
                            and any(_indirect(m2, o2) for m2, o2 in insns[n + 1:n + 11])):
                        before_jump[offset] += 1        # a load used by a following indirect jump: LR / CTR
    cia_slot = None if cia is None else cia & ~7

    def coverage(g):
        slots = [general[g + 8 * k] for k in range(32)]
        return sum(1 for c in slots if c), sum(slots)
    starts = sorted({o - 8 * k for o in general for k in range(32) if o - 8 * k >= 0})
    ranked = sorted(starts, key=lambda g: coverage(g), reverse=True)
    best = coverage(ranked[0]) if ranked else (0, 0)
    gpr = [g for g in ranked if coverage(g)[0] * 10 >= best[0] * 8][:12] if best[0] else []
    fpr = lr = ctr = None
    if gpr:
        g = gpr[0]
        if sum(1 for k in range(32) if sse[g + 256 + 8 * k]) >= 4:
            fpr = g + 256
        outside = [(o, c) for o, c in before_jump.most_common()
                   if not g <= o < g + 0x400 and o != cia_slot]
        lr = outside[0][0] if outside else None
        ctr = outside[1][0] if len(outside) > 1 else None
    detail = ('general registers: ' + (f'+0x{gpr[0]:X} ({best[0]} of 32 used in sampled code'
                                         + (f', {len(gpr) - 1} near alternative(s) left for the run-time check' if len(gpr) > 1 else '')
                                         + ')' if gpr else 'not found in sampled code')
              + (f'; FPU +0x{fpr:X}' if fpr is not None else '')
              + (f'; LR +0x{lr:X}' if lr is not None else '') + (f'; CTR +0x{ctr:X}' if ctr is not None else ''))
    return {'gpr': gpr, 'fpr': fpr, 'lr': lr, 'ctr': ctr, 'detail': detail}


def r1_ok(context, g):
    if g + 16 > len(context):
        return False
    r1 = struct.unpack_from('<Q', context, g + 8)[0]
    return STACK[0] <= r1 < STACK[1]


class Layout:
    """Register layout for one RPCS3 process: code evidence, then confirmed by thread contexts seen at run time."""

    def __init__(self, evidence, cia):
        self.evidence, self.cia = evidence, cia
        self.gpr = None                      # confirmed offset
        self.checked = 0

    def confirm(self, contexts):
        """Pick the general-register offset whose r1 is a stack address in every context. True when confirmed."""
        contexts = [c for c in contexts if c]
        if not contexts:
            return self.gpr is not None
        for g in self.evidence['gpr']:
            if all(r1_ok(c, g) for c in contexts):
                self.gpr, self.checked = g, self.checked + len(contexts)
                return True
        return False

    def detail(self):
        if self.gpr is not None:
            return (f'general registers at thread +0x{self.gpr:X} (confirmed: r1 is a PS3 stack address in '
                    f'{self.checked} thread sample(s)); ' + self.evidence['detail'])
        return 'not confirmed yet; ' + self.evidence['detail']


def _fmt(value, bits=64):
    mask = (1 << bits) - 1
    value &= mask
    signed = value - (1 << bits) if value >> (bits - 1) else value
    width = 16 if value > 0xFFFFFFFF else 8
    return f'0x{value:0{width}X} · {value}' + (f' ({signed})' if signed < 0 and value > 0xFFFF else '')


GPR_NAMES = {1: 'r1 (sp)', 2: 'r2 (toc)', 13: 'r13 (tls)'}


def format_context(context, layout, pc=None, fixes=None):
    """[[name, value]] for one thread: pc (when known), r0-r31, lr, ctr, then f0-f31. fixes: {gpr index: (value, why)}
    values known exactly from the hit (they replace a possibly stale field)."""
    g = layout.gpr
    out = []
    if pc is not None:
        out.append(['pc', _fmt(pc, 32)])
    fixes = fixes or {}
    for k in range(32):
        if g + 8 * k + 8 > len(context):
            break
        name = GPR_NAMES.get(k, f'r{k}')
        if k in fixes:
            value, bits, why = fixes[k]
            out.append([name, known_bits(value, bits, why)])
        else:
            out.append([name, _fmt(struct.unpack_from('<Q', context, g + 8 * k)[0])])
    for label, off in (('lr', layout.evidence.get('lr')), ('ctr', layout.evidence.get('ctr'))):
        if off is not None and off + 8 <= len(context):
            out.append([label, _fmt(struct.unpack_from('<Q', context, off)[0])])
    if layout.cia is not None and pc is None and layout.cia + 4 <= len(context):
        out.append(['cia (piece)', _fmt(struct.unpack_from('<I', context, layout.cia)[0], 32)])
    fpr = layout.evidence.get('fpr')
    if fpr is not None and fpr + 256 <= len(context):
        for k in range(32):
            raw = struct.unpack_from('<Q', context, fpr + 8 * k)[0]
            out.append([f'f{k}', f'0x{raw:016X} · {struct.unpack("<d", struct.pack("<Q", raw))[0]:g}'])
    return out


_DFORM = re.compile(r'^(stb|sth|stw|std|stbu|sthu|stwu|stdu|stfs|stfd)\s+(f?r?)(\d+),\s*(-?(?:0x[0-9a-f]+|\d+))\((?:r)?(\d+)\)$',
                    re.I)


STORE_BITS = {'stb': 8, 'stbu': 8, 'sth': 16, 'sthu': 16, 'stw': 32, 'stwu': 32, 'std': 64, 'stdu': 64}


def known_bits(value, bits, why):
    """A register value of which only the low ``bits`` are known (the rest shown as ?): the hit proves those bits
    and nothing more. A 64-bit register's upper half is never filled in from a possibly stale thread snapshot."""
    if bits >= 64:
        return _fmt(value) + f' · {why}'
    value &= (1 << bits) - 1
    digits = bits // 4
    return (f'0x{"?" * (16 - digits)}{value:0{digits}X} · low {bits} bits: {value} · {why} '
            f'(upper {64 - bits} bits unknown)')


def store_fixes(text, address, value_bytes):
    """Register bits known from a hit on a D-form store "stw r4, 8(r3)" that wrote ``value_bytes`` at ``address``:
    {gpr: (value, known low bits, why)}. rA: the low 32 bits of address - d (PS3 effective addresses are 32-bit in
    RPCS3). rS: the low 8 / 16 / 32 / 64 bits the store wrote (integer stores; never more than the store width)."""
    m = _DFORM.match(str(text or '').strip())
    if not m:
        return {}
    mnemonic, kind, rs, disp, ra = m.group(1).lower(), m.group(2).lower(), int(m.group(3)), int(m.group(4), 0), int(m.group(5))
    fixes = {}
    if ra != 0 or mnemonic.endswith('u'):
        fixes[ra] = ((address - disp) & 0xFFFFFFFF, 32, 'from the hit')
    width = STORE_BITS.get(mnemonic)
    if width and kind != 'f' and value_bytes and len(value_bytes) * 8 >= width:
        fixes[rs] = (int.from_bytes(value_bytes[:width // 8], 'big'), width, 'stored value')
    return fixes


def read_context(read_fn, pid, pointer):
    """The thread object's first bytes: CONTEXT_BYTES, or up to the end of its mapped pages when shorter."""
    page_end = (pointer | 0xFFF) + 1
    for size in (CONTEXT_BYTES, page_end + 0x1000 - pointer, page_end - pointer):
        try:
            return read_fn(pid, pointer, size)
        except (OSError, DirectUnavailable):
            continue
    return b''


def pointer_from(regs, read_fn, pid, layout):
    """The ppu_thread pointer of a thread stopped in compiled code (rbp), when its context checks out."""
    candidate = int(regs[RBP_INDEX])
    if candidate < 0x10000:
        return None, None
    context = read_context(read_fn, pid, candidate)
    if not context:
        return None, None
    if layout is not None and layout.gpr is not None and not r1_ok(context, layout.gpr):
        return None, None
    return candidate, context


def in_code(code_map, rip):
    return code_map.function_of(rip)[0] is not None
