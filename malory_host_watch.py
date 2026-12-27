"""PC (host x86) watchpoint accuracy, on top of RegLatch (alpha.24).

New threads are RegLatch's job (fixed in RegLatch 0.1.2-alpha.2, source in project/RegLatch: a thread whose first
stop came before its parent's clone event ran unwatched). Malory does not re-arm watches itself, which would stop
every game thread each time one starts. What stays here:
- Unaligned values: x86 debug registers only take aligned 1/2/4/8-byte windows, and RegLatch refuses anything else
  ("watch address must be aligned"). ``aligned_windows`` picks the smallest aligned window (or two) that covers the
  value; a hit from a neighbouring byte in that window is then told apart by ``find_writer``.
- Which instruction wrote: the trap reports the RIP just AFTER the writing instruction, and x86 cannot be decoded
  backwards reliably. ``find_writer`` tries every instruction that ends exactly at that RIP, works out the address
  each one writes from the captured registers, and only calls one "verified" when that address overlaps the watched
  value. (rep stos / rep movs stop with RIP still ON the instruction, so that one is tried too.)
"""
from __future__ import annotations

import asyncio
import re

REGS64 = ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')
_ALIAS32 = {'eax': 'rax', 'ebx': 'rbx', 'ecx': 'rcx', 'edx': 'rdx', 'esi': 'rsi', 'edi': 'rdi', 'ebp': 'rbp',
            'esp': 'rsp', **{f'r{n}d': f'r{n}' for n in range(8, 16)}}
_SIZES = {'byte': 1, 'word': 2, 'dword': 4, 'qword': 8, 'tbyte': 10, 'xmmword': 16, 'oword': 16, 'ymmword': 32,
          'zmmword': 64}
_MEM = re.compile(r'(?:(\w+)\s+ptr\s+)?(?:(\w+):)?\[([^\]]+)\]', re.I)
_NO_WRITE = re.compile(r'^(?:cmp(?!xchg)\w*|test|bt|v?u?comis[sd]|prefetch\w*|nop\w*|lea|j\w+|ret\w*|clflush\w*|bound|verr|verw|ptest|vptest)$', re.I)
_STRING = re.compile(r'^(?:rep\w*\s+)?(stos|movs)([bwdq])?\b', re.I)


def _int(text):
    try:
        return int(str(text), 16) if str(text).lower().startswith('0x') else int(str(text))
    except (TypeError, ValueError):
        return None


def aligned_windows(address, length):
    """[(start, length)] aligned 1/2/4/8-byte debug-register windows covering [address, address + length)."""
    end = address + length
    for width in (1, 2, 4, 8):
        if width >= length:
            start = address - address % width
            if start + width >= end:
                return [(start, width)]
    first = address - address % 8
    windows = []
    while first < end:
        windows.append((first, 8))
        first += 8
    return windows if len(windows) <= 2 else []


def _register(name, regs):
    name = name.lower()
    name = _ALIAS32.get(name, name)
    value = regs.get(name)
    value = _int(value) if value is not None else None
    if value is None:
        return None
    return value


def _effective(expr, regs, next_rip):
    """Evaluate an Intel [base + index*scale ± disp] expression, or None when it cannot be."""
    total = 0
    for sign, term in re.findall(r'([+-]?)\s*([^+-]+)', expr.replace(' ', '')):
        term = term.strip()
        if not term:
            continue
        factor = -1 if sign == '-' else 1
        if '*' in term:
            reg, scale = term.split('*', 1)
            if _int(reg) is not None:
                reg, scale = scale, reg
            value, scale = _register(reg, regs), _int(scale)
            if value is None or scale is None:
                return None
            total += factor * value * scale
        elif term.lower() in ('rip', 'eip'):
            total += factor * next_rip
        elif _int(term) is not None:
            total += factor * _int(term)
        else:
            value = _register(term, regs)
            if value is None:
                return None
            total += factor * value
    return total & 0xFFFFFFFFFFFFFFFF


def written_range(row, regs, next_rip):
    """(start, size) of what this decoded instruction writes, None if it writes no memory, 'unknown' if it does but
    the address cannot be worked out (segment base, register it changed itself, …)."""
    text = re.sub(r'^(?:(?:lock|notrack|bnd|xacquire|xrelease|data16|addr32)\s+)+', '',
                  str(row.get('mnemonic') or '').strip(), flags=re.I)
    op = text.split(None, 1)[0].lower() if text else ''
    string = _STRING.match(text)
    if string:                      # stos / movs write [rdi]; after the step rdi has moved on by one element
        size = {'b': 1, 'w': 2, 'd': 4, 'q': 8}.get((string.group(2) or '').lower())
        mem = _MEM.search(text)
        if size is None and mem and mem.group(1):
            size = _SIZES.get(mem.group(1).lower())
        rdi = _register('rdi', regs)
        if size is None or rdi is None:
            return 'unknown'
        down = (_int(regs.get('eflags') or regs.get('rflags') or 0) or 0) & 0x400
        return ((rdi + size) if down else (rdi - size)) & 0xFFFFFFFFFFFFFFFF, size
    if op in ('push', 'call'):      # wrote [rsp] (rsp already moved down)
        rsp = _register('rsp', regs)
        return (rsp, 8) if rsp is not None else 'unknown'
    mem = _MEM.search(text)
    if not mem or _NO_WRITE.match(op):
        return None
    operands = text[len(op):]
    # Intel order: destination first. A memory operand only after a comma is a source (a read).
    if operands.find('[') > operands.find(',') >= 0 and op not in ('xchg',):
        return None
    if mem.group(2) and mem.group(2).lower() in ('fs', 'gs'):
        return 'unknown'
    start = _effective(mem.group(3), regs, next_rip)
    if start is None:
        return 'unknown'
    size = _SIZES.get((mem.group(1) or '').lower()) or 1
    return start, size


async def _proven_start(fetch, rip, prove):
    """Start of the instruction ending at rip, proven from the function start (None when it cannot be proven)."""
    try:
        if prove is not None:
            return await asyncio.to_thread(prove, rip)
        state = await fetch('debug_state', {})
        pid = (state.get('result') or {}).get('pid') if isinstance(state, dict) and state.get('ok') else None
        if not pid:
            return None
        from malory_x86_boundary import instruction_ending_at
        return await asyncio.to_thread(instruction_ending_at, int(pid), rip)
    except Exception:                       # noqa: BLE001 - no proof is a normal outcome
        return None


async def decode_stop(fetch, rip, mode=64):
    # Only the instruction bytes are common to hits at this stop within a batch.
    candidates = []
    for back in range(1, 16):
        start = rip - back
        if start <= 0:
            break
        reply = await fetch('disasm', {'address': f'0x{start:X}', 'length': back, 'limit': 1, 'mode': mode})
        rows = reply.get('result') if isinstance(reply, dict) and reply.get('ok') else None
        if not rows or not isinstance(rows[0], dict) or rows[0].get('size') != back:
            continue
        if str(rows[0].get('mnemonic', '')).lower().startswith('db '):
            continue
        candidates.append(rows[0])
    here = await fetch('disasm', {'address': f'0x{rip:X}', 'length': 15, 'limit': 1, 'mode': mode})
    rows = here.get('result') if isinstance(here, dict) and here.get('ok') else None
    if rows and isinstance(rows[0], dict) and _STRING.match(str(rows[0].get('mnemonic') or '')) and \
            str(rows[0].get('mnemonic') or '').lower().startswith('rep'):
        candidates.insert(0, rows[0])        # an unfinished rep string op stops ON itself
    return candidates


async def find_writer(fetch, rip, regs, lo, hi, mode=64, prove=None, decoded=None):
    """Which instruction wrote [lo, hi)? Returns a dict for the hit event (never raises).
    `prove(rip)`: optional, the start of the instruction that ends at rip from a known boundary."""
    candidates = decoded if decoded is not None else await decode_stop(fetch, rip, mode)
    verified, other, unknown = [], [], []
    for row in candidates:
        at = _int(row.get('address'))
        span = written_range(row, regs, (at if at is not None else rip) + int(row.get('size') or 0))
        entry = {'address': row.get('address'), 'mnemonic': row.get('mnemonic'), 'size': row.get('size')}
        if span is None:
            continue
        if span == 'unknown':
            unknown.append(entry)
            continue
        start, size = span
        entry['written'] = f'0x{start:X}'
        entry['written_size'] = size
        (verified if start < hi and lo < start + size else other).append(entry)
    # Several decodings can end at the stop (x86 read backwards: 48 89 03 is an 8-byte store, 89 03 one byte later
    # a 4-byte store to the same address). The writer is one of them, so it is named only when the evidence leaves
    # one: a proven boundary (decoding forwards from the function start in the module's unwind tables), or every
    # other decoding writes nothing or writes elsewhere. Otherwise the hit is ambiguous and lists the candidates
    # (0.9.5-alpha.46, standalone QA finding 1).
    writers = {e['address']: e for e in verified + unknown}
    if len(writers) > 1:
        proven = await _proven_start(fetch, rip, prove)
        if proven is not None:
            match = next((e for e in candidates if _int(e.get('address')) == proven), None)
            entry = next((e for e in verified if _int(e['address']) == proven), None)
            if entry:
                return {**entry, 'verified': True, 'proof': 'function start',
                        'note': f'This instruction wrote {entry["written"]} ({entry["written_size"]} bytes): its start '
                                'is proven by decoding from the function start, and checked with the captured registers.'}
            if match is not None:
                other = next((e for e in unknown if _int(e['address']) == proven), None)
                if other:
                    return {**other, 'verified': False,
                            'note': 'Likely writer (its start is proven; its target could not be worked out).'}
                return {'verified': False, 'note': 'The instruction ending at the stop does not write this value.'}
        return {'verified': False, 'ambiguous': True, 'address': None, 'mnemonic': None,
                'candidates': [{k: e.get(k) for k in ('address', 'mnemonic', 'size', 'written', 'written_size')}
                               for e in writers.values()],
                'note': 'More than one instruction fits the bytes before the stop ('
                        + '; '.join(f'{e["address"]} {e["mnemonic"]}' for e in writers.values())
                        + '), so none is named.'}
    if verified:
        best = verified[0]
        return {**best, 'verified': True,
                'note': f'This instruction wrote {best["written"]} ({best["written_size"]} bytes): checked with the '
                        'captured registers.'}
    if unknown:
        return {**unknown[0], 'verified': False,
                'note': 'Likely writer (its target could not be worked out from the registers).'}
    if other:
        best = other[0]
        return {**best, 'verified': False, 'neighbour': True,
                'note': f'The instruction before the stop wrote {best["written"]}, next to the value, not the value '
                        'itself (the watch covers an aligned window). Treat this hit as a neighbour.'}
    return {'verified': False, 'note': 'No writing instruction ends at the reported RIP.'}


class WatchKeeper:
    """Remembers the PC watches Malory armed (for unaligned windows and the writer check)."""

    def __init__(self, fetch):
        self.fetch = fetch
        self.lock = asyncio.Lock()
        self.watches = {}        # slot -> {'address', 'length', 'mode', 'value': (lo, hi), 'group': first slot}
        self.seen = 0            # last RegLatch event sequence handled
        self.writers = {}        # event sequence -> writer dict
        self.history = []        # recent watches, so a hit read after RegLatch let go can still be checked

    # ------------------------------------------------------------------ watch_set / watch_remove
    async def set(self, args, occupied):
        """Arm a watch, widening an unaligned value to aligned window(s). ``occupied``: slots RegLatch already uses."""
        address, length = _int(args.get('address')), _int(args.get('length') or 4)
        slot = args.get('slot', 0)
        if address is None or length is None or not 1 <= length <= 8 or type(slot) is not int:
            return {'ok': False, 'error': 'Watch needs an address and a 1–8 byte length'}
        windows = aligned_windows(address, length)
        if not windows:
            return {'ok': False, 'error': 'This value spans too many aligned windows to watch'}
        taken = {int(s) for s in occupied} - {slot} - {s for s, w in self.watches.items() if w['group'] == slot}
        slots = [slot] + [s for s in range(4) if s != slot and s not in taken][:len(windows) - 1]
        if len(slots) < len(windows) or slot in taken:
            return {'ok': False, 'error': 'Not enough free hardware watchpoint slots for this unaligned value '
                                          f'(needs {len(windows)}).'}
        await self.remove({'slot': slot})
        for s, (start, width) in zip(slots, windows):
            reply = await self.fetch('watch_set', {**args, 'slot': s, 'address': f'0x{start:X}', 'length': width})
            if not reply.get('ok'):
                await self.remove({'slot': slot})
                return reply
            self.watches[s] = {'address': f'0x{start:X}', 'length': width, 'mode': args.get('mode', 'write'),
                               'value': (address, address + length), 'group': slot}
            self.history = (self.history + [self.watches[s]])[-16:]
        await self._mark_seen()
        widened = windows != [(address, length)]
        note = (f'Watching an aligned {"+".join(str(w) for _, w in windows)}-byte window around it; hits from '
                'neighbouring bytes are recognised.' if widened else None)
        return {'ok': True, 'result': True, 'slots': slots, 'note': note}

    async def remove(self, args):
        slot = args.get('slot')
        group = [s for s, w in self.watches.items() if w['group'] == slot] or ([slot] if type(slot) is int else [])
        reply = {'ok': True, 'result': True}
        for s in group:
            self.watches.pop(s, None)
            r = await self.fetch('watch_remove', {'slot': s})
            if s == slot:
                reply = r
        return reply

    def forget(self):
        self.watches.clear()

    # ------------------------------------------------------------------ new threads
    async def _mark_seen(self):
        events = await self.fetch('debug_events', {})
        rows = events.get('result') if isinstance(events, dict) and events.get('ok') else None
        if isinstance(rows, list):
            self.seen = max([self.seen] + [int(e.get('sequence') or 0) for e in rows if isinstance(e, dict)])

    async def check(self, rows=None):
        """Forget the armed watches once RegLatch has let them go (first hit captured, trace expired, game exited)."""
        if not self.watches:
            return False
        if rows is None:
            events = await self.fetch('debug_events', {})
            rows = events.get('result') if isinstance(events, dict) and events.get('ok') else None
        if not isinstance(rows, list):
            return False
        fresh = [e for e in rows if isinstance(e, dict) and int(e.get('sequence') or 0) > self.seen]
        if not fresh:
            return False
        self.seen = max(int(e.get('sequence') or 0) for e in fresh)
        if any(e.get('kind') in ('detached', 'trace_auto_stop', 'exited') for e in fresh):
            self.watches.clear()          # RegLatch released the watches (first hit captured, or the game exited)
            return True
        return False

    # ------------------------------------------------------------------ hit events
    async def annotate(self, rows):
        """Add 'writer' to watchpoint hits (cached per event)."""
        if not isinstance(rows, list):
            return rows
        for event in rows:
            if not isinstance(event, dict) or event.get('kind') != 'watchpoint' or not event.get('rip'):
                continue
            seq = event.get('sequence')
            if seq not in self.writers:
                watch_at = _int(event.get('address'))
                lo, hi = self._value_for(watch_at)
                rip = _int(event.get('rip'))
                regs = {str(k).lower(): v for k, v in (event.get('registers') or {}).items()}
                self.writers[seq] = (await find_writer(self.fetch, rip, regs, lo, hi) if rip and lo is not None
                                     else {'verified': False, 'note': 'No register snapshot for this hit.'})
                if len(self.writers) > 64:
                    for old in sorted(k for k in self.writers if isinstance(k, int))[:-64]:
                        self.writers.pop(old, None)
            event['writer'] = self.writers[seq]
        return rows

    def _value_for(self, watch_at):
        if watch_at is None:
            return None, None
        for watch in self.watches.values():
            if _int(watch['address']) == watch_at:
                return watch['value']
        for watch in reversed(self.history):
            if _int(watch['address']) == watch_at:
                return watch['value']
        return watch_at, watch_at + 1
