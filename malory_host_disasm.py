"""Bounded, best-effort reverse navigation for the host x86 disassembler.

Unlike AArch64, x86 instructions have variable lengths. There is no unique
decoding when starting at an arbitrary byte before a known instruction. We
query overlapping forward disassemblies, retain paths that end at the known
boundary, and prefer paths without undecodable bytes. A symbol/function entry
would be needed for guaranteed instruction alignment.
"""

import re


_ADDRESS = re.compile(r"^0x[0-9a-fA-F]+$")


def _parse_address(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and _ADDRESS.fullmatch(value.strip()):
        return int(value, 16)
    return None


def _score_candidate(rows, boundary, count):
    """Return a tuple to minimise, or None if bytes don't end at boundary."""
    if not isinstance(rows, list) or not rows:
        return None
    previous_end = None
    for row in rows:
        if not isinstance(row, dict):
            return None
        address = _parse_address(row.get('address'))
        size = row.get('size')
        if address is None or type(size) is not int or not 1 <= size <= 15:
            return None
        if previous_end is not None and address != previous_end:
            return None
        previous_end = address + size
    if previous_end != boundary:
        return None
    page = rows[-count:]
    invalid_page = sum(str(row.get('mnemonic', '')).lower().startswith('db ') for row in page)
    invalid_context = sum(str(row.get('mnemonic', '')).lower().startswith('db ') for row in rows)
    # Strongly favour a clean visible page, then coherent preceding context.
    # More context is useful as a tie-breaker, not a substitute for validity.
    return (max(0, count-len(rows)), invalid_page,
            invalid_context * 10 // len(rows), invalid_context, -len(rows))


async def preceding_x86(fetch, args):
    """Fetch up to ten instructions ending just before an x86 address.

    ``fetch`` is the already-selected native bridge's async request method.
    The bridge still owns process identity, permissions and memory access.
    """
    args = args if isinstance(args, dict) else {}
    boundary = _parse_address(args.get('address'))
    if boundary is None:
        return {'ok': False, 'error': 'Expected a hexadecimal x86 instruction address.'}
    count = args.get('limit', 10)
    if type(count) is not int or not 1 <= count <= 10:
        return {'ok': False, 'error': 'Reverse disassembly supports 1–10 instructions.'}
    mode = args.get('mode', 64)
    if mode not in (32, 64):
        return {'ok': False, 'error': 'Reverse disassembly supports x86-32/64 only.'}

    best = None
    checked = set()
    first_error = None
    # A handful of overlapping start points is cheaper than full function
    # analysis. Shorter windows also work close to the start of a mapping.
    for base in (96, 64, 144, 32, 16):
        for delta in range(12):
            distance = base + delta
            start = boundary - distance
            if start <= 0 or start in checked:
                continue
            checked.add(start)
            response = await fetch('disasm', {
                'address': f'0x{start:X}', 'length': distance,
                'limit': 256, 'mode': mode,
            })
            if not isinstance(response, dict) or not response.get('ok'):
                if first_error is None:
                    first_error = (response or {}).get('error') if isinstance(response, dict) else 'Decoder unavailable'
                continue
            rows = response.get('result')
            score = _score_candidate(rows, boundary, count)
            if score is None:
                continue
            if best is None or score < best[0]:
                best = (score, rows[-count:])
        if best is not None and best[0][:3] == (0, 0, 0):
            break
    if best is not None:
        return {'ok': True, 'result': best[1],
                'approximate': True, 'note': 'x86 reverse decoding is best-effort without a known function boundary.'}
    return {'ok': False, 'error': 'No readable preceding instructions at this address.' +
            (f' ({first_error})' if first_error else '')}
