"""Read-only, address-space-neutral reverse pointer-chain search.

The source supplies *guest virtual* memory chunks. This engine never treats a
host pointer or an emulator physical backing offset as a guest pointer.
The search is bounded and reports its real coverage; a zero-result partial
search must never be interpreted as proof no chain exists.

The Python reference is for correctness/adapter bring-up. Full guest-space
performance needs a future native indexer and physical Steam Deck benchmarks.
"""
from __future__ import annotations

import bisect
import random
import struct


class GuestPointerError(ValueError):
    pass


def parse_address(value):
    try:
        address = int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError) as exc:
        raise GuestPointerError('Enter a guest virtual address (0x...)') from exc
    if address < 0 or address >= (1 << 64):
        raise GuestPointerError('Pointer target is outside the guest address space')
    return address


def reverse_pointer_chains(source, target, *, width=4, max_depth=3,
                           max_offset=0x400, budget_bytes=64 << 20,
                           max_results=100, still_valid=None):
    """Search ``source() -> Iterable[(guest_address:int, bytes)]`` by depth.

    Every result is a chain of guest-address slots and positive offsets.
    Memory is re-read for each depth because game state can change. A process
    identity guard supplied by the adapter is checked before each chunk.
    Sampling across matching candidates avoids allocating unbounded memory;
    sampled/truncated results are plainly marked.
    """
    target = parse_address(target)
    if type(width) is not int or width not in (4, 8):
        raise GuestPointerError('Pointer width must be 4 or 8 bytes')
    if type(max_depth) is not int or not 1 <= max_depth <= 4:
        raise GuestPointerError('Pointer depth must be between 1 and 4')
    if type(max_offset) is not int or not 0 <= max_offset <= 0x10000:
        raise GuestPointerError('Maximum pointer offset must be between 0 and 65536')
    if type(budget_bytes) is not int or not 4096 <= budget_bytes <= (1 << 30):
        raise GuestPointerError('Scan budget must be between 4 KiB and 1 GiB')
    if type(max_results) is not int or not 1 <= max_results <= 1000:
        raise GuestPointerError('Result limit must be between 1 and 1000')

    format_ = '<I' if width == 4 else '<Q'
    frontier = [(target, [])]
    levels, final = [], []
    for depth in range(1, max_depth + 1):
        if not frontier:
            break
        targets = sorted(frontier, key=lambda f: f[0])
        addresses = [entry[0] for entry in targets]
        discovered, scanned = 0, 0
        sample = []
        rng = random.Random(0x5245524F4C4C + depth)
        budget_hit = False

        for base, chunk in source():
            if still_valid is not None and not still_valid():
                raise GuestPointerError('Game or emulator process changed during pointer scan')
            if not isinstance(base, int) or base < 0 or not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise GuestPointerError('Memory adapter returned an invalid guest chunk')
            remaining = budget_bytes - scanned
            if remaining <= 0:
                budget_hit = True
                break
            if not chunk:
                continue
            chunk = memoryview(chunk)[:remaining]
            scanned += len(chunk)
            alignment = (-base) % width
            for pos in range(alignment, len(chunk) - width + 1, width):
                value = struct.unpack_from(format_, chunk, pos)[0]
                if value > addresses[-1]:
                    continue
                i = bisect.bisect_left(addresses, value)
                if i >= len(targets):
                    continue
                destination, tail = targets[i]
                offset = destination - value
                if offset > max_offset:
                    continue
                slot = base + pos
                if slot == destination or any(step['address_int'] == slot for step in tail):
                    continue
                entry = {'address_int': slot, 'value_int': value, 'offset': offset}
                chain = [entry, *tail]
                discovered += 1
                if len(sample) < max_results:
                    sample.append((slot, chain))
                else:
                    selected = rng.randrange(discovered)
                    if selected < max_results:
                        sample[selected] = (slot, chain)

        frontier = sample
        final.extend({'depth': depth, 'root': f'0x{slot:08X}',
                      'chain': [{'address': f"0x{s['address_int']:08X}",
                                 'value': f"0x{s['value_int']:X}",
                                 'offset': f"+0x{s['offset']:X}"} for s in steps]}
                     for slot, steps in sample)
        levels.append({'depth': depth, 'scanned_mib': round(scanned / (1 << 20), 2),
                       'found': discovered, 'returned': len(sample),
                       'sampled': discovered > len(sample), 'budget_hit': budget_hit})

    final.sort(key=lambda chain: (-chain['depth'], chain['root']))
    return {'target': f'0x{target:X}', 'width': width, 'max_depth': max_depth,
            'max_offset': f'0x{max_offset:X}', 'chains': final[:max_results],
            'chain_count': len(final), 'returned': min(len(final), max_results),
            'levels': levels, 'bounded': any(s['budget_hit'] or s['sampled'] for s in levels),
            'notice': 'Partial coverage or sampled candidates; absence of a result does not prove no chain exists.'
                      if any(s['budget_hit'] or s['sampled'] for s in levels) else
                      'Read-only guest pointer candidates; verify across game restarts before saving.'}
