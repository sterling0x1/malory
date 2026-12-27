"""PS4 (shadPS4) guest memory, for Find (0.9.5-alpha.18).

From shadPS4 src/core/address_space.cpp (main, checked 24 Nov 2026), x86-64 Linux build:
  * The whole guest address space is reserved with MAP_FIXED at SYSTEM_MANAGED_MIN (0x400000) up to
    USER_MAX (0x54FFFFFFFFFF), so guest virtual address == host virtual address.
  * Direct memory comes from memfd "BackingDmem" mapped MAP_SHARED at the guest address (offset = physical
    address). Flexible memory is MAP_ANONYMOUS | MAP_PRIVATE at the guest address.
  * BackingDmem is ALSO mapped once in full at a host-chosen address (outside the window). That alias is a
    second copy of every direct-memory page; scanning it doubled hits.
So Find scans only writable mappings inside the guest window, resident pages only, and shows guest addresses.
"""
from __future__ import annotations

from malory_pc_scan import SKIP_NAMES

GUEST_MIN = 0x400000
GUEST_MAX = 0x550000000000          # USER_MAX + 1


class Ps4LayoutError(Exception):
    pass


def guest_regions(maps_text):
    """([(start, end)] writable guest mappings clipped to the window, summary dict)."""
    out, dmem_rw, dmem_alias, anon, skipped_ro = [], 0, 0, 0, 0
    for line in maps_text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        try:
            start, end = (int(x, 16) for x in parts[0].split('-'))
        except ValueError:
            continue
        name = parts[5].strip() if len(parts) > 5 else ''
        perms = parts[1]
        is_dmem = 'BackingDmem' in name
        inside = end > GUEST_MIN and start < GUEST_MAX
        if is_dmem and not inside:
            dmem_alias += end - start
            continue
        if not inside or name in SKIP_NAMES or name.startswith('/dev/'):
            continue
        if not perms.startswith('rw'):
            skipped_ro += end - start
            continue
        lo, hi = max(start, GUEST_MIN), min(end, GUEST_MAX)
        out.append((lo, hi))
        if is_dmem:
            dmem_rw += hi - lo
        elif not name:
            anon += hi - lo
    summary = {'regions': len(out), 'dmem_rw_mib': dmem_rw >> 20, 'dmem_alias_mib': dmem_alias >> 20,
               'anon_mapped_mib': anon >> 20, 'readonly_skipped_mib': skipped_ro >> 20}
    if not dmem_rw:
        raise Ps4LayoutError('PS4 memory layout not recognised: no shadPS4 direct memory (BackingDmem) inside the '
                             'guest address range. This shadPS4 build may lay memory out differently; nothing was '
                             'scanned.')
    return out, summary
