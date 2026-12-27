"""Strict, source-independent guest code-module rebasing for Eden GDB.

The monitor output describes *guest* AArch64 modules and mappings, never
Steam Deck host addresses. Module offsets are only candidates: the caller
must independently compare the exact saved instruction/context before writing.
"""

import re


class GuestModuleError(ValueError):
    pass


_RANGE = re.compile(r'^\s*(0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)\s+(.+?)\s*$')
_PROGRAM = re.compile(r'^\s*Program\s+Id:\s*(0x[0-9a-fA-F]{16})\s*$', re.I | re.M)


def program_id_from(report):
    found = _PROGRAM.search(report or '')
    return found.group(1).upper().replace('0X', '0x') if found else None


def guest_modules(report):
    """Parse the `monitor info` Modules: section (inclusive ends)."""
    result = []
    active = False
    for line in (report or '').splitlines():
        if line.strip() == 'Modules:':
            active = True
            continue
        if not active:
            continue
        match = _RANGE.match(line)
        if not match:
            if line.strip() and result:
                break
            continue
        begin, end = int(match.group(1), 16), int(match.group(2), 16)
        name = match.group(3).strip()
        if end < begin or not name or len(name) > 160:
            continue
        result.append({'base': begin, 'end': end, 'name': name, 'index': len(result)})
    return result


def guest_code_maps(report):
    """Use only executable Code segments as a conservative unnamed fallback."""
    result = []
    active = False
    for line in (report or '').splitlines():
        if line.strip() == 'Mappings:':
            active = True
            continue
        if not active:
            continue
        match = _RANGE.match(line)
        if not match:
            if line.strip() and result:
                break
            continue
        begin, end = int(match.group(1), 16), int(match.group(2), 16)
        tail = match.group(3).split()
        if end < begin or len(tail) < 2 or tail[0] != 'r-x' or tail[1] != 'Code':
            continue
        result.append({'base': begin, 'end': end, 'index': len(result)})
    return result


def locator_at(address, info_report, mappings_report=''):
    """Create a stable source+offset only after identifying a guest program ID."""
    program_id = program_id_from(info_report)
    if not program_id:
        raise GuestModuleError('Eden GDB did not identify the game Program ID')
    if not isinstance(address, int) or address <= 0 or address & 3:
        raise GuestModuleError('Not an aligned Switch ARM64 instruction address')
    for module in guest_modules(info_report):
        if module['base'] <= address <= module['end']:
            return {'program_id': program_id, 'locator': {
                'kind': 'module', 'name': module['name'], 'index': module['index'],
                'size': module['end'] - module['base'] + 1,
                'offset': address - module['base']}}
    for region in guest_code_maps(mappings_report):
        if region['base'] <= address <= region['end']:
            return {'program_id': program_id, 'locator': {
                'kind': 'code_mapping', 'index': region['index'],
                'size': region['end'] - region['base'] + 1,
                'offset': address - region['base']}}
    raise GuestModuleError('Guest instruction was not in a named module or executable Code mapping')


def validate_locator(locator):
    if not isinstance(locator, dict) or locator.get('kind') not in ('module', 'code_mapping'):
        raise GuestModuleError('Patch has no supported module-relative locator')
    if type(locator.get('index')) is not int or not 0 <= locator['index'] <= 512:
        raise GuestModuleError('Invalid module index')
    if type(locator.get('size')) is not int or not 4 <= locator['size'] <= (1 << 40):
        raise GuestModuleError('Invalid module size')
    if type(locator.get('offset')) is not int or not 0 <= locator['offset'] < locator['size'] or locator['offset'] & 3:
        raise GuestModuleError('Invalid instruction offset')
    if locator['kind'] == 'module':
        name = locator.get('name')
        if not isinstance(name, str) or not name or len(name) > 160 or any(ord(c) < 32 for c in name):
            raise GuestModuleError('Invalid module name')
    elif 'name' in locator:
        raise GuestModuleError('Unnamed code-mapping locator cannot contain a module name')
    if any(key not in ({'kind', 'index', 'size', 'offset', 'name'} if locator['kind'] == 'module' else
                        {'kind', 'index', 'size', 'offset'}) for key in locator):
        raise GuestModuleError('Unknown module locator field')
    return locator


def resolve_locator(program_id, locator, info_report, mappings_report=''):
    """Resolve a candidate VA; live code fingerprint verification is mandatory."""
    current = program_id_from(info_report)
    if not current or current != program_id:
        raise GuestModuleError('Different or unknown Switch Program ID; refusing to apply this patch')
    validate_locator(locator)
    if locator['kind'] == 'module':
        modules = guest_modules(info_report)
        matching = [m for m in modules if m['name'] == locator['name'] and
                    m['end'] - m['base'] + 1 == locator['size']]
        if len(matching) == 1:
            target = matching[0]
        elif len(matching) > 1:
            target = next((m for m in matching if m['index'] == locator['index']), None)
            if target is None:
                raise GuestModuleError('Duplicate modules cannot be identified safely')
        else:
            raise GuestModuleError('Saved ARM64 module name/size not found in this game session')
    else:
        regions = guest_code_maps(mappings_report)
        target = next((m for m in regions if m['index'] == locator['index'] and
                       m['end'] - m['base'] + 1 == locator['size']), None)
        if target is None:
            raise GuestModuleError('Saved executable Code mapping not found at its expected index/size')
    address = target['base'] + locator['offset']
    if not target['base'] <= address <= target['end'] or address & 3:
        raise GuestModuleError('Relocated ARM64 instruction lies outside its verified module')
    return '0x' + format(address, 'X')


def valid_program_id(value):
    return isinstance(value, str) and bool(re.fullmatch(r'0x[0-9A-F]{16}', value))
