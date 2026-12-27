"""Malory saved PC (x86-64) code patches. GPL-3.0-or-later.

One JSON file per game (Steam AppID) in the plugin settings folder: pc-patches/<appid>.json.
A patch is stored relative to the module (game .exe/.dll or .so) that holds it, so it survives
a restart that loads the game at another base. It is only re-applied when the live code still
holds the original bytes; this module never writes game memory itself (the RegLatch helper does,
through the same verified preview -> patch path as a manual edit).
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
import uuid

HEX_RE = re.compile(r'^(?:[0-9A-F]{2}){1,32}$')       # bounded instruction range


class PcPatchError(ValueError):
    pass


def _clean_hex(value):
    text = re.sub(r'[\s:]', '', str(value or '')).upper()
    if not HEX_RE.fullmatch(text):
        raise PcPatchError('Patch bytes must be 1-32 bytes of hex')
    return text


def _maps(pid):
    with open(f'/proc/{pid}/maps') as f:
        return f.read()


def module_at(maps_text, address):
    """(module path, module base) for a file-backed mapping holding `address`, else (None, None)."""
    rows = []
    for line in maps_text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6 or not parts[5].startswith('/'):
            continue
        start, end = (int(x, 16) for x in parts[0].split('-'))
        rows.append((start, end, parts[5].strip()))
    for start, end, path in rows:
        if start <= address < end:
            return path, min(s for s, _, p in rows if p == path)
    return None, None


def steam_app_info(appid, home=None):
    """{'name', 'buildid'} from Steam's appmanifest for this AppID (every Steam library, SD card included), or
    {}. The build ID is the game's installed version as Steam tracks it (0.9.5-alpha.54: saved patches record it)."""
    homes = [h for h in (home, os.environ.get('DECKY_USER_HOME'), '/home/deck') if h]
    roots = []
    for h in dict.fromkeys(homes):
        for steam in (f'{h}/.local/share/Steam', f'{h}/.steam/steam'):
            if os.path.isdir(f'{steam}/steamapps') and steam not in roots:
                roots.append(steam)
    libraries = []
    for steam in roots:
        libraries.append(f'{steam}/steamapps')
        try:
            text = open(f'{steam}/steamapps/libraryfolders.vdf', encoding='utf-8', errors='replace').read()
        except OSError:
            text = ''
        libraries += [f'{p}/steamapps' for p in re.findall(r'"path"\s+"([^"]+)"', text)]
    for library in dict.fromkeys(libraries):
        try:
            text = open(f'{library}/appmanifest_{int(appid)}.acf', encoding='utf-8', errors='replace').read()
        except (OSError, ValueError, TypeError):
            continue
        name = re.search(r'"name"\s+"([^"]*)"', text)
        build = re.search(r'"buildid"\s+"(\d+)"', text)
        return {'name': name.group(1) if name else '', 'buildid': build.group(1) if build else ''}
    return {}


class PcPatchLibrary:
    def __init__(self, directory, maps=_maps, user_home=None):
        self.directory = os.path.join(directory, 'pc-patches')
        self.maps = maps
        self.user_home = user_home

    def _path(self, appid):
        if not re.fullmatch(r'\d{1,12}', str(appid or '')):
            raise PcPatchError('This game has no Steam AppID to save patches under')
        return os.path.join(self.directory, f'{appid}.json')

    def _load(self, appid):
        try:
            with open(self._path(appid)) as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            raise PcPatchError('Saved PC patches could not be read: ' + str(exc)) from exc

    def _store(self, appid, entries):
        os.makedirs(self.directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.directory, prefix='.pc-patches-')
        with os.fdopen(fd, 'w') as f:
            json.dump(entries, f, indent=1)
        os.replace(tmp, self._path(appid))

    def request(self, action, args):
        try:
            return {'ok': True, 'result': getattr(self, '_' + action)(args or {})}
        except (PcPatchError, OSError, ValueError, KeyError) as exc:
            return {'ok': False, 'error': str(exc)}

    # ------------------------------------------------------------------ actions
    def _list(self, args):
        return {'patches': self._load(args.get('appid'))}

    def _save(self, args):
        appid, pid = args.get('appid'), int(args.get('pid') or 0)
        address = int(str(args.get('address')), 16)
        before, after = _clean_hex(args.get('before')), _clean_hex(args.get('after'))
        if len(before) != len(after):
            raise PcPatchError('Original and patched bytes must be the same length')
        if before == after:
            raise PcPatchError('This patch changes nothing')
        module, base = module_at(self.maps(pid), address) if pid else (None, None)
        entries = [e for e in self._load(appid) if e.get('address') != f'0x{address:X}' or e.get('module') != (module and os.path.basename(module))]
        entry = {'id': uuid.uuid4().hex, 'name': str(args.get('name') or '').strip()[:60] or f'Patch {address:#x}',
                 'address': f'0x{address:X}', 'before': before, 'after': after, 'bits': 32 if args.get('bits') == 32 else 64,
                 'module': os.path.basename(module) if module else None,
                 'offset': address - base if module else None, 'saved': int(time.time())}
        app = steam_app_info(appid, self.user_home)
        entry['game'] = app.get('name') or f'Steam app {appid}'
        entry['game_version'] = f"build {app['buildid']}" if app.get('buildid') else ''
        entries.append(entry)
        self._store(appid, entries)
        return {'patch': entry, 'patches': entries}

    def _resolve(self, args):
        """Where a saved patch lives in the running game, and whether its original bytes are still there."""
        entry = self._find(args)
        pid = int(args.get('pid') or 0)
        address = int(entry['address'], 16)
        if entry.get('module') and pid:
            text = self.maps(pid)
            bases = {}
            for line in text.splitlines():
                parts = line.split(None, 5)
                if len(parts) == 6 and os.path.basename(parts[5].strip()) == entry['module']:
                    start = int(parts[0].split('-')[0], 16)
                    bases[parts[5].strip()] = min(bases.get(parts[5].strip(), start), start)
            if not bases:
                raise PcPatchError(f'{entry["module"]} is not loaded in this game right now')
            address = min(bases.values()) + int(entry['offset'])
        return {'patch': entry, 'address': f'0x{address:X}'}

    def _rename(self, args):
        entries = self._load(args.get('appid'))
        entry = next((e for e in entries if e.get('id') == args.get('id')), None)
        if entry is None:
            raise PcPatchError('Saved patch not found')
        entry['name'] = str(args.get('name') or '').strip()[:60] or entry['name']
        self._store(args.get('appid'), entries)
        return {'patches': entries}

    def _delete(self, args):
        entries = [e for e in self._load(args.get('appid')) if e.get('id') != args.get('id')]
        self._store(args.get('appid'), entries)
        return {'patches': entries}

    def _find(self, args):
        entry = next((e for e in self._load(args.get('appid')) if e.get('id') == args.get('id')), None)
        if entry is None:
            raise PcPatchError('Saved patch not found')
        return entry
