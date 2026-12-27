"""One view over every saved thing Malory keeps, on every platform. GPL-3.0-or-later.

Read-only aggregation of the per-platform stores (GBA/DS/PS1 patch library, Switch ARM64
patch files, 3DS cheats, PC pointer chains) plus one portable export bundle. The stores
themselves stay where they are, so every existing tool keeps working unchanged.
"""
from __future__ import annotations

import json
import os
import time

PLATFORM_NAMES = {'gba': 'GBA', 'ds': 'DS', 'ps1': 'PS1', 'ps2': 'PS2', 'nes': 'NES', 'switch': 'Switch', '3ds': '3DS', 'ps3': 'PS3', 'psp': 'PSP', 'n64': 'N64', 'wiiu': 'Wii U', 'gc': 'GameCube / Wii', 'pc': 'PC'}


def _group(platform, key, game, kind, items, version='', **extra):
    """One game's saved items. `version`: the game release they were saved from (alpha.54), '' when unknown."""
    return {'platform': platform, 'platform_name': PLATFORM_NAMES[platform], 'key': key,
            'game': game or key, 'version': version or '', 'kind': kind, 'count': len(items), 'items': items, **extra}


def _latest_version(rows):
    for row in reversed([r for r in rows if isinstance(r, dict)]):
        if row.get('game_version'):
            return str(row['game_version'])
    return ''


def _ps3_groups(ps3_dir):
    """PS3 saved values (rpcs3-cheats/<serial>.json) and RPCS3 code patches (rpcs3-patches/<serial>.json);
    PSP saved values and CWCheat patches (ppsspp-cheats / ppsspp-patches/<game id>.json) and N64 saved values
    (rmg-cheats/<CRC1-CRC2>.json, alpha.29) from the same folder."""
    out = []
    for sub, kind in (('rpcs3-cheats', 'values'), ('rpcs3-patches', 'patches'),
                      ('ppsspp-cheats', 'values'), ('ppsspp-patches', 'patches'), ('rmg-cheats', 'values'),
                      ('rmg-patches', 'patches'), ('cemu-cheats', 'values'), ('cemu-patches', 'patches'),
                      ('dolphin-cheats', 'values'), ('dolphin-patches', 'patches'), ('pcsx2-patches', 'patches')):
        folder = os.path.join(ps3_dir, sub)
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
            if not name.endswith('.json'):
                continue
            try:
                with open(os.path.join(folder, name), encoding='utf-8') as source:
                    rows = json.load(source)
            except (OSError, ValueError):
                continue
            if not isinstance(rows, list) or not rows:
                continue
            items = [{'id': r.get('id', ''), 'name': r.get('name', 'Item'), 'address': r.get('address', ''),
                      'detail': (('on' if r.get('enabled') else 'off') + ' · ' +
                                 (str(r.get('value', '')) if kind == 'values' else f"{r.get('before', '')} → {r.get('after', '')}")),
                      'version': r.get('game_version', ''),
                      'deletable': True, 'renamable': True} for r in rows if isinstance(r, dict)]
            platform = ('psp' if sub.startswith('ppsspp') else 'n64' if sub.startswith('rmg')
                        else 'wiiu' if sub.startswith('cemu') else 'gc' if sub.startswith('dolphin')
                        else 'ps2' if sub.startswith('pcsx2') else 'ps3')
            game = next((r.get('game') for r in rows if isinstance(r, dict) and r.get('game')), '') or name[:-5]
            out.append(_group(platform, name[:-5], game, kind, items, _latest_version(rows)))
    return out


def _pc_groups(pc_dir):
    """PC (native x86) code patches: pc-patches/<Steam app id>.json, one group per game."""
    out = []
    for name in sorted(os.listdir(pc_dir)) if pc_dir and os.path.isdir(pc_dir) else []:
        if not name.endswith('.json'):
            continue
        try:
            with open(os.path.join(pc_dir, name), encoding='utf-8') as source:
                rows = json.load(source)
        except (OSError, ValueError):
            continue
        if not isinstance(rows, list) or not rows:
            continue
        appid = name[:-5]
        items = [{'id': r.get('id', ''), 'name': r.get('name', 'Patch'), 'address': r.get('address', ''),
                  'detail': (f"{r.get('module')} · " if r.get('module') else '') + f"{r.get('before', '')} → {r.get('after', '')}",
                  'version': r.get('game_version', ''),
                  'deletable': True, 'renamable': True} for r in rows if isinstance(r, dict)]
        game = next((r.get('game') for r in reversed(rows) if isinstance(r, dict) and r.get('game')), '')
        out.append(_group('pc', appid, game or f'Steam game {appid}', 'patches', items, _latest_version(rows)))
    return out


def _json_files(folder):
    out = {}
    for name in sorted(os.listdir(folder)) if folder and os.path.isdir(folder) else []:
        if name.endswith('.json'):
            try:
                with open(os.path.join(folder, name), encoding='utf-8') as source:
                    out[name[:-5]] = json.load(source)
            except (OSError, ValueError):
                continue
    return out


def overview(patches, arm64, cheats, pointers_path, *, pointer_records=None, ps3_dir=None, pc_dir=None):
    groups = []
    if ps3_dir:
        try:
            groups += _ps3_groups(ps3_dir)
        except OSError:
            pass
    try:
        groups += _pc_groups(pc_dir)
    except OSError:
        pass
    try:
        for data in patches.all():
            groups.append(_group(data['platform'], data['key'], data.get('game'), 'patches', [
                {'id': p['id'], 'name': p['name'], 'address': ('PRG +' if data['platform'] == 'nes' else '') + p['address'], 'detail':
                 f"{p['original_hex']} → {p['patched_hex']}", 'version': p.get('game_version', ''),
                 'deletable': True, 'renamable': True} for p in data['patches']],
                data.get('game_version') or _latest_version(data['patches'])))
    except Exception:                      # one broken store must not blank the whole library
        pass
    try:
        by_game = {}
        for record in arm64.list():
            by_game.setdefault(record.get('game') or 'Switch game', []).append(record)
        for game, records in sorted(by_game.items()):
            groups.append(_group('switch', game, game, 'patches', [
                {'id': r['id'], 'name': r['name'], 'address': r['address'],
                 'detail': f"{r['original_bytes']} → {r['replacement_bytes']}", 'version': r.get('game_version', ''),
                 'deletable': True, 'renamable': True} for r in records], _latest_version(records)))
    except Exception:
        pass
    try:
        for title in cheats.titles():
            if title['count']:
                data = cheats.load(title['title_id'])
                groups.append(_group('3ds', title['title_id'], title['name'], 'cheats', [
                    {'id': c.get('id', ''), 'name': c.get('name', 'Cheat'), 'address': '',
                     'detail': 'on' if c.get('enabled') else 'off', 'deletable': True, 'renamable': True}
                    for c in data['cheats']], data.get('game_version', ''), enabled=title['enabled']))
    except Exception:
        pass
    try:
        if pointer_records is None:
            with open(pointers_path, encoding='utf-8') as source:
                stored = json.load(source)
        else:
            stored = pointer_records
        for appid, chains in (stored.items() if isinstance(stored, dict) else []):
            if isinstance(chains, list) and chains:
                groups.append(_group('pc', str(appid), f'Steam game {appid}', 'pointers', [
                    {'id': '', 'name': c.get('module', '?'), 'address': c.get('module_offset', ''),
                     'detail': f"{len(c.get('offsets', []))} offsets", 'deletable': False, 'renamable': False}
                    for c in chains if isinstance(c, dict)]))
    except (OSError, ValueError):
        pass
    groups.sort(key=lambda g: (g['platform_name'], g['game'].lower()))
    return {'groups': groups, 'total': sum(g['count'] for g in groups),
            'note': 'PC freeze cheats are kept by the running game session and are not listed here.'}


def export_bundle(directory, data):
    """Version 2 backup with complete records, alongside the display overview."""
    if not isinstance(data.get('records'), dict):
        raise ValueError('A complete library snapshot is required for export')
    os.makedirs(directory, mode=0o700, exist_ok=True)
    path = os.path.join(directory, f'malory-library-{time.strftime("%Y%m%d-%H%M%S")}-{time.time_ns() % 10**6}.json')
    with open(path, 'x', encoding='utf-8') as target:
        json.dump({'format': 'malory.library.bundle', 'version': 2,
                   'exported_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), **data}, target, indent=1)
    return {'path': path, 'groups': len(data['groups']), 'items': data['total']}


def backup_snapshot(patches, arm64, cheats, pointers_path, settings_dir=None):
    """Retain every functional field; never try to recreate records from UI summaries."""
    code = patches.all()
    switch = arm64.list()
    titles = [cheats.load(title['title_id']) for title in cheats.titles() if title['count']]
    try:
        with open(pointers_path, encoding='utf-8') as source:
            pointers = json.load(source)
    except FileNotFoundError:
        pointers = {}
    if not isinstance(pointers, dict):
        raise ValueError('Pointer library is unreadable; export was not written')
    # Build the visible counts from the same captured records, rather than a
    # second read that could disagree with the backup during a rename/save.
    class CodeSnapshot:
        def all(self): return code
    class SwitchSnapshot:
        def list(self): return switch
    class CheatSnapshot:
        def titles(self):
            return [{'title_id': t['title_id'], 'name': t.get('name', ''),
                     'count': len(t['cheats']), 'enabled': sum(bool(c.get('enabled')) for c in t['cheats'])}
                    for t in titles]
        def load(self, title_id): return next(t for t in titles if t['title_id'] == title_id)
    data = overview(CodeSnapshot(), SwitchSnapshot(), CheatSnapshot(), pointers_path, pointer_records=pointers,
                    ps3_dir=settings_dir, pc_dir=settings_dir and os.path.join(settings_dir, 'pc-patches'))
    data['records'] = {'code_patches': code, 'switch_patches': switch,
                       '3ds_titles': titles, 'pc_pointers': pointers}
    if settings_dir:
        # Everything else Malory saves: PS3 / PSP values and patches, PC code patches (complete records).
        for sub in ('rpcs3-cheats', 'rpcs3-patches', 'ppsspp-cheats', 'ppsspp-patches', 'rmg-cheats', 'rmg-patches', 'cemu-patches', 'dolphin-cheats', 'dolphin-patches',
                    'cemu-cheats', 'pc-patches', 'pcsx2-patches'):
            data['records'][sub] = _json_files(os.path.join(settings_dir, sub))
    data['import_supported'] = False
    return data
