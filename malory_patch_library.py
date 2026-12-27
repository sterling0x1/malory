"""Malory code-patch library for GBA, DS and PS1. GPL-3.0-or-later.

One JSON file per game in the plugin's settings folder: patch-library/<platform>/<game key>.json.
Each entry stores the instruction bytes before and after, so a saved patch can be re-applied
without an assembler and is only written when the live code still matches the original
(or already matches the patch). Nothing here talks to an emulator.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
import uuid

FORMAT = 'malory.patches'
SERIAL_RE = re.compile(r'\b([A-Z]{4})[_-]?(\d{3})[.]?(\d{2})\b')
HEX_RE = re.compile(r'^(?:[0-9A-F]{2}){2,64}$')     # code; up to 64 bytes for a stub
VALUE_HEX_RE = re.compile(r'^(?:[0-9A-F]{2}){1,8}$')


class PatchLibraryError(ValueError):
    pass


def game_key(*names):
    """Stable key for a game. PS1 serials win over titles (DuckStation falls back between the two)."""
    for name in names:
        match = SERIAL_RE.search(str(name or '').upper())
        if match:
            return f'{match.group(1)}_{match.group(2)}.{match.group(3)}'
    for name in reversed(names):
        text = re.sub(r'[^A-Za-z0-9_.-]', '', str(name or ''))[:40]
        if text:
            return text.upper()
    raise PatchLibraryError('The game could not be identified')


def word_digits(data: bytes, thumb: bool) -> str:
    """Instruction bytes -> the hex digits the patch editor's `hex` mode expects."""
    if thumb:
        return ''.join(data[i:i + 2][::-1].hex() for i in range(0, len(data), 2)).upper()
    return data[::-1].hex().upper()


def _clean(entry):
    if not isinstance(entry, dict):
        raise PatchLibraryError('Invalid patch entry')
    address = str(entry.get('address', ''))
    if not re.fullmatch(r'0x[0-9A-Fa-f]{1,8}', address):
        raise PatchLibraryError('Invalid patch address')
    original, patched = (str(entry.get(k, '')).upper() for k in ('original_hex', 'patched_hex'))
    kind = entry.get('kind') if entry.get('kind') in ('value', 'nes-code') else 'code'
    pattern = VALUE_HEX_RE if kind in ('value', 'nes-code') else HEX_RE           # a kept value may be a single byte
    if not pattern.match(original) or not pattern.match(patched) or len(original) != len(patched):
        raise PatchLibraryError('Invalid patch bytes')
    if original == patched and kind != 'value':          # a kept value may equal what memory holds right now
        raise PatchLibraryError('Patch does not change anything')
    name = ' '.join(str(entry.get('name') or '').split())[:80] or f'Patch {address.upper()}'
    extra = {'kind': 'value', 'value_type': str(entry.get('value_type') or '')[:8],
             'value': str(entry.get('value') or '')[:40]} if kind == 'value' else {'kind': kind} if kind == 'nes-code' else {}
    if entry.get('group'):                       # a multi-part code patch (PS1 conditional patch): applied together
        extra.update(group=re.sub(r'[^0-9a-f]', '', str(entry['group']))[:32], order=int(entry.get('order') or 0),
                     text=str(entry.get('text') or '')[:120])
    return {'id': str(entry.get('id') or uuid.uuid4().hex), 'name': name, 'address': f'0x{int(address, 16):08X}', **extra,
            'thumb': bool(entry.get('thumb')), 'original_hex': original, 'patched_hex': patched,
            'keep': entry.get('keep') is not False, 'note': str(entry.get('note') or '')[:200],
            'game': ' '.join(str(entry.get('game') or '').split())[:100],
            'game_version': ' '.join(str(entry.get('game_version') or '').split())[:40],
            'created_at': str(entry.get('created_at') or time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))}


class PatchLibrary:
    def __init__(self, directory):
        self.directory = directory

    def _path(self, platform, key):
        valid_key = (re.fullmatch(r'[A-F0-9]{64}', key) if platform == 'nes'
                     else re.fullmatch(r'[A-Z0-9_.-]{1,40}', key))
        if platform not in ('gba', 'ds', 'ps1', 'ps2', 'nes') or not valid_key:
            raise PatchLibraryError('Invalid library location')
        return os.path.join(self.directory, platform, f'{key}.json')

    def load(self, platform, key):
        path = self._path(platform, key)
        try:
            with open(path, encoding='utf-8') as source:
                data = json.load(source)
        except FileNotFoundError:
            return {'format': FORMAT, 'version': 1, 'platform': platform, 'key': key, 'game': '', 'patches': []}
        except (OSError, ValueError) as exc:
            raise PatchLibraryError(f'Patch library file is unreadable: {exc}') from exc
        if not isinstance(data, dict) or data.get('format') != FORMAT or not isinstance(data.get('patches'), list):
            raise PatchLibraryError('Unsupported patch library file')
        data['patches'] = [_clean(p) for p in data['patches']]
        return data

    def _write(self, platform, key, data):
        path = self._path(platform, key)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd, temp = tempfile.mkstemp(dir=os.path.dirname(path), suffix='.tmp')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as target:
                json.dump(data, target, indent=1)
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)

    def all(self):
        """Every saved game across GBA/DS/PS1 (unreadable files are skipped, never hide healthy ones)."""
        out = []
        for platform in ('gba', 'ds', 'ps1', 'ps2', 'nes'):
            folder = os.path.join(self.directory, platform)
            try:
                names = sorted(os.listdir(folder))[:300]
            except OSError:
                continue
            for name in names:
                key = name[:-5] if name.endswith('.json') else ''
                if not key:
                    continue
                try:
                    data = self.load(platform, key)
                except (PatchLibraryError, ValueError):
                    continue
                if data['patches']:
                    out.append(data)
        return out

    def save(self, platform, key, game, entries, game_version=''):
        """Every saved patch records the game's name and version (0.9.5-alpha.54) as identified by the backend,
        so a library entry says which game and release it belongs to without typing."""
        data = self.load(platform, key)
        data['game'] = str(game or data.get('game') or '')[:100]
        if game_version:
            data['game_version'] = str(game_version)[:40]
        by_address = {p['address']: p for p in data['patches']}
        for raw in entries:
            entry = _clean({'game': data['game'], 'game_version': game_version or '', **raw})
            old = by_address.get(entry['address'])
            if old:
                entry['id'], entry['created_at'] = old['id'], old['created_at']
                if not str(raw.get('name') or '').strip():
                    entry['name'] = old['name']      # saving again never throws away a name you chose
            by_address[entry['address']] = entry
        data['patches'] = sorted(by_address.values(), key=lambda p: int(p['address'], 16))
        self._write(platform, key, data)
        return data

    def delete(self, platform, key, identifier):
        data = self.load(platform, key)
        kept = [p for p in data['patches'] if p['id'] != identifier]
        if len(kept) == len(data['patches']):
            raise PatchLibraryError('That saved patch no longer exists')
        data['patches'] = kept
        self._write(platform, key, data)
        return data

    def rename(self, platform, key, identifier, name):
        name = ' '.join(str(name or '').split())[:80]
        if not name:
            raise PatchLibraryError('Type a name first')
        data = self.load(platform, key)
        for patch in data['patches']:
            if patch['id'] == identifier:
                patch['name'] = name
                self._write(platform, key, data)
                return data
        raise PatchLibraryError('That saved patch no longer exists')

    def text(self, data):
        lines = [f"# Malory patches — {data.get('game') or data.get('key')} ({data['platform'].upper()})",
                 '# address: original -> patched (hex bytes as stored in memory)']
        for p in data['patches']:
            lines.append(f"{p['address']}{' thumb' if p['thumb'] else ''}: {p['original_hex']} -> {p['patched_hex']}  # {p['name']}")
        return '\n'.join(lines) + '\n'
