"""Value keeper (0.9.4-alpha.73): Freeze and saved values for every target that has no keeper of its own.

PS3, PSP, N64 and 3DS already freeze and save values in their own backends; everything else (PC, GBA via mGBA /
VBA-M, DS via melonDS, PS1 via DuckStation, PS2 via PCSX2, Switch via Eden) uses this one:
- freeze / unfreeze / freezes: keep an address at a value now, while this game process runs;
- cheat_save / cheats / cheat_toggle / cheat_rename / cheat_value / cheat_delete: saved values per game (the same
  calls the PS3 / PSP / N64 backends answer). ON entries are kept whenever that game is bound (`sync`).
One background loop writes every kept value through a per-target writer (`write(target, pid, address, type, value)`),
about 10 times a second; a value that fails 25 times in a row is dropped with the reason.
"""
from __future__ import annotations

import asyncio
import math
import json
import os
import re
import secrets
import struct
import time

TYPES = {0: ('u8', 1), 1: ('u8', 1), 2: ('u16', 2), 3: ('u32', 4), 4: ('u64', 8), 5: ('f32', 4), 6: ('f64', 8)}
ADDRESS = re.compile(r'^\+?(0x)?[0-9a-fA-F]{1,16}$')
TICK = 0.1
MAX_FAILS = 25


def parse_int(text) -> int:
    """A typed whole number: decimal, or hex with an explicit 0x. The value box pads with leading zeros
    ('0000000327'), which int(text, 0) rejects (Deck, Freeze, 0.9.5-alpha.28)."""
    text = str(text).strip().replace('_', '')
    hexed = re.fullmatch(r'([+-]?)0[xX]([0-9a-fA-F]+)', text)
    return int(hexed.group(1) + hexed.group(2), 16) if hexed else int(text, 10)


def encode(value, type_code) -> bytes:
    name, width = TYPES[type_code]
    text = str(value).strip()
    if name.startswith('f'):
        return struct.pack('<f' if width == 4 else '<d', float(text))
    number = parse_int(text)
    if number < 0:
        number &= (1 << (8 * width)) - 1
    if not 0 <= number < 1 << (8 * width):
        raise ValueError(f'{value} does not fit in {name}')
    return number.to_bytes(width, 'little')


def check(address, type_code, value):
    if not isinstance(address, str) or not ADDRESS.match(address.strip()):
        raise ValueError('Invalid address')
    if type_code not in TYPES:
        raise ValueError('Choose a value type')
    encode(value, type_code)
    return address.strip()


class ValueKeeper:
    def __init__(self, settings_dir, write, bound_pid):
        """write: async (target, pid, address, type, value) -> None (raises on failure).
        bound_pid: (target) -> pid of the game currently bound for that target, or 0."""
        self.dir = os.path.join(settings_dir, 'values')
        self.write = write
        self.bound_pid = bound_pid
        self.frozen = {}          # (target, address) -> entry
        self.active = {}          # target -> (game, pid): saved ON values of this game are kept
        self.errors = {}          # (target, address) -> last error of a dropped value
        self.task = None

    # ----------------------------------------------------------------------------------------------- library
    def _path(self, target):
        return os.path.join(self.dir, re.sub(r'[^a-z0-9_-]', '', target) + '.json')

    def _load(self, target):
        try:
            with open(self._path(target)) as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError('Invalid value library')
            return data
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise ValueError('Cannot read saved values. Check the backup before editing.') from exc

    def _store(self, target, data):
        os.makedirs(self.dir, exist_ok=True)
        tmp = self._path(target) + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(data, f, indent=1)
        path = self._path(target)
        if os.path.isfile(path):
            with open(path, 'rb') as old, open(path + '.bak.tmp', 'wb') as backup:
                while chunk := old.read(65536):
                    backup.write(chunk)
            os.replace(path + '.bak.tmp', path + '.bak')
        os.replace(tmp, path)

    @staticmethod
    def _game(args):
        game = str(args.get('game') or '').strip()
        if not game:
            raise ValueError('No game is bound for this target (bind it in Find)')
        return game[:120]

    def _entries(self, target, game):
        return self._load(target).get(game, [])

    def _mutate(self, target, game, change):
        data = self._load(target)
        entries = data.setdefault(game, [])
        result = change(entries)
        if not entries:
            data.pop(game, None)
        self._store(target, data)
        return result

    # ----------------------------------------------------------------------------------------------- actions
    async def request(self, target, action, args):
        args = args if isinstance(args, dict) else {}
        handler = getattr(self, '_do_' + str(action), None)
        if handler is None:
            return {'ok': False, 'error': f'Unknown value action {action!r}'}
        try:
            return {'ok': True, 'result': await handler(target, args)}
        except (ValueError, KeyError, TypeError, OSError, OverflowError, RecursionError) as exc:
            return {'ok': False, 'error': str(exc)}

    def _pid(self, target):
        pid = self.bound_pid(target)
        if not pid:
            raise ValueError('Bind the game in Find first')
        return pid

    async def _do_freeze(self, target, args):
        type_code = int(args.get('type', 3))
        address = check(args.get('address'), type_code, args.get('value'))
        pid = self._pid(target)
        await self.write(target, pid, address, type_code, args['value'])     # fails here, not silently later
        self.frozen[(target, address)] = {'address': address, 'type': type_code, 'value': str(args['value']),
                                          'pid': pid, 'fails': 0}
        self.errors.pop((target, address), None)
        self._start()
        return {'frozen': True, 'message': f'Frozen at {args["value"]} (refreshed 10× a second)'}

    async def _do_unfreeze(self, target, args):
        address = str(args.get('address') or '').strip()
        self.frozen.pop((target, address), None)
        return {'frozen': False}

    async def _do_freezes(self, target, _args):
        return {'freezes': [{'address': e['address'], 'type': e['type'], 'value': e['value']}
                            for (t, _), e in self.frozen.items() if t == target],
                'dropped': [{'address': a, 'error': err} for (t, a), err in self.errors.items() if t == target]}

    async def _do_sync(self, target, args):
        """The game bound for `target` (Find): its saved ON values are kept from now on."""
        game = self._game(args)
        pid = self._pid(target)
        switched = target in self.active and self.active[target] != (game, pid)
        self.active[target] = (game, pid)
        for (t, a) in [k for k, e in self.frozen.items() if k[0] == target and (switched or e['pid'] != pid)]:
            self.frozen.pop((t, a), None)                  # freezes belong to the process they were made in
        self._start()
        return {'game': game, 'on': sum(1 for e in self._entries(target, game) if e.get('enabled'))}

    async def _do_cheats(self, target, args):
        game = self._game(args)
        return {'game': game, 'cheats': self._entries(target, game)}

    async def _do_export_profile(self, target, args):
        game = self._game(args)
        return {'text': json.dumps({'format': 'malory-values-1', 'target': target, 'game': game,
                                    'entries': self._entries(target, game)}, separators=(',', ':'))}

    async def _do_import_profile(self, target, args):
        game = self._game(args)
        text = args.get('text')
        if not isinstance(text, str) or len(text) > 262144:
            raise ValueError('Paste a profile up to 256 KiB')
        profile = json.loads(text)
        if not isinstance(profile, dict) or profile.get('format') != 'malory-values-1' or (
                profile.get('target'), profile.get('game')) != (target, game):
            raise ValueError('The profile must match this platform and game')
        entries = profile.get('entries')
        if not isinstance(entries, list) or not 1 <= len(entries) <= 500:
            raise ValueError('Expected 1 to 500 saved values')
        new = []
        for item in entries:
            if not isinstance(item, dict):
                raise ValueError('Invalid entry')
            kind, value = item['type'], str(item['value'])
            if type(kind) is not int or len(value) > 64 or (kind in (5, 6) and not math.isfinite(float(value))):
                raise ValueError('Invalid value')
            address = check(item['address'], kind, value)
            new.append(dict(id=secrets.token_hex(4), name=str(item.get('name') or address)[:80],
                            address=address, type=kind, value=value, enabled=False, created=int(time.time())))
        def append(entries):
            seen = {(e['address'], e['type'], str(e['value'])) for e in entries}
            for e in new:
                key = e['address'], e['type'], e['value']
                if key not in seen:
                    entries.append(e)
                    seen.add(key)
        self._mutate(target, game, append)
        return await self._do_cheats(target, args)

    async def _do_disable_all(self, target, args):
        def disable(entries):
            for entry in entries:
                entry['enabled'] = False
        self._mutate(target, self._game(args), disable)
        return await self._do_cheats(target, args)

    async def _do_cheat_save(self, target, args):
        game = self._game(args)
        type_code = int(args.get('type', 3))
        address = check(args.get('address'), type_code, args.get('value'))
        entry = {'id': secrets.token_hex(4), 'name': str(args.get('name') or '').strip()[:80] or f'{address} = {args["value"]}',
                 'address': address, 'type': type_code, 'value': str(args['value']), 'enabled': True,
                 'created': int(time.time())}
        self._mutate(target, game, lambda entries: entries.append(entry))
        if self.bound_pid(target):
            self.active[target] = (game, self.bound_pid(target))
            self._start()
        return {'cheat': entry, 'message': 'Saved: kept at ' + entry['value'] + ' whenever it is ON and this game runs.'}

    async def _change(self, target, args, change):
        game = self._game(args)
        wanted = args.get('id')

        def apply(entries):
            for e in entries:
                if e.get('id') == wanted:
                    return change(entries, e)
            raise ValueError('That saved value no longer exists')
        self._mutate(target, game, apply)
        return await self._do_cheats(target, {'game': game})

    async def _do_cheat_toggle(self, target, args):
        def flip(_entries, e):
            e['enabled'] = not e.get('enabled')
        out = await self._change(target, args, flip)
        if self.bound_pid(target):
            self.active[target] = (self._game(args), self.bound_pid(target))
            self._start()
        return out

    async def _do_cheat_rename(self, target, args):
        def rename(_entries, e):
            e['name'] = str(args.get('name') or '').strip()[:80] or e['name']
        return await self._change(target, args, rename)

    async def _do_cheat_value(self, target, args):
        def revalue(_entries, e):
            check(e['address'], e['type'], args.get('value'))
            e['value'] = str(args['value'])
        return await self._change(target, args, revalue)

    async def _do_cheat_delete(self, target, args):
        def delete(entries, e):
            entries.remove(e)
        return await self._change(target, args, delete)

    # ----------------------------------------------------------------------------------------------- keeping
    def stop(self):
        # A fresh binding may re-enable saved values. Temporary freezes must never resume.
        if self.task and not self.task.done():
            self.task.cancel()
        self.task = None
        self.active.clear()
        self.frozen.clear()
        self.errors.clear()

    def _start(self):
        if self.task is None or self.task.done():
            self.task = asyncio.get_running_loop().create_task(self._run())

    def _kept(self):
        """(target, address, type, value, pid, frozen-key-or-None) for everything to write this tick."""
        out = []
        for (target, address), e in self.frozen.items():
            out.append((target, address, e['type'], e['value'], e['pid'], (target, address)))
        for target, (game, pid) in self.active.items():
            try:
                saved = self._entries(target, game)
            except ValueError:
                continue
            for e in saved:
                if e.get('enabled') and (target, e['address']) not in self.frozen:
                    out.append((target, e['address'], e['type'], e['value'], pid, None))
        return out

    async def _run(self):
        saved_fails = {}
        while True:
            kept = self._kept()
            if not kept:
                return
            for target, address, type_code, value, pid, key in kept:
                if self.bound_pid(target) != pid:
                    if key:
                        self.frozen.pop(key, None)
                    else:
                        self.active.pop(target, None)
                    continue
                try:
                    await self.write(target, pid, address, type_code, value)
                    if key and key in self.frozen:
                        self.frozen[key]['fails'] = 0
                    saved_fails.pop((target, address), None)
                except Exception as exc:  # noqa: BLE001 - a failing value must never stop the others
                    if key and key in self.frozen:
                        self.frozen[key]['fails'] += 1
                        if self.frozen[key]['fails'] >= MAX_FAILS:
                            self.frozen.pop(key, None)
                            self.errors[key] = str(exc)
                    else:
                        saved_fails[(target, address)] = saved_fails.get((target, address), 0) + 1
                        if saved_fails[(target, address)] == MAX_FAILS:
                            self.errors[(target, address)] = str(exc)
            await asyncio.sleep(TICK)
