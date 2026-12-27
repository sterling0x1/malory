"""N64 code editing in RMG (0.9.4-alpha.41): live edits and saved code patches, like the other platforms.

Writing an instruction into N64 RAM is not enough on its own: mupen64plus runs a translated copy of the code.
- Cached interpreter: it decodes each 4 KiB page of code once and re-decodes it when that page's ``invalid_code``
  byte is 1 the next time the game jumps into it. Malory writes the instruction, then sets that byte (for the page's
  KSEG0 and KSEG1 addresses). The table is found by its shape (malory_n64_cpu.find_invalid_code).
- Pure interpreter: reads the instruction from RAM every time; the write alone works.
- Dynamic recompiler: keeps running the host code it compiled, whatever RAM and the table say, until something
  inside RMG invalidates it. Live edits are refused there with what to do instead (switch RMG to the Cached
  Interpreter); saved patches are still written when their game runs, and take effect only for code RMG had not
  compiled yet (e.g. right after the game starts or loads that code).

Patches are kept per game (CRC) in rmg-patches/<CRC1-CRC2>.json: address, before, after (N64-order hex, whole
words), name, enabled. While their game runs, an ON patch is written where RAM still holds ``before`` (code that
was loaded over, such as an overlay, is left alone) and an OFF / deleted one is taken out where RAM holds ``after``.
"""
from __future__ import annotations

import json
import os
import re
import struct
import tempfile
import time
import uuid

import malory_n64_cpu as cpu
import malory_rmg as rmg
from malory_mips import assemble_mips, decode_mips

MAX_WORDS = 4
KSEG = (0x80000000, 0xA0000000)


def parse_hex(text):
    raw = re.sub(r'[\s_]', '', str(text or ''))
    if raw.lower().startswith('0x'):
        raw = raw[2:]
    if not raw or len(raw) % 8 or not re.fullmatch(r'[0-9a-fA-F]+', raw):
        raise ValueError('Enter whole instructions as hex, 8 digits each (as shown), e.g. 00000000')
    data = bytes.fromhex(raw)
    if len(data) > 4 * MAX_WORDS:
        raise ValueError(f'At most {MAX_WORDS} instructions at a time')
    return data


def assemble(text, address):
    """One or more instructions separated by ';' or new lines -> N64-order bytes."""
    parts = [p.strip() for p in re.split(r'[;\n]', str(text or '')) if p.strip()]
    if not parts:
        raise ValueError('Type an instruction, e.g. nop or addiu v0, zero, 99')
    if len(parts) > MAX_WORDS:
        raise ValueError(f'At most {MAX_WORDS} instructions at a time')
    out = b''
    for i, part in enumerate(parts):
        try:
            le = assemble_mips(part, address + 4 * i, vr4300=True)
        except Exception as exc:  # noqa: BLE001 - AzaharDebugError and Keystone errors
            raise ValueError(str(exc)) from exc
        out += le[::-1]
    return out


def rows_of(data_be, address):
    le = b''.join(data_be[i:i + 4][::-1] for i in range(0, len(data_be), 4))
    rows = decode_mips(le, address, vr4300=True)
    for row, i in zip(rows, range(0, len(data_be), 4)):
        row['bytes'] = data_be[i:i + 4].hex().upper()
    return rows


class N64Code:
    """Owned by RmgService (``service.code``); called with the service lock held."""

    def __init__(self, service):
        self.service = service
        self.patch_dir = os.path.join(os.path.dirname(service.cheat_dir), 'rmg-patches') if service.cheat_dir else None
        self.live = {}                    # offset -> {'before', 'after', 'session'}
        self._tables = {}                 # (pid, started) -> invalid_code address or None
        self._modes = {}                  # (pid, started) -> (mode, checked at)
        self._patch_cache = (0.0, {})
        self._generation = 0              # bumped on every save: a list read meanwhile is not cached
        self.removed = []                 # (game, offset, before, after): patches turned off / deleted, to take out

    # -------------------------------------------------------------- RAM + the code-change table
    def mode(self, inst):
        """'recompiler' | 'interpreter' | 'unknown', from the live CPU in RMG's core (checked every 5 s)."""
        key = (inst.pid, inst.started)
        known = self._modes.get(key)
        if known and time.monotonic() - known[1] < 5:
            return known[0]
        try:
            found = cpu.locate_cpu(inst.pid, inst, read_fn=self.service.read_fn)
            mode = 'recompiler' if found.cp0 is not None else 'interpreter'
        except rmg.RmgError:
            mode = 'unknown'
        self._modes[key] = (mode, time.monotonic())
        return mode

    def table(self, inst):
        key = (inst.pid, inst.started)
        if key not in self._tables:
            base = None
            try:
                for start, length in cpu.find_invalid_code(inst.pid, self.service.maps_fn(inst.pid)):
                    if length >= cpu.KUSEG_PAGES:
                        base = start
                        break
            except (rmg.RmgError, OSError):
                base = None
            self._tables[key] = base
        return self._tables[key]

    def read(self, inst, offset, length):
        return self.service._read_n64(inst, offset, length)

    def write(self, inst, offset, data_be):
        """Write whole N64 words (N64 order) and tell RMG those pages changed."""
        for i in range(0, len(data_be), 4):
            word_le = data_be[i:i + 4][::-1]
            host = inst.base + rmg.host_offset(offset + i, 4, inst.order)
            self.service.write_fn(inst.pid, host, rmg.to_host(word_le, inst.order))
        table = self.table(inst)
        if table is not None:
            pages = {(seg | (offset + i)) >> 12 for seg in KSEG for i in range(0, len(data_be), 4)}
            for page in pages:
                self.service.write_fn(inst.pid, table + page, b'\x01')
        return table is not None

    # -------------------------------------------------------------- live edits
    def _target(self, args, inst):
        raw = args.get('address')
        offset = rmg.n64_offset(raw, inst.size, 4)
        segment = int(str(raw).strip(), 16) & 0xE0000000 or 0x80000000
        return offset, segment | offset

    def _replacement(self, args, address):
        if args.get('nop'):
            return bytes(4)
        if args.get('hex') not in (None, ''):
            return parse_hex(args['hex'])
        return assemble(args.get('text'), address)

    def assemble_preview(self, args):
        address = int(str(args.get('address')).strip(), 16) & ~3
        data = assemble(args.get('text'), address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': rows_of(data, address)}

    def decode_preview(self, args):
        address = int(str(args.get('address')).strip(), 16) & ~3
        data = parse_hex(args.get('hex'))
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': rows_of(data, address)}

    def _refuse_recompiler(self, inst, what):
        if self.mode(inst) == 'recompiler':
            raise rmg.RmgError(f'RMG is running the Dynamic Recompiler, which keeps running its own compiled copy '
                               f'of the code, so {what} would not change the game. Set RMG › Settings › Core › CPU '
                               f'Emulator to Cached Interpreter, restart the game, and try again. (Saved patches '
                               f'still work for code RMG has not compiled yet.)')

    def plan_live(self, args):
        """Checked live edit: {'inst', 'offset', 'address', 'data', 'current'}."""
        inst = self.service.instance()
        offset, address = self._target(args, inst)
        data = self._replacement(args, address)
        if offset + len(data) > inst.size:
            raise ValueError('Past the end of N64 RAM')
        current = self.read(inst, offset, len(data))
        expected = args.get('expected')
        if expected and current[:4].hex().upper() != str(expected).replace(' ', '').upper():
            raise rmg.RmgError('The instruction there changed since it was shown; refresh and try again.')
        return {'inst': inst, 'offset': offset, 'address': address, 'data': data, 'current': current}

    def record_live(self, plan, cheat=None):
        inst, offset, data, current = plan['inst'], plan['offset'], plan['data'], plan['current']
        for i in range(0, len(data), 4):
            at = offset + i
            old = self.live.get(at)
            before = old['before'] if old and old['session'] == inst.session else current[i:i + 4]
            self.live[at] = {'before': before, 'after': data[i:i + 4], 'session': inst.session, 'cheat': cheat}

    def live_cheats(self, args, everything=False):
        """[(offset, cheat name)] of this game's live edits made through RMG's cheat engine (recompiler)."""
        inst = self.service.instance()
        offsets = sorted(self.live) if everything else [self._target(args, inst)[0]]
        return [(o, self.live[o].get('cheat')) for o in offsets
                if o in self.live and self.live[o]['session'] == inst.session]

    def drop_live(self, offsets):
        for offset in offsets:
            self.live.pop(offset, None)

    def live_apply(self, args):
        plan = self.plan_live(args)
        inst, offset, address, data, current = (plan['inst'], plan['offset'], plan['address'], plan['data'],
                                                plan['current'])
        self._refuse_recompiler(inst, 'a live edit')
        self.record_live(plan)
        marked = self.write(inst, offset, data)
        if self.read(inst, offset, len(data)) != data:
            raise rmg.RmgError('Write verification failed; refresh to see what is there now.')
        mode = self.mode(inst)
        note = (f'Applied at 0x{address:08X}: ' + '; '.join(r['text'] for r in rows_of(data, address)) + '. ' +
                ('RMG re-reads that code the next time the game jumps into it.' if marked else
                 'Written to RAM (no code-change table found: fine for the Pure Interpreter; the Cached Interpreter '
                 'may keep the old code).' if mode == 'interpreter' else 'Written to RAM.'))
        return {'note': note, 'live': self.live_view(inst), 'mode': mode}

    def live_undo(self, args, everything=False):
        inst = self.service.instance()
        offsets = (sorted(self.live) if everything else
                   [self._target(args, inst)[0]])
        undone = 0
        for offset in offsets:
            edit = self.live.get(offset)
            if not edit or edit['session'] != inst.session:
                self.live.pop(offset, None)
                continue
            if self.read(inst, offset, 4) == edit['after']:
                self.write(inst, offset, edit['before'])
            self.live.pop(offset, None)
            undone += 1
        return {'note': f'Undid {undone} live edit{"s" if undone != 1 else ""}.' if undone else 'No live edit there.',
                'live': self.live_view(inst)}

    def live_view(self, inst):
        rows = []
        for offset, edit in sorted(self.live.items()):
            if edit['session'] != inst.session:
                continue
            now = self.read(inst, offset, 4)
            rows.append({'address': rmg.n64_address(offset), 'before': edit['before'].hex().upper(),
                         'after': edit['after'].hex().upper(),
                         'state': ('undo pending' if edit.get('undo_pending') else
                                   'verified' if now == edit['after'] else 'overwritten by the game')})
        return {'edits': rows}

    def live_list(self, _args):
        inst = self.service.instance()
        return {'live': self.live_view(inst), 'mode': self.mode(inst)}

    # -------------------------------------------------------------- saved patches
    def _file(self, game_id):
        if not self.patch_dir:
            raise rmg.RmgError('No settings folder for saved N64 patches')
        if not rmg.GAME_ID_RE.fullmatch(game_id or ''):
            raise rmg.RmgError('This game could not be identified (no ROM header found), so patches cannot be '
                               'saved for it.')
        return os.path.join(self.patch_dir, game_id + '.json')

    def load(self, game_id):
        try:
            with open(self._file(game_id)) as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            raise rmg.RmgError('Saved N64 patches could not be read: ' + str(exc)) from exc

    def store(self, game_id, entries):
        path = self._file(game_id)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.patches-')
        with os.fdopen(fd, 'w') as f:
            json.dump(entries, f, indent=1)
        os.replace(tmp, path)
        self._generation += 1
        self._patch_cache = (0.0, {})

    def patch_list(self, args):
        inst = None if args.get('serial') else self.service.instance()
        game_id = args.get('serial') or inst.game_id
        return {'serial': game_id, 'title': inst.title if inst else '', 'patches': self.load(game_id),
                'mode': self.mode(inst) if inst else ''}

    def patch_save(self, args):
        inst = self.service.instance()
        offset, address = self._target(args, inst)
        if args.get('live'):
            words = []
            at = offset
            while at in self.live and self.live[at]['session'] == inst.session and len(words) < MAX_WORDS:
                words.append(self.live[at])
                at += 4
            if not words:
                raise rmg.RmgError('No live edit at this address to save; type the replacement instead.')
            before = b''.join(w['before'] for w in words)
            after = b''.join(w['after'] for w in words)
        else:
            after = self._replacement(args, address)
            before = b''.join(self.live[offset + i]['before'] if (offset + i) in self.live else
                              self.read(inst, offset + i, 4) for i in range(0, len(after), 4))
        if before == after:
            raise ValueError('That is what is there already; nothing to save.')
        entries = self.load(inst.game_id)
        entry = next((e for e in entries if e.get('address') == rmg.n64_address(offset)), None)
        name = str(args.get('name') or '').strip()[:60]
        if entry is None:
            entry = {'id': uuid.uuid4().hex, 'address': rmg.n64_address(offset), 'saved': int(time.time())}
            entries.append(entry)
        entry.update({'name': name or entry.get('name') or f'Patch {rmg.n64_address(offset)}',
                      'before': before.hex().upper(), 'after': after.hex().upper(), 'enabled': True,
                      'game': inst.title, 'game_version': self.service.rom_version(inst),
                      'text': '; '.join(r['text'] for r in rows_of(after, address))})
        self.store(inst.game_id, entries)
        self.service._start_freezer()
        self.apply_running(inst)
        note = 'Saved. It is applied to the running game now and whenever this game runs in RMG.'
        return {'serial': inst.game_id, 'patches': entries, 'patch': entry, 'note': note}

    def _update(self, args, change):
        game_id = args.get('serial') or self.service.instance().game_id
        entries = self.load(game_id)
        entry = next((e for e in entries if e.get('id') == args.get('id')), None)
        if entry is None:
            raise rmg.RmgError('Saved patch not found')
        before_state = dict(entry)
        keep = change(entries, entry)
        if keep is False:
            entries = [e for e in entries if e.get('id') != entry['id']]
        self.store(game_id, entries)
        if before_state.get('enabled') and (keep is False or not entry.get('enabled')):
            self.removed.append((game_id, before_state['address'], before_state['before'], before_state['after']))
        self._take_out_now()
        self.service._start_freezer()
        return {'serial': game_id, 'patches': entries}

    def patch_toggle(self, args):
        def change(_entries, entry):
            entry['enabled'] = bool(args['enabled']) if 'enabled' in args else not entry.get('enabled')
        out = self._update(args, change)
        try:
            self.apply_running(self.service.instance())
        except (rmg.RmgError, OSError, rmg.DirectUnavailable):
            pass
        return out

    def patch_rename(self, args):
        def change(_entries, entry):
            entry['name'] = str(args.get('name') or '').strip()[:60] or entry['name']
        return self._update(args, change)

    def patch_delete(self, args):
        return self._update(args, lambda _entries, _entry: False)

    def gameshark(self, args):
        """GameShark 81 lines (16-bit writes) for the game's patches: for RMG's own cheat list if wanted."""
        out = self.patch_list(args)
        lines = []
        for p in out['patches']:
            if not p.get('enabled') and not args.get('all'):
                continue
            lines.append(f'# {p["name"]}')
            data = bytes.fromhex(p['after'])
            base = int(p['address'], 16) & 0x00FFFFFF
            lines += [f'81{(base + i) & 0xFFFFFF:06X} {data[i:i + 2].hex().upper()}' for i in range(0, len(data), 2)]
        return {'serial': out['serial'], 'text': '\n'.join(lines)}

    # -------------------------------------------------------------- applying while the game runs
    def enabled(self, game_id):
        stamp, cache = self._patch_cache
        if time.monotonic() - stamp > 3 or game_id not in cache:
            generation = self._generation
            try:
                rows = [p for p in self.load(game_id) if p.get('enabled')]
            except rmg.RmgError:
                rows = []
            items = []
            for p in rows:
                try:
                    items.append((rmg.n64_offset(p['address'], 8 << 20, 4), bytes.fromhex(p['before']),
                                  bytes.fromhex(p['after'])))
                except (ValueError, KeyError, TypeError):
                    continue
            if generation != self._generation:          # saved while reading: use it once, do not keep it
                return items
            cache = {**cache, game_id: items}
            self._patch_cache = (time.monotonic(), cache)
        return self._patch_cache[1].get(game_id, [])

    def any_enabled(self):
        if not self.patch_dir or not os.path.isdir(self.patch_dir):
            return False
        return any(n.endswith('.json') and self.enabled(n[:-5]) for n in os.listdir(self.patch_dir))

    def apply_running(self, inst):
        """Write ON patches where RAM holds their original code; take out ones switched off. Not in the Dynamic
        Recompiler: there RMG's cheat engine applies them (malory_n64_live), and a direct write first would make
        it save the patched code as the "original" to put back."""
        if not inst or not inst.game_id or self.mode(inst) == 'recompiler':
            return
        for offset, before, after in self.enabled(inst.game_id):
            if offset + len(after) > inst.size:
                continue
            try:
                if self.read(inst, offset, len(before)) == before:
                    self.write(inst, offset, after)
            except (OSError, rmg.DirectUnavailable):
                continue
        self._take_out(inst)

    def _take_out(self, inst):
        keep = []
        for game_id, address, before, after in self.removed:
            if game_id != inst.game_id:
                keep.append((game_id, address, before, after))
                continue
            try:
                offset = rmg.n64_offset(address, inst.size, 4)
                after_b, before_b = bytes.fromhex(after), bytes.fromhex(before)
                if self.read(inst, offset, len(after_b)) == after_b:
                    self.write(inst, offset, before_b)
            except (ValueError, OSError, rmg.DirectUnavailable):
                continue
        self.removed = keep

    def _take_out_now(self):
        try:
            inst = self.service.instance()
            if self.mode(inst) == 'recompiler':          # RMG's cheat engine puts the originals back itself
                self.removed = [r for r in self.removed if r[0] != inst.game_id]
                return
            self._take_out(inst)
        except (rmg.RmgError, OSError, rmg.DirectUnavailable):
            pass
