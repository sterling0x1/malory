"""PPSSPP debugger for Malory: watches, code view, live edits and CWCheat patches. GPL-3.0-or-later.

Everything goes through PPSSPP's own remote debugger, so it behaves like the other emulators' debuggers:

  * Watch: a PPSSPP memory breakpoint on the value. Hits are read from PPSSPP's log first (the game never pauses);
    if PPSSPP does not log them (its log level may hide them), the watch switches by itself to "pause, note the
    instruction, resume" (a brief stop per hit).
  * Code: PPSSPP's own disassembler (it knows every Allegrex / VFPU instruction and the real instruction behind code
    it has compiled). The bundled Capstone is the fallback.
  * Live edits: written with the debugger's memory write, which makes PPSSPP drop compiled code for those addresses,
    so the edit runs at full speed straight away. Undo writes the original back.
  * Patches: saved as CWCheat codes in PPSSPP's own cheat file (PSP/Cheats/<GAME ID>.ini), which PPSSPP applies while
    the game runs ("Enable cheats" must be on in PPSSPP's settings).
"""
from __future__ import annotations

import json
import os
import re
import struct
import threading
import time
import uuid

from malory_azahar_gdb import AzaharDebugError, _arm64_assembler
from malory_mips import ABI, _BRANCH, assemble_mips, check_words, decode_mips, mem_access
from malory_mgba_direct import DirectUnavailable
from malory_ppsspp import PpssppError, USER_START, _environ_of, _parse_guest, region_name
from malory_ppsspp_ws import PpssppDebugError, b64, unb64
from malory_userfiles import write_user_file

NOP = bytes(4)
ENGINE_CHECK = 0.3          # s: longer than PPSSPP's cheat refresh (77 ms by default), so a rewrite shows
TAKE_OUT_EVERY = 0.5        # s: how often an OFF patch PPSSPP's cheat engine still writes is put back to the original
TAKE_OUT_FOR = 15 * 60      # s: give up after this (the game restart clears it anyway)
WATCH_SECONDS = 60
MAX_SITES = 24
NAME_PREFIX = 'Malory '
LOG_HIT = re.compile(r'CHK\s+(Read|Write)\s*(\d+)?(?:\s*\(([0-9A-Fa-fx]+)\))?\s+at\s+(?:0x)?([0-9A-Fa-f]{8}).*?'
                     r'PC\s*=\s*(?:0x)?([0-9A-Fa-f]{8})', re.S)


class PspDebugError(Exception):
    pass


# ------------------------------------------------------------------ assembly
def _keystone_words(text, address):
    ks = _arm64_assembler()
    engine = ks.Ks(ks.KS_ARCH_MIPS, ks.KS_MODE_MIPS32 + ks.KS_MODE_LITTLE_ENDIAN)
    source = text if '$' in text else re.sub(r'\b(zero|at|[vatsk][0-9p]|gp|sp|fp|ra)\b', r'$\1', text)
    try:
        encoded, _ = engine.asm(source, address)
    except Exception as exc:                      # keystone raises KsError
        raise PspDebugError(f'Cannot assemble "{text}": {exc}') from exc
    return bytes(encoded)


def assemble_psp(text, address):
    """Assemble one or more instructions ("lui a0, 0xFF; ori a0, a0, 0xFFFF"); pseudo-instructions such as a 32-bit
    "li" may expand to two words. Branch targets are absolute PSP addresses."""
    parts = [p.strip() for p in re.split(r'[;\n]', str(text or '')) if p.strip()]
    if not parts:
        raise PspDebugError('Type an instruction, e.g. "li v0, 99" or "nop"')
    out = b''
    for part in parts:
        at = address + len(out)
        try:
            out += assemble_mips(part, at, cpu='allegrex')
        except AzaharDebugError as exc:
            if 'more than one instruction' not in str(exc):
                raise PspDebugError(str(exc)) from exc
            words = _keystone_words(part, at)
            try:
                check_words(words, 'allegrex', part, at)
            except AzaharDebugError as exc2:
                raise PspDebugError(str(exc2)) from exc2
            out += words
    if len(out) > 64:
        raise PspDebugError('Patches are limited to 16 instructions')
    return out


# ------------------------------------------------------------------ disassembly
def _int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value) & 0xFFFFFFFF
    if isinstance(value, str):
        try:
            return int(value, 16 if value.lower().startswith('0x') or re.search('[a-fA-F]', value) else 10) & 0xFFFFFFFF
        except ValueError:
            return None
    return None


def rows_from_disasm(lines, start, count):
    """Rows (decode_mips shape) from PPSSPP's memory.disasm lines: PPSSPP's own names, one row per word.

    Two-word "macro" lines (PPSSPP shows lui+ori as "li") are split into their words."""
    by_word = {}
    for line in lines if isinstance(lines, list) else []:
        if not isinstance(line, dict):
            continue
        at = _int(line.get('address'))
        if at is None:
            continue
        size = _int(line.get('addressSize')) or 4
        name = str(line.get('name') or line.get('mnemonic') or '').strip()
        params = str(line.get('params') or line.get('operands') or '').strip()
        branch = line.get('branch') if isinstance(line.get('branch'), dict) else None
        target = _int(branch.get('targetAddress')) if branch else None
        if size == 4:
            word = _int(line.get('encoding'))
            if word is not None:
                by_word[at] = {'word': word, 'name': name, 'params': params, 'target': target,
                               'branch': branch is not None}
        else:
            words = line.get('macroEncoding')
            words = [_int(w) for w in words] if isinstance(words, list) else []
            for i, word in enumerate(words[:size // 4]):
                if word is not None:
                    by_word[at + 4 * i] = {'word': word, 'name': None, 'params': '', 'target': None, 'branch': False}
    rows, in_delay = [], False
    for i in range(count):
        at = start + 4 * i
        item = by_word.get(at)
        if item is None:
            return None, i                          # incomplete answer: caller falls back for the rest
        raw = struct.pack('<I', item['word'])
        row = decode_mips(raw, at)[0]
        if item['name']:
            row['mnemonic'], row['operands'] = item['name'], item['params']
            row['text'] = f'{item["name"]} {item["params"]}'.strip()
            if item['target'] is not None:
                row['target'] = f'0x{item["target"]:08X}'
        row['delay'] = in_delay
        rows.append(row)
        in_delay = (item['branch'] or bool(_BRANCH.match(row['mnemonic']))) and not in_delay
    return rows, count


# ------------------------------------------------------------------ registers
def format_registers(reply):
    """cpu.getAllRegs -> [[name, "0x… · decimal"]]: general registers (with pc / hi / lo) first, then the FPU.
    The 128 VFPU registers are left out (too many to page through on the Deck)."""
    out, fpu = [], []
    for cat in reply.get('categories') or [] if isinstance(reply, dict) else []:
        if not isinstance(cat, dict):
            continue
        kind = str(cat.get('name') or '').upper()
        names = cat.get('registerNames') or []
        uints = cat.get('uintValues') or []
        floats = cat.get('floatValues') or []
        if kind.startswith('VFPU'):
            continue
        for i, name in enumerate(names):
            value = _int(uints[i]) if i < len(uints) else None
            if value is None:
                continue
            if kind.startswith('FPU'):
                f = floats[i] if i < len(floats) and isinstance(floats[i], (int, float, str)) else \
                    struct.unpack('<f', struct.pack('<I', value))[0]
                fpu.append([str(name), f'0x{value:08X} · {f}'])
            else:
                signed = value - (1 << 32) if value >= 1 << 31 else value
                out.append([str(name), f'0x{value:08X} · {value}' + (f' ({signed})' if signed < 0 else '')])
    return out + fpu


def annotate_hit(registers, word, address, length):
    """Put the hit instruction's value and address registers first, labelled, and check them: base + offset must be
    the watched address when the registers are from the moment of the hit. Returns (registers, (text, ok))."""
    info = mem_access(word)
    if info is None:
        return registers, ('The instruction at this hit is not a load or store, so its registers cannot be '
                           'checked against the address.', None)
    values = {}
    for name, text in registers:
        try:
            values[name] = int(str(text).split(' ')[0], 16)
        except ValueError:
            continue
    base, data = ABI[info['base']], ABI[(word >> 16) & 31]
    if base != 'zero' and base not in values:
        return registers, ('The address base was not captured.', None)
    ea = (values.get(base, 0) + info['imm']) & 0xFFFFFFFF
    ok = ea < address + length and address < ea + info['width']
    role = 'stored value' if info['kind'] == 'store' else 'loaded into'
    labels = {data: f'{data} · {role}', base: f'{base} · address base'}
    first = [[labels[n], v] for n, v in registers if n in labels and n != 'zero']
    rest = [[n, v] for n, v in registers if n not in labels or n == 'zero']
    text = (f'{info["kind"].capitalize()} at {base} {info["imm"]:+#x} = 0x{ea:08X}: ' +
            ('✓ the watched address, so these registers are from the moment of the hit.' if ok else
             '✗ not the watched address: PPSSPP paused a little after the hit, so these registers may have moved on.'))
    return first + rest, (text, ok)


# ------------------------------------------------------------------ PPSSPP folders and cheat files
def psp_dirs(pid):
    """Candidate PPSSPP 'PSP' folders (memory stick root) for this process, existing ones first."""
    env = _environ_of(pid)
    home = env.get('HOME') or ''
    configs = [env.get('XDG_CONFIG_HOME'), home and home + '/.var/app/org.ppsspp.PPSSPP/config',
               home and home + '/.config']
    out = []
    for conf in configs:
        if not conf:
            continue
        ppsspp = os.path.join(conf, 'ppsspp')
        for prefix in ('', f'/proc/{pid}/root'):
            marker = prefix + ppsspp + '/memstick_dir.txt'
            try:
                with open(marker, encoding='utf-8') as stream:
                    custom = stream.read().strip()
                if custom:
                    out.append(os.path.join(custom, 'PSP'))
            except OSError:
                pass
            out.append(prefix + ppsspp + '/PSP')
    seen, ordered = set(), []
    for path in out:
        if path not in seen:
            seen.add(path)
            ordered.append(path)
    return sorted(ordered, key=lambda p: (not os.path.isdir(os.path.join(p, 'SYSTEM')), not os.path.isdir(p)))


def find_psp_dir(pid):
    for path in psp_dirs(pid):
        if os.path.isdir(path):
            return path
    return None


def cheats_enabled(psp_dir):
    """True / False from PPSSPP's ppsspp.ini ([General] EnableCheats), None when unknown."""
    try:
        with open(os.path.join(psp_dir, 'SYSTEM', 'ppsspp.ini'), encoding='utf-8', errors='replace') as stream:
            for line in stream:
                m = re.match(r'\s*EnableCheats\s*=\s*(\w+)', line)
                if m:
                    return m.group(1).lower() in ('true', '1', 'yes')
    except OSError:
        return None
    return None


def dashed(game_id):
    return f'{game_id[:4]}-{game_id[4:]}' if re.fullmatch(r'[A-Z]{4}\d{5}', game_id or '') else game_id


def cwcheat_lines(entry):
    address = int(entry['address'], 16)
    after = bytes.fromhex(entry['after'])
    out = []
    for i in range(0, len(after), 4):
        offset = address + i - USER_START
        word = int.from_bytes(after[i:i + 4], 'little')
        out.append(f'_L 0x2{offset:07X} 0x{word:08X}')
    return out


def cheat_title(entry):
    return f'{NAME_PREFIX}{entry["name"]} #{entry["id"][:6]}'


def _is_ours(line, entry):
    m = re.match(r'_C\d\s+(.*)$', line.strip())
    return bool(m) and m.group(1).strip().endswith('#' + entry['id'][:6]) and m.group(1).startswith(NAME_PREFIX)


def remove_block(text, entry):
    lines = text.split('\n') if text else []
    out, skipping = [], False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith('_C'):
            skipping = _is_ours(stripped, entry)
            if skipping:
                continue
        elif stripped.startswith(('_S', '_G')):
            skipping = False
        if not skipping:
            out.append(line)
    while out and not out[-1].strip():
        out.pop()
    return '\n'.join(out) + ('\n' if out else '')


def upsert_block(text, entry, game_id, title):
    text = remove_block(text, entry)
    if not text.strip():
        text = f'_S {dashed(game_id)}\n_G {title or game_id}\n'
    block = [f'_C{1 if entry.get("enabled") else 0} {cheat_title(entry)}'] + cwcheat_lines(entry)
    return text.rstrip('\n') + '\n' + '\n'.join(block) + '\n'


# ------------------------------------------------------------------ debugger
class PspDebugger:
    def __init__(self, service, settings_dir=None, psp_dir_fn=find_psp_dir):
        self.service = service
        self.patch_dir = os.path.join(settings_dir, 'ppsspp-patches') if settings_dir else None
        self.psp_dir_fn = psp_dir_fn
        self._lock = threading.RLock()
        self._edits = {}            # address -> original word bytes (the journal: kept until a restore is verified)
        self._after = {}            # address -> the word Malory wrote (alpha.68: Undo never overwrites game code)
        self._state = {}            # address -> 'verified' | 'unverified' | 'mismatch' | 'failed' | 'restore failed'
        self._groups = {}           # first address -> length
        self._edits_for = None      # the game session the edits belong to (never carried into another game)
        self._watch = None
        self._watch_lock = threading.Lock()
        self._lease = False         # True while PPSSPP is paused because of Malory (a watch hit, a register read)
        self._taking_out = {}       # patch id -> OFF patch PPSSPP's cheat engine still writes (alpha.27)
        self._take_out_thread = None
        session = getattr(service, 'session', None)
        if session is not None and hasattr(session, 'on_event'):
            session.on_event(self._on_broadcast)

    # -------------------------------------------------------------- plumbing
    def request(self, action, args=None):
        args = args if isinstance(args, dict) else {}
        handler = getattr(self, '_do_' + str(action).replace('-', '_'), None)
        if handler is None:
            return {'ok': False, 'error': 'Unsupported PSP debugger request'}
        with self._lock:
            try:
                return {'ok': True, 'result': handler(args)}
            except (PspDebugError, PpssppError, PpssppDebugError, AzaharDebugError, DirectUnavailable, ValueError,
                    KeyError, TypeError, OSError) as exc:
                return {'ok': False, 'error': str(exc)}

    def close(self):
        with self._lock:
            self._stop_watch('closed')

    def _inst(self):
        inst = self.service.instance()
        session = getattr(inst, 'session', (inst.pid, inst.started))
        if self._edits_for != session:
            # Another game (or a reload): its code is not the code these originals came from. Forget them without
            # writing anything — restoring them would write game A's bytes into game B.
            self._edits, self._state, self._groups, self._edits_for = {}, {}, {}, session
            self._after = {}
        return inst

    def _on_broadcast(self, _pid, message):
        if message.get('event') == 'cpu.resume':
            self._lease = False

    def _ask(self, inst, event, **params):
        return self.service.session.request(inst.pid, event, **params)

    # -------------------------------------------------------------- code reading
    def _words_debugger(self, inst, address, count):
        """Original instruction words (PPSSPP resolves code it compiled), or None."""
        try:
            reply = self._ask(inst, 'memory.disasm', address=address, count=count, displaySymbols=False)
            rows, done = rows_from_disasm(reply.get('lines'), address, count)
            if rows is not None and done == count:
                return b''.join(bytes.fromhex(r['bytes']) for r in rows)
        except PpssppDebugError:
            pass
        try:
            reply = self._ask(inst, 'memory.read', address=address, size=count * 4, replacements=False)
            data = unb64(reply.get('base64'))
            if len(data) == count * 4:
                return data
        except (PpssppDebugError, ValueError):
            pass
        return None

    def _code(self, inst, address, length):
        data = self._words_debugger(inst, address, length // 4)
        if data is None:
            data = self.service._read(inst, address, length)
        return data

    def _original(self, inst, address, length):
        data = bytearray(self._code(inst, address, length))
        for at, before in self._edits.items():
            if address <= at < address + length:
                data[at - address:at - address + 4] = before
        return bytes(data)

    # -------------------------------------------------------------- status / probe
    def _unstick(self, inst):
        """Safety net for a resume that never arrived: resume PPSSPP only when Malory itself paused it (the lease)
        and no watch runs. A pause from anything else is left alone. Returns 'resumed', 'elsewhere' or ''."""
        if self._watch is not None and not self._watch['stop'].is_set():
            return ''
        try:
            stepping = bool(self._ask(inst, 'cpu.status').get('stepping'))
        except (PpssppDebugError, OSError):
            return ''
        if not stepping:
            self._lease = False
            return ''
        if self._lease:
            self.service.session.get(inst.pid).send('cpu.resume')
            self._lease = False
            return 'resumed'
        return 'elsewhere'

    def _do_resume(self, _args):
        """Deliberate resume, for a pause Malory did not cause (the person asked for it)."""
        inst = self._inst()
        self.service.session.get(inst.pid).send('cpu.resume')
        self._lease = False
        return {'note': 'PPSSPP resumed.'}

    def _patch_over(self, inst, address, length):
        try:
            entries = self._load(inst.game_id)
        except (OSError, ValueError, PspDebugError):
            return []
        out = []
        for e in entries:
            try:
                start, size = int(e['address'], 16), len(bytes.fromhex(e['after']))
            except (KeyError, ValueError):
                continue
            if e.get('enabled') and start < address + length and address < start + size:
                out.append(e['name'])
        return out

    def _do_status(self, _args):
        inst = self._inst()
        unstick = self._unstick(inst)
        psp = self.psp_dir_fn(inst.pid)
        return {'title': inst.title, 'serial': inst.game_id, 'version': inst.version, 'pid': inst.pid,
                'cheat_file': os.path.join(psp, 'Cheats', inst.game_id + '.ini') if psp else None,
                'cheats_enabled': cheats_enabled(psp) if psp else None, 'resumed': unstick == 'resumed',
                'paused_elsewhere': unstick == 'elsewhere', 'note': self.service._take_note()
                if hasattr(self.service, '_take_note') else '',
                'exe_hash': inst.game_id}            # the UI's "can save patches" key (PS3 uses the PPU hash)

    def _do_probe(self, _args):
        pid = self.service.pid()
        steps = [dict(s) for s in self.service.request('probe', {}).get('result', {}).get('steps', [])]
        if not steps:
            steps = [{'step': 'PPSSPP', 'ok': False, 'detail': self.service.request('probe', {}).get('error', '?')}]
        needed = {s['step']: s['ok'] for s in steps if s['step'] in ('Remote debugger', 'Game', 'PSP memory')}
        if len(needed) < 3 or not all(needed.values()):
            return {'steps': steps}

        def add(name, ok, detail):
            steps.append({'step': name, 'ok': ok, 'detail': detail})
        inst = self._inst()
        try:
            status = self._ask(inst, 'cpu.status')
            pc = _int(status.get('pc')) or USER_START
        except PpssppDebugError:
            pc = USER_START
        pc = pc if inst.base and USER_START <= pc < inst.ram_end else USER_START
        try:
            reply = self._ask(inst, 'memory.disasm', address=pc & ~3, count=4, displaySymbols=False)
            rows, done = rows_from_disasm(reply.get('lines'), pc & ~3, 4)
            add('Disassembler', rows is not None and done == 4,
                f'PPSSPP disassembles at 0x{pc & ~3:08X}: ' + '; '.join(r['text'] for r in rows or [])
                if rows else f'PPSSPP answered without instruction lines ({sorted(reply)})')
        except PpssppDebugError as exc:
            add('Disassembler', False, f'{exc}; Malory falls back to its own MIPS decoder.')
        try:
            word = self._words_debugger(inst, pc & ~3, 1)
            if word is None:
                raise PspDebugError('the original instruction could not be read')
            self._ask(inst, 'memory.write', address=pc & ~3, base64=b64(word))
            again = self._words_debugger(inst, pc & ~3, 1)
            add('Live code edits', again == word, f'harmless test write at 0x{pc & ~3:08X} (same bytes back) '
                                                  + ('accepted' if again == word else 'did not read back'))
        except (PpssppDebugError, PspDebugError) as exc:
            add('Live code edits', False, str(exc))
        psp = self.psp_dir_fn(pid)
        enabled = cheats_enabled(psp) if psp else None
        add('Cheat file (patches)', bool(psp), (os.path.join(psp, 'Cheats', inst.game_id + '.ini').split('/root', 1)[-1]
                                               if psp else 'PPSSPP\'s PSP folder was not found; patches cannot be saved.'))
        add('PPSSPP "Enable cheats"', enabled is True,
            'on' if enabled else 'OFF: saved patches will not apply. Turn on Settings > System > Enable cheats.'
            if enabled is False else 'not found in ppsspp.ini (check Settings > System > Enable cheats).')
        return {'steps': steps}

    # -------------------------------------------------------------- code view
    def _do_disassemble(self, args):
        inst = self._inst()
        address = _parse_guest(args.get('address')) & ~3
        count = max(1, min(int(args.get('count', 10)), 64))
        decoder = 'PPSSPP'
        rows = None
        try:
            reply = self._ask(inst, 'memory.disasm', address=address, count=count, displaySymbols=False)
            rows, done = rows_from_disasm(reply.get('lines'), address, count)
            if rows is not None and done < count:
                rows = None
        except PpssppDebugError:
            rows = None
        if rows is None:
            decoder = 'Capstone (PPSSPP did not disassemble)'
            data = self._words_debugger(inst, address, count) or self.service._read(inst, address, count * 4)
            rows = decode_mips(data, address)
        for row in rows:
            at = int(row['address'], 16)
            if at in self._edits:
                row['live'] = True
        return {'address': f'0x{address:08X}', 'rows': rows, 'decoder': decoder,
                'region': 'PSP ' + region_name(address)}

    def _do_assemble(self, args):
        address = _parse_guest(args.get('address')) & ~3
        data = assemble_psp(args.get('text'), address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': decode_mips(data, address)}

    def _do_decode(self, args):
        address = _parse_guest(args.get('address')) & ~3
        data = self._patch_bytes({'hex': args.get('hex')}, address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': decode_mips(data, address)}

    def _patch_bytes(self, args, address):
        if args.get('nop'):
            return NOP * max(1, min(int(args.get('count', 1)), 16))
        if args.get('hex'):
            raw = re.sub(r'[\s:]', '', str(args['hex']))
            if not re.fullmatch(r'(?:[0-9A-Fa-f]{8}){1,16}', raw):
                raise PspDebugError('Patch bytes must be whole 4-byte instructions in hex (as shown, little-endian)')
            return bytes.fromhex(raw)
        return assemble_psp(args.get('text'), address)

    # -------------------------------------------------------------- live edits
    def _group(self, address):
        for start, length in self._groups.items():
            if start <= address < start + length:
                return start, length
        return (address, 4) if address in self._edits else None

    def _live_view(self, inst=None):
        rows = []
        for at, before in sorted(self._edits.items()):
            try:
                now = (self._words_debugger(inst, at, 1) or b'').hex().upper() if inst else '?'
            except PpssppDebugError:
                now = '?'
            state = self._state.get(at, 'verified')
            rows.append({'address': f'0x{at:08X}', 'before': before.hex().upper(), 'after': now or '?',
                         'full': state == 'verified', 'state': state})
        return {'edits': rows, 'methods': {'code': 'PPSSPP debugger write'}}

    def _write_code(self, inst, address, data):
        """Write through PPSSPP and read the instruction words back. 'verified' when they match, 'unverified' when
        PPSSPP accepted the write but the words could not be read back. Raises on a mismatch.
        (Matching bytes prove the code changed in PSP RAM; that PPSSPP runs it shows in the game.)"""
        self._ask(inst, 'memory.write', address=address, base64=b64(data))
        back = self._words_debugger(inst, address, len(data) // 4)
        if back is None:
            return 'unverified'
        if back != data:
            raise PspDebugError('PPSSPP did not keep the edit (read back ' + back.hex().upper() + ')')
        return 'verified'

    def _do_live_apply(self, args):
        inst = self._inst()
        address = _parse_guest(args.get('address')) & ~3
        if not 0x08000000 <= address < inst.ram_end:
            raise PspDebugError('Live edits are for code in PSP RAM (0x08000000 and up)')
        data = self._patch_bytes(args, address)
        current = self._code(inst, address, len(data))
        expected = re.sub(r'\s', '', str(args.get('expected') or '')).upper()
        if expected and address not in self._edits and not current.hex().upper().startswith(expected[:len(data) * 2]):
            raise PspDebugError('The code changed since you read it; refresh first')
        resumed = self._unstick(inst) == 'resumed'
        clash = [] if args.get('from_patch') else self._patch_over(inst, address, len(data))
        originals = self._original(inst, address, len(data))
        # Journal first: the originals are kept even if the write fails halfway, so Undo can still restore them.
        for i in range(0, len(data), 4):
            self._edits.setdefault(address + i, originals[i:i + 4])
            self._after[address + i] = data[i:i + 4]
        for start in [g for g, n in self._groups.items() if g < address + len(data) and address < g + n]:
            del self._groups[start]
        self._groups[address] = len(data)
        try:
            outcome = self._write_code(inst, address, data)
        except (PspDebugError, PpssppDebugError) as exc:
            for i in range(0, len(data), 4):
                self._state[address + i] = 'mismatch' if isinstance(exc, PspDebugError) else 'failed'
            raise PspDebugError(f'{exc}. The original code is kept: Undo live edit puts it back.') from exc
        for i in range(0, len(data), 4):
            self._state[address + i] = outcome
        return {'address': f'0x{address:08X}', 'before': originals.hex().upper(), 'after': data.hex().upper(),
                'full': True, 'live': self._live_view(inst),
                'outcome': outcome,
                'note': ('PPSSPP was stuck paused on a Malory breakpoint; Malory resumed it. ' if resumed else '') +
                        ('Live: written and read back. PPSSPP recompiles this code with your edit; the game keeps '
                         'running at full speed. If the game was inside this code, the edit applies the next time it '
                         'gets there. ' if outcome == 'verified' else
                         'Live: PPSSPP accepted the write, but Malory could not read the code back to confirm it. '
                         'Check in the game; ') +
                        'Undo live edit restores it; it is gone when the game restarts.' +
                        (f' Careful: saved patch "{clash[0]}" is ON at this address, and PPSSPP\'s cheat engine keeps '
                         'rewriting it, so this live edit can be overwritten. Turn the patch OFF in Patches first.'
                         if clash else '')}

    def _restore(self, inst, addresses):
        """Write originals back word by word; drop only the words whose restore is verified.
        Returns (restored, kept) address lists; kept ones stay in the journal for a retry."""
        restored, kept = [], []
        for at in addresses:
            before = self._edits.get(at)
            if before is None:
                continue
            after = self._after.get(at)
            try:
                now = self._code(inst, at, 4) if after is not None else None
            except (PspDebugError, PpssppDebugError, OSError):
                now = None
            if now is not None and now not in (after, before):
                # alpha.68 audit: the game replaced this code (e.g. loaded an overlay) since the edit; writing the old
                # word back would corrupt its new code, so the journal entry is dropped and nothing is written.
                self._edits.pop(at, None)
                self._after.pop(at, None)
                self._state.pop(at, None)
                restored.append(at)
                continue
            try:
                outcome = self._write_code(inst, at, before)
            except (PspDebugError, PpssppDebugError):
                outcome = 'restore failed'
            if outcome == 'verified':
                self._edits.pop(at, None)
                self._after.pop(at, None)
                self._state.pop(at, None)
                restored.append(at)
            else:
                self._state[at] = 'restore failed' if outcome == 'restore failed' else 'restore unverified'
                kept.append(at)
        for start, length in list(self._groups.items()):
            if not any(a in self._edits for a in range(start, start + length, 4)):
                del self._groups[start]
        return restored, kept

    @staticmethod
    def _kept_note(kept):
        return (f' {len(kept)} word(s) could not be confirmed restored ('
                + ', '.join(f'0x{a:08X}' for a in kept[:4]) + '); their originals are kept, so Undo can try again.')

    def _do_live_undo(self, args):
        inst = self._inst()
        address = _parse_guest(args.get('address')) & ~3
        found = self._group(address)
        if found is None:
            raise PspDebugError('No live edit at this address')
        start, length = found
        restored, kept = self._restore(inst, range(start, start + length, 4))
        note = ('Live edit undone; the original code runs again.' if not kept else
                f'{len(restored)} word(s) restored.' + self._kept_note(kept))
        return {'live': self._live_view(inst), 'note': note, 'kept': [f'0x{a:08X}' for a in kept]}

    def _do_live_undo_all(self, _args):
        inst = self._inst()
        restored, kept = self._restore(inst, sorted(self._edits))
        return {'live': self._live_view(inst), 'kept': [f'0x{a:08X}' for a in kept],
                'note': f'{len(restored)} live edit word(s) undone.' + (self._kept_note(kept) if kept else '')}

    def _do_live_list(self, _args):
        try:
            inst = self._inst()
        except (PpssppError, PpssppDebugError):
            return {'live': {'edits': []}}
        return {'live': self._live_view(inst)}

    # -------------------------------------------------------------- saved patches (CWCheat)
    def _patch_file(self, game_id):
        if not self.patch_dir:
            raise PspDebugError('No settings folder for PSP patches')
        if not re.fullmatch(r'[A-Z0-9_-]{4,16}', game_id or ''):
            raise PspDebugError('This game has no PSP game ID to save patches under')
        return os.path.join(self.patch_dir, game_id + '.json')

    def _load(self, game_id):
        try:
            with open(self._patch_file(game_id)) as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except FileNotFoundError:
            return []

    def _store(self, game_id, entries):
        path = self._patch_file(game_id)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + '.tmp', 'w') as f:
            json.dump(entries, f, indent=1)
        os.replace(path + '.tmp', path)

    def _cheat_path(self, inst):
        psp = self.psp_dir_fn(inst.pid)
        if not psp:
            raise PspDebugError('PPSSPP\'s PSP folder was not found, so the patch cannot be saved where PPSSPP reads '
                                'cheats. Open the Probe to see where Malory looked.')
        return os.path.join(psp, 'Cheats', inst.game_id + '.ini')

    def _sync(self, inst, entry, remove=False):
        path = self._cheat_path(inst)
        try:
            with open(path, encoding='utf-8', errors='replace') as stream:
                text = stream.read()
        except FileNotFoundError:
            text = ''
        text = remove_block(text, entry) if remove else upsert_block(text, entry, inst.game_id, inst.title)
        write_user_file(path, text)

    def _do_patch_list(self, args):
        game_id = args.get('serial') or self._inst().game_id
        patches = self._load(game_id)
        for entry in patches:
            if entry.get('id') in self._taking_out:
                entry['taking_out'] = True
        return {'serial': game_id, 'patches': patches}

    def _do_patch_save(self, args):
        inst = self._inst()
        address = _parse_guest(args.get('address')) & ~3
        if args.get('live'):
            found = self._group(address)
            if found is None:
                raise PspDebugError('No live edit at this address to save')
            address, length = found
            while self._group(address - 4):
                address -= 4
                length += 4
            while self._group(address + length):
                length += 4
            data = self._code(inst, address, length)
        else:
            data = self._patch_bytes(args, address)
        if address < USER_START:
            raise PspDebugError('CWCheat codes reach PSP user RAM only (0x08800000 and up)')
        before = self._original(inst, address, len(data))
        if before == data:
            raise PspDebugError('This patch changes nothing')
        entries = [e for e in self._load(inst.game_id) if e.get('address') != f'0x{address:08X}']
        for old in self._load(inst.game_id):
            if old.get('address') == f'0x{address:08X}':
                self._sync(inst, old, remove=True)
        entry = {'id': uuid.uuid4().hex, 'name': re.sub(r'[\r\n#]', ' ', str(args.get('name') or '')).strip()[:48]
                 or f'Patch 0x{address:08X}', 'address': f'0x{address:08X}', 'before': before.hex().upper(),
                 'after': data.hex().upper(), 'exe_hash': inst.game_id, 'enabled': True, 'saved': int(time.time()),
                 'game': inst.title or inst.game_id, 'game_version': inst.version or ''}
        self._sync(inst, entry)
        entries.append(entry)
        self._store(inst.game_id, entries)
        psp = self.psp_dir_fn(inst.pid)
        warn = (' PPSSPP\'s "Enable cheats" is OFF: turn it on in Settings > System.'
                if psp and cheats_enabled(psp) is False else '')
        live_note = self._live_saved(inst, entry, True) if args.get('apply_now', True) else ''
        return {'serial': inst.game_id, 'patches': entries, 'patch': entry,
                'note': 'Saved as a CWCheat code in PPSSPP\'s cheat file (on): PPSSPP applies it every time the game '
                        'starts.' + live_note + warn}

    def _live_saved(self, inst, entry, on):
        """Make a saved patch take effect in the running game now (PPSSPP reads its cheat file only when a game
        starts), or take it back out. Only applied where the running game's original code is what the patch was
        saved from, so it never lands in another game version."""
        try:
            address = int(entry['address'], 16)
            after, before = bytes.fromhex(entry['after']), bytes.fromhex(entry['before'])
            current = self._code(inst, address, len(after))
            if on:
                self._taking_out.pop(entry['id'], None)
                if current == after:
                    return ' It is already active in the running game.'
                if self._original(inst, address, len(after)) != before:
                    return (' Not applied to the running game now: the code there is different from when the patch '
                            'was saved (another game version, or another live edit).')
                self._taking_out.pop(entry['id'], None)
                self._do_live_apply({'address': entry['address'], 'hex': entry['after'], 'from_patch': True})
                return ' Applied to the running game now (no restart needed).'
            if not self._take_out(inst, address, before, after):
                return ''
            time.sleep(ENGINE_CHECK)
            if self._code(inst, address, len(after)) != before:
                # PPSSPP loaded this patch from its cheat file when the game started and its cheat engine keeps
                # writing it; it only re-reads the file while its Cheats screen is open (or at the next game start).
                self._taking_out[entry['id']] = {'address': address, 'before': before, 'after': after,
                                                 'session': self._edits_for, 'since': time.monotonic(), 'stable': 0}
                self._start_take_out()
                return (' PPSSPP\'s cheat engine is still applying it: it loaded this patch when the game started and '
                        'only re-reads its cheat file while its Cheats screen is open. Open PPSSPP\'s pause menu > '
                        'Cheats once (just open it and go back), or restart the game; Malory then puts the original '
                        'code back by itself.')
            return ' Removed from the running game now.'
        except Exception as exc:                   # the saved patch stands either way
            return f' (Not changed in the running game now: {exc}. PPSSPP picks it up when the game starts.)'

    def _take_out(self, inst, address, before, after):
        """Put the original code back over EVERY word of a saved patch (alpha.27: a patch saved from several live
        edits used to get only its first edit undone). Journaled words go through the live-edit undo; words PPSSPP's
        cheat engine wrote get the saved original. Returns True when anything was changed."""
        words = range(address, address + len(after), 4)
        journaled = [at for at in words if at in self._edits]
        changed = bool(journaled)
        if journaled:
            self._restore(inst, journaled)
        current = self._code(inst, address, len(after))
        for at in words:
            i = at - address
            if at not in self._edits and current[i:i + 4] == after[i:i + 4] != before[i:i + 4]:
                try:
                    self._write_code(inst, at, before[i:i + 4])
                except PspDebugError:            # rewritten in between by PPSSPP's cheat engine: the check sees it
                    pass
                changed = True
        return changed

    def _start_take_out(self):
        if self._take_out_thread is None or not self._take_out_thread.is_alive():
            self._take_out_thread = threading.Thread(target=self._take_out_loop, name='ppsspp-take-out', daemon=True)
            self._take_out_thread.start()

    def _take_out_loop(self):
        while True:
            time.sleep(TAKE_OUT_EVERY)
            with self._lock:
                if not self._taking_out:
                    return
                try:
                    self._take_out_once()
                except (PspDebugError, PpssppError, PpssppDebugError, OSError, ValueError):
                    self._taking_out.clear()          # the game went away: a restart re-reads the cheat file anyway
                    return

    def _take_out_once(self):
        inst = self._inst()
        for pid, rec in list(self._taking_out.items()):
            if rec['session'] != self._edits_for or time.monotonic() - rec['since'] > TAKE_OUT_FOR:
                self._taking_out.pop(pid, None)
                continue
            address, before, after = rec['address'], rec['before'], rec['after']
            current = self._code(inst, address, len(after))
            if current == before:
                rec['stable'] += 1
                if rec['stable'] >= 3:                # stayed original for 1.5 s: PPSSPP's engine let go
                    self._taking_out.pop(pid, None)
                continue
            rec['stable'] = 0
            for i in range(0, len(after), 4):
                if current[i:i + 4] == after[i:i + 4] != before[i:i + 4]:
                    try:
                        self._write_code(inst, address + i, before[i:i + 4])
                    except PspDebugError:
                        pass

    def _change(self, args, fn):
        inst = self._inst()
        entries = self._load(inst.game_id)
        entry = next((e for e in entries if e.get('id') == args.get('id')), None)
        if entry is None:
            raise PspDebugError('Saved patch not found')
        self._sync(inst, entry, remove=True)
        was_on = bool(entry.get('enabled'))
        keep = fn(entries, entry)
        if keep:
            self._sync(inst, entry)
        self._store(inst.game_id, entries)
        now_on = keep and bool(entry.get('enabled'))
        live_note = self._live_saved(inst, entry, now_on) if was_on != now_on else ''
        return {'serial': inst.game_id, 'patches': entries,
                'note': ('PPSSPP applies this every time the game starts.' if now_on else
                         'PPSSPP no longer applies this when the game starts.') + live_note}

    def _do_patch_toggle(self, args):
        def fn(_entries, entry):
            entry['enabled'] = bool(args['enabled']) if 'enabled' in args else not entry.get('enabled')
            return True
        return self._change(args, fn)

    def _do_patch_rename(self, args):
        def fn(_entries, entry):
            entry['name'] = re.sub(r'[\r\n#]', ' ', str(args.get('name') or '')).strip()[:48] or entry['name']
            return True
        return self._change(args, fn)

    def _do_patch_delete(self, args):
        def fn(entries, entry):
            entries.remove(entry)
            return False
        return self._change(args, fn)

    # -------------------------------------------------------------- registers
    def _do_registers(self, _args):
        inst = self._inst()
        conn = self.service.session.get(inst.pid)
        paused = False
        try:
            reply = conn.request('cpu.getAllRegs')
        except PpssppDebugError as exc:
            if 'step' not in str(exc).lower() and 'running' not in str(exc).lower():
                raise
            # PPSSPP wants the CPU stopped and it is running (a pause of the person's own would have been
            # answered): pause for an instant under Malory's lease, read, resume.
            self._lease = True
            conn.send('cpu.stepping')
            paused = True
            try:
                time.sleep(0.05)
                reply = conn.request('cpu.getAllRegs')
            finally:
                conn.send('cpu.resume')
                self._lease = False
        registers = format_registers(reply)
        if not registers:
            raise PspDebugError('PPSSPP answered without registers (' + ', '.join(sorted(reply)) + ')')
        return {'registers': registers,
                'note': ('Registers at a random moment' + (' (brief pause)' if paused else '') + ': PPSSPP is often in '
                         'its idle thread then, so these values rarely mean much. For registers that matter, use '
                         'Watch › Registers at hits.')}

    # -------------------------------------------------------------- watch
    def _do_watch_start(self, args):
        inst = self._inst()
        address = _parse_guest(args.get('address'))
        length = int(args.get('length', 4))
        if length not in (1, 2, 4, 8) or address % length:
            raise PspDebugError('Watch 1, 2, 4 or 8 bytes at an aligned address')
        mode = 'access' if args.get('mode') == 'access' else 'write'
        capture = bool(args.get('registers'))
        self._stop_watch('restarted')
        conn = self.service.session.get(inst.pid)
        watch = {'inst': inst, 'conn': conn, 'address': address, 'length': length, 'mode': mode,
                 'started': time.monotonic(), 'sites': {}, 'hits': 0, 'dropped': 0, 'ended': None,
                 'method': 'log', 'last_value': self.service._read(inst, address, length),
                 'changed_at': None, 'hit_at': None, 'stop': threading.Event(), 'capture': capture}
        watch['listener'] = lambda message, w=watch: self._on_event(w, message)
        conn.add_listener(watch['listener'])
        # Pause for an instant at each hit (PPSSPP's hit logging is usually off, so waiting for log lines missed the
        # first hits). PPSSPP recompiles its code with the breakpoint, so the very first write is caught.
        self._set_memcheck(watch, pause=True)
        watch['thread'] = threading.Thread(target=self._watch_loop, args=(watch,), name='ppsspp-watch', daemon=True)
        with self._watch_lock:
            self._watch = watch
        watch['thread'].start()
        return {'watch': self._watch_view(watch)}

    def _set_memcheck(self, watch, pause):
        conn = watch['conn']
        try:
            conn.request('memory.breakpoint.remove', address=watch['address'], size=watch['length'])
        except PpssppDebugError:
            pass
        conn.request('memory.breakpoint.add', address=watch['address'], size=watch['length'],
                     read=watch['mode'] == 'access', write=True, change=False, enabled=bool(pause), log=not pause)
        watch['method'] = 'pause' if pause else 'log'

    def _record(self, watch, pc, kind=None, registers=None, check=None):
        with self._watch_lock:
            watch['hits'] += 1
            watch['hit_at'] = time.monotonic()
            key = f'{pc:08X}'
            site = watch['sites'].get(key)
            if site is None:
                if len(watch['sites']) >= MAX_SITES:
                    watch['dropped'] += 1
                    return
                site = watch['sites'][key] = {'id': key, 'pc': f'0x{pc:08X}', 'count': 0, 'kind': kind,
                                              'instruction': None, 'before': None, 'after': None, 'changes': 0}
            site['count'] += 1
            if not registers:
                for field in ('registers', 'registers_check', 'registers_ok'):
                    site.pop(field, None)
            if registers:
                site['registers'] = registers          # the latest hit's registers
                site['registers_check'], site['registers_ok'] = check if check else (None, None)

    def _on_event(self, watch, message):
        event = message.get('event')
        if watch['stop'].is_set():
            return
        if event == 'log' and watch['method'] == 'log':
            m = LOG_HIT.search(str(message.get('message') or ''))
            if m:
                at = int(m.group(4), 16)
                bits = int(m.group(2) or 0)
                width = bits // 8 if bits in (8, 16, 32, 64, 128) else 1
                if (m.group(1) == 'Write' or watch['mode'] == 'access') and (
                        at < watch['address'] + watch['length'] and watch['address'] < at + width):
                    self._record(watch, int(m.group(5), 16), m.group(1).lower())
        elif event == 'cpu.stepping' and watch['method'] == 'pause':
            reason = str(message.get('reason') or '')
            related = _int(message.get('relatedAddress'))
            ours = (not reason or 'mem' in reason.lower()) and (
                related is None or watch['address'] - 8 < related < watch['address'] + watch['length'] + 8)
            pc = _int(message.get('pc'))
            if ours and pc is not None:
                self._lease = True                 # this pause is ours until PPSSPP resumes
                if watch.get('capture'):
                    # Never wait for a reply on the connection's reader thread: read the registers on our own.
                    threading.Thread(target=self._capture_and_resume, args=(watch, pc), daemon=True).start()
                    return
                self._record(watch, pc)
                try:
                    watch['conn'].send('cpu.resume')
                except (OSError, PpssppDebugError):
                    pass

    def _capture_and_resume(self, watch, pc):
        registers, check = None, None
        try:
            registers = format_registers(watch['conn'].request('cpu.getAllRegs', timeout=2.0)) or None
            if registers:
                word = self._words_debugger(watch['inst'], pc, 1)
                if word is not None:
                    registers, check = annotate_hit(registers, int.from_bytes(word, 'little'), watch['address'],
                                                    watch['length'])
        except PpssppDebugError:
            pass
        finally:
            self._record(watch, pc, registers=registers, check=check)
            try:
                watch['conn'].send('cpu.resume')
            except (OSError, PpssppDebugError):
                pass

    def _watch_loop(self, watch):
        inst = watch['inst']
        while not watch['stop'].wait(0.05):
            if time.monotonic() - watch['started'] > WATCH_SECONDS:
                with self._lock:
                    self._stop_watch(f'Stopped after {WATCH_SECONDS} s.', watch)
                return
            try:
                value = self.service._read(inst, watch['address'], watch['length'])
            except (PpssppError, OSError):
                continue
            now = time.monotonic()
            if value != watch['last_value']:
                with self._watch_lock:
                    # Asynchronous samples describe the watch, never every instruction in its list.
                    watch['previous_sample'] = watch['last_value']
                    watch['last_value'] = value
                watch['changed_at'] = watch['changed_at'] or now

    def _stop_watch(self, why, watch=None):
        watch = watch or self._watch
        if watch is None or watch['stop'].is_set():
            return
        watch['stop'].set()
        watch['ended'] = why
        conn = watch['conn']
        conn.remove_listener(watch['listener'])
        try:
            conn.request('memory.breakpoint.remove', address=watch['address'], size=watch['length'], timeout=2.0)
        except PpssppDebugError:
            pass
        try:
            if watch['method'] == 'pause':
                conn.send('cpu.resume')             # never leave the game paused on our breakpoint
        except (OSError, PpssppDebugError):
            pass

    def _describe(self, watch, site):
        if site['instruction'] is not None:
            return
        try:
            pc = int(site['pc'], 16)
            reply = self._ask(watch['inst'], 'memory.disasm', address=pc, count=1, displaySymbols=False)
            rows, done = rows_from_disasm(reply.get('lines'), pc, 1)
            row = rows[0] if rows and done == 1 else None
        except PpssppDebugError:
            row = None
        if row is None:
            try:
                row = decode_mips(self.service._read(watch['inst'], int(site['pc'], 16), 4), int(site['pc'], 16))[0]
            except (PpssppError, OSError):
                return
        site['instruction'] = row['text']
        info = mem_access(int.from_bytes(bytes.fromhex(row['bytes']), 'little'))
        site['access'] = info['kind'] if info else None

    def _watch_view(self, watch):
        with self._watch_lock:
            sites = sorted(watch['sites'].values(), key=lambda s: -s['count'])
            latest, previous = watch['last_value'], watch.get('previous_sample')
        for site in sites[:MAX_SITES]:
            self._describe(watch, site)
        elapsed = int(time.monotonic() - watch['started'])
        return {'address': f'0x{watch["address"]:08X}', 'length': watch['length'], 'mode': watch['mode'],
                'hits': watch['hits'], 'running': not watch['stop'].is_set(), 'elapsed': elapsed,
                'dropped': watch['dropped'], 'ended': watch['ended'], 'method': watch['method'],
                'capture': bool(watch.get('capture')),
                'value': latest[::-1].hex().upper(),
                'previous_sample': (previous or b'')[::-1].hex().upper(),
                'sites': [{**{k: v for k, v in s.items()}, 'after': s['after'] and bytes.fromhex(s['after'])[::-1].hex().upper(),
                           'before': s['before'] and bytes.fromhex(s['before'])[::-1].hex().upper()} for s in sites]}

    def _do_watch_hits(self, _args):
        watch = self._watch
        return {'watch': self._watch_view(watch) if watch else None}

    def _do_watch_stop(self, _args):
        watch = self._watch
        if watch is not None:
            self._stop_watch('Stopped.', watch)
        return {'watch': self._watch_view(watch) if watch else None}
