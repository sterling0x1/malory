"""GameCube / Wii (Dolphin) code tools: registers, assembler, live code edits and saved patches.
GPL-3.0-or-later.

Nothing to set up in Dolphin and nothing tied to one build:

* ppcState: Jit64 keeps &ppcState + 0x80 in RBP. Malory pauses Dolphin's CPU thread for an instant, takes RBP
  from a moment when it runs compiled code (RBX = the logical memory base) and checks the candidate: its
  mem_ptr (+0x1340) must be that base.
* Registers: read from ppcState (see malory_dolphin_debug.state_registers). Inside a compiled block the JIT
  keeps some registers in host registers, so a few may lag.
* Live edits: the new instruction is written to RAM and to any valid line of Dolphin's emulated instruction
  cache holding it (ppcState.iCache, +0x2550: data[128][8][8] words, addrs +0x8000, valid +0x9080). Every
  compiled block that contains the address (Malory replays Dolphin's block walk for each entry point) is
  retired the way Dolphin's own lookups understand: its record in JitCache::block_map gets a feature-flag
  value no CPU state has (so GetBlockFromStartAddress no longer returns it, while Dolphin's own unlinking by
  effective address still works), its fast entry point is cleared, and its host entry becomes "store the PC,
  jump to dispatcher_no_timing_check". The next time the game runs that code, Dolphin compiles it again
  from the edited RAM. All of this happens with the CPU thread paused for a moment.
* Saved patches: Dolphin's own game patches, in the user GameSettings/<GAME ID>.ini ([OnFrame] with
  "$Malory: name" + "0xADDRESS:dword:0xVALUE", and [OnFrame_Enabled]). Dolphin applies them every time it
  boots the game; Malory also applies a saved patch live straight away. Other lines in that file are kept.
"""
from __future__ import annotations

import json
import os
import re
import struct
import time
import uuid

import malory_dolphin as dol
from malory_dolphin_debug import (STATE_SIZE, DolphinJit, block_walk, cpu_threads, find_table, jit_spans,
                                  state_registers)
from malory_rpcs3_debug import assemble_ppc, Rpcs3DebugError
from malory_rpcs3_live import AllStopped, LiveError
from malory_userfiles import make_dirs, write_user_file

NOP = bytes.fromhex('60000000')
ICACHE = 0x2550                       # ppcState.iCache (x86-64 layout; checked in the lab)
ICACHE_ADDRS = ICACHE + 0x8000
ICACHE_VALID = ICACHE + 0x9000 + 0x80
FLAG_RETIRED = 0x80                   # a feature-flag bit no CPU state has (Dolphin uses 3 bits)
PREFIX = 'Malory: '
RBX, RBP, RIP = 5, 4, 16              # struct user_regs_struct indexes (r15 r14 r13 r12 rbp rbx … rip=16)


class CodeError(Exception):
    pass


def _regs(stopped, tid):
    return stopped.regs.get(tid)


class DolphinCode:
    """Synchronous: called on a worker thread by DolphinDebug (no watch may hold ptrace at the same time)."""

    def __init__(self, service, settings_dir=None, stopper=AllStopped):
        self.service = service
        self.patch_dir = os.path.join(settings_dir, 'dolphin-patches') if settings_dir else None
        self.stopper = stopper
        self.live = {}                    # guest address -> (original bytes, new bytes)
        self.live_pid = None
        self.jit = None
        self._state = None                # (pid, address of ppcState)
        self._dispatcher = None           # (pid, host address of dispatcher_no_timing_check)
        self._heap_hint = None            # (pid, start of the mapping that held block records last time)

    # ------------------------------------------------------------------ helpers
    def _inst(self):
        return self.service.instance()

    def _read(self, inst, guest, n):
        return self.service.read_fn(inst.pid, inst.base + guest, n)

    def _write_host(self, pid, at, data):
        for i in range(0, len(data), 8):              # direct writes take at most 8 bytes
            self.service.write_fn(pid, at + i, data[i:i + 8])

    def _stop_cpu(self, pid):
        cores = cpu_threads(pid)
        return self.stopper(pid, cores) if cores else self.stopper(pid)

    def find_ppc_state(self, inst, seconds=2.5):
        """Address of ppcState (RBP - 0x80 of the CPU thread in compiled code), checked, or None."""
        if self._state and self._state[0] == inst.pid:
            return self._state[1]
        spans = jit_spans(inst.pid)
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                with self._stop_cpu(inst.pid) as stopped:
                    for regs in stopped.regs.values():
                        if regs[RBX] == inst.base and any(a <= regs[RIP] < b for a, b in spans):
                            candidate = regs[RBP] - 0x80
                            if self._valid_state(inst, candidate):
                                self._state = (inst.pid, candidate)
                                return candidate
            except LiveError:
                return None
            time.sleep(0.005)
        return None

    def _valid_state(self, inst, address):
        try:
            mem_ptr, = struct.unpack('<Q', self.service.read_fn(inst.pid, address + 0x1340, 8))
        except (OSError, dol.DirectUnavailable, struct.error):
            return False
        return mem_ptr in (inst.base, inst.physical)

    def status(self):
        inst = self._inst()
        path = self._ini_path(inst)
        return {'pid': inst.pid, 'serial': inst.serial, 'title': inst.title, 'version': inst.version,
                'exe_hash': inst.exe_hash if not inst.serial.startswith('HB-') else '',
                'console': inst.console, 'patch_file': path or ''}

    def _patch_bytes(self, args, address):
        if args.get('nop'):
            return NOP
        if args.get('hex'):
            raw = re.sub(r'[\s:]', '', str(args['hex']))
            if not re.fullmatch(r'(?:[0-9A-Fa-f]{8}){1,16}', raw):
                raise CodeError('Patch bytes must be whole 4-byte instructions in hex')
            return bytes.fromhex(raw)
        try:
            return assemble_ppc(args.get('text'), address)
        except Rpcs3DebugError as exc:
            raise CodeError(str(exc)) from exc

    def _rows(self, data, address):
        from malory_cemu_debug import disassemble
        return [{'address': f'0x{pc:08X}', 'bytes': f'{w:08X}', 'text': t} for pc, w, t in disassemble(data, address)]

    def assemble(self, args):
        address = self.service._guest(args.get('address')) & ~3
        data = self._patch_bytes({'text': args.get('text')}, address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': self._rows(data, address)}

    def decode(self, args):
        address = self.service._guest(args.get('address')) & ~3
        data = self._patch_bytes({'hex': args.get('hex')}, address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': self._rows(data, address)}

    # ------------------------------------------------------------------ registers
    def registers(self, _args):
        inst = self._inst()
        address = self.find_ppc_state(inst)
        if address is None:
            raise CodeError('Dolphin\'s CPU state was not found: let the game run (not paused) and try again. '
                            'Dolphin must use its JIT (the default).')
        try:
            with self._stop_cpu(inst.pid):
                raw = self.service.read_fn(inst.pid, address, STATE_SIZE)
        except LiveError as exc:
            raise CodeError('Could not pause Dolphin for an instant. Stop the watch first.') from exc
        return {'threads': [{'thread': 'CPU thread', 'state': 'running', 'registers': state_registers(raw)}],
                'note': 'Read with Dolphin\'s CPU thread paused for a moment. Inside a compiled block a few '
                        'registers may lag behind.'}

    # ------------------------------------------------------------------ live edits
    def _jit(self, inst, state_address):
        flags = struct.unpack('<I', self.service.read_fn(inst.pid, state_address + 0xE8, 4))[0] & 7
        jit = self.jit if self.jit is not None and self.jit.pid == inst.pid else DolphinJit(inst.pid, self.service.read_fn)
        jit.load(flags)
        self.jit = jit
        return jit

    def _affected(self, inst, jit, lo, hi):
        """[(block pc, host entry)] of compiled blocks whose walk includes [lo, hi)."""
        out = []
        cache = {}

        def word_at(at):
            page = at & ~0xFFF
            if page not in cache:
                cache[page] = self.service.read_fn(inst.pid, inst.base + page, 0x1000)
            return struct.unpack_from('>I', cache[page], at - page)[0]
        for host, pc in jit.entries:
            if any(lo <= at < hi for at, _w in block_walk(word_at, pc)):
                out.append((pc, host))
        return out

    def _dispatcher_of(self, inst, jit):
        """dispatcher_no_timing_check. Every block exit is Jit64::JustWriteExit's
        mov dword [rbp-0x80], pc; jle do_timing; jmp <dispatcher_no_timing_check or a linked block>,
        and linking only ever rewrites that jmp, so the jle targets do_timing everywhere. In the asm routines
        (JitAsm.cpp) the dispatcher itself is 'sub [rbp+0x70], edx; jle do_timing' and dispatcher_no_timing_check
        is the next instruction."""
        if self._dispatcher and self._dispatcher[0] == inst.pid:
            return self._dispatcher[1]
        timing = {}
        for host, _pc in jit.entries[:400]:
            try:
                code = self.service.read_fn(inst.pid, host, 0x400)
            except (OSError, dol.DirectUnavailable):
                continue
            for m in re.finditer(rb'\xC7\x45\x80....\x0F\x8E(....)', code, re.S):
                target = host + m.end() + struct.unpack('<i', m.group(1))[0]
                timing[target] = timing.get(target, 0) + 1
        if not timing:
            raise CodeError('Dolphin\'s dispatcher was not found in its compiled code')
        do_timing = max(timing, key=timing.get)
        lo = do_timing - 0x1000
        try:
            routines = self.service.read_fn(inst.pid, lo, 0x1000)
        except (OSError, dol.DirectUnavailable):
            routines = b''
        found = []
        for m in re.finditer(rb'\x0F\x8E(....)', routines, re.S):
            at = lo + m.start()
            if at + 6 + struct.unpack('<i', m.group(1))[0] != do_timing:
                continue
            before = routines[max(0, m.start() - 7):m.start()]
            if before[:3] == b'\xC7\x45\x80':
                continue                          # a block exit, not the dispatcher
            found.append((before.endswith(b'\x29\x55\x70'), at))
        if not found:
            raise CodeError('Dolphin\'s dispatcher was not found next to its timing routine')
        dispatcher = max(found)[1] + 6
        self._dispatcher = (inst.pid, dispatcher)
        return dispatcher

    def _records(self, inst, patterns):
        """Host addresses of JitBlock records matching {pattern: key} (normalEntry, flags, pc), in Dolphin's heap."""
        found = {}
        regex = re.compile(b'|'.join(re.escape(p) for p in patterns))
        with open(f'/proc/{inst.pid}/maps') as stream:
            rows = [line.split() for line in stream]
        hint = self._heap_hint[1] if self._heap_hint and self._heap_hint[0] == inst.pid else None
        rows.sort(key=lambda parts: 0 if hint is not None and int(parts[0].split('-')[0], 16) == hint else 1)
        for parts in rows:
            if not parts[1].startswith('rw') or parts[1][3] != 'p' or 'x' in parts[1]:
                continue
            if len(parts) >= 6 and parts[5] != '[heap]':
                continue
            a, b = (int(x, 16) for x in parts[0].split('-'))
            if b - a > 0x40000000:
                continue
            for at in range(a, b, 0x100000):               # direct reads take at most 1 MiB
                n = min(0x100000, b - at)
                try:
                    chunk = self.service.read_fn(inst.pid, at, n)
                except (OSError, dol.DirectUnavailable):
                    continue
                for m in regex.finditer(chunk):
                    if (m.start() % 8) == 0:
                        found.setdefault(patterns[m.group(0)], at + m.start())
                        self._heap_hint = (inst.pid, a)     # Dolphin keeps its block records together
                if len(found) == len(patterns):
                    break
            if len(found) == len(patterns):
                break
        return found

    def _icache_patch(self, inst, state_address, guest, data):
        """Update valid lines of Dolphin's emulated instruction cache that hold these bytes."""
        try:
            addrs = self.service.read_fn(inst.pid, state_address + ICACHE_ADDRS, 128 * 8 * 4)
            valid = self.service.read_fn(inst.pid, state_address + ICACHE_VALID, 128)
        except (OSError, dol.DirectUnavailable):
            return 0
        patched = 0
        for i in range(0, len(data), 4):
            physical = (guest + i) & 0x1FFFFFFF if guest >= 0x80000000 else guest + i
            line, cset = physical & ~31, (physical >> 5) & 0x7F
            for way in range(8):
                if valid[cset] >> way & 1 and struct.unpack_from('<I', addrs, (cset * 8 + way) * 4)[0] == line:
                    at = state_address + ICACHE + ((cset * 8 + way) * 8 + ((physical >> 2) & 7)) * 4
                    self.service.write_fn(inst.pid, at, data[i:i + 4])
                    patched += 1
        return patched

    def _change_code(self, inst, address, data):
        state_address = self.find_ppc_state(inst)
        if state_address is None:
            raise CodeError('Dolphin\'s CPU state was not found: let the game run (not paused) and try again')
        jit = self._jit(inst, state_address)
        if not jit.entries:
            raise CodeError('Dolphin\'s compiled code was not found; is it using its JIT (the default)?')
        affected = self._affected(inst, jit, address, address + len(data))
        dispatcher = self._dispatcher_of(inst, jit) if affected else None
        patterns = {struct.pack('<QII', host, jit.flags, pc): (pc, host) for pc, host in affected}
        records = self._records(inst, patterns) if patterns else {}
        if len(records) != len(patterns):
            raise CodeError('Some of Dolphin\'s compiled blocks for this code were not found; nothing was changed')
        for attempt in range(20):
            try:
                with self._stop_cpu(inst.pid) as stopped:
                    rips = [regs[RIP] for regs in stopped.regs.values()]
                    if any(host <= rip < host + 12 for _pc, host in affected for rip in rips):
                        continue                   # the CPU is on a block's first bytes: retry in a moment
                    for i in range(0, len(data), 4):
                        self.service.write_fn(inst.pid, inst.base + address + i, data[i:i + 4])
                    cache = self._icache_patch(inst, state_address, address, data)
                    for (pc, host), record in ((key, records[key]) for key in records):
                        self.service.write_fn(inst.pid, record + 8, struct.pack('<I', jit.flags | FLAG_RETIRED))
                        slot = jit.table + ((jit.flags << 30) | (pc >> 2)) * 8
                        if struct.unpack('<Q', self.service.read_fn(inst.pid, slot, 8))[0] == host:
                            self.service.write_fn(inst.pid, slot, b'\0' * 8)
                        stub = b'\xC7\x45\x80' + struct.pack('<I', pc) + b'\xE9' + \
                            struct.pack('<i', dispatcher - (host + 12))
                        self._write_host(inst.pid, host, stub)
                    jit.entries = [e for e in jit.entries if (e[1], e[0]) not in records]
                    return len(records), cache
            except LiveError as exc:
                raise CodeError('Could not pause Dolphin for an instant to change its code. Stop the watch first.') \
                    from exc
            time.sleep(0.002)
        raise CodeError('Dolphin kept running that exact code; try again')

    def _live_view(self, inst=None):
        pid = inst.pid if inst else self.live_pid
        if pid != self.live_pid:
            return {'edits': []}
        return {'edits': [{'address': f'0x{a:08X}', 'before': o.hex().upper(), 'after': n.hex().upper(), 'full': True}
                          for a, (o, n) in sorted(self.live.items())]}

    def _forget_other(self, inst):
        if self.live_pid != inst.pid:
            self.live, self.live_pid = {}, inst.pid

    def live_apply(self, args):
        inst = self._inst()
        self._forget_other(inst)
        address = self.service._guest(args.get('address')) & ~3
        data = self._patch_bytes(args, address)
        current = self._read(inst, address, len(data))
        expected = re.sub(r'\s', '', str(args.get('expected') or '')).upper()
        if expected and address not in self.live and not current.hex().upper().startswith(expected[:len(data) * 2]):
            raise CodeError('The code changed since you read it; refresh first')
        original = self.live[address][0] if address in self.live else current
        if len(original) < len(data):
            original = original + self._read(inst, address + len(original), len(data) - len(original))
        blocks, cache = self._change_code(inst, address, data)
        self.live[address] = (original[:len(data)], data)
        return {'address': f'0x{address:08X}', 'before': original[:len(data)].hex().upper(), 'after': data.hex().upper(),
                'full': True, 'reset': blocks, 'live': self._live_view(inst),
                'note': f'Live: written, and {blocks} compiled block(s) holding it sent back to Dolphin to compile '
                        'again with your edit' + (' (its instruction cache updated too)' if cache else '') +
                        '. Undo patch restores it; it is gone when the game restarts.'}

    def live_undo(self, args):
        inst = self._inst()
        self._forget_other(inst)
        address = self.service._guest(args.get('address')) & ~3
        if address not in self.live:
            raise CodeError('No live edit at this address')
        original, _new = self.live[address]
        self._change_code(inst, address, original)
        self.live.pop(address)
        return {'live': self._live_view(inst), 'note': 'Live edit undone; the original code runs again.'}

    def live_undo_all(self, _args):
        inst = self._inst()
        self._forget_other(inst)
        count = 0
        for address in sorted(self.live):
            original, _new = self.live[address]
            self._change_code(inst, address, original)
            count += 1
        self.live = {}
        return {'live': self._live_view(inst), 'note': f'{count} live edit(s) undone.'}

    def live_list(self, _args):
        try:
            inst = self._inst()
        except dol.DolphinError:
            return {'live': {'edits': []}}
        return {'live': self._live_view(inst)}

    def undo_everything(self):
        try:
            inst = self._inst()
        except Exception:
            self.live = {}
            return
        if self.live_pid == inst.pid:
            for address, (original, _n) in sorted(self.live.items()):
                try:
                    self._change_code(inst, address, original)
                except Exception:
                    pass
        self.live = {}

    # ------------------------------------------------------------------ saved patches (Dolphin GameSettings)
    def _user_dirs(self, pid):
        """Dolphin's user folder candidates for this process (-u, XDG data / Flatpak, legacy ~/.dolphin-emu)."""
        argv = dol._argv(pid)
        out = []
        for flag, value in zip(argv, argv[1:]):
            if flag in ('-u', '--user'):
                out.append(value)
            elif flag.startswith('--user='):
                out.append(flag.split('=', 1)[1])
        env = {}
        try:
            with open(f'/proc/{pid}/environ', 'rb') as stream:
                for item in stream.read().split(b'\0'):
                    key, _, value = item.partition(b'=')
                    env[key.decode('utf-8', 'replace')] = value.decode('utf-8', 'replace')
        except OSError:
            pass
        home = env.get('HOME', '')
        if env.get('XDG_DATA_HOME'):
            out.append(os.path.join(env['XDG_DATA_HOME'], 'dolphin-emu'))
        if home:
            out += [os.path.join(home, '.var/app/org.DolphinEmu.dolphin-emu/data/dolphin-emu'),
                    os.path.join(home, '.local/share/dolphin-emu'), os.path.join(home, '.dolphin-emu')]
        seen, found = set(), []
        for path in out:
            for real in (path, f'/proc/{pid}/root' + path if path.startswith('/') else path):
                if real not in seen and os.path.isdir(real):
                    seen.add(real)
                    found.append(real)
        return found

    def _ini_path(self, inst):
        if not inst.serial or inst.serial.startswith('HB-'):
            return None
        dirs = self._user_dirs(inst.pid)
        if not dirs:
            return None
        return os.path.join(dirs[0], 'GameSettings', inst.serial + '.ini')

    def _file(self, serial):
        if not self.patch_dir or not re.fullmatch(r'[A-Z0-9]{6}', serial or ''):
            raise CodeError('Saving a patch needs a disc game ID (homebrew files have none); live edits still work')
        return os.path.join(self.patch_dir, serial + '.json')

    def _load(self, serial):
        try:
            with open(self._file(serial), encoding='utf-8') as stream:
                data = json.load(stream)
            return [e for e in data if isinstance(e, dict)] if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _store(self, inst, entries):
        path = self._file(inst.serial)
        make_dirs(os.path.dirname(path))
        with open(path + '.tmp', 'w', encoding='utf-8') as stream:
            json.dump(entries, stream, indent=1)
        os.replace(path + '.tmp', path)
        self._write_ini(inst, entries)

    def _write_ini(self, inst, entries):
        path = self._ini_path(inst)
        if not path:
            raise CodeError('Dolphin\'s user folder (GameSettings) was not found for this game')
        try:
            with open(path, encoding='utf-8', errors='replace') as stream:
                text = stream.read()
        except OSError:
            text = ''
        mine = [e for e in entries if e.get('exe_hash') == inst.exe_hash]
        write_user_file(path, merge_ini(text, mine))

    def _view(self, inst, entries, note=''):
        for e in entries:
            e['other_version'] = e.get('exe_hash') != inst.exe_hash
        return {'serial': inst.serial, 'exe_hash': inst.exe_hash, 'patches': entries, 'note': note,
                'folder': self._ini_path(inst) or ''}

    def patch_list(self, _args):
        inst = self._inst()
        if inst.serial.startswith('HB-'):
            return {'serial': inst.serial, 'exe_hash': '', 'patches': [], 'note': '', 'folder': ''}
        return self._view(inst, self._load(inst.serial))

    def patch_save(self, args):
        inst = self._inst()
        self._forget_other(inst)
        self._file(inst.serial)
        address = self.service._guest(args.get('address')) & ~3
        if args.get('live'):
            if address not in self.live:
                raise CodeError('No live edit at this address to save')
            before, data = self.live[address]
        else:
            data = self._patch_bytes(args, address)
            before = self.live[address][0] if address in self.live else self._read(inst, address, len(data))
            if len(before) != len(data):
                before = self._read(inst, address, len(data))
        if before == data:
            raise CodeError('This patch changes nothing')
        entries = [e for e in self._load(inst.serial)
                   if not (e.get('address') == f'0x{address:08X}' and e.get('exe_hash') == inst.exe_hash)]
        entry = {'id': uuid.uuid4().hex,
                 'name': re.sub(r'[\r\n\[\]$]', ' ', str(args.get('name') or '')).strip()[:48] or f'Patch 0x{address:08X}',
                 'address': f'0x{address:08X}', 'before': before.hex().upper(), 'after': data.hex().upper(),
                 'exe_hash': inst.exe_hash, 'enabled': True, 'saved': int(time.time()),
                 'game': inst.title or inst.serial, 'game_version': f'rev {inst.version}'}
        entries.append(entry)
        self._store(inst, entries)
        if address not in self.live or self.live[address][1] != data:
            self.live_apply({'address': entry['address'], 'hex': entry['after']})
        return {**self._view(inst, entries, 'Saved as a Dolphin game patch (on), and active in the running game now. '
                                            'Dolphin applies it itself every time it boots this game.'), 'patch': entry}

    def _change(self, args, fn, note):
        inst = self._inst()
        entries = self._load(inst.serial)
        entry = next((e for e in entries if e.get('id') == args.get('id')), None)
        if entry is None:
            raise CodeError('That patch is no longer saved')
        extra = fn(inst, entries, entry) or ''
        self._store(inst, entries)
        return self._view(inst, entries, note + extra)

    def patch_toggle(self, args):
        def fn(inst, _entries, entry):
            entry['enabled'] = not entry.get('enabled')
            return self._live_saved(inst, entry, entry['enabled'])
        return self._change(args, fn, 'Saved for Dolphin\'s next boot of this game.')

    def patch_rename(self, args):
        name = re.sub(r'[\r\n\[\]$]', ' ', str(args.get('name') or '')).strip()[:48]
        if not name:
            raise CodeError('Type a name')

        def fn(_inst, _entries, entry):
            entry['name'] = name
        return self._change(args, fn, 'Renamed.')

    def patch_delete(self, args):
        def fn(inst, entries, entry):
            entries.remove(entry)
            return self._live_saved(inst, entry, False)
        return self._change(args, fn, 'Removed from Dolphin\'s game patches.')

    def _live_saved(self, inst, entry, on):
        if entry.get('exe_hash') != inst.exe_hash:
            return ' (another game revision: the running game is unchanged)'
        address = int(entry['address'], 16)
        try:
            if on:
                self.live_apply({'address': entry['address'], 'hex': entry['after']})
                return ' Active in the running game now.'
            if address in self.live:
                self.live_undo({'address': entry['address']})
            elif self._read(inst, address, len(entry['after']) // 2).hex().upper() == entry['after']:
                self._change_code(inst, address, bytes.fromhex(entry['before']))
            return ' Off in the running game now.'
        except (CodeError, OSError, dol.DolphinError) as exc:
            return f' The running game was not changed ({exc}).'


def merge_ini(text, entries):
    """Dolphin GameSettings INI text with Malory's patches set in [OnFrame] / [OnFrame_Enabled] (and gone from
    [OnFrame_Disabled]); every other line, section and patch is kept as it was."""
    sections, order = {}, []
    current = None
    for line in text.splitlines():
        m = re.fullmatch(r'\s*\[([^\]]+)\]\s*', line)
        if m:
            current = m.group(1)
            if current not in sections:
                sections[current] = []
                order.append(current)
            continue
        sections.setdefault(current, []).append(line)
        if current not in order:
            order.append(current)

    def drop_ours(lines, patch_lines):
        out, skipping = [], False
        for line in lines:
            if line.startswith('$'):
                skipping = patch_lines and line[1:].startswith(PREFIX)
                if not patch_lines and line[1:].startswith(PREFIX):
                    continue
            if skipping:
                continue
            out.append(line)
        return out
    onframe = drop_ours(sections.get('OnFrame', []), True)
    enabled = drop_ours(sections.get('OnFrame_Enabled', []), False)
    disabled = drop_ours(sections.get('OnFrame_Disabled', []), False)
    while onframe and not onframe[-1].strip():
        onframe.pop()
    for e in entries:
        label = f'${PREFIX}{e["name"]}'
        onframe.append(label)
        after = bytes.fromhex(e['after'])
        for i in range(0, len(after), 4):
            onframe.append(f'0x{int(e["address"], 16) + i:08X}:dword:0x{after[i:i + 4].hex().upper()}')
        (enabled if e.get('enabled') else disabled).append(label)
    for name, lines in (('OnFrame', onframe), ('OnFrame_Enabled', enabled), ('OnFrame_Disabled', disabled)):
        sections[name] = lines
        if name not in order:
            order.append(name)
    out = []
    for name in order:
        lines = [l for l in sections.get(name, [])]
        if name in ('OnFrame_Disabled', 'OnFrame_Enabled') and not any(l.strip() for l in lines):
            continue
        if name is not None:
            out.append(f'[{name}]')
        out.extend(l for l in lines if name not in ('OnFrame', 'OnFrame_Enabled', 'OnFrame_Disabled') or l.strip())
    return '\n'.join(out).strip('\n') + '\n'
