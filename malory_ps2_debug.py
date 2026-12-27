"""Malory PS2 Debug for a stock PCSX2, the same Watch / Code / Patches as Wii U, GameCube and PS3.
GPL-3.0-or-later.

The game keeps running; a watch lists every instruction that touches the value, with a count. Nothing to set up
in PCSX2 beyond PINE (already needed by Find), and nothing tied to one build:

* Watch: RegLatch hardware watchpoints on every host view of the watched bytes: PCSX2's fastmem mirrors of EE RAM
  (game code compiled by the EE recompiler) and its main RAM pointer (constant-address stores, DMA, disc loads,
  the interpreter). At most four views, one per x86 debug register.
* Exact writer with the recompiler (pcsx2/x86/ix86-32/recVTLB.cpp, PCSX2 2.x): a store to a computed address is
  one ``mov [rbp + reg]`` (RFASTMEMBASE = rbp), a store to an address the block knows is one ``mov [rip + X]`` into
  main RAM. The compiled block comes from PCSX2's own tables: recRAM (one host pointer per EE RAM word; the rest
  point at the JITCompile stub) and recBlocks (BASEBLOCKEX: fnptr, startpc, size, x86size). Malory replays the
  block with the same constant tracking: a constant store is matched by its address, and the k-th
  ``[rbp + reg]`` store of a size is the k-th register-address store of that size.
* With the EE interpreter, cpuRegs.code / pc at the hit are the instruction itself (read while the thread is
  stopped).
* Registers: cpuRegs (found by shape, malory_pcsx2.locate_regs), captured at the hit. The recompiler keeps some
  registers in host registers, so a few may lag.
* Live edits: through PINE, i.e. PCSX2's own memory write, so it drops the recompiled code (confirmed on the
  Deck in alpha.40). Saved patches: PCSX2's own patches (patches/<SERIAL>_<CRC>.pnach, switched on in the game's
  settings gamesettings/<SERIAL>_<CRC>.ini [Patches] Enable), applied by PCSX2 at every boot, and live now.
"""
from __future__ import annotations

import array
import asyncio
import bisect
import json
import os
import re
import struct
import time
import uuid

import malory_pcsx2 as ps2
from malory_cemu_debug import host_access, host_order
from malory_mgba_direct import DirectUnavailable
from malory_mips import assemble_mips, decode_mips, effective_address, mem_access, written_regs
from malory_pine import PineClient, PineError
from malory_userfiles import make_dirs, write_user_file

MAX_HITS = 200
ARMING_HITS = 1000                # RegLatch MaxWatchHitsLimit
SECONDS = 30
SITES_SHOWN = 32
TABLE_ENTRIES = ps2.EE_RAM_SIZE // 4
ABI = ('zero', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3', 't4', 't5', 't6', 't7',
       's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 't8', 't9', 'k0', 'k1', 'gp', 'sp', 'fp', 'ra')
NOP = bytes(4)
PREFIX = 'Malory: '


class Ps2DebugError(Exception):
    pass


def ee_registers(raw, pc=None):
    """[[name, value]] from a cpuRegs snapshot (malory_pcsx2 layout): low 64 bits of each GPR, hi / lo, pc, COP0."""
    regs = ps2.parse_regs(raw)
    out = [['pc', f"0x{(pc if pc is not None else regs['pc']) & 0xFFFFFFFF:08X}"]]
    for i in range(32):
        low = struct.unpack_from('<Q', raw, ps2.GPR_OFF + 16 * i)[0]
        v32 = low & 0xFFFFFFFF
        signed = v32 - (1 << 32) if v32 >= 1 << 31 else v32
        text = f'0x{v32:08X} · {signed}' if low >> 32 in (0, 0xFFFFFFFF) else f'0x{low:016X}'
        out.append([f'{ABI[i]} (r{i})', text])
    for name, off in (('hi', ps2.HI_OFF), ('lo', ps2.LO_OFF)):
        v = struct.unpack_from('<Q', raw, off)[0]
        out.append([name, f'0x{v:016X}'])
    cp0 = struct.unpack_from('<32I', raw, ps2.CP0_OFF)
    out += [['status', f'0x{cp0[12]:08X}'], ['cause', f'0x{cp0[13]:08X}'], ['epc', f'0x{cp0[14]:08X}'],
            ['badvaddr', f'0x{cp0[8]:08X}']]
    return out


FASTMEM_ORDER = (0x00000000, 0x80000000, 0x20000000, 0x30000000, 0xA0000000)


def watch_hosts(views, phys, width, base):
    """([host addresses to watch, at most 4], main RAM host) for EE RAM offset `phys`. PCSX2 maps RAM into its 4 GiB
    fastmem area at F + guest address (game loads / stores: mov [rbp + reg], rbp = F) and once more as main RAM
    (eeMem: constant-address stores, DMA, disc loads, the interpreter). F is the view with a 0x80000000 mirror;
    main RAM is the view outside F's 4 GiB. Order: main, then guest 0x0..., 0x8..., 0x2... (what games use)."""
    hosts = ps2.view_hosts(views, phys, width)
    deltas = {h - phys for h in hosts}
    family = sorted(d for d in deltas if d + 0x80000000 in deltas)
    if not family:
        main = base + phys
        return ([main] + [h for h in hosts if h != main])[:4], main
    f = family[0]
    outside = [d for d in deltas if not f <= d < f + (1 << 32)]
    main = (outside[0] if outside else base) + phys
    order = [main] + [f + v + phys for v in FASTMEM_ORDER if f + v in deltas]
    order += [h for h in hosts if h not in order]
    return list(dict.fromkeys(order))[:4], main


def find_table(pid, read):
    """(start of recRAM, JITCompile) or None. PCSX2 allocates the EE block table as one page-aligned array
    (recLutReserve_RAM: one host pointer per word of RAM, then of the BIOS ROMs); the allocator may merge it into
    a larger anonymous mapping. Every entry is the JITCompile stub (in executable memory) or compiled code, so the
    table is the first long run (>= RAM's worth) of pages that hold nothing else. The IOP's table has another
    stub and is far shorter."""
    rows, execs = [], []
    with open(f'/proc/{pid}/maps') as stream:
        for line in stream:
            parts = line.split()
            a, b = (int(x, 16) for x in parts[0].split('-'))
            if 'x' in parts[1]:
                execs.append((a, b))
            if parts[1].startswith('rw') and len(parts) < 6 and b - a >= TABLE_ENTRIES * 8:
                rows.append((a, b))
    in_exec = lambda v: any(lo <= v < hi for lo, hi in execs)
    need = TABLE_ENTRIES * 8
    for a, b in rows:
        stub = None
        for offset in range(0, b - a, max(0x100000, (b - a) // 32)):
            try:
                values = array.array('Q', read(pid, a + offset, 0x1000))
            except (OSError, DirectUnavailable):
                continue
            top = max(set(values), key=values.count)
            if values.count(top) >= 400 and in_exec(top):
                stub = top
                break
        if stub is None:
            continue
        run = None
        for chunk in range(a, b, 0x100000):
            try:
                data = read(pid, chunk, min(0x100000, b - chunk))
            except (OSError, DirectUnavailable):
                run = None
                continue
            for page in range(0, len(data), 0x1000):
                values = array.array('Q', data[page:page + 0x1000])
                good = values.count(stub) == len(values) or all(v == stub or in_exec(v) for v in set(values))
                if not good:
                    run = None
                    continue
                if run is None:
                    run = chunk + page
                if chunk + page + 0x1000 - run >= need:
                    return run, stub
    return None


class RecTable:
    """Compiled EE blocks: sorted [(host entry, physical pc)] from recRAM."""

    def __init__(self, pid, read):
        self.pid, self.read = pid, read
        self.table = self.stub = None
        self.entries = []
        self.loaded = 0.0

    def load(self):
        if self.table is None:
            found = find_table(self.pid, self.read)
            if not found:
                return False
            self.table, self.stub = found
        out = []
        for chunk in range(0, TABLE_ENTRIES, 0x20000):            # 1 MiB of pointers per read
            try:
                values = array.array('Q', self.read(self.pid, self.table + chunk * 8, 0x20000 * 8))
            except (OSError, DirectUnavailable):
                continue
            stub = self.stub
            for i, v in enumerate(values):
                if v and v != stub:
                    out.append((v, (chunk + i) * 4))
        out.sort()
        self.entries, self.loaded = out, time.monotonic()
        return bool(out)

    def lookup(self, rip):
        i = bisect.bisect_right(self.entries, (rip, 1 << 32)) - 1
        if i < 0 or rip - self.entries[i][0] > 0x40000:
            return None
        return self.entries[i][1], self.entries[i][0]


def block_accesses(words, start):
    """[(pc, text, kind, width, ea)] of the block's loads / stores in order, ea known when PCSX2 knows the base
    register inside the block (constant propagation from the block start: lui / addiu / ori / … / move)."""
    regs, out = {0: 0}, []
    for i, word in enumerate(words):
        pc = start + 4 * i
        info = mem_access(word)
        if info:
            values = {f'r{k}': v for k, v in regs.items()}
            ea = effective_address(word, values)
            text = decode_mips(struct.pack('<I', word), pc, ee=True)[0]
            out.append((pc, f"{text['mnemonic']} {text['operands']}".strip() if 'operands' in text else text.get('text', ''),
                        info['kind'], info['width'], ea))
        op, rs, rt, imm = word >> 26, (word >> 21) & 31, (word >> 16) & 31, word & 0xFFFF
        simm = imm - 0x10000 if imm & 0x8000 else imm
        funct, rd = word & 0x3F, (word >> 11) & 31
        new = None
        if op == 0x0F:                                   # lui
            new = (rt, (imm << 16) & 0xFFFFFFFF)
        elif op in (0x09, 0x19) and rs in regs:          # addiu / daddiu
            new = (rt, (regs[rs] + simm) & 0xFFFFFFFF)
        elif op == 0x0D and rs in regs:                  # ori
            new = (rt, regs[rs] | imm)
        elif op == 0x0C and rs in regs:                  # andi
            new = (rt, regs[rs] & imm)
        elif op == 0x0E and rs in regs:                  # xori
            new = (rt, regs[rs] ^ imm)
        elif op == 0 and funct in (0x00, 0x02, 0x03) and rt in regs and word:   # sll / srl / sra
            sa, v = (word >> 6) & 31, regs[rt]
            new = (rd, (v << sa) & 0xFFFFFFFF if funct == 0 else v >> sa if funct == 2
                   else ((v - (1 << 32) if v >> 31 else v) >> sa) & 0xFFFFFFFF)
        elif op == 0 and funct in (0x21, 0x2D, 0x23, 0x24, 0x25, 0x26, 0x27) and rs in regs and rt in regs:
            x, y = regs[rs], regs[rt]                    # addu / daddu / subu / and / or / xor / nor
            new = (rd, {0x21: x + y, 0x2D: x + y, 0x23: x - y, 0x24: x & y, 0x25: x | y, 0x26: x ^ y,
                        0x27: ~(x | y)}[funct] & 0xFFFFFFFF)
        for reg in written_regs(word):
            regs.pop(reg, None)
        if new and new[0]:
            regs[new[0]] = new[1]
    return out


def exact_ps2_writers(accesses, access, guest_phys, width, k, total=None):
    """(verified, candidates) for the host access `access` in a block's accesses. `k`: how many like it run before
    it in the compiled block; `total`: how many the compiled block has (None if unknown). When the replay finds a
    different number than PCSX2 compiled, the order cannot be trusted, so only candidates are given."""
    want = 'store' if access['write'] else 'load'
    rows = [a for a in accesses if a[2] == want and a[3] == access['size']]
    if access.get('rip_relative'):                       # constant address: matched by the address itself
        proven = [a for a in rows if a[4] is not None and ps2.ee_offset(a[4]) is not None
                  and ps2.ee_offset(a[4]) < guest_phys + width and guest_phys < ps2.ee_offset(a[4]) + a[3]]
        return ([proven[0][:2]], []) if len(proven) == 1 else ([], [a[:2] for a in proven][:8])
    same = [a for a in rows if a[4] is None]              # [rbp + reg]: addresses the block did not know
    if total is not None and total != len(same):
        return [], [a[:2] for a in same][:8]
    if len(same) == 1 and k is not None:
        return [same[0][:2]], []
    if k is not None and k < len(same):
        return [same[k][:2]], []
    return [], [a[:2] for a in same][:8]


class Ps2Debug:
    CODE_ACTIONS = ('registers', 'assemble', 'decode', 'live_apply', 'live_undo', 'live_undo_all', 'live_list',
                    'patch_list', 'patch_save', 'patch_toggle', 'patch_rename', 'patch_delete')

    def __init__(self, service, bridge, lock=None, offload=None, settings_dir=None, read_fn=None, maps_fn=None):
        self.service, self.bridge = service, bridge
        self.read_fn = read_fn or ps2.read_process
        self.lock = lock or asyncio.Lock()
        self.offload = offload or asyncio.to_thread
        self._watch_lock = asyncio.Lock()
        self.state = None
        self.table = None
        self.patch_dir = os.path.join(settings_dir, 'pcsx2-patches') if settings_dir else None
        self.live = {}
        self.live_pid = None
        self._regs = None                 # (pid, cpuRegs address)
        self._records_hint = None
        self._ranges = {}

    # ------------------------------------------------------------------ helpers
    def _inst(self):
        try:
            return ps2.locate_instance(self._pid(), self.read_fn)
        except (ps2.Pcsx2Error, PineError, DirectUnavailable, OSError) as exc:
            raise Ps2DebugError(str(exc)) from exc

    def _pid(self):
        selected = getattr(self.service, 'selected', None)
        if selected:
            return selected[0]
        games = ps2.running_pcsx2()
        if not games:
            raise Ps2DebugError('No PCSX2 process detected')
        if len(games) > 1:
            raise Ps2DebugError('Several PCSX2 games are running; select one in Find')
        return games[0][0]

    def _guest(self, raw):
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw.strip()):
            raise ValueError('Enter a PS2 address (0x…)')
        return int(raw, 16)

    def _phys(self, address, width=1):
        phys = ps2.ee_offset(address, width)
        if phys is None:
            raise ValueError('Address must be inside PS2 main RAM (0x00000000-0x01FFFFFF and its mirrors)')
        return phys

    def _read(self, inst, phys, n):
        return ps2.read_big(inst.pid, inst.base + phys, n, self.read_fn)

    def _cpu_regs(self, inst):
        if self._regs and self._regs[0] == inst.pid:
            return self._regs[1]
        try:
            address = ps2.locate_regs(inst.pid, self.read_fn)
        except (ps2.Pcsx2Error, OSError, DirectUnavailable):
            return None
        self._regs = (inst.pid, address)
        return address

    async def _checked(self, action, args=None):
        reply = await self.bridge.request(action, args or {})
        if not reply.get('ok'):
            raise Ps2DebugError(str(reply.get('error') or action + ' failed'))
        return reply.get('result')

    async def request(self, action, args):
        args = args if isinstance(args, dict) else {}
        try:
            async with self._watch_lock:
                if action == 'start':
                    return {'ok': True, 'result': await self._start(args)}
                if action == 'hits':
                    return {'ok': True, 'result': await self._hits()}
                if action == 'stop':
                    return {'ok': True, 'result': await self._stop()}
                if action == 'disassemble':
                    return {'ok': True, 'result': await self.offload(self._disassemble, args)}
                if action == 'status':
                    status = await self.offload(self.status)
                    return {'ok': True, 'result': {**status, 'watch': self._view()['watch'] if self.state else None}}
                if action == 'probe':
                    return {'ok': True, 'result': await self.offload(self._probe)}
                if action in self.CODE_ACTIONS:
                    return {'ok': True, 'result': await self.offload(getattr(self, '_' + action), args)}
        except (Ps2DebugError, ValueError, OSError, RuntimeError, KeyError, PineError, DirectUnavailable,
                ps2.Pcsx2Error) as exc:
            return {'ok': False, 'error': str(exc)}
        return {'ok': False, 'error': 'Unsupported PS2 debug request'}

    def status(self):
        inst = self._inst()
        return {'pid': inst.pid, 'serial': inst.serial, 'title': inst.title, 'version': inst.game_version,
                'exe_hash': f'{inst.serial}_{inst.crc.upper()}' if inst.serial and inst.crc else '',
                'console': 'PS2', 'patch_file': self._pnach_path(inst) or ''}

    def _probe(self):
        steps = []
        add = lambda name, ok, detail: steps.append({'step': name, 'ok': ok, 'detail': detail})
        try:
            inst = self._inst()
        except Ps2DebugError as exc:
            add('PCSX2 game', False, str(exc))
            return {'steps': steps}
        add('PCSX2 game', True, f'{inst.title or inst.serial} · {inst.serial} · CRC {inst.crc} · PID {inst.pid}')
        add('EE RAM views', True, f'{len(inst.views)} host view(s): ' + ', '.join(f'0x{d:X}' for d, _r in inst.views[:5]))
        regs = self._cpu_regs(inst)
        add('EE registers', bool(regs), f'cpuRegs at 0x{regs:X}' if regs else 'not found (registers unavailable)')
        found = find_table(inst.pid, self.read_fn)
        add('Recompiled code table', bool(found), f'recRAM at 0x{found[0]:X}' if found else
            'not found: PCSX2 may be using its EE interpreter (still fine for Watch)')
        add('Patch file', bool(self._pnach_path(inst)), self._pnach_path(inst) or 'PCSX2\'s data folder was not found')
        return {'steps': steps}

    # ------------------------------------------------------------------ code view
    def _disassemble(self, args):
        inst = self._inst()
        address = self._guest(args.get('address')) & ~3
        count = max(1, min(96, int(args.get('count', 24))))
        before = max(0, min(48, int(args.get('before', 0))))
        start = (address - 4 * before) & 0xFFFFFFFF
        phys = self._phys(start, 4 * (count + before))
        data = self._read(inst, phys, 4 * (count + before))
        rows = []
        for row in decode_mips(data, start, ee=True):
            pc = int(str(row['address']), 16) if isinstance(row['address'], str) else row['address']
            text = row.get('text') or f"{row.get('mnemonic', '')} {row.get('operands', '')}".strip()
            out = {'address': f'0x{pc:08X}', 'bytes': row.get('bytes') or data[pc - start:pc - start + 4].hex().upper(),
                   'size': 4, 'text': text, 'mnemonic': row.get('mnemonic', text.split(' ')[0]),
                   'op_str': row.get('operands', text.partition(' ')[2])}
            if row.get('target'):
                out['target'] = row['target']
            rows.append(out)
        return {'address': f'0x{address:08X}', 'rows': rows, 'region': 'EE RAM',
                'decoder': 'Capstone · MIPS (R5900 Emotion Engine, little-endian)'}

    # ------------------------------------------------------------------ watch
    def _prepare(self, address, width, mode):
        inst = self._inst()
        guest = self._guest(address)
        if width not in (1, 2, 4, 8) or guest % width:
            raise ValueError('Watch 1, 2, 4 or 8 bytes at an address aligned to the size')
        phys = self._phys(guest, width)
        hosts, main = watch_hosts(inst.views, phys, width, inst.base)
        before = self._read(inst, phys, width)
        return {'pid': inst.pid, 'started': inst.started, 'guest': guest, 'phys': phys, 'width': width, 'mode': mode,
                'hosts': hosts, 'main': main, 'regs_at': self._cpu_regs(inst), 'before': before[::-1].hex().upper()}

    def _captures(self, target, width):
        caps = [{'address': f'0x{target["main"]:X}', 'length': width}]
        if target['regs_at']:
            caps.append({'address': f'0x{target["regs_at"]:X}', 'length': ps2.REGS_SIZE})
        return caps

    async def _start(self, args):
        width = args.get('length', 4)
        mode = 'access' if args.get('mode') == 'access' else 'write'
        if type(width) is not int:
            raise ValueError('Watch 1, 2, 4 or 8 bytes')
        target = await self.offload(self._prepare, args.get('address'), width, mode)
        async with self.lock:
            current = await self._checked('debug_state')
            attached = (current or {}).get('pid') or 0
            if attached and attached != target['pid']:
                raise Ps2DebugError('The debugger is busy with another process (another watch?). Stop it first.')
            if self.state and self.state.get('running'):
                await self._release(self.state)
                attached = 0
            if not attached:
                await self._checked('select', {'pid': target['pid'], 'starttime': target['started']})
                await self._checked('debug_attach')
            history = []
            for attempt in (0, 1):
                try:
                    history = await self._checked('debug_events', {'brief': True}) or []
                    common = {'length': width, 'mode': mode, 'seconds': SECONDS, 'captures': self._captures(target, width)}
                    last = len(target['hosts']) - 1
                    for slot, host in enumerate(target['hosts']):
                        # A value the game writes constantly can reach MAX_HITS while the first views are armed,
                        # which ends the watch before the rest are (Deck: "hits immediately", lab: 1 in 3 starts).
                        # RegLatch's own ceiling while arming; the real cap with the last view.
                        cap = MAX_HITS if slot == last else ARMING_HITS
                        await self._checked('watch_set', {'slot': slot, 'address': f'0x{host:X}', 'max_hits': cap, **common})
                    break
                except Ps2DebugError as exc:
                    if attempt == 0 and 'attach' in str(exc):
                        await self._checked('select', {'pid': target['pid'], 'starttime': target['started']})
                        await self._checked('debug_attach')
                        continue
                    await self.bridge.request('debug_detach', {})
                    raise
        if self.table is None or self.table.pid != target['pid']:
            self.table = RecTable(target['pid'], self.read_fn)
        self.state = {**target, 'running': True, 'armed_at': time.monotonic(), 'sites': {}, 'order': [],
                      'hits': 0, 'last': target['before'], 'ended': '',
                      'seen': max((int(e.get('sequence') or 0) for e in history), default=0)}
        return self._view()

    async def _hits(self):
        state = self.state
        if not state:
            return {'watch': None}
        if state['running']:
            async with self.lock:
                events = await self._checked('debug_events', {'since': state['seen']}) or []
                dbg = await self._checked('debug_state')
            await self.offload(self._take, events)
            if (dbg or {}).get('pid') != state['pid']:
                state['running'] = False
                state['ended'] = state['ended'] or 'The watch has ended.'
        return self._view()

    def _block_range(self, inst, pc, host):
        """(fnptr, x86 end, startpc, size) from PCSX2's BASEBLOCKEX record for this block, or None."""
        key = (inst.pid, host)
        if key in self._ranges:
            return self._ranges[key]
        needle = struct.pack('<Q', host)
        found = None
        with open(f'/proc/{inst.pid}/maps') as stream:
            rows = [line.split() for line in stream]
        hint = self._records_hint[1] if self._records_hint and self._records_hint[0] == inst.pid else None
        rows.sort(key=lambda parts: 0 if hint is not None and int(parts[0].split('-')[0], 16) == hint else 1)
        for parts in rows:
            if found or not parts[1].startswith('rw') or 'x' in parts[1] or (len(parts) >= 6 and parts[5] != '[heap]'):
                continue
            a, b = (int(x, 16) for x in parts[0].split('-'))
            if b - a > 0x40000000 or (self.table and self.table.table and a <= self.table.table < b):
                continue
            for at in range(a, b, 0x100000):
                try:
                    chunk = self.read_fn(inst.pid, at, min(0x100000, b - at))
                except (OSError, DirectUnavailable):
                    continue
                pos = chunk.find(needle)
                while pos >= 0:
                    if pos % 8 == 0 and pos + 24 <= len(chunk):
                        startpc, size, x86size = struct.unpack_from('<III', chunk, pos + 8)
                        if ps2.ee_offset(startpc) == pc and 0 < size < 0x10000 and 0 < x86size < 0x100000:
                            found = (host, host + x86size, startpc, size)
                            self._records_hint = (inst.pid, a)
                            break
                    pos = chunk.find(needle, pos + 1)
                if found:
                    break
        self._ranges[key] = found
        return found

    def _writer(self, regs, slot_host):
        state = self.state
        rip = regs.get('rip')
        caps = regs.get('_caps') or []
        raw = caps[1] if len(caps) > 1 and len(caps[1]) == ps2.REGS_SIZE else None
        inst = self._inst()
        table = self.table
        if table.loaded < getattr(self, '_batch', 0.0):
            table.load()
        found = table.lookup(rip) if rip else None
        block = self._block_range(inst, found[0], found[1]) if found else None
        if block is None or not block[0] <= rip < block[1]:
            if found:
                table.load()
                found = table.lookup(rip)
                block = self._block_range(inst, found[0], found[1]) if found else None
        if block is None or not block[0] <= rip < block[1]:
            return self._pcsx2_writer(raw)
        host_entry, _end, startpc, size = block
        try:
            code = self.read_fn(inst.pid, rip - 15, 15)
            access = host_access(code, rip, regs, slot_host, slot_host + state['width'], membase='rbp')
        except (OSError, DirectUnavailable):
            access = None
        verified, candidates = [], []
        if access:
            words = array.array('I', self._read(inst, ps2.ee_offset(startpc), 4 * size))
            accesses = block_accesses(list(words), startpc)
            k = total = None
            if not access.get('rip_relative'):
                try:
                    host = self.read_fn(inst.pid, host_entry, min(block[1] - host_entry, 0x100000))
                    k = host_order(host, host_entry, rip, access, membase='rbp')
                    total = host_order(host, host_entry, block[1], access, membase='rbp')
                except (OSError, DirectUnavailable):
                    k = None
            verified, candidates = exact_ps2_writers(accesses, access, state['phys'], state['width'], k, total)
        registers = ee_registers(raw, verified[0][0] if verified else None) if raw else None
        return {'kind': 'compiled', 'block': startpc, 'verified': verified, 'candidates': candidates,
                'registers': registers, 'host_text': access['text'] if access else ''}

    def _pcsx2_writer(self, raw):
        """A write from PCSX2's own code: with its interpreter cpuRegs.code is the instruction, else DMA / disc."""
        if not raw:
            return {'kind': 'pcsx2'}
        regs = ps2.parse_regs(raw)
        pc = (regs['pc'] - 4) & 0xFFFFFFFF
        word = regs.get('code')
        state = self.state
        if word is not None:
            from malory_pcsx2_debug import Pcsx2Stub
            values = [g for g in regs['gpr']]
            found = Pcsx2Stub._touches(word, pc, values, state['guest'], state['width'])
            if found:
                text = decode_mips(struct.pack('<I', word), pc, ee=True)[0]
                return {'kind': 'compiled', 'verified': [(pc, text.get('text') or text['mnemonic'])], 'candidates': [],
                        'registers': ee_registers(raw, pc), 'host_text': 'EE interpreter'}
        return {'kind': 'pcsx2', 'pc': regs['pc'] & 0xFFFFFFFF, 'registers': ee_registers(raw)}

    def _take(self, events):
        self._batch = time.monotonic()
        state = self.state
        mine = set(state['hosts'])
        for e in events:
            if not isinstance(e, dict):
                continue
            seq = int(e.get('sequence') or 0)
            if seq <= state['seen']:
                continue
            state['seen'] = seq
            kind = e.get('kind')
            if kind == 'trace_auto_stop':
                state['running'] = False
                details = str(e.get('details') or '')
                state['ended'] = ('Stopped at the hit limit (to keep the game smooth). Start again for more.'
                                  if f'Captured {MAX_HITS}' in details else
                                  f'Stopped after {SECONDS} s.' if 'expired' in details else details)
                continue
            if kind in ('exited', 'detached'):
                state['running'] = False
                state['ended'] = state['ended'] or 'PCSX2 exited or the debugger let go.'
                continue
            if kind != 'watchpoint':
                continue
            try:
                at = int(str(e.get('address') or ''), 16)
            except ValueError:
                at = None
            if at is not None and at not in mine:
                continue                                 # a previous watch's late hit
            try:
                regs = {str(k).lower(): int(str(v), 16) for k, v in (e.get('registers') or {}).items()
                        if str(v).lower().startswith('0x')}
            except ValueError:
                regs = {}
            regs['_caps'] = [bytes.fromhex(x) if isinstance(x, str) and x else b'' for x in (e.get('captures') or [])]
            rip = regs.get('rip', 0)
            slot_host = at if at is not None else state['main']
            key = (rip, slot_host)
            site = state['sites'].get(key)
            previous_writer = site['writer'] if site else None
            if site is None:
                site = state['sites'][key] = {'rip': rip, 'count': 0, 'writer': self._writer(regs, slot_host),
                                              'tries': 1}
                state['order'].append(key)
            elif site['tries'] < 4 and site['writer'].get('kind') == 'compiled' and not site['writer'].get('verified'):
                site['tries'] += 1
                retry = self._writer(regs, slot_host)
                if retry.get('verified'):
                    site['writer'] = retry
            site['count'] += 1
            # Store the value pair and register snapshot from the same event. The
            # expensive JIT lookup can be reused without relabelling old registers.
            caps = regs.get('_caps') or []
            raw = caps[0] if caps and len(caps[0]) == state['width'] else None
            value = raw[::-1].hex().upper() if raw else None
            if previous_writer is not site['writer']:
                site['sample_hit'] = site['count']
                site['before'] = None if state.get('sample_missing') else state['last']
                site['after'] = value
            state['sample_missing'] = value is None
            if value is not None:
                state['last'] = value
            state['hits'] += 1

    def _view(self):
        state = self.state
        sites, merged = [], {}
        for key in state['order']:
            s = state['sites'][key]
            w = s['writer']
            single = len(w.get('verified') or []) == 1
            ident = (w['verified'][0][0] if single else None, w.get('pc'), None if single else key)
            if ident in merged:
                merged[ident]['count'] += s['count']
                continue
            row = {'id': f'0x{s["rip"]:X}', 'count': s['count'], 'host': f'0x{s["rip"]:X}', 'module': ''}
            row.update(sample_hit=s.get('sample_hit'), before=s.get('before'), after=s.get('after'))
            if len(w.get('verified') or []) > 1:
                row.update(pc='', instruction='', verified=False,
                           candidates=[{'pc': f'0x{pc:08X}', 'text': text} for pc, text in w['verified'][:8]],
                           note='Multiple instructions match this access.')
            elif w.get('verified'):
                pc, text = w['verified'][0]
                row.update({'pc': f'0x{pc:08X}', 'instruction': text, 'verified': True, 'note': ''})
            elif w.get('candidates'):
                row.update({'pc': '', 'instruction': '', 'verified': False,
                            'candidates': [{'pc': f'0x{pc:08X}', 'text': text} for pc, text in w['candidates'][:8]],
                            'note': 'One of these instructions (they compile to the same host access)'})
            elif w.get('kind') == 'pcsx2':
                where = f' while the EE was at 0x{w["pc"]:08X}' if w.get('pc') else ''
                row.update({'pc': '', 'instruction': '', 'verified': False,
                            'candidates': [{'pc': f'0x{w["pc"]:08X}', 'text': 'EE position'}] if w.get('pc') else [],
                            'note': 'Written by PCSX2 itself (DMA, a disc load or the IOP)' + where})
            else:
                row.update({'pc': '', 'instruction': '', 'verified': False,
                            'note': 'Compiled game code (block not matched yet; hit it again)'})
            if w.get('block') is not None:
                row['block'] = f'0x{w["block"]:08X}'
            if w.get('registers'):
                row['registers'] = w['registers']
            if w.get('host_text'):
                row['host_text'] = w['host_text']
            merged[ident] = row
            sites.append(row)
        return {'watch': {'address': f'0x{state["guest"]:08X}', 'length': state['width'], 'mode': state['mode'],
                          'hits': state['hits'], 'running': state['running'],
                          'elapsed': int(time.monotonic() - state['armed_at']), 'ended': state['ended'],
                          'value': '0x' + state['last'], 'start_value': '0x' + state['before'],
                          'sites': sites[:SITES_SHOWN], 'dropped': max(0, len(sites) - SITES_SHOWN),
                          'max_hits': MAX_HITS, 'seconds': SECONDS}}

    async def _release(self, state):
        current = await self.bridge.request('debug_state', {})
        if ((current.get('result') or {}).get('pid') if current.get('ok') else None) == state['pid']:
            for slot in range(len(state['hosts'])):
                await self.bridge.request('watch_remove', {'slot': slot})
            await self.bridge.request('debug_detach', {})
        state['running'] = False

    async def _stop(self):
        state = self.state
        if not state:
            return {'watch': None}
        if state['running']:
            async with self.lock:
                events = await self._checked('debug_events', {'since': state['seen']}) or []
                await self.offload(self._take, events)
                await self._release(state)
        state['ended'] = state['ended'] or 'Stopped.'
        return self._view()

    async def close(self):
        async with self._watch_lock:
            try:
                await self.offload(self.undo_everything)
            except Exception:
                pass
            if self.state and self.state.get('running'):
                try:
                    async with self.lock:
                        await self._release(self.state)
                except (Ps2DebugError, OSError, RuntimeError):
                    pass

    # ------------------------------------------------------------------ registers
    def _registers(self, _args):
        inst = self._inst()
        at = self._cpu_regs(inst)
        if not at:
            raise Ps2DebugError('PCSX2\'s EE registers were not found in this build')
        raw = self.read_fn(inst.pid, at, ps2.REGS_SIZE)
        return {'threads': [{'thread': 'EE', 'state': 'running', 'registers': ee_registers(raw)}],
                'note': 'Read while the game runs. With the recompiler a few registers may lag behind '
                        '(PCSX2 keeps them in host registers inside a block).'}

    # ------------------------------------------------------------------ assembler
    def _patch_bytes(self, args, address):
        if args.get('nop'):
            return NOP
        if args.get('hex'):
            raw = re.sub(r'[\s:]', '', str(args['hex']))
            if not re.fullmatch(r'(?:[0-9A-Fa-f]{8}){1,16}', raw):
                raise Ps2DebugError('Patch bytes must be whole 4-byte instructions in hex')
            return bytes.fromhex(raw)
        try:
            return assemble_mips(str(args.get('text') or ''), address, cpu='ee')
        except Exception as exc:                      # the assembler's own messages are clear
            raise Ps2DebugError(str(exc)) from exc

    def _rows(self, data, address):
        return [{'address': r['address'] if isinstance(r['address'], str) else f"0x{r['address']:08X}",
                 'bytes': r.get('bytes', ''), 'text': r.get('text') or f"{r.get('mnemonic', '')} {r.get('operands', '')}".strip()}
                for r in decode_mips(data, address, ee=True)]

    def _assemble(self, args):
        address = self._guest(args.get('address')) & ~3
        data = self._patch_bytes({'text': args.get('text')}, address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': self._rows(data, address)}

    def _decode(self, args):
        address = self._guest(args.get('address')) & ~3
        data = self._patch_bytes({'hex': args.get('hex')}, address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': self._rows(data, address)}

    # ------------------------------------------------------------------ live edits (PINE: PCSX2 drops the compiled code)
    def _pine_write(self, inst, phys, data):
        pine = PineClient(inst.socket_path)
        try:
            for i in range(0, len(data), 4):
                pine.write(phys + i, 4, int.from_bytes(data[i:i + 4], 'little'))
        finally:
            pine.close()
        if self._read(inst, phys, len(data)) != data:
            raise Ps2DebugError('PCSX2 did not keep the change')

    def _live_view(self, inst=None):
        pid = inst.pid if inst else self.live_pid
        if pid != self.live_pid:
            return {'edits': []}
        return {'edits': [{'address': f'0x{a:08X}', 'before': o.hex().upper(), 'after': n.hex().upper(), 'full': True}
                          for a, (o, n) in sorted(self.live.items())]}

    def _forget_other(self, inst):
        if self.live_pid != inst.pid:
            self.live, self.live_pid = {}, inst.pid

    def _live_apply(self, args):
        inst = self._inst()
        self._forget_other(inst)
        address = self._guest(args.get('address')) & ~3
        phys = self._phys(address, 4)
        data = self._patch_bytes(args, address)
        current = self._read(inst, phys, len(data))
        expected = re.sub(r'\s', '', str(args.get('expected') or '')).upper()
        if expected and address not in self.live and not current.hex().upper().startswith(expected[:len(data) * 2]):
            raise Ps2DebugError('The code changed since you read it; refresh first')
        original = self.live[address][0] if address in self.live else current
        if len(original) < len(data):
            original += self._read(inst, phys + len(original), len(data) - len(original))
        self._pine_write(inst, phys, data)
        self.live[address] = (original[:len(data)], data)
        return {'address': f'0x{address:08X}', 'before': original[:len(data)].hex().upper(), 'after': data.hex().upper(),
                'full': True, 'live': self._live_view(inst),
                'note': 'Live: written through PCSX2 (PINE), so PCSX2 compiles that code again with your edit. Undo patch '
                        'restores it; it is gone when the game restarts.'}

    def _live_undo(self, args):
        inst = self._inst()
        self._forget_other(inst)
        address = self._guest(args.get('address')) & ~3
        if address not in self.live:
            raise Ps2DebugError('No live edit at this address')
        original, _new = self.live[address]
        self._pine_write(inst, self._phys(address, 4), original)
        self.live.pop(address)
        return {'live': self._live_view(inst), 'note': 'Live edit undone; the original code runs again.'}

    def _live_undo_all(self, _args):
        inst = self._inst()
        self._forget_other(inst)
        count = 0
        for address in sorted(self.live):
            self._pine_write(inst, self._phys(address, 4), self.live[address][0])
            count += 1
        self.live = {}
        return {'live': self._live_view(inst), 'note': f'{count} live edit(s) undone.'}

    def _live_list(self, _args):
        try:
            inst = self._inst()
        except Ps2DebugError:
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
                    self._pine_write(inst, self._phys(address, 4), original)
                except Exception:
                    pass
        self.live = {}

    # ------------------------------------------------------------------ saved patches (PCSX2 .pnach + game settings)
    def _data_root(self, pid):
        """PCSX2's data folder for this process (portable, Flatpak, XDG), seen from the host."""
        env = {}
        try:
            with open(f'/proc/{pid}/environ', 'rb') as stream:
                for item in stream.read().split(b'\0'):
                    key, _, value = item.partition(b'=')
                    env[key.decode('utf-8', 'replace')] = value.decode('utf-8', 'replace')
        except OSError:
            pass
        candidates = []
        try:                                          # PCSX2 keeps its log open in <data>/logs
            for fd in os.listdir(f'/proc/{pid}/fd'):
                target = os.readlink(f'/proc/{pid}/fd/{fd}')
                if target.endswith(('/logs/emulog.txt', '/emulog.txt')):
                    candidates.append(os.path.dirname(os.path.dirname(target)) if '/logs/' in target
                                      else os.path.dirname(target))
        except OSError:
            pass
        home = env.get('HOME', '')
        if env.get('XDG_CONFIG_HOME'):
            candidates.append(os.path.join(env['XDG_CONFIG_HOME'], 'PCSX2'))
        if home:
            candidates += [os.path.join(home, '.var/app/net.pcsx2.PCSX2/config/PCSX2'), os.path.join(home, '.config/PCSX2')]
        for path in candidates:
            for real in (path, f'/proc/{pid}/root' + path):
                if os.path.isfile(os.path.join(real, 'inis', 'PCSX2.ini')):
                    return real
        return None

    def _folder(self, root, key, default):
        try:
            with open(os.path.join(root, 'inis', 'PCSX2.ini'), encoding='utf-8', errors='replace') as stream:
                section = None
                for line in stream:
                    m = re.fullmatch(r'\s*\[([^\]]+)\]\s*', line)
                    if m:
                        section = m.group(1)
                        continue
                    if section == 'Folders':
                        k, sep, v = line.partition('=')
                        if sep and k.strip() == key and v.strip():
                            v = v.strip()
                            return v if os.path.isabs(v) else os.path.join(root, v)
        except OSError:
            pass
        return os.path.join(root, default)

    def _pnach_path(self, inst):
        if not inst.serial or not inst.crc:
            return None
        root = self._data_root(inst.pid)
        if not root:
            return None
        return os.path.join(self._folder(root, 'Patches', 'patches'), f'{inst.serial}_{inst.crc.upper()}.pnach')

    def _settings_path(self, inst):
        root = self._data_root(inst.pid)
        if not root or not inst.serial or not inst.crc:
            return None
        folder = self._folder(root, 'GameSettings', 'gamesettings')
        disc = os.path.join(folder, f'{inst.serial}_{inst.crc.upper()}.ini')
        if not re.fullmatch(r'[A-Z]{4}-\d{5}', inst.serial) and not os.path.exists(disc):
            return os.path.join(folder, f'{inst.crc.upper()}.ini')    # an ELF / homebrew: PCSX2 uses <CRC>.ini
        return disc

    def _file(self, inst):
        if not self.patch_dir or not inst.serial or not inst.crc:
            raise Ps2DebugError('Saving needs the game\'s serial and CRC, which PCSX2 reports once the game runs')
        return os.path.join(self.patch_dir, f'{inst.serial}_{inst.crc.upper()}.json')

    def _load(self, inst):
        try:
            with open(self._file(inst), encoding='utf-8') as stream:
                data = json.load(stream)
            return [e for e in data if isinstance(e, dict)] if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _store(self, inst, entries):
        path = self._file(inst)
        make_dirs(os.path.dirname(path))
        with open(path + '.tmp', 'w', encoding='utf-8') as stream:
            json.dump(entries, stream, indent=1)
        os.replace(path + '.tmp', path)
        pnach, settings = self._pnach_path(inst), self._settings_path(inst)
        if not pnach or not settings:
            raise Ps2DebugError('PCSX2\'s data folder was not found, so PCSX2 cannot load the patch')
        try:
            with open(pnach, encoding='utf-8', errors='replace') as stream:
                text = stream.read()
        except OSError:
            text = ''
        write_user_file(pnach, merge_pnach(text, entries))
        try:
            with open(settings, encoding='utf-8', errors='replace') as stream:
                ini = stream.read()
        except OSError:
            ini = ''
        write_user_file(settings, merge_enabled(ini, entries))

    def _view_patches(self, inst, entries, note=''):
        for e in entries:
            e['other_version'] = False
        return {'serial': inst.serial, 'exe_hash': f'{inst.serial}_{inst.crc.upper()}' if inst.crc else '',
                'patches': entries, 'note': note, 'folder': self._pnach_path(inst) or ''}

    def _patch_list(self, _args):
        inst = self._inst()
        if not inst.serial or not inst.crc:
            return {'serial': '', 'exe_hash': '', 'patches': [], 'note': '', 'folder': ''}
        return self._view_patches(inst, self._load(inst))

    def _patch_save(self, args):
        inst = self._inst()
        self._forget_other(inst)
        self._file(inst)
        address = self._guest(args.get('address')) & ~3
        phys = self._phys(address, 4)
        if args.get('live'):
            if address not in self.live:
                raise Ps2DebugError('No live edit at this address to save')
            before, data = self.live[address]
        else:
            data = self._patch_bytes(args, address)
            before = self.live[address][0] if address in self.live else self._read(inst, phys, len(data))
        if before == data:
            raise Ps2DebugError('This patch changes nothing')
        entries = [e for e in self._load(inst) if e.get('address') != f'0x{address:08X}']
        entry = {'id': uuid.uuid4().hex,
                 'name': re.sub(r'[\r\n\[\]=]', ' ', str(args.get('name') or '')).strip()[:48] or f'Patch 0x{address:08X}',
                 'address': f'0x{address:08X}', 'before': before.hex().upper(), 'after': data.hex().upper(),
                 'exe_hash': f'{inst.serial}_{inst.crc.upper()}', 'enabled': True, 'saved': int(time.time()),
                 'game': inst.title or inst.serial, 'game_version': inst.game_version or ''}
        entries.append(entry)
        self._store(inst, entries)
        if address not in self.live or self.live[address][1] != data:
            self._live_apply({'address': entry['address'], 'hex': entry['after']})
        return {**self._view_patches(inst, entries, 'Saved as a PCSX2 patch (switched on for this game) and active in '
                                                    'the running game now. PCSX2 applies it every time it boots the game.'),
                'patch': entry}

    def _change(self, args, fn, note):
        inst = self._inst()
        entries = self._load(inst)
        entry = next((e for e in entries if e.get('id') == args.get('id')), None)
        if entry is None:
            raise Ps2DebugError('That patch is no longer saved')
        extra = fn(inst, entries, entry) or ''
        self._store(inst, entries)
        return self._view_patches(inst, entries, note + extra)

    def _patch_toggle(self, args):
        def fn(inst, _entries, entry):
            entry['enabled'] = not entry.get('enabled')
            return self._live_saved(inst, entry, entry['enabled'])
        return self._change(args, fn, 'Saved for PCSX2\'s next boot of this game.')

    def _patch_rename(self, args):
        name = re.sub(r'[\r\n\[\]=]', ' ', str(args.get('name') or '')).strip()[:48]
        if not name:
            raise Ps2DebugError('Type a name')

        def fn(_inst, _entries, entry):
            entry['name'] = name
        return self._change(args, fn, 'Renamed.')

    def _patch_delete(self, args):
        def fn(inst, entries, entry):
            entries.remove(entry)
            return self._live_saved(inst, entry, False)
        return self._change(args, fn, 'Removed from PCSX2\'s patches.')

    def _live_saved(self, inst, entry, on):
        address = int(entry['address'], 16)
        try:
            if on:
                self._live_apply({'address': entry['address'], 'hex': entry['after']})
                return ' Active in the running game now.'
            if address in self.live:
                self._live_undo({'address': entry['address']})
            elif self._read(inst, self._phys(address, 4), len(entry['after']) // 2).hex().upper() == entry['after']:
                self._pine_write(inst, self._phys(address, 4), bytes.fromhex(entry['before']))
            return ' Off in the running game now.'
        except (Ps2DebugError, OSError, PineError) as exc:
            return f' The running game was not changed ({exc}).'


def _sections(text):
    sections, order, current = {}, [], None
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
    return sections, order


def merge_pnach(text, entries):
    """A PCSX2 .pnach with Malory's patches as "[Malory: name]" groups (applied once when the game boots, so turning
    one off holds); every other group and line is kept."""
    sections, order = _sections(text)
    order = [name for name in order if name is None or not str(name).startswith(PREFIX)]
    out = []
    for name in order:
        if name is not None:
            out.append(f'[{name}]')
        out.extend(sections.get(name, []))
    for e in entries:
        out.append(f'[{PREFIX}{e["name"]}]')
        out.append('author=Malory')
        out.append(f'description=Saved by Malory at {e["address"]}')
        after = bytes.fromhex(e['after'])
        phys = ps2.ee_offset(int(e['address'], 16), len(after)) or 0
        for i in range(0, len(after), 4):
            out.append(f'patch=0,EE,{phys + i:08X},word,{int.from_bytes(after[i:i + 4], "little"):08X}')
        out.append('')
    return '\n'.join(out).strip('\n') + '\n'


def merge_enabled(text, entries):
    """PCSX2 game settings with Malory's enabled patches listed in [Patches] Enable (other lines kept)."""
    sections, order = _sections(text)
    lines = [l for l in sections.get('Patches', [])
             if not (l.split('=', 1)[0].strip() == 'Enable' and l.split('=', 1)[-1].strip().startswith(PREFIX))]
    while lines and not lines[-1].strip():
        lines.pop()
    lines += [f'Enable = {PREFIX}{e["name"]}' for e in entries if e.get('enabled')]
    sections['Patches'] = lines
    if 'Patches' not in order:
        order.append('Patches')
    out = []
    for name in order:
        body = sections.get(name, [])
        if name == 'Patches' and not any(l.strip() for l in body):
            continue
        if name is not None:
            out.append(f'[{name}]')
        out.extend(body)
    return '\n'.join(out).strip('\n') + '\n'
