"""Malory GameCube / Wii Debug for Dolphin: Watch (exact writer) and Code. GPL-3.0-or-later.

No Dolphin setting, nothing injected, any Dolphin build with the x86-64 JIT (the default on the Deck):

* Watch: RegLatch hardware watchpoints on the watched bytes in Dolphin's logical fastmem view (slot 0: what
  game code compiled by the JIT touches) and in Dolphin's own pointer to that RAM (slot 1: disc / DMA loads,
  the interpreter, HLE). The game keeps running; a hit pauses the touching thread for an instant.
* Exact writer: Jit64 keeps the logical base in RBX and &ppcState + 0x80 in RBP
  (Source/Core/Core/PowerPC/Jit64Common/Jit64Constants.h). A recompiled store is one mov / movbe
  [rbx + reg + d] whose d is the PowerPC instruction's own offset. The compiled block holding the host
  instruction comes from Dolphin's entry-point table (JitCache m_entry_points: a 64 GiB reservation, index
  (feature flags << 30 | pc >> 2) -> host entry). Dolphin builds a block by following up to two unconditional
  branches and an inlined bl / blr pair (PPCAnalyst::Analyze); Malory replays that walk, and the k-th matching
  host store from the block's entry is the k-th matching PowerPC store of the walk.
* Registers at a hit: ppcState is read at RBP - 0x80 while the thread is still stopped (pc 0, gpr 0x20,
  cr 0xA0, msr 0xE0, feature flags 0xE8, ps 0x100, spr 0x340: LR spr 8, CTR spr 9). The JIT keeps some
  registers in host registers inside a block, so a few may lag; the store's base register is shown from the
  host instruction itself.
"""
from __future__ import annotations

import asyncio
import array
import bisect
import os
import re
import struct
import time

import malory_dolphin as dol
from malory_cemu_debug import _imm, _reg, disassemble, host_access, host_order, mem_form, track

MAX_HITS = 200
SECONDS = 30
SITES_SHOWN = 32
STATE_SIZE = 0x380
TABLE_SIZE = 0x10_0000_0000
BLOCK_LIMIT = 1000                     # Dolphin's largest block (instructions)
FOLLOW_LIMIT = 2                       # PPCAnalyst BRANCH_FOLLOWING_THRESHOLD
CODE_AREAS = ((0x80000000, 0x81800000), (0x90000000, 0x94000000))
RAX, RBX, RBP, RSP, RIP = 'rax', 'rbx', 'rbp', 'rsp', 'rip'


def state_registers(raw, pc=None):
    """[[name, value]] from a ppcState snapshot (STATE_SIZE bytes at &ppcState)."""
    fmt = lambda v: f'0x{v:08X} · {v if v < 0x80000000 else v - (1 << 32)}'
    state_pc, = struct.unpack_from('<I', raw, 0)
    gpr = struct.unpack_from('<32I', raw, 0x20)
    cr = 0
    for field in struct.unpack_from('<8Q', raw, 0xA0):
        bits = ((field >> 59) & 9) | (((field & 0xFFFFFFFF) == 0) << 1) | ((field < (1 << 63) and field != 0) << 2)
        cr = (cr << 4) | bits
    msr, = struct.unpack_from('<I', raw, 0xE0)
    xer_ca, xer_so_ov = raw[0xF4], raw[0xF5]
    lr, ctr = struct.unpack_from('<2I', raw, 0x360)
    out = [['pc', fmt(pc if pc is not None else state_pc)]]
    out += [[f'r{k}' if k != 1 else 'r1 (sp)', fmt(v)] for k, v in enumerate(gpr)]
    out += [['lr', fmt(lr)], ['ctr', fmt(ctr)], ['cr', f'0x{cr:08X}'],
            ['xer', f'CA {xer_ca} · SO {xer_so_ov >> 1 & 1} · OV {xer_so_ov & 1}'], ['msr', f'0x{msr:08X}']]
    for k in range(32):
        ps0, ps1 = struct.unpack_from('<2d', raw, 0x100 + 16 * k)
        out.append([f'f{k}', f'{ps0:g}' + (f' · ps1 {ps1:g}' if ps1 != ps0 else '')])
    return out


def cpu_threads(pid):
    """Thread ids of Dolphin's emulated CPU ('CPU thread', or 'CPU-GPU thread' in single-core mode)."""
    found = []
    try:
        for tid in os.listdir(f'/proc/{pid}/task'):
            try:
                with open(f'/proc/{pid}/task/{tid}/comm', encoding='utf-8', errors='replace') as stream:
                    if stream.read().startswith('CPU'):
                        found.append(int(tid))
            except OSError:
                continue
    except OSError:
        pass
    return found


def jit_spans(pid):
    """Dolphin's JIT code: anonymous rwx memory."""
    spans = []
    with open(f'/proc/{pid}/maps') as stream:
        for line in stream:
            parts = line.split()
            if len(parts) >= 2 and parts[1].startswith('rwx') and len(parts) < 6:
                a, b = (int(x, 16) for x in parts[0].split('-'))
                spans.append((a, b))
    return spans


def find_table(pid):
    """Start of JitCache's entry-point reservation (anonymous, exactly 64 GiB), or None."""
    with open(f'/proc/{pid}/maps') as stream:
        for line in stream:
            parts = line.split()
            a, b = (int(x, 16) for x in parts[0].split('-'))
            if b - a == TABLE_SIZE and len(parts) < 6:
                return a
    return None


def _target(word, pc):
    """Branch target of b / bc (OPCD 18 / 16)."""
    if word >> 26 == 18:
        li = word & 0x03FFFFFC
        li -= (li & 0x02000000) << 1
        return (li if word & 2 else pc + li) & 0xFFFFFFFF
    bd = word & 0xFFFC
    bd -= (bd & 0x8000) << 1
    return (bd if word & 2 else pc + bd) & 0xFFFFFFFF


def block_walk(word_at, entry, limit=BLOCK_LIMIT, follow=True):
    """The PowerPC instructions of the Dolphin block starting at `entry`, in the order the JIT compiles them
    (PPCAnalyst::Analyze with branch following): [(pc, word)]."""
    out = []
    pc, follows, call_return = entry, 0, None
    for _ in range(limit):
        try:
            word = word_at(pc)
        except (OSError, dol.DirectUnavailable, struct.error):
            break
        out.append((pc, word))
        opcd, sub = word >> 26, (word >> 1) & 0x3FF
        bo = (word >> 21) & 0x1F
        unconditional_bc = opcd == 16 and (bo & 0x14) == 0x14
        go = None
        if follow and (opcd == 18 or unconditional_bc) and limit > 1:
            go = _target(word, pc)
            call_return = pc + 4 if word & 1 else call_return
        elif follow and opcd == 19 and sub == 16 and not word & 1 and call_return is not None:
            if (bo & 0x14) == 0x14 and follows < FOLLOW_LIMIT:
                go, call_return = call_return, None
        elif opcd == 31 and sub == 467 and (((word >> 11) & 0x1F) << 5 | ((word >> 16) & 0x1F)) == 8:
            call_return = None                   # mtlr: the return address is no longer known
        conditional = (opcd == 16 and not unconditional_bc) or (opcd == 19 and sub in (16, 528) and (bo & 0x14) != 0x14) \
            or opcd == 3 or (opcd == 31 and sub == 4)
        if go is not None and follows < FOLLOW_LIMIT and go != entry:
            follows += 1
            pc = go
            continue
        if conditional:
            call_return = None
            pc += 4
            continue
        if opcd in (17, 18) or unconditional_bc or (opcd == 19 and sub in (16, 50, 528, 150)):
            break                                # a branch that ends the block (rfi, sc, unfollowed b, blr, bctr)
        pc += 4
    return out


def effective_address(text, regs):
    """Guest address of a load / store when its base is known (rA = 0 reads as 0), else None."""
    _m, _, ops = text.partition(' ')
    parts = [p.strip() for p in ops.split(',')]
    if len(parts) < 2:
        return None
    m = re.fullmatch(r'(-?(?:0x)?[0-9a-fA-F]+)\((r?\d+)\)', parts[1])
    if m:
        base = _reg(m.group(2)) if m.group(2).startswith('r') else int(m.group(2))
        if base is None:
            return None
        value = 0 if base == 0 else regs.get(base)
        return None if value is None else (value + _imm(m.group(1))) & 0xFFFFFFFF
    if len(parts) >= 3:                              # indexed: rS, rA, rB
        a, b = _reg(parts[1]), _reg(parts[2])
        va = 0 if a == 0 else regs.get(a)
        vb = regs.get(b)
        if a is not None and va is not None and vb is not None:
            return (va + vb) & 0xFFFFFFFF
    return None


def block_accesses(walk):
    """Every load / store of a block in compile order: [(pc, text, kind, width, d, ea)], ea = the address when
    the base register is known inside the block (Dolphin then compiles mov scratch, <address>; mov [rbx + scratch],
    EmuCodeBlock::WriteToConstAddress, so the host offset is 0), else None."""
    regs, out = {}, []
    for pc, word in walk:
        text = disassemble(struct.pack('>I', word), pc)[0][2]
        mnemonic, _, ops = text.partition(' ')
        form = mem_form(text)
        if form is not None:
            ea = effective_address(text, regs)
            out.append((pc, text, form[0], form[1], form[2], ea))
            parts = [p.strip() for p in ops.split(',')]
            if mnemonic.endswith(('u', 'ux')) and len(parts) > 1:      # update forms write the address to rA
                base = re.search(r'\((r\d+)\)', parts[1])
                ra = _reg(base.group(1)) if base else _reg(parts[1])
                if ra is not None:
                    if ea is None:
                        regs.pop(ra, None)
                    else:
                        regs[ra] = ea
            if form[0] == 'load':
                dest = _reg(parts[0]) if parts else None
                if mnemonic == 'lmw' and dest is not None:
                    for k in range(dest, 32):
                        regs.pop(k, None)
                elif dest is not None:
                    regs.pop(dest, None)
            continue
        if mnemonic.startswith(('cmp', 'b', 'mt', 'dcb', 'icb', 'sync', 'isync', 'eieio', 'fcmp', 'sc', 'rfi', 'tw',
                                'st', 'ps_cmp', 'cr', 'mcrf', 'mcrxr', 'mtfs')):
            continue                                 # no general-purpose register written
        track(text, regs)
    return out


def exact_dolphin_writers(walk, access, guest, width, k):
    """Wii / GameCube instructions that compile to the host access `access`. `k` = how many identical host
    accesses ran before it in the block (host_order), or None. -> (verified, candidates)."""
    want = 'store' if access['write'] else 'load'
    # Dolphin stores / loads each PowerPC access in one host access of the same size (stfd: one qword), so
    # sizes must be equal; only lmw / stmw become several word accesses.
    rows = [a for a in block_accesses(walk) if a[2] == want and
            (a[3] == access['size'] or (a[1].startswith(('stmw', 'lmw')) and access['size'] == 4))]

    def folded(a):                                   # compiled as [rbx + reg] with no offset
        return a[5] is not None or a[4] in (None, 0) or (a[2] == 'load' and (a[4] & 0xFFFFFFFF) >= 0x1000)
    if access['disp'] != 0:                          # [rbx + rA + d]: d-forms whose base Dolphin did not know
        same = [a for a in rows if not folded(a) and 0 <= access['disp'] - a[4] < a[3]]
    else:
        proven = [a for a in rows if a[5] is not None and a[5] < guest + width and guest < a[5] + a[3]]
        if len(proven) == 1:
            return [proven[0][:2]], []
        same = [a for a in rows if folded(a)]
    same_size = [a for a in same if a[3] == access['size']]   # host_order counts identical host accesses only
    if k is None:                                    # the host decode from the block entry did not reach the hit:
        return [], [a[:2] for a in same][:8]         # not this block, so no ✓
    if len(same) == 1:
        return [same[0][:2]], []
    if k is not None and k < len(same_size):
        pick = same_size[k]
        if pick[5] is None or (pick[5] < guest + width and guest < pick[5] + pick[3]):
            return [pick[:2]], []
    return [], [a[:2] for a in same][:8]


class DolphinJit:
    """Host entry points of compiled blocks, from Dolphin's entry-point table: sorted [(host, pc)]."""

    def __init__(self, pid, read):
        self.pid, self.read = pid, read
        self.table = None
        self.flags = None
        self.entries = []
        self.loaded = 0.0
        self.areas = None              # the game's RAM only (MEM1, and MEM2 on Wii): 0.37 s -> about half on GameCube

    def load(self, flags, areas=None):
        table = self.table or find_table(self.pid)
        if table is None:
            return False
        found = []
        for lo, hi in areas or self.areas or CODE_AREAS:
            first = (flags << 30) | (lo >> 2)
            count = (hi - lo) >> 2
            for chunk in range(0, count, 0x20000):          # 1 MiB of pointers per read
                n = min(0x20000, count - chunk)
                try:
                    raw = self.read(self.pid, table + (first + chunk) * 8, n * 8)
                except (OSError, dol.DirectUnavailable):
                    continue
                values = array.array('Q', raw)
                if not any(values):
                    continue
                for i, v in enumerate(values):
                    if v:
                        found.append((v, lo + (chunk + i) * 4))
        found.sort()
        self.table, self.flags, self.entries, self.loaded = table, flags, found, time.monotonic()
        return bool(found)

    def lookup(self, rip):
        """(block pc, block host entry) of the compiled block holding `rip`, or None."""
        i = bisect.bisect_right(self.entries, (rip, 1 << 32)) - 1
        if i < 0:
            return None
        host, pc = self.entries[i]
        if rip - host > 0x20000:
            return None
        return pc, host


class DolphinDebug:
    CODE_ACTIONS = ('registers', 'assemble', 'decode', 'live_apply', 'live_undo', 'live_undo_all', 'live_list',
                    'patch_list', 'patch_save', 'patch_toggle', 'patch_rename', 'patch_delete')
    PTRACE_ACTIONS = ('registers', 'live_apply', 'live_undo', 'live_undo_all', 'patch_save', 'patch_toggle',
                      'patch_delete')

    def __init__(self, service, bridge, lock=None, offload=None, settings_dir=None):
        from malory_dolphin_code import DolphinCode
        self.code = DolphinCode(service, settings_dir)
        self.service, self.bridge = service, bridge
        self.lock = lock or asyncio.Lock()
        self.offload = offload or asyncio.to_thread
        self._watch_lock = asyncio.Lock()
        self.state = None
        self.jit = None
        self.ppc_state = None            # (pid, address of ppcState) once known

    async def _checked(self, action, args=None):
        reply = await self.bridge.request(action, args or {})
        if not reply.get('ok'):
            raise dol.DolphinError(str(reply.get('error') or action + ' failed'))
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
                    status = await self.offload(self.code.status)
                    return {'ok': True, 'result': {**status, 'watch': self._view()['watch'] if self.state else None}}
                if action == 'probe':
                    return {'ok': True, 'result': await self.offload(self._probe)}
                if action in self.CODE_ACTIONS:
                    if action in self.PTRACE_ACTIONS and self.state and self.state.get('running'):
                        if action == 'registers':
                            raise dol.DolphinError('Stop the watch first (reading registers also pauses Dolphin for '
                                                   'an instant). A watch hit shows its own registers in its details.')
                        await self._stop()
                    self.code.jit = self.jit if self.jit is not None else self.code.jit
                    result = await self.offload(getattr(self.code, action), args)
                    self.jit = self.code.jit or self.jit
                    return {'ok': True, 'result': result}
        except (dol.DolphinError, dol.DirectUnavailable, ValueError, OSError, RuntimeError, KeyError) as exc:
            return {'ok': False, 'error': str(exc)}
        except Exception as exc:
            if type(exc).__name__ in ('CodeError', 'LiveError', 'Rpcs3DebugError', 'Rpcs3Error'):
                return {'ok': False, 'error': str(exc)}
            raise
        return {'ok': False, 'error': 'Unsupported GameCube / Wii debug request'}

    def _probe(self):
        steps = []
        add = lambda name, ok, detail: steps.append({'step': name, 'ok': ok, 'detail': detail})
        try:
            inst = self.service.instance()
        except dol.DolphinError as exc:
            add('Dolphin game', False, str(exc))
            return {'steps': steps}
        for step in dol.probe(inst.pid, self.service.read_fn, self.service.views_fn):
            steps.append(step)
        table = find_table(inst.pid)
        add('Compiled-code table', table is not None, f'JIT entry points at 0x{table:X}' if table
            else 'Not found: is Dolphin using its JIT (Config › Advanced › CPU emulation engine)?')
        add('CPU thread', bool(cpu_threads(inst.pid)), 'found' if cpu_threads(inst.pid) else 'not found')
        status = self.code.status()
        add('Patch file', bool(status.get('patch_file')), status.get('patch_file') or
            'Dolphin\'s GameSettings folder was not found (saving patches needs it)')
        return {'steps': steps}

    # ------------------------------------------------------------------ code view
    def _disassemble(self, args):
        inst = self.service.instance()
        address = self.service._guest(args.get('address')) & ~3
        count = max(1, min(96, int(args.get('count', 24))))
        before = max(0, min(48, int(args.get('before', 0))))
        start = max(0, address - 4 * before)
        try:
            data = self.service.read_fn(inst.pid, inst.base + start, 4 * (count + before))
        except (OSError, dol.DirectUnavailable) as exc:
            raise dol.DolphinError(f'0x{start:08X} is not mapped in this game right now') from exc
        rows = []
        for pc, word, text in disassemble(data, start):
            mnemonic, _, op_str = text.partition(' ')
            row = {'address': f'0x{pc:08X}', 'bytes': f'{word:08X}', 'size': 4, 'text': text,
                   'mnemonic': mnemonic, 'op_str': op_str.strip()}
            target = re.search(r'(?:^|,\s*)(0x[0-9a-fA-F]+)$', row['op_str']) if mnemonic.startswith('b') else None
            if target:
                row['target'] = f'0x{int(target.group(1), 16):08X}'
            rows.append(row)
        return {'address': f'0x{address:08X}', 'rows': rows, 'region': dol.region_name(address),
                'decoder': 'Capstone · PowerPC 32 big-endian + paired singles (Gekko / Broadway)'}

    # ------------------------------------------------------------------ watch
    def _direct(self, inst, guest):
        """Dolphin's own pointer to these bytes (m_ram / m_exram), or 0."""
        if 0x80000000 <= guest < 0x80000000 + inst.mem1 and inst.ram_view:
            return inst.ram_view + guest - 0x80000000
        if 0x90000000 <= guest < 0x90000000 + inst.mem2 and inst.exram_view:
            return inst.exram_view + guest - 0x90000000
        return 0

    def _prepare(self, address, width, mode):
        inst = self.service.instance()
        guest = self.service._guest(address)
        if width not in (1, 2, 4, 8) or guest % width:
            raise ValueError('Watch 1, 2, 4 or 8 bytes at an address aligned to the size')
        before = self.service.read_fn(inst.pid, inst.base + guest, width)
        if self.ppc_state is None or self.ppc_state[0] != inst.pid:
            found = self.code.find_ppc_state(inst)
            self.ppc_state = (inst.pid, found) if found else None
        return {'pid': inst.pid, 'started': inst.started, 'base': inst.base, 'guest': guest, 'width': width,
                'mode': mode, 'host': inst.base + guest, 'direct': self._direct(inst, guest),
                'before': before.hex().upper()}

    def _captures(self, target, width):
        caps = [{'address': f'0x{target["host"]:X}', 'length': width},
                {'register': 'rbp', 'offset': -0x80, 'length': STATE_SIZE}]
        if self.ppc_state:
            caps.append({'address': f'0x{self.ppc_state[1]:X}', 'length': STATE_SIZE})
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
                raise dol.DolphinError('The debugger is busy with another process (another watch?). Stop it first.')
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
                    common = {'length': width, 'mode': mode, 'max_hits': MAX_HITS, 'seconds': SECONDS,
                              'captures': self._captures(target, width)}
                    await self._checked('watch_set', {'slot': 0, 'address': f'0x{target["host"]:X}', **common})
                    if target['direct']:
                        await self._checked('watch_set', {'slot': 1, 'address': f'0x{target["direct"]:X}', **common})
                    break
                except dol.DolphinError as exc:
                    # the previous watch ended (200 hits / 30 s) and RegLatch let go in between: attach again once
                    if attempt == 0 and 'attach' in str(exc):
                        await self._checked('select', {'pid': target['pid'], 'starttime': target['started']})
                        await self._checked('debug_attach')
                        continue
                    await self.bridge.request('debug_detach', {})
                    raise
        if self.jit is None or self.jit.pid != target['pid']:
            self.jit = DolphinJit(target['pid'], self.service.read_fn)
        inst = self.service.instance()
        self.jit.areas = [(0x80000000, 0x80000000 + max(inst.mem1, 0x1800000))] + \
            ([(0x90000000, 0x90000000 + inst.mem2)] if inst.mem2 else [])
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

    def _state_bytes(self, regs):
        caps = regs.get('_caps') or []
        if regs.get('rbx') == self.state['base'] and len(caps) > 1 and len(caps[1]) == STATE_SIZE:
            return caps[1]
        if len(caps) > 2 and len(caps[2]) == STATE_SIZE:
            return caps[2]
        return None

    def _writer(self, regs):
        state = self.state
        rip = regs.get('rip')
        raw = self._state_bytes(regs)
        if rip is None or regs.get('rbx') != state['base'] or regs.get('_slot') == 1:
            return self._dolphin_writer(raw)
        if self.ppc_state is None and regs.get('rbp'):
            self.ppc_state = (state['pid'], regs['rbp'] - 0x80)
        flags = struct.unpack_from('<I', raw, 0xE8)[0] & 7 if raw else 3
        jit = self.jit
        # alpha.69: read Dolphin's block table again for every batch of new hit sites. A block compiled after the
        # last read (a menu just opened) is missing from an old copy, and its hit would be matched against the
        # block before it in memory (a false ✓ such as a stack save in another function's prologue).
        if jit.flags != flags or not jit.entries or jit.loaded < getattr(self, '_batch', 0.0):
            jit.load(flags)
        found = jit.lookup(rip)
        inst = self.service.instance()
        if found is not None and not self._inside(inst, jit, found, rip):
            jit.load(flags)                          # not that block: read the table once more
            found = jit.lookup(rip)
            if found is not None and not self._inside(inst, jit, found, rip):
                found = None
        if found is None:
            return {'kind': 'compiled', 'registers': state_registers(raw) if raw else None,
                    'note': 'Compiled game code whose block Dolphin has not listed (yet); hit it again'}
        entry, host_entry = found
        word_at = lambda at: struct.unpack('>I', self.service.read_fn(inst.pid, inst.base + at, 4))[0]
        try:
            code = self.service.read_fn(inst.pid, rip - 15, 15)
            lo = inst.base + state['guest']
            access = host_access(code, rip, regs, lo, lo + state['width'], membase='rbx')
        except (OSError, dol.DirectUnavailable):
            access = None
        verified, candidates = [], []
        if access:
            walk = block_walk(word_at, entry)
            try:
                host = self.service.read_fn(inst.pid, host_entry, rip - host_entry)
                k = host_order(host, host_entry, rip, access, membase='rbx')
            except (OSError, dol.DirectUnavailable):
                k = None
            verified, candidates = exact_dolphin_writers(walk, access, state['guest'], state['width'], k)
        registers = state_registers(raw, verified[0][0] if verified else None) if raw else None
        if registers and verified and access and access.get('index') is not None:
            m = re.search(r'\((r\d+)\)', verified[0][1])
            if m and m.group(1) != 'r0':
                value = access['index'] & 0xFFFFFFFF
                for row in registers:
                    if row[0] == m.group(1):
                        signed = value if value < 0x80000000 else value - (1 << 32)
                        row[1] = f'0x{value:08X} · {signed} (at the store)'
        return {'kind': 'compiled', 'block': entry, 'verified': verified, 'candidates': candidates,
                'registers': registers, 'host_text': access['text'] if access else ''}

    def _inside(self, inst, jit, found, rip):
        """Is `rip` inside the host code of this block? Dolphin's own JitBlock record (near_begin, near_end, …,
        normalEntry, feature flags, effective address) says, so a block missing from an older copy of the table
        can never be mistaken for the one before it in memory."""
        pc, host = found
        cache = self.__dict__.setdefault('_ranges', {})
        key = (inst.pid, host, pc, jit.flags)
        if key not in cache:
            pattern = struct.pack('<QII', host, jit.flags, pc)
            try:
                record = self.code._records(inst, {pattern: key}).get(key)
                near = self.service.read_fn(inst.pid, record - 0x20, 16) if record else b''
            except (OSError, dol.DirectUnavailable):
                near = b''
            cache[key] = struct.unpack('<QQ', near) if len(near) == 16 else None
        rng = cache[key]
        return rng is not None and rng[0] <= rip < rng[1]

    def _dolphin_writer(self, raw):
        """A write from Dolphin's own code (disc / DMA load, the interpreter, HLE): name where the game was."""
        if not raw:
            return {'kind': 'dolphin'}
        pc, = struct.unpack_from('<I', raw, 0)
        lr, = struct.unpack_from('<I', raw, 0x360)
        out = {'kind': 'dolphin', 'pc': pc, 'lr': lr, 'registers': state_registers(raw)}
        try:
            inst = self.service.instance()
            out['pc_text'] = disassemble(self.service.read_fn(inst.pid, inst.base + pc, 4), pc)[0][2]
        except (OSError, IndexError, dol.DirectUnavailable, dol.DolphinError):
            pass
        return out

    def _take(self, events):
        self._batch = time.monotonic()
        state = self.state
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
                state['ended'] = (f'Stopped after {MAX_HITS} hits (to keep the game smooth). Start again for more.'
                                  if f'Captured {MAX_HITS}' in details else
                                  f'Stopped after {SECONDS} s.' if 'expired' in details else details)
                continue
            if kind in ('exited', 'detached'):
                state['running'] = False
                state['ended'] = state['ended'] or 'Dolphin exited or the debugger let go.'
                continue
            if kind != 'watchpoint':
                continue
            try:                                     # alpha.69: only this watch's hits (a previous watch's late
                at = int(str(e.get('address') or ''), 16)   # events once leaked in and named its writer)
            except ValueError:
                at = None
            if at is not None and at not in ({state['host']} | ({state['direct']} if state.get('direct') else set())):
                continue
            try:
                regs = {str(k).lower(): int(str(v), 16) for k, v in (e.get('registers') or {}).items()
                        if str(v).lower().startswith('0x')}
            except ValueError:
                regs = {}
            regs['_caps'] = [bytes.fromhex(x) if isinstance(x, str) and x else b'' for x in (e.get('captures') or [])]
            regs['_slot'] = int(e.get('watch_slot') or 0)
            rip = regs.get('rip', 0)
            writer = None
            key = rip
            if regs['_slot'] == 1 or regs.get('rbx') != state['base']:
                writer = self._writer(regs)
                key = (rip, writer.get('pc'))
            site = state['sites'].get(key)
            previous_writer = site['writer'] if site else None
            if site is None:
                writer = writer or self._writer(regs)
                site = state['sites'][key] = {'rip': rip, 'count': 0, 'writer': writer, 'tries': 1,
                                              'module': e.get('module') or ''}
                state['order'].append(key)
            elif site['tries'] < 4 and site['writer'].get('kind') == 'compiled' and not site['writer'].get('verified'):
                site['tries'] += 1
                retry = self._writer(regs)
                if retry.get('verified') or len(retry.get('candidates') or ()) > len(site['writer'].get('candidates') or ()):
                    site['writer'] = retry
            site['count'] += 1
            # Store the value pair and register snapshot from the same event. The
            # expensive JIT lookup can be reused without relabelling old registers.
            caps = regs.get('_caps') or []
            raw = caps[0] if caps and len(caps[0]) == state['width'] else None
            value = raw.hex().upper() if raw else None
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
        sites = []
        for key in state['order'][:SITES_SHOWN]:
            s = state['sites'][key]
            w, rip = s['writer'], s['rip']
            row = {'id': f'0x{rip:X}' + (f'-{w["pc"]:X}' if w.get('kind') == 'dolphin' and w.get('pc') else ''),
                   'count': s['count'], 'host': f'0x{rip:X}', 'module': s['module']}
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
                            'note': 'One of these instructions (they compile to the same host store)'})
            elif w.get('kind') == 'dolphin':
                where = f' while the game was at 0x{w["pc"]:08X}' if w.get('pc') else ''
                row.update({'pc': '', 'instruction': '', 'verified': False,
                            'candidates': [{'pc': f'0x{w["pc"]:08X}', 'text': w.get('pc_text') or 'game position'}]
                            if w.get('pc') else [],
                            'note': 'Written by Dolphin itself (a disc or DMA load, or its interpreter)' + where})
            else:
                row.update({'pc': '', 'instruction': '', 'verified': False,
                            'note': ('No store in the compiled block at 0x%08X could be matched' % w['block'])
                                    if w.get('block') is not None else w.get('note') or 'Compiled game code (block not found yet)'})
            if w.get('block') is not None:
                row['block'] = f'0x{w["block"]:08X}'
            if w.get('registers'):
                row['registers'] = w['registers']
            if w.get('host_text'):
                row['host_text'] = w['host_text']
            sites.append(row)
        return {'watch': {'address': f'0x{state["guest"]:08X}', 'length': state['width'], 'mode': state['mode'],
                          'hits': state['hits'], 'running': state['running'],
                          'elapsed': int(time.monotonic() - state['armed_at']), 'ended': state['ended'],
                          'value': '0x' + state['last'], 'start_value': '0x' + state['before'], 'sites': sites,
                          'dropped': max(0, len(state['order']) - SITES_SHOWN),
                          'max_hits': MAX_HITS, 'seconds': SECONDS}}

    async def _release(self, state):
        current = await self.bridge.request('debug_state', {})
        if ((current.get('result') or {}).get('pid') if current.get('ok') else None) == state['pid']:
            await self.bridge.request('watch_remove', {'slot': 0})
            if state.get('direct'):
                await self.bridge.request('watch_remove', {'slot': 1})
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
                await self.offload(self.code.undo_everything)
            except Exception:
                pass
            if self.state and self.state.get('running'):
                try:
                    async with self.lock:
                        await self._release(self.state)
                except (dol.DolphinError, OSError, RuntimeError):
                    pass
