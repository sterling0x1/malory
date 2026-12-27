"""Live PS3 code edits on a stock RPCS3 running PPU LLVM, at full speed. EXPERIMENTAL. GPL-3.0-or-later.

RPCS3 compiles PS3 code ahead of time, so changing a PS3 instruction in memory does nothing by itself. But RPCS3 also
keeps an interpreter for code it has not compiled (``ppu_recompiler_fallback``): every slot of its lookup table that
is not the start of a compiled chunk points at it, and it re-reads each instruction from PS3 memory as it runs it.

A live edit sends ONE compiled chunk (the code between two table entries, i.e. from a function start or a call's
return point to the next one) back to that interpreter and then edits the PS3 instruction:

  1. table entry of the chunk start -> the fallback stub. Covers every arrival through the table: returns from calls,
     function pointers, calls from other modules.
  2. a 24-byte trampoline over the start of the chunk's compiled host code. Covers direct jumps/calls from other
     compiled code in the same segment (these skip the table and do not set the current-address field):
         mov dword ptr [rbp + cia], <chunk start>     ; rbp = ppu_thread in RPCS3's GHC convention
         jmp qword ptr [rip + 0] ; .quad <fallback stub>
     The offset of ``cia`` inside ppu_thread is not known ahead of time. It is read out of RPCS3's own compiled code:
     before every table call it emits ``mov dword ptr [rbp + cia], r32`` followed by a load from [r13 + reg*2].
  3. the new instruction is written to PS3 memory; the interpreter picks it up the next time the chunk runs.

Everything is undone by restoring the saved host bytes, table entry and PS3 instruction. While host code is rewritten
all RPCS3 threads are stopped and none may be inside the 24 bytes.

From RPCS3 master's PPUTranslator.cpp / PPUThread.cpp (2026). NOT verified on a real RPCS3: tests model it with
tests/fixtures/ps3/fake_rpcs3.c. Each step is checked by reading back; failures leave the game untouched.
"""
from __future__ import annotations

import collections
import ctypes
import os
import re
import struct
import time

from malory_azahar_gdb import _capstone
from malory_mgba_direct import DirectUnavailable
from malory_vbam_native_debug import PTRACE_ATTACH, PTRACE_DETACH, _libc

PTRACE_GETREGS = 12
RIP_INDEX = 16
WALL = 0x40000000
TRAMPOLINE_BYTES = 24
SAMPLE_CHUNKS = 800
SAMPLE_BYTES = 384
GIB4 = 1 << 32


class LiveError(Exception):
    pass


def trampoline(cia_offset, guest, fallback):
    return (b'\xC7\x85' + struct.pack('<iI', cia_offset, guest) +
            b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', fallback))


_MEMSTORE = re.compile(r'^dword ptr \[(r[a-z0-9]+) \+ (0x[0-9a-f]+|\d+)\], (e[a-z]{2}|r\d{1,2}d|0x[0-9a-f]+|\d+)$')
_MEMLOAD = re.compile(r'^(e[a-z]{2}|r\d{1,2}d), dword ptr \[(r[a-z0-9]+) \+ (0x[0-9a-f]+|\d+)\]$')
_COPY = re.compile(r'^(r[a-z0-9]+), (r[a-z0-9]+)$')


def _indirect(mnemonic, ops):
    return mnemonic in ('jmp', 'call') and not ops.startswith('0x')


def cia_evidence(code_map, read_fn, pid):
    """Find ppu_thread::cia (offset from the thread pointer, which is rbp at a compiled piece's entry).

    RPCS3 stores the target PS3 address into cia before every call through its lookup table (table read
    `[r13 + reg*2]`, then an indirect jmp/call), in either order. Votes per offset:
      table    store to [thread + D] with an r13 table access within 8 instructions either side
      indirect store to [thread + D] followed within 10 instructions by an indirect jmp/call
      address  `mov dword [thread + D], imm` where imm is a known PS3 piece start
    and RPCS3's interpreter entry (the fallback stub) is checked for a dword read of [thread + D].
    Returns {'offset', 'votes': {D: score}, 'detail'}."""
    import bisect
    cs, _ = _capstone()
    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    score = collections.Counter()
    kinds = collections.defaultdict(collections.Counter)
    starts = code_map.starts

    def known(value):
        k = bisect.bisect_left(starts, value)
        return k < len(starts) and starts[k] == value
    hosts = code_map.hosts
    step = max(1, len(hosts) // SAMPLE_CHUNKS)
    for i in range(0, len(hosts), step):
        size = SAMPLE_BYTES if i + 1 >= len(hosts) else max(16, min(SAMPLE_BYTES, hosts[i + 1] - hosts[i]))
        try:
            code = read_fn(pid, hosts[i], size)
        except (OSError, DirectUnavailable):
            continue
        insns = [(x.mnemonic, x.op_str) for x in engine.disasm(code, hosts[i])]
        thread = {'rbp'}
        for n, (mnemonic, ops) in enumerate(insns):
            copy = _COPY.match(ops) if mnemonic == 'mov' else None
            if copy:
                (thread.add if copy.group(2) in thread else thread.discard)(copy.group(1))
                continue
            match = _MEMSTORE.match(ops) if mnemonic == 'mov' else None
            if not match or match.group(1) not in thread:
                continue
            offset = int(match.group(2), 0)
            if offset >= 0x10000 or offset % 4:
                continue
            window = insns[max(0, n - 8):n + 9]
            if any('[r13 + ' in o or ', r13' in o for _m, o in window):
                kinds[offset]['table'] += 1
                score[offset] += 3
            if any(_indirect(m, o) for m, o in insns[n + 1:n + 11]):
                kinds[offset]['indirect'] += 1
                score[offset] += 2
            source = match.group(3)
            if source.startswith('0x') or source.isdigit():
                if known(int(source, 0)):
                    kinds[offset]['address'] += 1
                    score[offset] += 2
    stub = _stub_reads(code_map, read_fn, pid, engine)
    for offset in stub:
        if offset in score:
            score[offset] += 4
    best = score.most_common(3)
    total = sum(score.values())
    offset = None
    if best:
        top, top_score = best[0]
        if top_score >= 6 and top_score * 10 >= total * 6:
            offset = top
    def describe(d):
        k = kinds[d]
        parts = [f"{k[n]} {n}" for n in ('table', 'indirect', 'address') if k[n]]
        return f"+0x{d:X} ({', '.join(parts) or 'stub only'}{', stub reads it' if d in stub else ''})"
    detail = ('current-address field ' + describe(offset) if offset is not None else
              'current-address field not certain; candidates: ' + ('; '.join(describe(d) for d, _ in best) or 'none') +
              (f"; stub reads {', '.join(f'+0x{d:X}' for d in stub)}" if stub else ''))
    return {'offset': offset, 'votes': {f'0x{d:X}': v for d, v in best}, 'detail': detail}


def _stub_reads(code_map, read_fn, pid, engine):
    """Dword fields RPCS3's interpreter entry reads from the thread first (follows up to two jumps/calls)."""
    found = []
    target, regs = code_map.fallback, {'rbp'}
    for _hop in range(3):
        if not target:
            break
        try:
            code = read_fn(pid, target, 256)
        except (OSError, DirectUnavailable):
            break
        nxt = None
        for insn in engine.disasm(code, target):
            m, o = insn.mnemonic, insn.op_str
            copy = _COPY.match(o) if m == 'mov' else None
            if copy and copy.group(2) in regs:
                regs.add(copy.group(1))
                continue
            load = _MEMLOAD.match(o) if m == 'mov' else None
            if load and load.group(2) in regs:
                d = int(load.group(3), 0)
                if d < 0x10000 and d % 4 == 0 and d not in found:
                    found.append(d)
                    if len(found) >= 3:
                        return found
            if m in ('jmp', 'call') and o.startswith('0x'):
                nxt = int(o, 16)
                break
            if m in ('ret', 'ud2'):
                break
        if found:
            break
        target = nxt
        if target is not None:
            regs |= {'rdi'}
    return found


def find_cia_offset(code_map, read_fn, pid):
    return cia_evidence(code_map, read_fn, pid)['offset']


class AllStopped:
    """Every thread of the process ptrace-stopped; .rips = {tid: rip}. Attach and detach happen on this thread."""

    def __init__(self, pid, only=None):
        self.pid, self.rips, self.regs = pid, {}, {}
        self.only = set(only) if only else None          # alpha.63: pause just these threads (Cemu's cores)

    def __enter__(self):
        try:
            for _round in range(8):
                fresh = [int(t) for t in os.listdir(f'/proc/{self.pid}/task') if int(t) not in self.rips
                         and (self.only is None or int(t) in self.only)]
                if not fresh:
                    break
                for tid in fresh:
                    ctypes.set_errno(0)
                    if _libc.ptrace(PTRACE_ATTACH, tid, ctypes.c_void_p(0), ctypes.c_void_p(0)) == -1:
                        err = ctypes.get_errno()
                        if err == 3:                       # thread exited meanwhile
                            continue
                        raise LiveError('Could not stop RPCS3 to patch it safely (' + os.strerror(err) +
                                        '). Stop any running watch first.')
                    os.waitpid(tid, WALL)
                    regs = (ctypes.c_uint64 * 27)()
                    _libc.ptrace(PTRACE_GETREGS, tid, ctypes.c_void_p(0), ctypes.c_void_p(ctypes.addressof(regs)))
                    self.rips[tid] = int(regs[RIP_INDEX])
                    self.regs[tid] = [int(r) for r in regs]
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *_exc):
        for tid in self.rips:
            _libc.ptrace(PTRACE_DETACH, tid, ctypes.c_void_p(0), ctypes.c_void_p(0))
        self.rips = {}


class _IOVec(ctypes.Structure):
    _fields_ = [('base', ctypes.c_void_p), ('len', ctypes.c_size_t)]


_libc.process_vm_writev.restype = ctypes.c_ssize_t
_libc.process_vm_writev.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                                    ctypes.c_ulong]
PROT_READ, PROT_WRITE, PROT_EXEC = 1, 2, 4
SYS_MPROTECT = 10
PTRACE_SETREGS, PTRACE_SINGLESTEP = 13, 9
PAGE = 4096


def vm_write(pid, address, data):
    """process_vm_writev: succeeds only where the page is writable in RPCS3 (never forces)."""
    buf = ctypes.create_string_buffer(bytes(data), len(data))
    local, remote = _IOVec(ctypes.addressof(buf), len(data)), _IOVec(address, len(data))
    ctypes.set_errno(0)
    done = _libc.process_vm_writev(int(pid), ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
    if done != len(data):
        raise OSError(ctypes.get_errno() or 5, os.strerror(ctypes.get_errno() or 5))


def mem_write(pid, address, data):
    """/proc/<pid>/mem: also writes read-only PRIVATE pages; the kernel refuses read-only SHARED ones (EIO)."""
    fd = os.open(f'/proc/{pid}/mem', os.O_RDWR)
    try:
        if os.pwrite(fd, bytes(data), address) != len(data):
            raise OSError(5, 'short write')
    finally:
        os.close(fd)


def map_rows(pid):
    rows = []
    with open(f'/proc/{pid}/maps') as stream:
        for line in stream:
            parts = line.split(None, 5)
            if len(parts) < 5:
                continue
            start, end = (int(x, 16) for x in parts[0].split('-'))
            rows.append((start, end, parts[1], int(parts[2], 16), parts[3], int(parts[4]),
                         parts[5].strip() if len(parts) > 5 else ''))
    return rows


def writable_alias(rows, address):
    """Another writable mapping of the same shared memory (same file and offset), e.g. a JIT's RW view."""
    row = next((r for r in rows if r[0] <= address < r[1]), None)
    if row is None or row[5] == 0 or 's' not in row[2]:
        return None
    file_offset = row[3] + (address - row[0])
    for start, end, perms, offset, dev, inode, _name in rows:
        if (dev, inode) == (row[4], row[5]) and 'w' in perms and offset <= file_offset < offset + (end - start):
            return start + (file_offset - offset)
    return None


def find_syscall_gadget(pid, read_fn, rows):
    """Address of a `syscall` instruction (0F 05) in executable code of RPCS3 (libc first)."""
    rows = sorted((r for r in rows if 'x' in r[2]), key=lambda r: ('libc' not in r[6], r[0]))
    for start, end, *_rest in rows:
        at = start
        while at < min(end, start + (8 << 20)):
            try:
                chunk = read_fn(pid, at, min(1 << 20, end - at))
            except (OSError, DirectUnavailable):
                break
            i = chunk.find(b'\x0f\x05')
            if i >= 0:
                return at + i
            at += len(chunk) - 1
    return None


def inject_mprotect(tid, gadget, page, length, prot):
    """Run mprotect(page, length, prot) inside a ptrace-stopped RPCS3 thread; its registers are restored after."""
    saved = (ctypes.c_uint64 * 27)()
    _libc.ptrace(PTRACE_GETREGS, tid, ctypes.c_void_p(0), ctypes.c_void_p(ctypes.addressof(saved)))
    regs = (ctypes.c_uint64 * 27)(*saved)
    regs[10], regs[15], regs[16] = SYS_MPROTECT, (1 << 64) - 1, gadget      # rax, orig_rax (no restart), rip
    regs[14], regs[13], regs[12] = page, length, prot                       # rdi, rsi, rdx
    try:
        if _libc.ptrace(PTRACE_SETREGS, tid, ctypes.c_void_p(0), ctypes.c_void_p(ctypes.addressof(regs))) == -1:
            raise LiveError('Could not prepare RPCS3 to unprotect its code')
        _libc.ptrace(PTRACE_SINGLESTEP, tid, ctypes.c_void_p(0), ctypes.c_void_p(0))
        os.waitpid(tid, WALL)
        out = (ctypes.c_uint64 * 27)()
        _libc.ptrace(PTRACE_GETREGS, tid, ctypes.c_void_p(0), ctypes.c_void_p(ctypes.addressof(out)))
        result = ctypes.c_int64(out[10]).value
    finally:
        _libc.ptrace(PTRACE_SETREGS, tid, ctypes.c_void_p(0), ctypes.c_void_p(ctypes.addressof(saved)))
    if result != 0:
        raise LiveError(f'RPCS3 refused to unprotect its code page ({os.strerror(-result) if result < 0 else result})')


def _describe(exc):
    return exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)


class LiveEdits:
    """Active live edits of one RPCS3 process."""

    def __init__(self, inst, code_map, read_fn, stopper=AllStopped, rows_fn=map_rows):
        self.inst, self.cm, self.read_fn, self.stopper, self.rows_fn = inst, code_map, read_fn, stopper, rows_fn
        self.methods = {}       # what worked, per kind of write (shown in Probe / notes)
        self._gadget = None
        self.cia_offset = None
        self.cia_looked = False
        self.cia_report = {'detail': ''}
        self.chunks = {}        # chunk start -> {'host', 'host_bytes', 'entry', 'trampoline', 'edits': {addr: before}}
        self.groups = {}        # first address of each applied edit -> its length in bytes (one edit = one unit)
        self.written = {}       # guest address -> the word Malory wrote (alpha.68 audit)

    # ---- writing (see module notes: RPCS3 keeps PS3 memory, and maybe its compiled code, in shared memory)
    def _try(self, kind, attempts, label):
        errors = []
        for name, fn in attempts:
            try:
                fn()
                self.methods[kind] = name
                return
            except (OSError, DirectUnavailable, LiveError) as exc:
                errors.append(f'{name}: {_describe(exc)}')
        raise LiveError(f'Could not write {label} (' + '; '.join(errors) + ').')

    def write_table(self, address, data):
        pid = self.inst.pid
        self._try('table', [('direct', lambda: vm_write(pid, address, data)),
                            ('forced', lambda: mem_write(pid, address, data))], 'RPCS3\'s lookup table')

    def write_guest(self, guest, data):
        pid, base = self.inst.pid, self.inst.base
        sudo = base + GIB4 + guest

        def via_sudo():
            if self.read_fn(pid, sudo, len(data)) != self.read_fn(pid, base + guest, len(data)):
                raise LiveError('second view differs')
            vm_write(pid, sudo, data)

        def via_alias():
            alias = writable_alias(self.rows_fn(pid), base + guest)
            if alias is None:
                raise LiveError('no writable view')
            vm_write(pid, alias, data)
        self._try('ps3', [('direct', lambda: vm_write(pid, base + guest, data)), ('second view', via_sudo),
                          ('shared alias', via_alias), ('forced', lambda: mem_write(pid, base + guest, data))],
                  f'the PS3 instruction at 0x{guest:08X}')
        if self.read_fn(pid, base + guest, len(data)) != bytes(data):
            raise LiveError(f'The PS3 instruction at 0x{guest:08X} did not change after writing.')

    def _write_host_stopped(self, stopped, host, data):
        pid = self.inst.pid

        def via_alias():
            alias = writable_alias(self.rows_fn(pid), host)
            if alias is None:
                raise LiveError('no writable view')
            vm_write(pid, alias, data)

        def via_mprotect():
            rows = self.rows_fn(pid)
            row = next((r for r in rows if r[0] <= host < r[1]), None)
            if row is None:
                raise LiveError('not mapped')
            if self._gadget is None:
                self._gadget = find_syscall_gadget(pid, self.read_fn, rows)
            if self._gadget is None:
                raise LiveError('no syscall instruction found')
            tid = next(iter(stopped.rips))
            page, end = host & ~(PAGE - 1), (host + len(data) + PAGE - 1) & ~(PAGE - 1)
            prot = (PROT_READ if 'r' in row[2] else 0) | (PROT_WRITE if 'w' in row[2] else 0) | \
                   (PROT_EXEC if 'x' in row[2] else 0)
            inject_mprotect(tid, self._gadget, page, end - page, prot | PROT_WRITE)
            try:
                vm_write(pid, host, data)
            finally:
                inject_mprotect(tid, self._gadget, page, end - page, prot)
        self._try('code', [('direct', lambda: vm_write(pid, host, data)), ('shared alias', via_alias),
                           ('forced', lambda: mem_write(pid, host, data)), ('unprotect', via_mprotect)],
                  'RPCS3\'s compiled code')

    # ---- helpers
    def _entry_address(self, guest):
        return self.cm.table + guest * 2

    def _chunk_of(self, address):
        import bisect
        i = bisect.bisect_right(self.cm.starts, address) - 1
        if i < 0:
            raise LiveError('This address is not inside code RPCS3 has compiled.')
        start = self.cm.starts[i]
        end = self.cm.starts[i + 1] if i + 1 < len(self.cm.starts) else start + 0x8000
        if address >= end or address - start > 0x8000:
            raise LiveError('This address is not inside code RPCS3 has compiled.')
        return start, end

    def _host_of(self, start):
        entry = struct.unpack('<Q', self.read_fn(self.inst.pid, self._entry_address(start), 8))[0]
        return entry

    def _host_room(self, host):
        import bisect
        i = bisect.bisect_right(self.cm.hosts, host)
        return (self.cm.hosts[i] - host) if i < len(self.cm.hosts) else TRAMPOLINE_BYTES

    def _patch_host(self, host, data):
        """Rewrite compiled code with every thread stopped and none inside the bytes being replaced."""
        for _attempt in range(40):
            with self.stopper(self.inst.pid) as stopped:
                if not any(host <= rip < host + len(data) for rip in stopped.rips.values()):
                    self._write_host_stopped(stopped, host, data)
                    return
            time.sleep(0.005)
        raise LiveError('RPCS3 kept running inside this code; try again in a moment.')

    # ---- redirect
    def _redirect(self, start):
        pid = self.inst.pid
        entry = self._host_of(start)
        if entry == self.cm.fallback:
            raise LiveError('This code is already running through RPCS3\'s interpreter.')
        if not self.cia_looked:
            self.cia_report = cia_evidence(self.cm, self.read_fn, pid)
            self.cia_offset, self.cia_looked = self.cia_report['offset'], True
        chunk = {'host': entry, 'entry': entry, 'host_bytes': None, 'trampoline': False, 'edits': {}, 'host_nops': {}}
        if self.cia_offset is not None and self._host_room(entry) >= TRAMPOLINE_BYTES:
            code = trampoline(self.cia_offset, start, self.cm.fallback)
            chunk['host_bytes'] = self.read_fn(pid, entry, len(code))
            self._patch_host(entry, code)
            if self.read_fn(pid, entry, len(code)) != code:
                raise LiveError('The redirect could not be written into RPCS3\'s compiled code.')
            chunk['trampoline'] = True
        try:
            self.write_table(self._entry_address(start), struct.pack('<Q', self.cm.fallback))
            if self._host_of(start) != self.cm.fallback:
                raise LiveError('RPCS3\'s lookup table did not change after writing.')
        except LiveError:
            if chunk['trampoline']:
                self._patch_host(entry, chunk['host_bytes'])
            raise
        self.chunks[start] = chunk
        return chunk

    def _restore_host_nops(self, chunk, guest=None):
        for at in [guest] if guest is not None else list(chunk.get('host_nops', {})):
            for host, original in chunk.get('host_nops', {}).pop(at, []):
                self._patch_host(host, original)

    def _restore_chunk(self, start):
        chunk = self.chunks.pop(start)
        self._restore_host_nops(chunk)
        pid = self.inst.pid
        self.write_table(self._entry_address(start), struct.pack('<Q', chunk['entry']))
        if chunk['trampoline']:
            self._patch_host(chunk['host'], chunk['host_bytes'])

    def _still_ours(self, address, before):
        """True when the word holds our edit (or already the original): the game did not load other code there."""
        mine = self.written.pop(address, None)
        if mine is None:
            return True
        try:
            now = self.read_fn(self.inst.pid, self.inst.base + address, 4)
        except (OSError, LiveError):
            return True
        return now in (mine, before)

    # ---- public
    def apply(self, address, data):
        if len(data) % 4 or not data:
            raise LiveError('Live edits are whole 4-byte instructions')
        pid, base = self.inst.pid, self.inst.base
        touched = []
        for at in range(address, address + len(data), 4):
            start, _end = self._chunk_of(at)
            chunk = self.chunks.get(start) or self._redirect(start)
            word = data[at - address:at - address + 4]
            if at not in chunk['edits']:
                chunk['edits'][at] = self.read_fn(pid, base + at, 4)
            self.written[at] = word             # alpha.68: Undo never overwrites code the game put there since
            self.write_guest(at, word)
            touched.append((at, chunk))
        for start in [g for g, n in self.groups.items() if g < address + len(data) and address < g + n]:
            del self.groups[start]          # an overlapping older edit is replaced by this one
        self.groups[address] = len(data)
        full = all(chunk['trampoline'] for _at, chunk in touched)
        return {'full': full, 'chunks': sorted({f'0x{s:08X}' for s, c in self.chunks.items()
                                                 if any(c is t for _a, t in touched)})}

    def host_nop(self, guest, host, size):
        """Also NOP the compiled x86 store a watch caught for this PS3 store, so the NOP holds on every path."""
        start, _end = self._chunk_of(guest)
        chunk = self.chunks[start]
        if any(h == host for h, _o in chunk['host_nops'].get(guest, [])):
            return False
        original = self.read_fn(self.inst.pid, host, size)
        self._patch_host(host, b'\x90' * size)
        if self.read_fn(self.inst.pid, host, size) != b'\x90' * size:
            raise LiveError('The compiled store could not be replaced.')
        chunk['host_nops'].setdefault(guest, []).append((host, original))
        return True

    def group(self, address):
        """(first address, length) of the applied edit that covers address, or None."""
        for start, length in self.groups.items():
            if start <= address < start + length and any(a in c['edits'] for c in self.chunks.values()
                                                         for a in range(start, start + length, 4)):
                return start, length
        if any(address in c['edits'] for c in self.chunks.values()):
            return address, 4
        return None

    def original(self, address, length):
        """Guest bytes with every live edit taken out (what the game's own code holds)."""
        data = bytearray(self.read_fn(self.inst.pid, self.inst.base + address, length))
        for chunk in self.chunks.values():
            for at, before in chunk['edits'].items():
                if address <= at < address + length:
                    data[at - address:at - address + 4] = before
        return bytes(data)

    def undo(self, address):
        """Undo the whole edit covering address (both words of a two-instruction edit)."""
        found = self.group(address)
        if found is None:
            return False
        start, length = found
        self.groups.pop(start, None)
        for at in range(start, start + length, 4):
            self._undo_word(at)
        return True

    def _undo_word(self, address):
        for start, chunk in list(self.chunks.items()):
            if address in chunk['edits']:
                self._restore_host_nops(chunk, address)
                before = chunk['edits'].pop(address)
                if self._still_ours(address, before):
                    self.write_guest(address, before)
                if not chunk['edits']:
                    self._restore_chunk(start)
                return True
        return False

    def undo_all(self):
        self.groups.clear()
        count = 0
        for start, chunk in list(self.chunks.items()):
            for at, before in list(chunk['edits'].items()):
                try:
                    if self._still_ours(at, before):
                        self.write_guest(at, before)
                    count += 1
                except (OSError, LiveError):
                    pass
            try:
                self._restore_chunk(start)
            except (OSError, LiveError):
                self.chunks.pop(start, None)
        return count

    def listing(self):
        rows = []
        for start, chunk in sorted(self.chunks.items()):
            for at, before in sorted(chunk['edits'].items()):
                try:
                    now = self.read_fn(self.inst.pid, self.inst.base + at, 4).hex().upper()
                except (OSError, DirectUnavailable):
                    now = '?'
                rows.append({'address': f'0x{at:08X}', 'before': before.hex().upper(), 'after': now,
                             'chunk': f'0x{start:08X}', 'full': chunk['trampoline'],
                             'compiled_nops': [f'0x{h:X}' for h, _o in chunk['host_nops'].get(at, [])]})
        return rows
