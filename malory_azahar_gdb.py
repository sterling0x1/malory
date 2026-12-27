"""Malory Azahar ARM11 debugger over Azahar's GDB stub. GPL-3.0-or-later.

Protocol details follow azahar-emu/azahar src/core/gdbstub/gdbstub.cpp:
  * default port 24689 (Settings: use_gdbstub / gdbstub_port); acks are required
  * '?' selects the running application and pauses it
  * 'g' = r0..r15 (8 hex each, little endian), cpsr, d0..d15 (16 hex), fpscr, fpexc
  * Z2/Z3/Z4 = write/read/access watchpoints; stop replies end with
    'watch:<addr>;' / 'rwatch:<addr>;' / 'awatch:<addr>;'
  * m/M payloads are limited to ~4.9 KB; M flushes the JIT instruction cache
With the JIT enabled the stop PC can be a few instructions after the access (Azahar logs
"does not support accurate watchpoints"); disabling CPU JIT makes it exact.

Code bytes for disassembly are read through the page table (``AzaharService``), so the
disassembler works while the game runs. Patches go through the stub so the JIT cache is
invalidated.
"""
from __future__ import annotations

import re
import select
import socket
import threading
import time

from malory_eden_guest import _arm64_assembler, _arm64_decoder

GAME_REPLACED_NOTE = ('The game has replaced this code since it was patched, so there is nothing of ours to restore. '
                      'Malory forgot the patch.')

DEFAULT_PORT = 24689
READ_CHUNK = 2048
REG_NAMES = [f'r{i}' for i in range(13)] + ['sp', 'lr', 'pc']
WATCH_TYPES = {'write': 2, 'read': 3, 'access': 4}


class AzaharDebugError(RuntimeError):
    pass


def parse_registers(packet):
    """Decode Azahar's 'g' reply into an ordered dict of names -> int."""
    if not re.fullmatch(r'[0-9a-fA-F]+', packet or '') or len(packet) < 17 * 8:
        raise AzaharDebugError('Unexpected register packet from Azahar')
    regs, at = {}, 0
    for name in REG_NAMES:
        regs[name] = int.from_bytes(bytes.fromhex(packet[at:at + 8]), 'little')
        at += 8
    regs['cpsr'] = int.from_bytes(bytes.fromhex(packet[at:at + 8]), 'little')
    at += 8
    for i in range(16):
        if at + 16 > len(packet):
            break
        regs[f'd{i}'] = int.from_bytes(bytes.fromhex(packet[at:at + 16]), 'little')
        at += 16
    for name in ('fpscr', 'fpexc'):
        if at + 8 <= len(packet):
            regs[name] = int.from_bytes(bytes.fromhex(packet[at:at + 8]), 'little')
            at += 8
    return regs


def cpsr_flags(cpsr):
    flags = ''.join(f if cpsr & (1 << bit) else '-' for f, bit in (('N', 31), ('Z', 30), ('C', 29), ('V', 28)))
    mode = {0x10: 'USR', 0x11: 'FIQ', 0x12: 'IRQ', 0x13: 'SVC', 0x17: 'ABT', 0x1B: 'UND', 0x1F: 'SYS'}.get(cpsr & 0x1F, '?')
    return f"{flags} {'Thumb' if cpsr & 0x20 else 'ARM'} {mode}"


def format_registers(regs):
    out = []
    for name, value in regs.items():
        if name.startswith('d'):
            continue
        if name == 'cpsr':
            out.append([name, f'0x{value:08X} · {cpsr_flags(value)}'])
        elif name in ('fpscr', 'fpexc'):
            out.append([name, f'0x{value:08X}'])
        else:
            signed = value - (1 << 32) if value >= 1 << 31 else value
            out.append([name, f'0x{value:08X} · {value}' + (f' ({signed})' if signed < 0 else '')])
    return out


def _capstone():
    module, label = _arm64_decoder()
    return module, label


def decode_arm(data, address, thumb=False):
    """Decode ARM (4-byte) or Thumb (2/4-byte) instructions with the bundled Capstone."""
    cs, _ = _capstone()
    engine = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB if thumb else cs.CS_MODE_ARM)
    rows, at = [], 0
    step = 2 if thumb else 4
    while at + step <= len(data):
        insn = next(engine.disasm(bytes(data[at:at + 4]), address + at, 1), None)
        if insn is None:
            size = step
            raw = bytes(data[at:at + size])
            rows.append({'address': f'0x{address + at:08X}', 'bytes': raw.hex().upper(), 'size': size,
                         'mnemonic': '.word' if size == 4 else '.short',
                         'operands': '0x' + raw[::-1].hex().upper(), 'text': f'.word 0x{raw[::-1].hex().upper()}', 'target': None})
            at += size
            continue
        target = None
        base = insn.mnemonic.split('.')[0]
        if base in ('b', 'bl', 'blx', 'cbz', 'cbnz') or re.fullmatch(r'b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)', base):
            found = re.findall(r'#(0x[0-9a-fA-F]+)', insn.op_str)
            if found:
                target = f'0x{int(found[-1], 16):08X}'
        rows.append({'address': f'0x{insn.address:08X}', 'bytes': bytes(insn.bytes).hex().upper(), 'size': insn.size,
                     'mnemonic': insn.mnemonic, 'operands': insn.op_str,
                     'text': f'{insn.mnemonic} {insn.op_str}'.strip(), 'target': target})
        at += insn.size
    return rows


# ------------------------------------------------------------- JIT skid
# With CPU JIT on, Azahar stops at the end of the translated block, so the reported PC is
# usually a few instructions AFTER the load/store that hit. locate_access walks back from
# the reported PC (inside the same block) to the instruction of the right kind, and checks
# its effective address against the stop registers when the base register is unchanged.
_REG_ALIAS = {'sb': 'r9', 'sl': 'r10', 'fp': 'r11', 'ip': 'r12', 'r13': 'sp', 'r14': 'lr', 'r15': 'pc'}
_COND = r'(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?'
_STORE = re.compile(r'^(?:str|stm|push|vstr|vstm|vpush|strex|swp)')
_LOAD = re.compile(r'^(?:ldr|ldm|pop|vldr|vldm|vpop|ldrex|swp)')


def _reg(name):
    name = name.strip().lower()
    return _REG_ALIAS.get(name, name)


def _block_end(row):
    """Instructions that end a JIT block: branches and writes to pc."""
    m, ops = row['mnemonic'].split('.')[0], row['operands'].lower()
    if re.fullmatch(r'(?:b|bl|blx|bx|cbz|cbnz)' + _COND, m):
        return True
    if m.startswith(('pop', 'ldm')) and 'pc' in ops:
        return True
    first = ops.split(',', 1)[0].strip()
    return first == 'pc' and not _STORE.match(m)


def _written_regs(row):
    """Registers an instruction may overwrite (destination and base writeback)."""
    m, ops = row['mnemonic'].split('.')[0], row['operands'].lower()
    out = set()
    if '!' in ops or re.search(r'\],\s*', ops):
        found = re.search(r'\[\s*(\w+)', ops) or re.match(r'\s*(\w+)!', ops)
        if found:
            out.add(_reg(found.group(1)))
    if m.startswith(('push', 'pop', 'vpush', 'vpop')):
        out.add('sp')
    if not _STORE.match(m) and not m.startswith(('cmp', 'cmn', 'tst', 'teq')):
        first = ops.split(',', 1)[0].strip().strip('{}')
        if first:
            out.add(_reg(first))
    if m.startswith(('ldm', 'pop')):
        out |= {_reg(r) for r in re.findall(r'\b(r\d+|sb|sl|fp|ip|lr|sp)\b', ops.split('{', 1)[-1])}
    return out


def _effective_address(row, regs, thumb):
    """Address accessed by a single-register load/store, or None if not computable."""
    ops = row['operands'].lower()
    mem = re.search(r'\[([^\]]*)\](!?)(?:,\s*(.*))?$', ops)
    if not mem:
        return None
    parts = [x.strip() for x in mem.group(1).split(',')]
    base_name = _reg(parts[0])
    if base_name == 'pc':
        at = int(row['address'], 16)
        base = ((at + 4) & ~3) if thumb else at + 8
    elif base_name in regs:
        base = regs[base_name]
    else:
        return None
    post = mem.group(3)
    if post:  # post-indexed: the access used the base before writeback
        return base
    offset = 0
    if len(parts) > 1:
        arg = parts[1]
        if arg.startswith('#'):
            offset = int(arg[1:].replace('#', ''), 0)
        else:
            neg = arg.startswith('-')
            name = _reg(arg.lstrip('-'))
            if name not in regs:
                return None
            offset = regs[name]
            if len(parts) > 2:
                shift = re.fullmatch(r'(lsl|lsr|asr)\s*#(\w+)', parts[2])
                if not shift:
                    return None
                amount = int(shift.group(2), 0)
                offset = (offset << amount) if shift.group(1) == 'lsl' else (offset >> amount)
            offset = -offset if neg else offset
    return (base + offset) & 0xFFFFFFFF


def _parse_address(raw):
    if isinstance(raw, str) and re.fullmatch(r'0[xX][0-9a-fA-F]{1,8}', raw.strip()):
        return int(raw.strip(), 16)
    raise AzaharDebugError('Enter a guest code address (0x…)')


def _list_count(ops):
    """Registers in an ldm/stm/push/pop list ({r4-r7, lr} -> 5)."""
    inner = ops.split('{', 1)[-1].split('}', 1)[0]
    n = 0
    for part in inner.split(','):
        part = part.strip()
        span = re.fullmatch(r'r(\d+)\s*-\s*r(\d+)', part)
        n += (int(span.group(2)) - int(span.group(1)) + 1) if span else (1 if part else 0)
    return n


def access_range(row, regs, thumb):
    """(start, size) of the memory a load/store touches, or None when it cannot be computed.

    Real sizes matter: an 'str' just before the watched word or an 'strb' beside it must not count as a hit."""
    m, ops = row['mnemonic'].split('.')[0].lower(), row['operands'].lower()
    if m.startswith(('push', 'pop', 'stm', 'ldm', 'vpush', 'vpop', 'vstm', 'vldm')):
        count = _list_count(ops)
        if not count:
            return None
        word = 8 if m.startswith('v') and re.search(r'\bd\d+', ops) else 4
        size = count * word
        if m.startswith(('push', 'vpush')):
            base = regs.get('sp')
            return ((base - size) & 0xFFFFFFFF, size) if base is not None else None
        if m.startswith(('pop', 'vpop')):
            base = regs.get('sp')
            return (base, size) if base is not None else None
        name = _reg(ops.split(',', 1)[0].strip().rstrip('!'))
        base = regs.get(name)
        if base is None:
            return None
        descending = re.search(r'(db|fd|da|ed)$', m[3:5] if len(m) >= 5 else '') or m.endswith(('db', 'fd'))
        return ((base - size) & 0xFFFFFFFF, size) if descending else (base, size)
    ea = _effective_address(row, regs, thumb)
    if ea is None:
        return None
    if re.match(r'^(?:str|ldr)(?:s)?b|^(?:strex|ldrex)b|^swpb', m):
        size = 1
    elif re.match(r'^(?:str|ldr)(?:s)?h|^(?:strex|ldrex)h', m):
        size = 2
    elif re.match(r'^(?:str|ldr)d|^(?:strex|ldrex)d', m) or (m.startswith(('vstr', 'vldr')) and re.match(r'\s*d\d+', ops)):
        size = 8
    else:
        size = 4
    return ea, size


def locate_access(rows, pc, regs, mode, data_address, length, thumb=False):
    """Find the instruction that most likely made the watched access.

    rows: decoded instructions ending at (and including) the reported PC.
    Returns {'address', 'text', 'confirmed', 'skid'} or None."""
    kind = _STORE if mode in ('write', 'watch') else _LOAD if mode in ('read', 'rwatch') else None
    upto = [r for r in rows if int(r['address'], 16) <= pc]
    if not upto:
        return None
    candidates, clobbered = [], set()
    for index in range(len(upto) - 1, -1, -1):
        row = upto[index]
        at = int(row['address'], 16)
        if at != pc and _block_end(row):
            break  # the block began after this branch
        m = row['mnemonic'].split('.')[0]
        matches = (kind.match(m) if kind else (_STORE.match(m) or _LOAD.match(m)))
        if matches:
            ea, size = None, 0
            ops = row['operands'].lower()
            mem = re.search(r'\[\s*(\w+)', ops)
            base = _reg(mem.group(1)) if mem else ('sp' if m.startswith(('push', 'pop', 'vpush', 'vpop'))
                                                    else _reg(ops.split(',', 1)[0].strip().rstrip('!')) if m.startswith(('stm', 'ldm', 'vstm', 'vldm')) else None)
            if base and base not in clobbered:
                touched = access_range(row, regs, thumb)
                if touched:
                    ea, size = touched
            hit = ea is not None and ea < data_address + length and data_address < ea + size
            candidates.append({'address': f'0x{at:08X}', 'text': row['text'], 'thumb': thumb,
                               'confirmed': bool(hit), 'skid': len(upto) - 1 - index,
                               'ea': f'0x{ea:08X}' if ea is not None else None})
            if hit:
                return candidates[-1]
        if at != pc:
            clobbered |= _written_regs(row)
    # Nothing confirmed: the nearest instruction of the right kind, unless its address was
    # computable and clearly elsewhere.
    for cand in candidates:
        if cand['ea'] is None:
            return cand
    if candidates:
        # Every load/store in the block has a known address and none touches the watched bytes:
        # this stop was not an access to them (Azahar does not say which watchpoint fired).
        return dict(candidates[0], elsewhere=True)
    return None


def patch_gateway(address, original, patched, thumb=False):
    """Gateway lines that re-apply an instruction patch, guarded by the original bytes
    (like a .rpatch verify): it only writes while the code still holds the original, so a
    different game version or region is left alone and nothing is rewritten every pass."""
    if len(original) != len(patched) or not patched:
        raise AzaharDebugError('Patch and original differ in size')
    base = address & 0x0FFFFFFF
    lines = []
    if not thumb and len(patched) == 4 and base % 4 == 0:
        old, new = int.from_bytes(original, 'little'), int.from_bytes(patched, 'little')
        lines += [f'5{base:07X} {old:08X}', f'0{base:07X} {new:08X}', 'D0000000 00000000']
    else:
        if len(patched) % 2 or base % 2:
            raise AzaharDebugError('Thumb patches must be whole halfwords')
        for at in range(0, len(patched), 2):
            old = int.from_bytes(original[at:at + 2], 'little')
            new = int.from_bytes(patched[at:at + 2], 'little')
            if old == new:
                continue
            lines += [f'9{base + at:07X} 0000{old:04X}', f'1{base + at:07X} 0000{new:04X}', 'D0000000 00000000']
    return '\n'.join(lines)


def assemble_arm(text, address, thumb=False):
    ks = _arm64_assembler()
    engine = ks.Ks(ks.KS_ARCH_ARM, ks.KS_MODE_THUMB if thumb else ks.KS_MODE_ARM)
    try:
        encoded, _ = engine.asm(text, address)
    except Exception as exc:  # keystone raises KsError
        raise AzaharDebugError(f'Cannot assemble "{text}": {exc}') from exc
    if not encoded:
        raise AzaharDebugError('Assembler produced no bytes')
    return bytes(encoded)


class AzaharDebugger:
    """One serialized RSP connection to Azahar's GDB stub."""

    def __init__(self, service=None, port=DEFAULT_PORT, host='127.0.0.1'):
        self.service = service
        self.port, self.host = port, host
        self._lock = threading.RLock()
        self._socket = None
        self._incoming = bytearray()
        self._state = 'disconnected'
        self._stop_reason = ''
        self._stop_pc = None
        self._trace = {'state': 'idle'}
        self._hits = []
        self._patches = {}
        self._regs = None
        self._breakpoints = {}      # address -> thumb
        self._break_hit = None

    # ----------------------------------------------------------- transport
    def _byte(self):
        while not self._incoming:
            block = self._socket.recv(4096)
            if not block:
                raise ConnectionResetError('Azahar closed the GDB connection')
            self._incoming.extend(block)
        item = self._incoming[0]
        del self._incoming[0]
        return item

    def _recv(self):
        while True:
            if self._byte() != ord('$'):
                continue  # '+' / '-' acknowledgements
            packet = bytearray()
            while True:
                b = self._byte()
                if b == ord('#'):
                    break
                packet.append(b)
                if len(packet) > 20000:
                    raise AzaharDebugError('Oversize GDB packet')
            check = bytes((self._byte(), self._byte()))
            if sum(packet) & 255 != int(check, 16):
                self._socket.sendall(b'-')
                raise AzaharDebugError('Corrupt GDB packet')
            self._socket.sendall(b'+')
            decoded, i = bytearray(), 0
            while i < len(packet):
                if packet[i] == ord('}') and i + 1 < len(packet):
                    i += 1
                    decoded.append(packet[i] ^ 0x20)
                else:
                    decoded.append(packet[i])
                i += 1
            return decoded.decode('ascii', errors='replace')

    def _send(self, command, wait=True):
        data = command.encode('ascii')
        self._socket.sendall(b'$' + data + b'#' + f'{sum(data) & 255:02x}'.encode())
        if not wait:
            return ''
        reply = self._recv()
        if re.fullmatch(r'E[0-9a-fA-F]{2}', reply):
            raise AzaharDebugError(f'Azahar GDB replied {reply} to {command[:12]}')
        return reply

    def _stopped(self, packet):
        if not packet or packet[0] not in 'STW':
            raise AzaharDebugError('Unexpected stop reply: ' + packet[:60])
        if packet[0] == 'W':
            self._state = 'exited'
            self._stop_reason = 'Game exited'
            return None
        self._state = 'stopped'
        self._stop_reason = packet[:160]
        pc = re.search(r'(?:^T[0-9a-fA-F]{2}|;)0?f:([0-9a-fA-F]{8})', packet)
        self._stop_pc = int.from_bytes(bytes.fromhex(pc.group(1)), 'little') if pc else None
        signal = int(packet[1:3], 16) if packet[0] in 'ST' and re.fullmatch(r'[0-9a-fA-F]{2}', packet[1:3]) else None
        hit = re.search(r'(watch|rwatch|awatch):([0-9a-fA-F]+);?', packet)
        out = {'mode': hit.group(1), 'address': int(hit.group(2), 16)} if hit else {}
        out['signal'] = signal
        return out

    def _drain_stops(self, wait=0.05):
        """Discard stop replies still queued after a pause (an interrupt can race a trap and yield two)."""
        end = time.monotonic() + wait
        while time.monotonic() < end:
            if not select.select([self._socket], [], [], max(0.0, end - time.monotonic()))[0] and \
                    b'#' not in self._incoming:
                return
            if select.select([self._socket], [], [], 0)[0]:
                block = self._socket.recv(4096)
                if not block:
                    raise ConnectionResetError('Azahar closed the GDB connection')
                self._incoming.extend(block)
            begin = self._incoming.find(b'$')
            stop = self._incoming.find(b'#', begin + 1) if begin >= 0 else -1
            if stop >= 0 and len(self._incoming) >= stop + 3:
                self._recv()          # a leftover stop reply, not a new event

    def _wait_stop(self, timeout):
        self._socket.settimeout(timeout)
        try:
            return self._stopped(self._recv())
        finally:
            self._socket.settimeout(5)

    def _poll(self):
        """Consume a stop reply that arrived while running, without blocking."""
        if self._socket is None or self._state != 'running':
            return None
        while select.select([self._socket], [], [], 0)[0]:
            block = self._socket.recv(4096)
            if not block:
                raise ConnectionResetError('Azahar closed the GDB connection')
            self._incoming.extend(block)
        begin = self._incoming.find(b'$')
        end = self._incoming.find(b'#', begin + 1) if begin >= 0 else -1
        if end >= 0 and len(self._incoming) >= end + 3:
            return self._stopped(self._recv())
        return None

    def _require(self):
        if self._socket is None:
            raise AzaharDebugError('Connect to Azahar first (enable the GDB stub in Azahar: '
                                   'Emulation › Configure › Debug › Enable GDB stub, port 24689)')

    def _pause(self):
        self._require()
        if self._state == 'stopped':
            return False
        self._socket.sendall(b'\x03')
        self._wait_stop(3)
        return True

    def _continue(self):
        self._require()
        if self._state != 'stopped':
            return
        self._send('c', wait=False)
        self._await_ack()
        self._state = 'running'

    def _await_ack(self, timeout=1.0):
        """Wait for the stub's '+' so a resume is known to be received (no reply follows 'c')."""
        self._socket.settimeout(timeout)
        try:
            while True:
                if self._incoming:
                    if self._incoming[0] == ord('+'):
                        del self._incoming[0]
                        return
                    if self._incoming[0] == ord('$'):
                        return  # an immediate stop reply; _poll will read it
                    del self._incoming[0]
                    continue
                block = self._socket.recv(4096)
                if not block:
                    raise ConnectionResetError('Azahar closed the GDB connection')
                self._incoming.extend(block)
        except socket.timeout:
            pass
        finally:
            self._socket.settimeout(5)

    def _close(self):
        sock, self._socket = self._socket, None
        self._incoming = bytearray()
        self._state = 'disconnected'
        self._breakpoints = {}
        self._break_hit = None
        if self._trace.get('state') == 'armed':
            self._trace['state'] = 'canceled'
        if sock:
            try:
                sock.close()
            except OSError:
                pass

    # ------------------------------------------------------------- API
    def request(self, action, args=None):
        args = args if isinstance(args, dict) else {}
        handler = getattr(self, '_do_' + str(action).replace('-', '_'), None)
        if handler is None:
            return {'ok': False, 'error': 'Unsupported Azahar debugger request'}
        with self._lock:
            try:
                return {'ok': True, 'result': handler(args)}
            except (ConnectionError, socket.timeout, TimeoutError) as exc:
                self._close()
                return {'ok': False, 'error': 'Lost the Azahar GDB connection: ' + str(exc)}
            except (AzaharDebugError, ValueError, OSError) as exc:
                return {'ok': False, 'error': str(exc)}

    def close(self):
        with self._lock:
            if self._socket:
                try:
                    self._do_disconnect({})
                except Exception:
                    self._close()

    def _status(self):
        return {'connected': self._socket is not None, 'state': self._state, 'port': self.port,
                'stop': self._stop_reason, 'pc': f'0x{self._stop_pc:08X}' if self._stop_pc is not None else None,
                'trace': self._trace_view(), 'hits': self._hits[-8:],
                'patches': [f'0x{a:08X}' for a in self._patches],
                'breakpoints': [f'0x{a:08X}' for a in sorted(self._breakpoints)],
                'break_hit': f'0x{self._break_hit:08X}' if self._break_hit is not None else None,
                'jit_note': 'With CPU JIT on, Azahar reports a PC a few instructions after the access; the instruction shown is corrected for that.'}

    def _trace_view(self):
        view = {k: v for k, v in self._trace.items() if k not in ('point', 'started', 'by_pc', 'last_bytes')}
        if 'by_pc' in self._trace:
            # Distinct instructions that touched the address, most frequent first.
            view['by_pc'] = sorted(self._trace['by_pc'].values(), key=lambda r: (-r['count'], r['pc']))[:32]
        if self._trace.get('state') == 'armed':
            view['remaining'] = max(0, round(self._trace['seconds'] - (time.monotonic() - self._trace['started'])))
        return view

    def _do_status(self, _args):
        if self._socket is not None:
            try:
                self._service_trace()
            except (ConnectionError, OSError) as exc:
                self._close()
                raise AzaharDebugError('Lost the Azahar GDB connection: ' + str(exc)) from exc
        return self._status()

    def _do_connect(self, args):
        if self._socket is not None:
            return self._status()
        port = int(args.get('port') or self.port)
        if not 1 <= port <= 65535:
            raise ValueError('Invalid GDB port')
        try:
            sock = socket.create_connection((self.host, port), timeout=1.5)
        except OSError as exc:
            raise AzaharDebugError(f'Azahar GDB stub is not listening on port {port}. Enable it in Azahar: '
                                   'Emulation › Configure › Debug › Enable GDB stub, then restart the game') from exc
        sock.settimeout(5)
        self._socket, self.port = sock, port
        self._incoming = bytearray()
        try:
            self._send('qSupported:swbreak+;hwbreak+')
            self._stopped(self._send('?'))  # selects the application; Azahar pauses it
        except Exception:
            self._close()
            raise
        if self._state == 'exited':
            self._close()
            raise AzaharDebugError('Azahar reports no running application')
        if args.get('resume', True):
            self._continue()
        return self._status()

    def _do_disconnect(self, _args):
        if self._socket is None:
            return self._status()
        try:
            self._pause()
            self._clear_watch()
            self._send('D', wait=True)  # Azahar replies OK and resumes the game
        except (AzaharDebugError, OSError):
            pass
        self._close()
        return self._status()

    def _do_pause(self, _args):
        self._pause()
        return self._status()

    def _step_off_breakpoint(self):
        """Stopped on a breakpoint: lift it, step one instruction, put it back (else Continue stops there again)."""
        pc = self._stop_pc
        if pc is None or pc not in self._breakpoints or self._state != 'stopped':
            return False
        kind = 2 if self._breakpoints[pc] else 4
        self._send(f'z0,{pc:x},{kind}')
        self._send('s', wait=False)
        self._await_ack()
        self._state = 'running'
        self._wait_stop(3)
        self._send(f'Z0,{pc:x},{kind}')
        self._break_hit = None
        return True

    def _do_continue(self, _args):
        if self._state == 'stopped':
            self._step_off_breakpoint()
        self._break_hit = None
        self._continue()
        return self._status()

    def _do_step(self, _args):
        self._require()
        if self._state != 'stopped':
            raise AzaharDebugError('Pause the game before stepping')
        if self._step_off_breakpoint():
            return self._status()
        self._send('s', wait=False)
        self._await_ack()
        self._state = 'running'
        self._wait_stop(3)
        return self._status()

    def _do_break_set(self, args):
        """Execution breakpoint (GDB Z0). The game pauses when it reaches the instruction."""
        self._require()
        address = _parse_address(args.get('address'))
        thumb = bool(args.get('thumb'))
        if address % (2 if thumb else 4):
            raise AzaharDebugError('Breakpoint address must be instruction-aligned')
        was_running = self._state == 'running'
        if was_running:
            self._pause()
            self._drain_stops()
        try:
            reply = self._send(f'Z0,{address:x},{2 if thumb else 4}')
            if reply != 'OK':
                raise AzaharDebugError('Azahar refused the breakpoint (reply: ' + (repr(reply) if reply else 'unsupported') + ')')
            self._breakpoints[address] = thumb
        finally:
            if was_running:
                self._continue()
        return self._status()

    def _do_break_clear(self, args):
        self._require()
        address = _parse_address(args.get('address'))
        if address not in self._breakpoints:
            return self._status()
        was_running = self._state == 'running'
        if was_running:
            self._pause()
            self._drain_stops()
        try:
            self._send(f'z0,{address:x},{2 if self._breakpoints[address] else 4}')
            self._breakpoints.pop(address, None)
            if self._break_hit == address:
                self._break_hit = None
        finally:
            if was_running:
                self._continue()
        return self._status()

    def _read_registers(self):
        self._regs = parse_registers(self._send('g'))
        return self._regs

    def _do_registers(self, _args):
        self._require()
        if self._state != 'stopped':
            raise AzaharDebugError('Pause the game to read registers')
        regs = self._read_registers()
        return {'registers': format_registers(regs), 'pc': f"0x{regs['pc']:08X}",
                'thumb': bool(regs['cpsr'] & 0x20)}

    def _gdb_read(self, address, length):
        out = bytearray()
        while len(out) < length:
            take = min(READ_CHUNK, length - len(out))
            reply = self._send(f'm{address + len(out):x},{take:x}')
            if not re.fullmatch(r'[0-9a-fA-F]*', reply) or len(reply) != take * 2:
                raise AzaharDebugError(f'Cannot read guest 0x{address + len(out):08X}')
            out += bytes.fromhex(reply)
        return bytes(out)

    def _read_code(self, address, length):
        """Prefer the page table (works while running); fall back to the stub when paused."""
        if self.service is not None:
            reply = self.service.request('browser-read', {'address': f'0x{address:X}', 'length': min(length, 128)})
            if reply.get('ok'):
                data = bytes(reply['result']['bytes'])
                while len(data) < length:
                    more = self.service.request('browser-read', {'address': f'0x{address + len(data):X}',
                                                                  'length': min(128, length - len(data))})
                    if not more.get('ok'):
                        raise AzaharDebugError(more.get('error') or 'Cannot read guest code')
                    data += bytes(more['result']['bytes'])
                return data
            if self._socket is None or self._state != 'stopped':
                raise AzaharDebugError(reply.get('error') or 'Cannot read guest code')
        self._require()
        if self._state != 'stopped':
            raise AzaharDebugError('Pause the game to read through the GDB stub')
        return self._gdb_read(address, length)

    # ---------------------------------------------------------------- tracing
    def _clear_watch(self):
        point = self._trace.get('point')
        if point and self._socket is not None and self._state == 'stopped':
            try:
                self._send(f"z{point['type']},{point['address']:x},{point['length']:x}")
            except AzaharDebugError:
                pass
        self._trace.pop('point', None)

    def _do_trace_start(self, args):
        self._require()
        address = args.get('address')
        if not isinstance(address, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', address):
            raise ValueError('Enter a 3DS guest address (0x…)')
        address = int(address, 16)
        length = args.get('length', 4)
        mode = args.get('mode', 'write')
        if length not in (1, 2, 4, 8) or mode not in WATCH_TYPES:
            raise ValueError('Choose a width of 1, 2, 4 or 8 bytes and write, read or access')
        seconds = min(max(int(args.get('seconds', 60)), 5), 300)
        after_hit = args.get('after_hit', 'pause')
        if after_hit not in ('pause', 'continue'):
            raise ValueError('After a hit: pause or continue')
        if self._trace.get('state') == 'armed':
            raise AzaharDebugError('A watchpoint is already armed; stop it first')
        self._pause()
        self._drain_stops()
        self._clear_watch()
        kind = WATCH_TYPES[mode]
        try:
            baseline = self._gdb_read(address, length)      # to tell real writes from hits that changed nothing
        except AzaharDebugError:
            baseline = None
        reply = self._send(f'Z{kind},{address:x},{length:x}')
        if reply != 'OK':
            raise AzaharDebugError('Azahar refused the watchpoint (' + (reply or 'unsupported') + ')')
        self._trace = {'state': 'armed', 'mode': mode, 'address': f'0x{address:08X}', 'length': length,
                       'seconds': seconds, 'started': time.monotonic(), 'after_hit': after_hit,
                       'total': 0, 'by_pc': {}, 'ignored': 0, 'filtered': 0, 'last_bytes': baseline,
                       'point': {'type': kind, 'address': address, 'length': length}}
        self._continue()
        self._start_watcher()
        return self._status()

    # A watcher thread answers stop replies within ~20 ms, so 'continue' mode resumes the
    # game almost instantly instead of waiting for the next UI poll.
    def _start_watcher(self):
        thread = getattr(self, '_watcher', None)
        if thread and thread.is_alive():
            return
        self._watcher = threading.Thread(target=self._watch_loop, name='azahar-watch', daemon=True)
        self._watcher.start()

    def _watch_loop(self):
        while True:
            with self._lock:
                if self._socket is None or self._trace.get('state') != 'armed':
                    return
                sock, queued = self._socket, b'#' in self._incoming
            if not queued:
                # Wake the moment Azahar reports a stop (the game is halted until we answer), not on a 20 ms tick.
                try:
                    select.select([sock], [], [], 0.25)
                except (OSError, ValueError):
                    pass
            with self._lock:
                if self._socket is None or self._trace.get('state') != 'armed':
                    return
                try:
                    self._service_trace()
                except (ConnectionError, OSError, AzaharDebugError, socket.timeout):
                    self._close()
                    return

    def _service_trace(self):
        hit = self._poll()
        if hit is not None and self._stop_pc is not None and self._stop_pc in self._breakpoints:
            # A breakpoint: the game stays paused there (never counted as a watch hit).
            self._break_hit = self._stop_pc
            return
        if hit is not None and self._trace.get('state') == 'armed':
            # Every stop while armed is reported (alpha.46 filtered some and lost real hits on the Deck:
            # Azahar's stop replies are not self-identifying, and games rewrite unchanged values every frame).
            # Each hit carries a verdict instead: confirmed / changed / same (≠) / unknown.
            self._trace['stops'] = self._trace.get('stops', 0) + 1
            self._trace['last_signal'] = hit.get('signal')
            if self._trace.get('after_hit') == 'continue':
                self._record_and_continue(hit)
            else:
                record = self._hit_record(hit)
                if record['verdict'] == 'elsewhere':
                    self._note_elsewhere(record)
                    self._continue()
                else:
                    self._finish_hit(hit, record)
        self._check_trace_timeout()

    MAX_CONTINUOUS_HITS = 500

    FULL_HITS_PER_PC = 3       # after this many hits from one PC, further hits only count (no register/code/value reads)
    NO_NEW_PC_LIMIT = 150      # stop when this many hits in a row found no new instruction

    def _note_elsewhere(self, record):
        """A stop proven not to touch the watched bytes: count it, keep it for the diagnosis line, don't list it."""
        trace = self._trace
        trace['elsewhere'] = trace.get('elsewhere', 0) + 1
        trace['last_elsewhere'] = record
        pcs = trace.setdefault('elsewhere_pcs', {})
        pcs[record['pc']] = pcs.get(record['pc'], 0) + 1

    def _record_and_continue(self, hit):
        """Capture registers, keep the watchpoint armed and resume immediately."""
        trace = self._trace
        stop_pc = self._stop_pc
        key = f'0x{stop_pc:08X}' if stop_pc is not None else None
        if key and trace.get('elsewhere_pcs', {}).get(key, 0) >= self.FULL_HITS_PER_PC:
            trace['elsewhere'] += 1                    # known to access other addresses: just resume
            trace['elsewhere_pcs'][key] += 1
            self._continue()
            return
        known = trace['by_pc'].get(f'0x{stop_pc:08X}') if stop_pc is not None else None
        if known and known['count'] >= self.FULL_HITS_PER_PC:
            # Fast path: Azahar halts the game for every access; answer with just 'continue'.
            known['count'] += 1
            trace['total'] += 1
            trace['since_new'] = trace.get('since_new', 0) + 1
            if trace['total'] >= self.MAX_CONTINUOUS_HITS or trace['since_new'] >= self.NO_NEW_PC_LIMIT:
                self._clear_watch()
                self._continue()
                trace['state'] = 'limit'
                trace['limit_reason'] = 'max' if trace['total'] >= self.MAX_CONTINUOUS_HITS else 'no_new'
                return
            self._continue()
            return
        record = self._hit_record(hit)
        if record['verdict'] == 'elsewhere':
            self._note_elsewhere(record)
            self._continue()
            return
        self._hits.append(record)
        self._hits = self._hits[-16:]
        trace = self._trace
        trace['total'] += 1
        entry = trace['by_pc'].get(record['pc'])
        if record.get('verdict') == 'same':
            trace['unconfirmed'] = trace.get('unconfirmed', 0) + 1
        if entry:
            entry['count'] += 1
            if record.get('verdict') in ('confirmed', 'changed'):
                entry['verified'] = entry.get('verified', 0) + 1
            entry['last'] = record
            if record.get('access') and (not entry.get('access') or record['access'].get('confirmed')):
                entry['access'] = record['access']
        else:
            trace['since_new'] = 0
            trace['by_pc'][record['pc']] = {'pc': record['pc'], 'count': 1, 'thumb': record['thumb'],
                                            'verified': 1 if record.get('verdict') in ('confirmed', 'changed') else 0,
                                            'first_time': record['time'], 'last': record, 'access': record.get('access')}
        trace['hit'] = record
        if trace['total'] >= self.MAX_CONTINUOUS_HITS:
            self._clear_watch()
            self._continue()
            trace['state'] = 'limit'
            return
        self._continue()

    LOOKBACK = 12

    def _find_access(self, pc, regs, thumb, mode, data_address):
        cached = self._trace.get('by_pc', {}).get(f'0x{pc:08X}')
        if cached and cached.get('access') and cached['access'].get('confirmed'):
            return cached['access']
        step = 2 if thumb else 4
        length = int(self._trace.get('length') or 4)
        try:
            for back in ([self.LOOKBACK] if not thumb else range(self.LOOKBACK, self.LOOKBACK - 3, -1)):
                start = (pc - back * step) & 0xFFFFFFFF
                data = self._read_code(start, back * step + 4)
                rows = decode_arm(data, start, thumb)
                if any(int(r['address'], 16) == pc for r in rows):
                    return locate_access(rows, pc, regs, mode, data_address, length, thumb)
        except Exception:  # best effort: never lose the hit over the hint
            return None
        return None

    def _hit_record(self, hit):
        regs = self._read_registers()
        pc = regs['pc']
        thumb = bool(regs['cpsr'] & 0x20)
        data_address = hit.get('address')
        if data_address is None and self._trace.get('address'):
            data_address = int(self._trace['address'], 16)
        access = None
        if data_address is not None:
            access = self._find_access(pc, regs, thumb, hit.get('mode') or self._trace.get('mode'), data_address)
        before, after = self._trace.get('last_bytes'), None
        length = int(self._trace.get('length') or 4)
        if data_address is not None:
            try:
                after = self._gdb_read(data_address, length) if self._socket is not None else None
            except (AzaharDebugError, OSError, ValueError, AttributeError):
                after = None
        changed = before is not None and after is not None and before != after
        if after is not None:
            self._trace['last_bytes'] = after
        confirmed = bool(access and access.get('confirmed'))
        # confirmed: an instruction provably touches the watched bytes · changed: the value changed ·
        # same: memory was read and nothing changed (a likely false positive for a write watch) · unknown: no check
        verdict = ('confirmed' if confirmed else 'changed' if changed else
                   'elsewhere' if access and access.get('elsewhere') and before is not None and after is not None else
                   'same' if before is not None and after is not None else 'unknown')
        return {'access': access, 'verdict': verdict, 'changed': changed, 'stop': self._stop_reason[:120],
                'value_before': int.from_bytes(before, 'little') if before is not None else None,
                'value_after': int.from_bytes(after, 'little') if after is not None else None, 'mode': hit.get('mode') or self._trace.get('mode'),
                'data_address': f"0x{hit['address']:08X}" if hit.get('address') is not None else self._trace.get('address'),
                'pc': f'0x{pc:08X}', 'lr': f"0x{regs['lr']:08X}", 'thumb': bool(regs['cpsr'] & 0x20),
                'registers': format_registers(regs), 'time': time.strftime('%H:%M:%S')}

    def _finish_hit(self, hit, record=None):
        record = record or self._hit_record(hit)
        self._hits.append(record)
        self._hits = self._hits[-16:]
        self._clear_watch()
        self._trace = {'state': 'hit', 'mode': record['mode'], 'address': self._trace.get('address'), 'hit': record,
                       'after_hit': 'pause'}

    def _check_trace_timeout(self):
        if self._trace.get('state') != 'armed':
            return
        if time.monotonic() - self._trace['started'] < self._trace['seconds']:
            return
        self._pause()
        self._clear_watch()
        self._continue()
        self._end_trace('timed_out')

    def _end_trace(self, state):
        """Finish a trace but keep what it collected (continue mode's per-PC hit list)."""
        old = self._trace
        self._trace = {'state': state, 'address': old.get('address'), 'mode': old.get('mode'),
                       'after_hit': old.get('after_hit')}
        for key in ('total', 'by_pc', 'hit', 'ignored', 'filtered', 'last_filtered', 'unconfirmed', 'elsewhere',
                    'last_elsewhere', 'stops', 'limit_reason'):
            if key in old:
                self._trace[key] = old[key]

    def _do_trace_stop(self, _args):
        self._require()
        was_running = self._state == 'running'
        if self._trace.get('state') == 'armed':
            self._pause()
            try:
                self._clear_watch()
                self._end_trace('stopped')
            except Exception:
                if was_running:                 # alpha.68 audit: never leave the game paused on a failed stop
                    try:
                        self._continue()
                    except Exception:
                        pass
                raise
            if was_running:
                self._continue()
        return self._status()

    # ------------------------------------------------------------ disassembly
    def _do_disassemble(self, args):
        raw = args.get('address')
        if raw in (None, '', 'PC'):
            if self._stop_pc is None:
                raise AzaharDebugError('Pause the game or catch a watchpoint hit to use the current PC')
            address = self._stop_pc
        elif isinstance(raw, str) and re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            address = int(raw, 16)
        else:
            raise ValueError('Enter a guest code address (0x…)')
        thumb = bool(args.get('thumb'))
        if 'thumb' not in args and self._regs and self._stop_pc == address:
            thumb = bool(self._regs['cpsr'] & 0x20)
        count = min(max(int(args.get('count', 10)), 1), 40)
        before = min(max(int(args.get('before', 0)), 0), 40)
        step = 2 if thumb else 4
        address &= ~(step - 1)
        start = address - before * step
        data = self._read_code(start, (before + count) * step + (2 if thumb else 0))
        rows = decode_arm(data, start, thumb)
        for row in rows:
            if int(row['address'], 16) in self._patches:
                row['patched'] = True
        return {'address': f'0x{address:08X}', 'start': f'0x{start:08X}', 'thumb': thumb,
                'rows': rows[:before + count], 'decoder': _capstone()[1]}

    def write_code(self, address, data):
        """Cheat-engine hook: write into code through the stub (flushes the JIT cache).
        Returns False when not connected so the caller falls back to a direct write."""
        with self._lock:
            if self._socket is None:
                # Code writes must go through the stub or Azahar keeps running its cached JIT
                # translation. Try to attach (at most every 10 s; fails fast if the stub is off).
                now = time.monotonic()
                if now - getattr(self, '_auto_connect_at', -99.0) < 10:
                    return False
                self._auto_connect_at = now
                try:
                    self._do_connect({})
                except (AzaharDebugError, OSError, ValueError):
                    return False
            try:
                was_running = self._pause()
                try:
                    return self._send(f'M{address:x},{len(data):x}:{bytes(data).hex()}') == 'OK'
                finally:
                    if was_running:
                        self._continue()
            except (AzaharDebugError, OSError):
                return False

    # ---------------------------------------------------------------- patches
    def _patch_bytes(self, args):
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Select an instruction first')
        address = int(raw, 16)
        thumb = bool(args.get('thumb'))
        text = str(args.get('text', '')).strip()
        if not text:
            raise ValueError('Enter an instruction or opcode')
        if args.get('mode') == 'hex':
            digits = re.sub(r'\s+', '', text)
            if not re.fullmatch(r'(?:[0-9a-fA-F]{4}){1,2}', digits) or (not thumb and len(digits) != 8):
                raise ValueError('Enter the instruction word as 8 hex digits (4 or 8 in Thumb)')
            new = bytes.fromhex(digits)[::-1] if len(digits) == 8 and not thumb else \
                b''.join(bytes.fromhex(digits[i:i + 4])[::-1] for i in range(0, len(digits), 4))
        else:
            new = assemble_arm(text, address, thumb)
        if not thumb and len(new) != 4:
            raise AzaharDebugError('ARM patches must be exactly one 4-byte instruction')
        if thumb and len(new) not in (2, 4):
            raise AzaharDebugError('Thumb patches must be one 2- or 4-byte instruction')
        step = 2 if thumb else 4                       # alpha.46, standalone QA finding 6
        if address % step:
            raise AzaharDebugError(f"{'Thumb' if thumb else 'ARM'} instructions must be {step}-byte aligned "
                                   f'(0x{address:08X} is not)')
        return address, thumb, new

    def _do_patch_preview(self, args):
        address, thumb, new = self._patch_bytes(args)
        old = self._patches.get(address, {}).get('original') or self._read_code(address, len(new))
        return {'address': f'0x{address:08X}', 'thumb': thumb,
                'before_hex': old.hex().upper(), 'after_hex': new.hex().upper(),
                'before': (decode_arm(old, address, thumb) or [{'text': '?'}])[0]['text'],
                'after': (decode_arm(new, address, thumb) or [{'text': '?'}])[0]['text']}

    def _do_patch_apply(self, args):
        self._require()
        address, thumb, new = self._patch_bytes(args)
        was_running = self._pause()
        try:
            current = self._gdb_read(address, len(new))
            previous = self._patches.get(address)
            if previous:
                if previous['thumb'] != thumb or len(previous['patched']) != len(new):
                    raise AzaharDebugError('Instruction size/mode changed; restore the original before replacing this patch')
                if current != previous['patched']:
                    raise AzaharDebugError('Code changed outside Malory; refusing to overwrite it')
            original = previous['original'] if previous else current
            expected = args.get('expected_hex')
            if expected and original.hex().upper() != str(expected).upper():
                raise AzaharDebugError('Code changed since the preview; preview again')
            if self._send(f'M{address:x},{len(new):x}:{new.hex()}') != 'OK':
                raise AzaharDebugError('Azahar refused the code write')
            if self._gdb_read(address, len(new)) != new:
                raise AzaharDebugError('Code write did not verify')
            self._patches[address] = {'original': original, 'patched': new, 'thumb': thumb}
        finally:
            if was_running:
                self._continue()
        return {'address': f'0x{address:08X}', 'after_hex': new.hex().upper(), 'verified': True, **self._status()}

    def _do_patch_cheat(self, args):
        """Gateway cheat text for one applied patch (address) or all of them."""
        wanted = args.get('address')
        if wanted:
            address = int(wanted, 16) if isinstance(wanted, str) else int(wanted)
            if address not in self._patches:
                raise AzaharDebugError('Apply the patch first, then save it')
            chosen = [address]
        else:
            chosen = sorted(self._patches)
        if not chosen:
            raise AzaharDebugError('No applied patches to save')
        blocks, notes = [], []
        for address in chosen:
            item = self._patches[address]
            thumb = bool(item.get('thumb'))
            blocks.append(patch_gateway(address, item['original'], item['patched'], thumb))
            try:
                before = decode_arm(item['original'] + b'\0\0', address, thumb)[0]['text']
                after = decode_arm(item['patched'] + b'\0\0', address, thumb)[0]['text']
            except Exception:
                before, after = item['original'].hex().upper(), item['patched'].hex().upper()
            notes.append(f'0x{address:08X}{" (Thumb)" if thumb else ""}: {before} -> {after}')
        name = (f'Patch 0x{chosen[0]:08X}: {notes[0].split("-> ", 1)[1]}' if len(chosen) == 1
                else f'{len(chosen)} code patches')
        return {'code': '\n'.join(blocks), 'name': name[:80], 'notes': '\n'.join(notes),
                'addresses': [f'0x{a:08X}' for a in chosen]}

    def _do_patch_restore(self, args):
        self._require()
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Select a patched instruction')
        address = int(raw, 16)
        patch = self._patches.get(address)
        if not patch:
            raise AzaharDebugError('No Malory patch at this address')
        was_running = self._pause()
        try:
            original = patch['original']
            current = self._gdb_read(address, len(original))
            if current not in (original, patch['patched']):
                del self._patches[address]          # the game's own code now: nothing of ours left to undo
                return {'address': f'0x{address:08X}', 'restored': False, **self._status(), 'note': GAME_REPLACED_NOTE}
            if current != original and self._send(f'M{address:x},{len(original):x}:{original.hex()}') != 'OK':
                raise AzaharDebugError('Azahar refused the restore')
            if self._gdb_read(address, len(original)) != original:
                raise AzaharDebugError('Restore did not verify')
            del self._patches[address]
        finally:
            if was_running:
                self._continue()
        return {'address': f'0x{address:08X}', 'restored': True, **self._status()}
