"""Independent, loopback-only Eden guest AArch64 GDB RSP client.

This is *not* the Linux ptrace debugger and never touches host scan state.
The opt-in one-shot guest trace uses a bounded background monitor so watchpoint
hits are disarmed and the guest resumed even if the Decky UI closes.
"""
import re
import secrets
import select
import socket
import struct
import threading
import time
import importlib.util
import hashlib
import platform
from pathlib import Path
import sys
from functools import lru_cache
from malory_eden_module_map import GuestModuleError, locator_at, program_id_from, resolve_locator


# ------------------------------------------------------------------ the load/store behind a watchpoint stop
# Eden (dynarmic) reports the watchpoint after the access, often a few instructions later. Like the 3DS debugger,
# Malory steps back from the stop PC to the load/store and checks its address with the captured registers
# (0.9.5-alpha.54: Eden listed only stop PCs, without the instruction or a check).
_A64_MEM = re.compile(r'^(ld|st)(?:a?x?r|a?x?p|n?p|u?r|lu?r|tr)[a-z]*$', re.I)
_A64_REG = re.compile(r'^([wxbhsdq])(\d+|zr)$|^(sp|wsp)$', re.I)
_A64_SIZE = {'w': 4, 'x': 8, 'b': 1, 'h': 2, 's': 4, 'd': 8, 'q': 16}
A64_LOOKBACK = 6


def _a64_reg_value(name, regs):
    name = name.lower()
    if name in ('sp', 'wsp'):
        value = int(str(regs.get('SP', '0')), 16)
    elif name in ('xzr', 'wzr'):
        return 0
    else:
        m = re.fullmatch(r'[wx](\d+)', name)
        if not m or f'X{m.group(1)}' not in regs:
            return None
        value = int(str(regs[f'X{m.group(1)}']), 16)
    return value & 0xFFFFFFFF if name.startswith('w') else value


def a64_access(text, regs):
    """(kind, address, size) of an ARM64 load/store from its Capstone text and the registers *after* it ran, or
    None. kind: 'read' or 'write'. Post-index and pre-index writeback are undone; a load that overwrote its own base
    register gives address None (cannot be checked)."""
    mnemonic, _, ops = text.strip().partition(' ')
    mnemonic = mnemonic.lower()
    if not _A64_MEM.match(mnemonic) or mnemonic.startswith(('ld1', 'st1', 'ld2', 'st2', 'ld3', 'st3', 'ld4', 'st4')):
        return None
    m = re.match(r'^(.*?)\[([^\]]+)\](!?)(?:,\s*#(-?(?:0x)?[0-9a-f]+))?\s*$', ops.strip(), re.I)
    if not m:
        return None
    dests, inner, pre, post = m.group(1), m.group(2), m.group(3), m.group(4)
    targets = [t.strip() for t in dests.strip().rstrip(',').split(',') if t.strip()]
    store = mnemonic.startswith('st')
    if store and re.match(r'^st[la]?xr|^stlxp|^stxp', mnemonic):
        targets = targets[1:]                                # first operand is the status register
    if not targets:
        return None
    size = {'b': 1, 'h': 2}.get(mnemonic.rstrip('w')[-1]) if re.search(r'(r|ur)(s?)(b|h)$', mnemonic) else None
    if mnemonic.endswith('sw'):
        size = 4
    if size is None:
        reg = _A64_REG.match(targets[0])
        if not reg:
            return None
        size = 8 if reg.group(3) else _A64_SIZE[reg.group(1).lower()]
    if 'p' in mnemonic[2:] and len(targets) >= 2:
        size *= 2                                           # ldp / stp: two registers
    parts = [x.strip() for x in inner.split(',')]
    base = _a64_reg_value(parts[0], regs)
    if base is None:
        return None
    if not store and any(t.lower().lstrip('wx') == parts[0].lower().lstrip('wx') and parts[0].lower() not in
                         ('sp', 'wsp') for t in targets):
        return ('read', None, size)                          # base overwritten by the load itself
    offset = 0
    if len(parts) > 1:
        second = parts[1]
        if second.startswith('#'):
            offset = int(second[1:], 0)
        else:
            index = _a64_reg_value(second, regs)
            if index is None:
                return None
            shift = 0
            if len(parts) > 2:
                ext = re.match(r'(lsl|uxtw|sxtw|sxtx|uxtx)(?:\s*#(\d+))?', parts[2], re.I)
                if not ext:
                    return None
                if ext.group(1).lower() == 'sxtw' and index & 0x80000000:
                    index -= 1 << 32
                shift = int(ext.group(2) or 0)
            offset = index << shift
    if pre:
        address = base                                       # writeback already moved the base to the address
    elif post:
        address = base - int(post, 0)                        # the base moved past the address after the access
    else:
        address = base + offset
    return ('write' if store else 'read', address & 0xFFFFFFFFFFFFFFFF, size)


def find_a64_access(instructions, stop_pc, regs, watched, length, mode):
    """The load/store behind a watchpoint stop: the nearest instruction at or before the stop PC (up to
    A64_LOOKBACK back) that accesses [watched, watched+length) according to the registers (confirmed), else the
    nearest load/store of the right kind (unconfirmed)."""
    rows = {int(r['address'], 16): r.get('mnemonic') or r.get('text') or '' for r in instructions or []
            if isinstance(r, dict) and r.get('address')}
    nearest = None
    for skid in range(0, A64_LOOKBACK + 1):
        at = stop_pc - 4 * skid
        text = rows.get(at)
        if not text:
            continue
        access = a64_access(text, regs or {})
        if not access or (mode == 'write' and access[0] != 'write') or (mode == 'read' and access[0] != 'read'):
            continue
        kind, address, size = access
        row = {'address': f'0x{at:X}', 'text': text, 'skid': skid, 'kind': kind,
               'ea': f'0x{address:X}' if address is not None else None}
        if address is not None and address < watched + length and watched < address + size:
            return {**row, 'confirmed': True}
        if nearest is None:
            nearest = {**row, 'confirmed': False}
    return nearest


class GuestDebuggerError(RuntimeError):
    pass


def _signed(value, bits):
    top = 1 << (bits - 1)
    return (value ^ top) - top


def _fallback_arm64(word, address):
    """Conservative ARM64 subset; unknown words remain raw, never guessed."""
    if word == 0xD503201F:
        return 'nop'
    if word & 0xFFFFFC1F == 0xD65F0000:
        return f'ret x{(word >> 5) & 31}' if (word >> 5) & 31 != 30 else 'ret'
    if word & 0xFFFFFC1F == 0xD61F0000:
        return f'br x{(word >> 5) & 31}'
    if word & 0xFFFFFC1F == 0xD63F0000:
        return f'blr x{(word >> 5) & 31}'
    if word & 0x7C000000 == 0x14000000:
        offset = _signed(word & 0x3FFFFFF, 26) << 2
        return f'{"bl" if word & 0x80000000 else "b"} 0x{(address + offset) & 0xFFFFFFFFFFFFFFFF:X}'
    if word & 0xFF000010 == 0x54000000:
        conditions = ('eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','al','nv')
        offset = _signed((word >> 5) & 0x7FFFF, 19) << 2
        return f'b.{conditions[word & 15]} 0x{(address + offset) & 0xFFFFFFFFFFFFFFFF:X}'
    if word & 0x7E000000 == 0x34000000:
        offset = _signed((word >> 5) & 0x7FFFF, 19) << 2
        reg = ('x' if word & 0x80000000 else 'w') + str(word & 31)
        return f'{"cbnz" if word & 0x01000000 else "cbz"} {reg}, 0x{(address + offset) & 0xFFFFFFFFFFFFFFFF:X}'
    if word & 0x7F800000 in (0x52800000, 0x72800000, 0x12800000):
        base = word & 0x7F800000
        op = {0x52800000:'movz', 0x72800000:'movk', 0x12800000:'movn'}[base]
        reg = ('x' if word & 0x80000000 else 'w') + str(word & 31)
        shift = ((word >> 21) & 3) * 16
        return f'{op} {reg}, #0x{(word >> 5) & 0xFFFF:X}' + (f', lsl #{shift}' if shift else '')
    return f'.word 0x{word:08X}'


@lru_cache(maxsize=1)
def _arm64_decoder():
    """Prefer the pinned offline x86-64 Capstone bundle to host Python packages.

    Import under a private module name so Malory cannot replace other Decky
    plugins' possibly different Capstone versions in ``sys.modules``.
    """
    package = Path(__file__).resolve().parent / 'vendor' / 'capstone'
    if sys.platform.startswith('linux') and platform.machine().lower() in ('x86_64', 'amd64'):
        entry = package / '__init__.py'
        if entry.is_file():
            alias = '_malory_bundled_capstone'
            spec = importlib.util.spec_from_file_location(
                alias, entry, submodule_search_locations=[str(package)])
            if spec is None or spec.loader is None:
                raise ImportError('Invalid bundled Capstone package')
            module = importlib.util.module_from_spec(spec)
            sys.modules[alias] = module
            try:
                spec.loader.exec_module(module)
            except (ImportError, OSError):
                sys.modules.pop(alias, None)
                raise
            # Wheel distribution is pinned to 5.0.9; its Python __version__
            # string currently reports the older internal 5.0.7 constant.
            return module, 'Capstone 5.0.9 wheel (bundled, offline)'
    # Non-Steam-Deck development systems may have an external Capstone.
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    return sys.modules['capstone'], 'Capstone (system)'


@lru_cache(maxsize=1)
def _arm64_assembler():
    """Load the offline AArch64 assembler without changing global keystone imports."""
    package = Path(__file__).resolve().parent / 'vendor' / 'keystone'
    if sys.platform.startswith('linux') and platform.machine().lower() in ('x86_64', 'amd64'):
        entry = package / '__init__.py'
        if entry.is_file():
            alias = '_malory_bundled_keystone'
            spec = importlib.util.spec_from_file_location(
                alias, entry, submodule_search_locations=[str(package)])
            if spec is None or spec.loader is None:
                raise ImportError('Invalid bundled Keystone package')
            module = importlib.util.module_from_spec(spec)
            sys.modules[alias] = module
            try:
                spec.loader.exec_module(module)
            except (ImportError, OSError):
                sys.modules.pop(alias, None)
                raise
            return module
    # Allow development on non-Deck platforms with Keystone installed locally.
    import keystone
    return keystone


def _branch_target(mnemonic, operands):
    """Extract only direct ARM64 control-flow destinations, never data offsets."""
    if not (mnemonic in ('b', 'bl', 'cbz', 'cbnz', 'tbz', 'tbnz') or
            mnemonic.startswith('b.')):
        return None
    matches = re.findall(r'(?<![\w])#?(0x[0-9a-fA-F]+)\b', operands)
    return f'0x{int(matches[-1], 16):X}' if matches else None


def _decode_arm64(data, address):
    if len(data) % 4:
        raise GuestDebuggerError('ARM64 instruction data is not 4-byte aligned')
    try:
        package, engine = _arm64_decoder()
        decoder = package.Cs(package.CS_ARCH_ARM64, package.CS_MODE_ARM)
        found = {ins.address: (f'{ins.mnemonic} {ins.op_str}'.strip(),
                               _branch_target(ins.mnemonic, ins.op_str))
                 for ins in decoder.disasm(data, address)}
    except (ImportError, OSError) as exc:
        found = {}
        engine = f'basic fallback (Capstone unavailable: {exc})'
    rows = []
    for index in range(0, len(data), 4):
        at = address + index
        raw = data[index:index + 4]
        decoded, target = found.get(at, (None, None))
        if decoded is None:
            decoded = _fallback_arm64(struct.unpack('<I', raw)[0], at)
            pieces = decoded.split(' ', 1)
            target = _branch_target(pieces[0], pieces[1] if len(pieces) > 1 else '')
        row = {'address': f'0x{at:X}', 'bytes': raw.hex().upper(), 'mnemonic': decoded}
        if target:
            row['target'] = target
        rows.append(row)
    return rows, engine


def _validate_relative_target(instruction, encoded, address):
    """Reject Keystone's silent truncation of out-of-range PC-relative offsets.

    The assembler accepts e.g. a 144-MiB ``b`` but emits a wrapped 26-bit
    offset. Compare the instruction's actual encoded destination instead of
    trusting the assembler to report a range error.
    """
    mnemonic = instruction.split(None, 1)[0].lower()
    branch = (mnemonic in ('b', 'bl', 'cbz', 'cbnz', 'tbz', 'tbnz') or
              mnemonic.startswith('b.'))
    address_formation = mnemonic in ('adr', 'adrp')
    literal_load = mnemonic in ('ldr', 'ldrsw', 'prfm') and '[' not in instruction
    if not (branch or address_formation or literal_load):
        return encoded
    target_text = instruction.rsplit(',', 1)[-1].split()[-1].lstrip('#')
    try:
        expected = int(target_text, 0)
    except ValueError as exc:
        raise GuestDebuggerError('Use an absolute 0xADDRESS for PC-relative ARM64 instructions') from exc
    if not 0 <= expected < 1 << 64:
        raise GuestDebuggerError('ARM64 target must be a 64-bit guest address')
    word = struct.unpack('<I', encoded)[0]
    if address_formation:
        # Keystone 0.9.2 inconsistently treats ADR's operand as a displacement
        # when a nonzero assembly PC is supplied. Preserve its validated opcode
        # and destination register, then encode the explicit absolute address.
        page = mnemonic == 'adrp'
        displacement = (expected & ~0xFFF) - (address & ~0xFFF) if page else expected - address
        if page:
            displacement >>= 12
        if not -(1 << 20) <= displacement < (1 << 20):
            raise GuestDebuggerError('ARM64 ADR/ADRP target exceeds its signed 21-bit range')
        if word & 0x1F000000 != 0x10000000:
            raise GuestDebuggerError('ARM64 assembler returned an unexpected ADR/ADRP opcode')
        immediate = displacement & 0x1FFFFF
        word = ((word & 0x9F00001F) | ((immediate & 3) << 29) |
                (((immediate >> 2) & 0x7FFFF) << 5))
        encoded = struct.pack('<I', word)
    if word & 0x7C000000 == 0x14000000:               # b / bl
        offset = _signed(word & 0x3FFFFFF, 26) << 2
    elif word & 0xFF000010 == 0x54000000:             # b.cond
        offset = _signed((word >> 5) & 0x7FFFF, 19) << 2
    elif word & 0x7E000000 == 0x34000000:             # cbz / cbnz
        offset = _signed((word >> 5) & 0x7FFFF, 19) << 2
    elif word & 0x7E000000 == 0x36000000:             # tbz / tbnz
        offset = _signed((word >> 5) & 0x3FFF, 14) << 2
    elif word & 0x1F000000 == 0x10000000:             # adr / adrp
        offset = _signed(((word >> 5) & 0x7FFFF) << 2 | ((word >> 29) & 3), 21)
        if word & 0x80000000:                        # adrp is page relative
            offset <<= 12
            address &= ~0xFFF
            expected &= ~0xFFF
    elif word & 0x3B000000 == 0x18000000:             # literal load
        offset = _signed((word >> 5) & 0x7FFFF, 19) << 2
    else:
        raise GuestDebuggerError('Cannot verify the PC-relative ARM64 instruction target')
    actual = (address + offset) & ((1 << 64) - 1)
    if actual != expected:
        raise GuestDebuggerError('ARM64 PC-relative target is out of range or was truncated by the assembler')
    return encoded


def _assemble_arm64_patch(mode, value, address):
    """Assemble exactly one four-byte AArch64 instruction at its guest PC.

    Hex mode accepts an instruction *word* (e.g. D503201F for NOP), not
    the little-endian bytes displayed by GDB (1F2003D5 for NOP).
    """
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise GuestDebuggerError('Enter one ARM64 instruction or exactly 8 hexadecimal digits')
    raw = value.strip()
    if mode == 'hex':
        word_text = raw.lower().replace('_', '')
        if not re.fullmatch(r'(?:0x)?[a-f0-9]{8}', word_text):
            raise GuestDebuggerError('Hex mode requires one 8-digit ARM64 instruction word')
        return struct.pack('<I', int(word_text.removeprefix('0x'), 16))
    elif mode == 'asm':
        # A patch replaces only one instruction, not a block of code. Reject
        # assembler directives, labels and separators as well as expansions.
        if ('\n' in raw or '\r' in raw or ';' in raw or ':' in raw or
                raw.lstrip().startswith('.') or not re.fullmatch(r'[\x20-\x7E]+', raw)):
            raise GuestDebuggerError('Enter exactly one ARM64 instruction without labels or directives')
        if not isinstance(address, int) or address < 0 or address >= 1 << 64 or address % 4:
            raise GuestDebuggerError('ARM64 instruction address must be 4-byte aligned')
        try:
            keystone = _arm64_assembler()
            asm = keystone.Ks(keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN)
            encoded, count = asm.asm(raw, addr=address)
        except (ImportError, OSError) as exc:
            raise GuestDebuggerError('ARM64 assembler unavailable: ' + str(exc)) from exc
        except keystone.KsError as exc:
            raise GuestDebuggerError('ARM64 assembly error: ' + str(exc)) from exc
        if encoded is None or count != 1 or len(encoded) != 4:
            raise GuestDebuggerError('Replacement must assemble to exactly one 4-byte ARM64 instruction')
        patch = bytes(encoded)
        return _validate_relative_target(raw, patch, address)
    else:
        raise GuestDebuggerError('Choose ARM64 assembly or opcode Hex mode')


class EdenGuestDebugger:
    """One serialized, bounded RSP connection to Eden's local guest GDB stub."""

    def __init__(self):
        self._lock = threading.RLock()
        self._socket = None
        self._incoming = bytearray()
        self._state = 'disconnected'
        self._stop_reason = ''
        self._watchpoints = {}
        self._breakpoints = set()   # guest code addresses (GDB Z0)
        self._break_hit = None
        self._hits = []
        self._trace_sequence = 0
        self._trace = {'id': 0, 'state': 'idle'}
        self._trace_cancel = threading.Event()
        self._trace_thread = None
        self._patch_preview = None
        self._patches = {}
        self._memory_session = None

    def _byte(self):
        while not self._incoming:
            block = self._socket.recv(4096)
            if not block:
                raise GuestDebuggerError('Eden closed its GDB connection')
            self._incoming.extend(block)
        item = self._incoming[0]
        del self._incoming[0]
        return item

    def _recv(self):
        while True:
            if self._byte() != ord('$'):
                continue  # acknowledgements + and - are not packets
            packet = bytearray()
            while True:
                b = self._byte()
                if b == ord('#'):
                    break
                packet.append(b)
                if len(packet) > 65536:
                    raise GuestDebuggerError('Oversize GDB packet')
            check = bytes((self._byte(), self._byte()))
            try:
                expected = int(check, 16)
            except ValueError as exc:
                raise GuestDebuggerError('Invalid GDB packet checksum') from exc
            if sum(packet) & 255 != expected:
                self._socket.sendall(b'-')
                raise GuestDebuggerError('Corrupt GDB packet')
            self._socket.sendall(b'+')
            # The remote serial protocol escapes reserved binary characters.
            decoded = bytearray()
            index = 0
            while index < len(packet):
                if packet[index] == ord('}') and index + 1 < len(packet):
                    index += 1
                    decoded.append(packet[index] ^ 0x20)
                else:
                    decoded.append(packet[index])
                index += 1
            reply = decoded.decode('ascii', errors='replace')
            if reply.startswith('E') and re.fullmatch(r'E[0-9a-fA-F]{2}', reply):
                raise GuestDebuggerError('Eden GDB replied with error ' + reply)
            return reply

    def _send(self, command, wait=True):
        packet = command.encode('ascii')
        if len(packet) > 8192:
            raise GuestDebuggerError('Oversize GDB command')
        checksum = sum(packet) & 255
        self._socket.sendall(b'$' + packet + b'#' + f'{checksum:02x}'.encode())
        return self._recv() if wait else ''

    def _monitor_report(self, command):
        """Read Eden GDB monitor text, including both RSP hex and O-packets."""
        first = self._send('qRcmd,' + command.encode('ascii').hex())
        if not first:
            raise GuestDebuggerError('Eden GDB monitor command unavailable: ' + command)
        chunks = []
        reply = first
        for _ in range(64):
            if reply == 'OK':
                return ''.join(chunks)
            if reply.startswith('O') and re.fullmatch(r'[0-9A-Fa-f]*', reply[1:]) and len(reply[1:]) % 2 == 0:
                chunks.append(bytes.fromhex(reply[1:]).decode('utf-8', errors='replace'))
                if sum(map(len, chunks)) > 131072:
                    raise GuestDebuggerError('Eden monitor report is too large')
                reply = self._recv()
                continue
            if not chunks and re.fullmatch(r'[0-9A-Fa-f]+', reply) and len(reply) % 2 == 0:
                return bytes.fromhex(reply).decode('utf-8', errors='replace')
            raise GuestDebuggerError('Invalid Eden GDB monitor response for ' + command)
        raise GuestDebuggerError('Eden GDB monitor output exceeded limit')

    def _module_reports(self):
        try:
            info = self._monitor_report('info')
        except GuestDebuggerError:
            info = self._monitor_report('get info')
        # Eden versions with named modules need no mappings query. Request it
        # only if needed for unlabelled executable Code segments.
        return info

    def _status(self):
        return {'connected': self._socket is not None, 'state': self._state,
                'memory_session': self._memory_session,
                'stop': self._stop_reason, 'architecture': 'aarch64', 'port': 6543,
                'watchpoints': list(self._watchpoints.values()), 'hits': list(self._hits[-16:]),
                'patches': [f'0x{address:X}' for address in self._patches],
                'breakpoints': [f'0x{address:X}' for address in sorted(self._breakpoints)],
                'break_hit': f'0x{self._break_hit:X}' if self._break_hit is not None else None,
                'trace': {key: value for key, value in self._trace.items() if key != 'started_at'}}

    def _stop(self, packet):
        if not packet or packet[0] not in 'STWX':
            raise GuestDebuggerError('Unexpected GDB stop reply: ' + packet[:80])
        self._stop_reason = packet[:160]
        self._state = 'stopped' if packet[0] in 'ST' else 'exited'
        # T05watch:..., rwatch:..., awatch:... are GDB's watchpoint stop reasons.
        match = re.search(r'(?:^T[0-9a-fA-F]{2}|;)(watch|rwatch|awatch):([0-9a-fA-F]+);?', packet)
        if match:
            hit = {'address': '0x' + match.group(2).upper(), 'mode': match.group(1),
                   'stop': packet[:160]}
            self._hits.append(hit)
            self._hits = self._hits[-32:]

    def _poll(self):
        if self._socket is None or self._state != 'running':
            return
        if select.select([self._socket], [], [], 0)[0]:
            try:
                payload = self._socket.recv(4096, socket.MSG_DONTWAIT)
            except BlockingIOError:
                payload = None
            if payload == b'':
                raise ConnectionResetError('Eden GDB disconnected while running')
            if payload:
                self._incoming.extend(payload)
        # A continue packet has a lone '+' acknowledgement. Never block waiting
        # for a stop reply when only that acknowledgement has arrived.
        begin = self._incoming.find(b'$')
        end = self._incoming.find(b'#', begin + 1) if begin >= 0 else -1
        if end >= 0 and len(self._incoming) >= end + 3:
            self._stop(self._recv())

    def _require_stopped(self):
        if self._socket is None:
            raise GuestDebuggerError('Connect to Eden guest GDB first')
        if self._state != 'stopped':
            raise GuestDebuggerError('Pause the guest first (currently ' + self._state + ')')

    def _disconnect(self):
        self._trace_cancel.set()
        if self._trace.get('state') == 'armed':
            self._trace['state'] = 'canceled'
        sock = self._socket
        if sock is None:
            return
        # A gdb stub may have stopped the guest on initial connection.
        try:
            if self._state == 'running' and (self._watchpoints or self._breakpoints):
                sock.sendall(b'\x03')
                self._stop(self._recv())
            if self._state == 'stopped':
                # Never leave a breakpoint behind: nobody would resume the game when it is reached.
                for address in list(self._breakpoints):
                    try:
                        self._send(f'z0,{address:x},4')
                    except (OSError, GuestDebuggerError):
                        pass
                for point in self._watchpoints.values():
                    try:
                        self._send(f'z{point["packet"]},{point["raw_address"]:x},{point["length"]}')
                    except (OSError, GuestDebuggerError):
                        pass
            if self._state == 'stopped':
                self._send('c', wait=False)
                # Wait briefly for the remote packet ACK before closing the
                # socket. Closing immediately can drop the resume command and
                # leave a guest paused at the debugger boundary.
                previous_timeout = sock.gettimeout()
                try:
                    sock.settimeout(0.25)
                    self._byte()
                finally:
                    sock.settimeout(previous_timeout)
        except (OSError, GuestDebuggerError):
            pass
        try:
            sock.close()
        finally:
            self._socket = None
            self._incoming = bytearray()
            self._state = 'disconnected'
            self._breakpoints = set()
            self._break_hit = None
            self._stop_reason = ''
            self._watchpoints.clear()
            self._hits.clear()
            self._patch_preview = None
            self._patches.clear()
            self._memory_session = None

    def close(self):
        with self._lock:
            self._disconnect()


    def request(self, action, args=None):
        args = args or {}
        if action not in ('connect', 'status', 'pause', 'continue', 'step', 'registers', 'disassemble', 'disconnect',
                          'memory_read', 'memory_write',
                          'watch_set', 'watch_remove', 'resolve_address',
                          'trace_start', 'trace_stop', 'patch_preview', 'patch_apply', 'patch_restore',
                          'patch_snapshot', 'patch_saved_apply', 'patch_saved_restore',
                          'patch_saved_inspect', 'module_at', 'resolve_patch_address',
                          'program_identity', 'break_set', 'break_clear'):
            return {'ok': False, 'error': 'Unsupported guest debugger action'}
        with self._lock:
            try:
                if self._trace.get('state') == 'armed' and action in (
                        'pause', 'continue', 'step', 'registers', 'disassemble',
                        'watch_set', 'watch_remove', 'resolve_address',
                        'patch_preview', 'patch_apply', 'patch_restore',
                        'patch_snapshot', 'patch_saved_apply', 'patch_saved_restore',
                        'patch_saved_inspect', 'module_at', 'resolve_patch_address',
                        'program_identity', 'memory_read', 'memory_write'):
                    raise GuestDebuggerError('Auto Trace owns guest GDB; use Stop tracing first')
                result = self._request(action, args)
                return {'ok': True, 'result': result}
            except (OSError, TimeoutError, ValueError, GuestDebuggerError) as exc:
                if isinstance(exc, (OSError, TimeoutError)):
                    self._disconnect()
                return {'ok': False, 'error': str(exc)}

    def _end_armed_trace(self):
        """Release an active one-shot watchpoint and leave the game running.

        Called with _lock held, either after a hit or during an explicit/timeout
        cancellation. A failed GDB cleanup disconnects as a best-effort resume.
        """
        if self._socket is None:
            return
        try:
            if self._state == 'running':
                self._socket.sendall(b'\x03')
                self._stop(self._recv())
            if self._state == 'stopped':
                self._request('watch_remove', {})
                self._request('continue', {})
        except (OSError, TimeoutError, GuestDebuggerError) as exc:
            self._disconnect()
            raise GuestDebuggerError('Could not safely release the guest trace: ' + str(exc)) from exc

    def _start_trace(self, args):
        if self._trace.get('state') == 'armed':
            raise GuestDebuggerError('A guest trace is already running; stop it first')
        if self._watchpoints:
            raise GuestDebuggerError('Remove the manually armed guest watchpoint before Auto Trace')
        if args.get('mode', 'write') not in ('write', 'read', 'access'):
            raise GuestDebuggerError('Auto Trace supports write, read or read/write access')
        width = args.get('length', 4)
        timeout = args.get('timeout_seconds', 60)
        after_hit = args.get('after_hit', 'stop')
        if after_hit not in ('stop', 'continue'):
            raise GuestDebuggerError('After a hit: stop or continue')
        if type(width) is not int or width not in (1, 2, 4, 8):
            raise GuestDebuggerError('Guest trace watch size must be 1, 2, 4 or 8 bytes')
        if type(timeout) is not int or not 1 <= timeout <= 120:
            raise GuestDebuggerError('Auto Trace timeout must be 1–120 seconds')
        initial_state = self._state
        initiated = self._socket is None
        try:
            if initiated:
                self._request('connect', {})
            elif self._state == 'running':
                self._socket.sendall(b'\x03')
                self._stop(self._recv())
            self._require_stopped()
            guest_address = args.get('guest_address')
            if not guest_address:
                resolved = self._request('resolve_address', {
                    'host_aliases': args.get('host_aliases'),
                    'live_raw_hex': args.get('live_raw_hex')})
                guest_address = resolved['addresses'][0]
            if not isinstance(guest_address, str) or not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', guest_address):
                raise GuestDebuggerError('Auto Trace needs a verified or manually entered Switch guest address')
            self._request('watch_set', {'address': guest_address, 'length': width,
                                        'mode': args.get('mode', 'write')})
            armed = next(iter(self._watchpoints.values()))
            self._request('continue', {})
        except (OSError, TimeoutError, ValueError, GuestDebuggerError):
            if initiated:
                self._disconnect()
            elif initial_state == 'running' and self._socket is not None:
                try:
                    self._end_armed_trace()
                except GuestDebuggerError:
                    pass
            elif self._watchpoints and self._state == 'stopped':
                # Preserve a deliberate user pause, but never leave a newly
                # armed watchpoint active after a failed one-shot trace start.
                try:
                    self._request('watch_remove', {})
                except (OSError, GuestDebuggerError):
                    self._disconnect()
            raise
        self._trace_sequence += 1
        trace_id = self._trace_sequence
        self._trace = {'id': trace_id, 'state': 'armed', 'address': armed['address'],
                       'length': width, 'mode': armed['mode'], 'timeout_seconds': timeout,
                       'started_at': time.monotonic(), 'capture': None, 'error': '',
                       'after_hit': after_hit, 'total': 0, 'other': 0, 'since_new': 0, 'by_pc': []}
        self._trace_cancel = threading.Event()
        self._trace_thread = threading.Thread(target=self._trace_loop,
                                             args=(trace_id, self._trace_cancel),
                                             name='Malory-Eden-Guest-Trace', daemon=True)
        self._trace_thread.start()
        return self._status()

    def _stop_trace(self):
        if self._trace.get('state') != 'armed':
            return self._status()
        self._trace_cancel.set()
        try:
            self._end_armed_trace()
            self._trace['state'] = 'canceled'
        except GuestDebuggerError as exc:
            self._trace.update(state='error', error=str(exc))
        return self._status()

    def _trace_loop(self, trace_id, canceled):
        # Independent from Game Mode / the panel lifecycle. In particular, a
        # watchpoint hit MUST NOT leave the guest paused until the user reopens
        # Decky's sidebar and polls for it.
        while not canceled.is_set():
            sock = self._socket
            if sock is None:
                return
            # Wake the moment Eden stops (the game is halted until we answer), not on a 120 ms tick.
            try:
                select.select([sock], [], [], 0.12)
            except (OSError, ValueError):
                pass
            if canceled.is_set():
                return
            with self._lock:
                if self._trace.get('id') != trace_id or self._trace.get('state') != 'armed':
                    return
                try:
                    self._poll()
                    if self._state == 'stopped' and self._at_breakpoint():
                        continue                      # paused at a breakpoint: wait for the user's Continue
                    if self._state == 'stopped':
                        if self._trace.get('after_hit') == 'continue':
                            if self._log_trace_hit():
                                continue
                            return
                        self._finish_trace_hit()
                        return
                    if self._state in ('disconnected', 'exited'):
                        self._trace.update(state='error', error='Guest disconnected during trace')
                        return
                    if time.monotonic() - self._trace['started_at'] >= self._trace['timeout_seconds']:
                        self._trace['state'] = 'timed_out'
                        self._end_armed_trace()
                        return
                except (OSError, TimeoutError, ValueError, GuestDebuggerError) as exc:
                    self._trace.update(state='error', error=str(exc))
                    self._disconnect()
                    return

    def _at_breakpoint(self):
        """Stopped on one of our breakpoints? Then the game stays paused there (not a watch hit)."""
        if self._state != 'stopped' or not self._breakpoints:
            return False
        if self._break_hit is not None:
            return True
        try:
            pc = int(self._request('registers', {})['pc'], 16)
        except (ValueError, KeyError, GuestDebuggerError):
            return False
        if pc in self._breakpoints:
            self._break_hit = pc
            return True
        return False

    def _step_off_breakpoint(self):
        """Lift the breakpoint under the PC, step once, re-arm (else Continue stops on it again)."""
        pc = self._break_hit
        if pc is None or pc not in self._breakpoints or self._state != 'stopped':
            return False
        self._send(f'z0,{pc:x},4')
        self._stop(self._send('s'))
        self._send(f'Z0,{pc:x},4')
        self._break_hit = None
        return True

    KEEP_FULL_HITS = 3        # registers + code captured for an instruction's first hits; later ones only count
    KEEP_MAX_HITS = 500
    KEEP_NO_NEW = 150         # stop when this many hits in a row found no new instruction

    def _log_trace_hit(self):
        """Keep playing: record the hit (grouped by PC) and resume at once. Returns False when the trace ended."""
        trace, stop = self._trace, self._stop_reason
        latest = self._hits[-1] if self._hits and self._hits[-1]['stop'] == stop else None
        if not latest or latest['address'].lower() != trace['address'].lower():
            trace['other'] += 1                       # not our watchpoint (Eden names the address): just resume
            self._request('continue', {})
            return True
        try:
            regs = self._request('registers', {})
            pc = regs['pc']
        except (ValueError, KeyError, GuestDebuggerError) as exc:
            regs, pc = None, 'unknown'
            trace['error'] = 'Cannot read ARM64 registers: ' + str(exc)
        entry = next((e for e in trace['by_pc'] if e['pc'] == pc), None)
        trace['total'] += 1
        if entry is None:
            entry = {'pc': pc, 'count': 0, 'mode': latest['mode'], 'registers': regs['registers'] if regs else None,
                     'instructions': [], 'decoder': '', 'disassembly_address': None}
            try:
                at = max(0, int(pc, 16) - 8 * 4) & ~3
                result = self._request('disassemble', {'address': at, 'count': 30})
                entry.update(instructions=result['instructions'], decoder=result['decoder'],
                             disassembly_address=result['address'])
            except (ValueError, GuestDebuggerError):
                pass
            entry['access'] = self._trace_access(entry['instructions'], pc, regs)
            entry['verified'] = 0
            trace['by_pc'].append(entry)
            trace['since_new'] = 0
        else:
            trace['since_new'] += 1
            if regs and entry['count'] < self.KEEP_FULL_HITS:
                entry['registers'] = regs['registers']
            if regs and not (entry.get('access') or {}).get('confirmed'):
                found = self._trace_access(entry['instructions'], pc, regs)
                if found and (found['confirmed'] or not entry.get('access')):
                    entry['access'] = found
        entry['count'] += 1
        if (entry.get('access') or {}).get('confirmed'):
            entry['verified'] = entry.get('verified', 0) + 1
        trace['capture'] = {'address': latest['address'], 'mode': latest['mode'], 'stop': stop, 'pc': pc,
                            'registers': entry['registers'], 'instructions': entry['instructions'],
                            'decoder': entry['decoder'], 'disassembly_address': entry['disassembly_address'],
                            'access': entry.get('access')}
        if trace['total'] >= self.KEEP_MAX_HITS or trace['since_new'] >= self.KEEP_NO_NEW:
            trace['limit_reason'] = 'max' if trace['total'] >= self.KEEP_MAX_HITS else 'no_new'
            self._end_armed_trace()
            trace['state'] = 'limit'
            return False
        self._request('continue', {})
        return True

    def _trace_access(self, instructions, pc, regs):
        """find_a64_access for the armed trace (regs: a 'registers' reply or a capture holding 'registers')."""
        try:
            registers = (regs or {}).get('registers') or {}
            return find_a64_access(instructions, int(str(pc), 16), registers, int(str(self._trace['address']), 16),
                                   int(self._trace.get('length') or 4), self._trace.get('mode') or 'write')
        except (ValueError, TypeError, KeyError):
            return None

    def _finish_trace_hit(self):
        stop = self._stop_reason
        watch = self._trace['address'].lower()
        latest = self._hits[-1] if self._hits and self._hits[-1]['stop'] == stop else None
        if not latest or latest['address'].lower() != watch:
            # This one-shot trace owns the GDB session. Avoid leaving a game
            # paused after an unrelated stop when Decky's sidebar is closed.
            self._trace.update(state='interrupted', error='Guest stopped without a matching watchpoint; trace released and game resumed')
            try:
                self._end_armed_trace()
            except GuestDebuggerError as exc:
                self._trace.update(state='error', error=str(exc))
            return
        capture = {'address': latest['address'], 'mode': latest['mode'], 'stop': stop,
                   'pc': None, 'registers': None, 'instructions': [], 'decoder': '', 'disassembly_address': None}
        try:
            regs = self._request('registers', {})
            capture['pc'] = regs['pc']
            # Capture the actual guest CPU state while Eden is stopped. Once
            # the one-shot watchpoint resumes, live register reads would refer
            # to later execution and cannot explain the original write.
            capture['registers'] = regs['registers']
            pc = int(regs['pc'], 16)
            # Include preceding instructions: ARM64 watchpoint stop PC can be
            # the following instruction, not necessarily the actual writer.
            for at in (max(0, pc - 8 * 4) & ~3, pc):
                try:
                    result = self._request('disassemble', {'address': at, 'count': 30})
                    capture.update(instructions=result['instructions'], decoder=result['decoder'],
                                   disassembly_address=result['address'])
                    break
                except (ValueError, GuestDebuggerError):
                    continue
        except (ValueError, GuestDebuggerError) as exc:
            capture['warning'] = 'Cannot read ARM64 registers/PC: ' + str(exc)
        if capture['pc'] and capture['registers']:
            capture['access'] = self._trace_access(capture['instructions'], capture['pc'], capture)
        try:
            self._end_armed_trace()
            self._trace.update(state='hit', capture=capture)
        except GuestDebuggerError as exc:
            self._trace.update(state='error', capture=capture, error=str(exc))

    def _request(self, action, args):
        if action == 'connect':
            if self._socket is not None:
                raise GuestDebuggerError('Guest debugger already connected; disconnect before reconnecting')
            # Never accept an arbitrary IP/port from the frontend.
            try:
                self._socket = socket.create_connection(('127.0.0.1', 6543), timeout=2)
            except ConnectionRefusedError as exc:
                raise GuestDebuggerError('Eden GDB is not listening on port 6543. Enable GDB Stub in Eden → General → Debug and launch your game.') from exc
            self._socket.settimeout(3)
            self._incoming = bytearray()
            try:
                supported = self._send('qSupported:xmlRegisters=aarch64')
                if not supported or supported.startswith('E'):
                    raise GuestDebuggerError('Port 6543 did not respond as an Eden GDB stub')
                self._stop(self._send('?'))
                self._memory_session = secrets.token_hex(12)
            except Exception:
                self._disconnect()
                raise
            return self._status()
        if action == 'trace_start':
            return self._start_trace(args)
        if action == 'trace_stop':
            return self._stop_trace()
        if action == 'disconnect':
            self._disconnect()
            return self._status()
        if action == 'status':
            self._poll()
            self._at_breakpoint()
            return self._status()
        if self._socket is None:
            raise GuestDebuggerError('Enable GDB Stub in Eden → General → Debug and start the game first')
        if action == 'pause':
            if self._state == 'running':
                self._socket.sendall(b'\x03')
                self._stop(self._recv())
            return self._status()
        if action == 'continue':
            self._require_stopped()
            self._at_breakpoint()
            self._step_off_breakpoint()
            self._break_hit = None
            self._send('c', wait=False)
            self._state = 'running'
            return self._status()
        if action == 'step':
            self._require_stopped()
            self._at_breakpoint()
            if not self._step_off_breakpoint():
                self._stop(self._send('s'))
            self._break_hit = None
            return self._status()
        if action in ('break_set', 'break_clear'):
            raw = args.get('address')
            if not isinstance(raw, str) or not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', raw):
                raise GuestDebuggerError('Enter a guest code address such as 0x8000ABCD')
            address = int(raw, 16)
            if address % 4:
                raise GuestDebuggerError('ARM64 instructions are 4-byte aligned')
            if action == 'break_clear' and address not in self._breakpoints:
                return self._status()
            was_running = self._state == 'running'
            if was_running:
                self._socket.sendall(b'\x03')
                self._stop(self._recv())
            try:
                if action == 'break_set':
                    answer = self._send(f'Z0,{address:x},4')
                    if answer != 'OK':
                        raise GuestDebuggerError('Eden GDB refused the breakpoint (reply: ' +
                                                 (repr(answer) if answer else 'unsupported packet') + ')')
                    self._breakpoints.add(address)
                else:
                    self._send(f'z0,{address:x},4')
                    self._breakpoints.discard(address)
                    if self._break_hit == address:
                        self._break_hit = None
            finally:
                if was_running:
                    self._send('c', wait=False)
                    self._state = 'running'
            return self._status()
        self._require_stopped()
        if action in ('memory_read', 'memory_write'):
            raw = args.get('address')
            if not isinstance(raw, str) or not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', raw):
                raise GuestDebuggerError('Enter a guest virtual address such as 0x8164BF98')
            address = int(raw, 16)
            if action == 'memory_read':
                count = args.get('length', 128)
                if type(count) is not int or not 1 <= count <= 128:
                    raise GuestDebuggerError('Guest memory pages are limited to 128 bytes')
            else:
                before = args.get('expected_hex')
                after = args.get('new_hex')
                if not isinstance(before, str) or not isinstance(after, str):
                    raise GuestDebuggerError('Original and replacement hex bytes required')
                before, after = re.sub(r'\s+', '', before), re.sub(r'\s+', '', after)
                if not re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,8}', before) or len(before) != len(after) or \
                        not re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,8}', after):
                    raise GuestDebuggerError('Guest edits require matching 1–8 complete hex bytes')
                count = len(before) // 2
                if args.get('starttime') != self._memory_session or not self._memory_session:
                    raise GuestDebuggerError('GDB connection changed; refresh the guest page before editing')
                if any(address < pos + 4 and address + count > pos for pos in self._patches):
                    raise GuestDebuggerError('Tracked instruction patch overlaps this address; use the ARM64 patch manager')
            if address + count > 1 << 64:
                raise GuestDebuggerError('Memory range exceeds 64-bit address space')
            response = self._send(f'm{address:x},{count:x}')
            if not re.fullmatch(r'[0-9a-fA-F]+', response or '') or len(response) != count * 2:
                raise GuestDebuggerError('Could not read the requested guest memory')
            current = bytes.fromhex(response)
            if action == 'memory_read':
                return {'pid': 0, 'starttime': self._memory_session, 'address': f'0x{address:X}',
                        'length': count, 'bytes': list(current), 'region': 'Eden guest virtual memory',
                        'permissions': 'GDB paused', 'space': 'guest'}
            if current != bytes.fromhex(before):
                raise GuestDebuggerError('Guest bytes changed; refresh before editing')
            written = self._send(f'M{address:x},{count:x}:{after.lower()}')
            if written != 'OK':
                raise GuestDebuggerError('Eden refused the guest write: ' + repr(written))
            verified = self._send(f'm{address:x},{count:x}')
            if verified.lower() != after.lower():
                raise GuestDebuggerError('Guest write did not verify; inspect the actual memory')
            return {'address': f'0x{address:X}', 'before': before.upper(), 'after': after.upper(),
                    'length': count, 'verified': True, 'space': 'guest'}
        if action == 'program_identity':
            program_id = program_id_from(self._module_reports())
            if not program_id:
                raise GuestDebuggerError('Eden GDB did not report the current Switch Program ID')
            return {'program_id': program_id}
        if action in ('module_at', 'resolve_patch_address'):
            info = self._module_reports()
            if action == 'module_at':
                value = args.get('address')
                if not isinstance(value, str) or not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', value):
                    raise GuestDebuggerError('A valid ARM64 code address is required')
                try:
                    return locator_at(int(value, 16), info)
                except GuestModuleError as error:
                    if 'executable Code mapping' not in str(error):
                        raise GuestDebuggerError(str(error)) from error
                    try:
                        mappings = self._monitor_report('mappings')
                    except GuestDebuggerError:
                        mappings = self._monitor_report('get mappings')
                    try:
                        return locator_at(int(value, 16), info, mappings)
                    except GuestModuleError as exc:
                        raise GuestDebuggerError(str(exc)) from exc
            locator = args.get('locator')
            try:
                if isinstance(locator, dict) and locator.get('kind') == 'code_mapping':
                    try:
                        mappings = self._monitor_report('mappings')
                    except GuestDebuggerError:
                        mappings = self._monitor_report('get mappings')
                else:
                    mappings = ''
                return {'address': resolve_locator(args.get('program_id'), locator, info, mappings)}
            except GuestModuleError as exc:
                raise GuestDebuggerError(str(exc)) from exc
        if action in ('patch_preview', 'patch_apply', 'patch_restore',
                      'patch_snapshot', 'patch_saved_apply', 'patch_saved_restore',
                      'patch_saved_inspect'):
            if self._watchpoints:
                raise GuestDebuggerError('Remove manual watchpoints before editing ARM64 code')
            # All patch operations are serialized under the GDB connection lock.
            # A guest instruction address is distinct from a host scan alias.
            value = args.get('address')
            if not isinstance(value, str) or not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', value):
                raise GuestDebuggerError('Choose a valid guest ARM64 instruction address')
            address = int(value, 16)
            if address == 0 or address % 4 or address > 0xFFFFFFFFFFFFFFFC:
                raise GuestDebuggerError('Guest instruction must be nonzero and 4-byte aligned')

            def read_word():
                response = self._send(f'm{address:x},4')
                if not re.fullmatch(r'[0-9a-fA-F]{8}', response or ''):
                    raise GuestDebuggerError('Cannot verify live ARM64 instruction bytes: ' + repr(response))
                return bytes.fromhex(response)

            def read_context():
                if address < 16 or address > 0xFFFFFFFFFFFFFFDF:
                    raise GuestDebuggerError('Cannot fingerprint instructions near this address')
                reply = self._send(f'm{address - 16:x},24')
                if not re.fullmatch(r'[0-9a-fA-F]{72}', reply or ''):
                    raise GuestDebuggerError('Cannot read surrounding ARM64 code for safety check')
                return bytes.fromhex(reply)

            if action == 'patch_snapshot':
                saved = self._patches.get(address)
                if not saved or read_word() != saved['after']:
                    raise GuestDebuggerError('Apply an ARM64 edit before saving its patch file')
                current = read_context()
                if current[16:20] != saved['after']:
                    raise GuestDebuggerError('Live code does not match the active patch')
                original_context = current[:16] + saved['before'] + current[20:]
                return {'address': f'0x{address:X}',
                        'original_bytes': saved['before'].hex().upper(),
                        'replacement_bytes': saved['after'].hex().upper(),
                        'context_bytes': original_context.hex().upper(),
                        'context_sha256': hashlib.sha256(original_context).hexdigest()}

            if action in ('patch_saved_apply', 'patch_saved_restore', 'patch_saved_inspect'):
                original = args.get('original_bytes')
                replacement = args.get('replacement_bytes')
                fingerprint = args.get('context_bytes')
                if any(not isinstance(item, str) for item in (original, replacement, fingerprint)) or \
                   not re.fullmatch(r'[0-9a-fA-F]{8}', original) or \
                   not re.fullmatch(r'[0-9a-fA-F]{8}', replacement) or \
                   not re.fullmatch(r'[0-9a-fA-F]{72}', fingerprint):
                    raise GuestDebuggerError('Saved ARM64 patch has invalid instruction or fingerprint bytes')
                before, after, context = bytes.fromhex(original), bytes.fromhex(replacement), bytes.fromhex(fingerprint)
                if before == after or context[16:20] != before:
                    raise GuestDebuggerError('Saved ARM64 patch fingerprint is inconsistent')
                patched_context = context[:16] + after + context[20:]
                if action == 'patch_saved_inspect':
                    current = read_context()
                    state = ('disabled' if current == context else
                             'enabled' if current == patched_context else 'mismatch')
                    return {'address': f'0x{address:X}', 'state': state,
                            'patches': self._status()['patches']}
                applying = action == 'patch_saved_apply'
                expected = context if applying else patched_context
                target = after if applying else before
                current = read_context()
                if current != expected:
                    if current == (patched_context if applying else context):
                        if applying:
                            self._patches[address] = {'before': before, 'after': after}
                        else:
                            self._patches.pop(address, None)
                        return {'address': f'0x{address:X}', 'already_set': True,
                                'after': target.hex().upper(), 'patches': self._status()['patches']}
                    raise GuestDebuggerError('Code fingerprint differs; refusing to patch a possibly different game')
                previous_patch = self._patches.get(address)
                if previous_patch and (previous_patch['before'] != before or previous_patch['after'] != after):
                    raise GuestDebuggerError('A different active patch owns this guest instruction')
                reply = self._send(f'M{address:x},4:{target.hex()}')
                if reply != 'OK':
                    raise GuestDebuggerError('Eden refused saved instruction write: ' + repr(reply))
                verified = read_context()
                if verified != (patched_context if applying else context):
                    raise GuestDebuggerError('Saved instruction write failed readback verification')
                if applying:
                    self._patches[address] = {'before': before, 'after': after}
                else:
                    self._patches.pop(address, None)
                lines, _ = _decode_arm64(target, address)
                return {'address': f'0x{address:X}', 'after': target.hex().upper(),
                        'mnemonic': lines[0]['mnemonic'], 'patches': self._status()['patches']}

            if action == 'patch_preview':
                if address in self._patches:
                    raise GuestDebuggerError('This address has an active patch. Restore it first.')
                if len(self._patches) >= 32:
                    raise GuestDebuggerError('Too many active patches; restore an earlier patch first')
                expected = args.get('expected')
                if not isinstance(expected, str) or not re.fullmatch(r'[0-9a-fA-F]{8}', expected):
                    raise GuestDebuggerError('Select a freshly disassembled ARM64 instruction')
                before = read_word()
                if before != bytes.fromhex(expected):
                    raise GuestDebuggerError('Instruction changed since disassembly; refresh code and retry')
                after = _assemble_arm64_patch(args.get('mode'), args.get('text'), address)
                if before == after:
                    raise GuestDebuggerError('Replacement is identical to the current instruction')
                token = secrets.token_hex(12)
                before_lines, _ = _decode_arm64(before, address)
                after_lines, _ = _decode_arm64(after, address)
                self._patch_preview = {'token': token, 'address': address, 'before': before,
                                       'after': after, 'after_asm': after_lines[0]['mnemonic'],
                                       'expires': time.monotonic() + 60}
                return {'token': token, 'address': f'0x{address:X}',
                        'before': before.hex().upper(), 'after': after.hex().upper(),
                        'before_word': f'0x{struct.unpack("<I", before)[0]:08X}',
                        'after_word': f'0x{struct.unpack("<I", after)[0]:08X}',
                        'before_asm': before_lines[0]['mnemonic'],
                        'after_asm': after_lines[0]['mnemonic']}

            if action == 'patch_apply':
                preview = self._patch_preview
                self._patch_preview = None  # one use even on error
                if not preview or not isinstance(args.get('token'), str) or \
                        not secrets.compare_digest(args['token'], preview['token']) or \
                        preview['address'] != address or preview['expires'] < time.monotonic():
                    raise GuestDebuggerError('Patch preview has expired. Preview again before applying.')
                if address in self._patches or read_word() != preview['before']:
                    raise GuestDebuggerError('ARM64 code changed. Redisassemble and prepare a fresh patch.')
                result = self._send(f'M{address:x},4:{preview["after"].hex()}')
                if result != 'OK':
                    raise GuestDebuggerError('Eden GDB refused ARM64 code write: ' + repr(result))
                if read_word() != preview['after']:
                    raise GuestDebuggerError('ARM64 write did not verify. Inspect live code before retrying.')
                self._patches[address] = {'before': preview['before'], 'after': preview['after']}
                return {'address': f'0x{address:X}', 'before': preview['before'].hex().upper(),
                        'after': preview['after'].hex().upper(), 'mnemonic': preview['after_asm'],
                        'patched': True, 'notice': 'Memory readback verified; JIT execution is not guaranteed.'}

            saved = self._patches.get(address)
            if not saved:
                raise GuestDebuggerError('No saved original instruction at this address in this GDB session')
            if read_word() != saved['after']:
                raise GuestDebuggerError('Patched instruction changed. Refusing to overwrite newer guest code.')
            result = self._send(f'M{address:x},4:{saved["before"].hex()}')
            if result != 'OK' or read_word() != saved['before']:
                raise GuestDebuggerError('Could not verify original ARM64 instruction restore')
            del self._patches[address]
            restored_lines, _ = _decode_arm64(saved['before'], address)
            return {'address': f'0x{address:X}', 'before': saved['after'].hex().upper(),
                    'after': saved['before'].hex().upper(), 'mnemonic': restored_lines[0]['mnemonic'],
                    'restored': True}
        if action == 'resolve_address':
            # Eden's official GDB monitor "fastmem" reports the debugged guest
            # process's actual host fastmem range. Translate *known host mmap
            # aliases* relative to that base, then verify the live guest bytes
            # via RSP before presenting an address to the Watch/Code inputs.
            # Physical HostMemory offsets are never used as guest addresses.
            aliases = args.get('host_aliases')
            raw = args.get('live_raw_hex')
            if not isinstance(aliases, list) or not 1 <= len(aliases) <= 16:
                raise GuestDebuggerError('No verified writable Eden host alias to resolve')
            if not isinstance(raw, str) or not re.fullmatch(r'[0-9a-fA-F]{2}(?:[0-9a-fA-F]{2}){0,7}', raw):
                raise GuestDebuggerError('A fresh 1–8-byte Eden result is required for address verification')
            expected = bytes.fromhex(raw)
            reply = self._send('qRcmd,' + 'fastmem'.encode('ascii').hex())
            if not re.fullmatch(r'[0-9a-fA-F]{2,1024}', reply) or len(reply) % 2:
                raise GuestDebuggerError('Eden GDB fastmem monitor unavailable; no guest address was guessed')
            output = bytes.fromhex(reply).decode('utf-8', 'replace')
            width_match = re.search(r'Region bits:\s*(\d+)', output)
            range_match = re.search(r'Host address:\s*(0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)', output)
            if 'not enabled' in output.lower():
                raise GuestDebuggerError('Eden guest fastmem is disabled; cannot translate host aliases')
            if not width_match or not range_match:
                raise GuestDebuggerError('Eden GDB did not provide a usable fastmem mapping')
            bits = int(width_match.group(1))
            base, end = (int(item, 16) for item in range_match.groups())
            if bits < 32 or bits > 48 or end - base + 1 != (1 << bits):
                raise GuestDebuggerError('Inconsistent Eden fastmem range; refusing an unverified translation')
            candidates = []
            for text in aliases:
                if not isinstance(text, str) or not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', text):
                    continue
                host = int(text, 16)
                if not base <= host or host + len(expected) - 1 > end:
                    continue
                guest_va = host - base
                if guest_va in candidates:
                    continue
                try:
                    guest_reply = self._send(f'm{guest_va:x},{len(expected):x}')
                    if bytes.fromhex(guest_reply) != expected:
                        continue
                except (ValueError, GuestDebuggerError):
                    continue
                candidates.append(guest_va)
                if len(candidates) >= 8:
                    break
            if not candidates:
                raise GuestDebuggerError('No Eden guest alias matched this scan hit; address left blank')
            return {'addresses': [f'0x{x:X}' for x in candidates],
                    'verified': True, 'region_bits': bits, 'source': 'Eden GDB fastmem + live byte readback'}
        if action == 'watch_set':
            if self._watchpoints:
                raise GuestDebuggerError('Remove the active guest watchpoint before setting another')
            value = args.get('address')
            if not isinstance(value, str) or not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', value):
                raise GuestDebuggerError('Enter a Switch guest virtual address (0x...), not HostMemory +0x offset')
            address = int(value, 16)
            width = args.get('length')
            mode = args.get('mode')
            if type(width) is not int or width not in (1, 2, 4, 8) or address % width:
                raise GuestDebuggerError('Watch length must be 1/2/4/8 bytes, naturally aligned')
            if mode not in ('write', 'read', 'access'):
                raise GuestDebuggerError('Watch mode must be write, read, or access')
            kind = {'write': 2, 'read': 3, 'access': 4}[mode]
            answer = self._send(f'Z{kind},{address:x},{width}')
            if answer != 'OK':
                raise GuestDebuggerError('Eden GDB refused guest ' + mode + ' watchpoint (reply: ' +
                                         (repr(answer) if answer else 'unsupported packet') + ')')
            self._watchpoints[address] = {'address': f'0x{address:X}', 'raw_address': address,
                                          'length': width, 'mode': mode, 'packet': kind}
            return self._status()
        if action == 'watch_remove':
            if not self._watchpoints:
                return self._status()
            for key, point in list(self._watchpoints.items()):
                answer = self._send(f'z{point["packet"]},{key:x},{point["length"]}')
                if answer != 'OK':
                    raise GuestDebuggerError('Eden GDB could not remove watchpoint: ' + repr(answer))
                del self._watchpoints[key]
            return self._status()
        if action == 'registers':
            reply = self._send('g')
            if not re.fullmatch(r'[0-9a-fA-F]+', reply) or len(reply) % 2:
                raise GuestDebuggerError('Eden returned an unsupported register format')
            raw = bytes.fromhex(reply)
            if len(raw) < 33 * 8:
                raise GuestDebuggerError('Not enough AArch64 registers returned by Eden')
            regs = {f'X{i}': f'0x{struct.unpack_from("<Q", raw, i * 8)[0]:016X}' for i in range(31)}
            regs['SP'] = f'0x{struct.unpack_from("<Q", raw, 31 * 8)[0]:016X}'
            regs['PC'] = f'0x{struct.unpack_from("<Q", raw, 32 * 8)[0]:016X}'
            return {'registers': regs, 'pc': regs['PC'], 'state': self._state}
        if action == 'disassemble':
            at = args.get('address')
            if at is None or str(at).strip().lower() in ('', 'pc'):
                regs = self._request('registers', {})
                at = regs['pc']
            if not isinstance(at, (str, int)) or len(str(at)) > 20:
                raise GuestDebuggerError('Invalid guest ARM64 address')
            address = int(at, 0) if isinstance(at, str) else at
            if address < 0 or address > 0xFFFFFFFFFFFFFFFF or address % 4:
                raise GuestDebuggerError('Guest ARM64 PC must be a 4-byte aligned address')
            count = args.get('count', 30)
            if type(count) is not int or not 1 <= count <= 30:
                raise GuestDebuggerError('Read 1–30 ARM64 instructions')
            reply = self._send(f'm{address:x},{count * 4:x}')
            if not re.fullmatch(r'[0-9a-fA-F]+', reply) or len(reply) % 8:
                raise GuestDebuggerError('Could not read guest code at 0x%X' % address)
            payload = bytes.fromhex(reply)
            if len(payload) != count * 4:
                raise GuestDebuggerError('Short guest code read')
            lines, engine = _decode_arm64(payload, address)
            return {'instructions': lines, 'address': f'0x{address:X}', 'decoder': engine}
        raise GuestDebuggerError('Unsupported guest command')


class EdenGDBBootBridge:
    """Keep one RSP client connected and release Eden's initial debug stop.

    Only the initial attach stop is automatically continued. Later breakpoints
    and watchpoint stops always stay available to the actual debugger.
    """

    def __init__(self, guest, eden_present, interval=0.75):
        self.guest = guest
        self.eden_present = eden_present
        self.interval = interval
        self._stop_event = threading.Event()
        self._thread = None
        self._last_failure = 0.0
        self._notice = 'Waiting for Eden GDB on localhost:6543'

    @property
    def notice(self):
        return self._notice

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop,
                                        name='Malory-Eden-GDB-Bridge', daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        thread = self._thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=4)

    def tick(self):
        """One testable iteration; do nothing if Eden is absent."""
        if not self.eden_present():
            self._notice = 'Waiting for an Eden process'
            return
        current = self.guest.request('status')
        if not current.get('ok'):
            self._notice = str(current.get('error') or 'GDB connection unavailable')
            return
        state = current['result']['state']
        if state != 'disconnected':
            self._notice = ('Eden ARM64 GDB: ' + state)
            return
        if time.monotonic() - self._last_failure < 3.0:
            return
        reply = self.guest.request('connect')
        if not reply.get('ok'):
            self._last_failure = time.monotonic()
            self._notice = str(reply.get('error') or 'Eden GDB unavailable')
            return
        state = reply['result']['state']
        if state == 'stopped':
            resumed = self.guest.request('continue')
            if not resumed.get('ok'):
                self._notice = str(resumed.get('error') or 'Could not resume Eden')
                return
            self._notice = 'Eden connected and initial GDB stop resumed'
        else:
            self._notice = 'Eden GDB connected: ' + state

    def _loop(self):
        while not self._stop_event.wait(self.interval):
            try:
                self.tick()
            except Exception as exc:
                self._notice = 'Eden bridge: ' + str(exc)
