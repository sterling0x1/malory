"""Malory GBA debugger backend for mGBA and VBA-M. GPL-3.0-or-later.

Both emulators ship a GDB remote stub; this module is the client. It deliberately mirrors
``malory_azahar_gdb.AzaharDebugger`` (same ``request(action, args)`` envelope, same action
names and result shapes) so a shared front end can drive either, and it keeps GBA guest
addresses (ROM 0x08000000, EWRAM 0x02000000, IWRAM 0x03000000, I/O 0x04000000) separate from
anything in the emulator's host process.

What each stub really does (read from source; the mGBA column was also exercised against a real
headless mGBA build in tests/test_gba_debug_mgba.py):

                         mGBA (src/debugger/gdb-stub.c)      VBA-M (src/core/gba/gbaRemote.cpp)
  default port           2345                                55555
  start it               Tools > Start GDB server...          Debug > GDB > Break into GDB (wx),
                         (or mgba --gdb)                      or vbam -G tcp:55555
  Ctrl-C (0x03) pause    YES (replies S02)                    NO - the stub only runs while the
                                                              game is already stopped
  'g' reply              r0-r14, pc, cpsr (136 hex)           r0-r14, pc, 8 FP stubs, fps, cpsr
  stop reply             S02 / S05 / T05<reason>;             T05 + every register inline
                         reason = watch|rwatch|awatch:addr    (no address for watchpoints) and
                         hwbreak: (bare S05 when the user     'O' console packets before it
                         picked a non-standard write mode)
  watch width            ignored: watches the FIRST byte      honoured: one break per byte
                         only (any access covering it hits)
  write watch fires      only when the value CHANGES          on every write
                         ("Standard GDB" mode)
  Z0/Z1 breakpoint       any mode                             armed for the CPU's CURRENT
                                                              ARM/Thumb mode only
  reported PC            address of the NEXT instruction (both; interpreters, no JIT skid)
  M / X writes           also patch ROM (GBAPatch8)           also patch ROM (direct write to its ROM buffer)
  max read / write       512 bytes                            ~1000-char packets
  initial '?' reply      S02                                  S05 (no registers)
  breakpoint stop PC     the breakpoint address (both)        the breakpoint address (before it runs)

Findings from building and running both stubs (mGBA master 39a3d93; VBA-M v2.2.3 release and master a536833,
headless drivers in tests/fixtures/gba/):
  * VBA-M's 'g', 'm' (2+ bytes) and, in v2.2.3, its stop replies use snprintf(s, sizeof(buffer), ...) with a
    moving pointer. Builds with _FORTIFY_SOURCE (default on Debian/Ubuntu/Arch/Fedora toolchains) abort with
    "buffer overflow detected". Upstream-style builds without it work. The client cannot detect this safely.
  * v2.2.x runs the CPU through gbaEmulate(), which loops until a frame is complete; in the headless driver a
    breakpoint then re-triggers instead of reaching the stub. Calling CPULoop() directly (the pre-2.2 entry
    point) behaves as the source describes. Whether the VBA-M GUI shows this is UNVERIFIED.

Because both emulators interpret the ARM7TDMI, the instruction that touched a watched address
is the one executed just before the reported PC; ``locate_access`` still verifies the effective
address from the stop registers and marks the result unconfirmed when it cannot.
"""
from __future__ import annotations

import base64
import os
import re
import select
import socket
import threading
import time

from malory_patch_library import PatchLibrary, PatchLibraryError, game_key, word_digits
from malory_azahar_gdb import (assemble_arm, cpsr_flags, decode_arm, format_registers,  # noqa: F401
                                   locate_access, _capstone, GAME_REPLACED_NOTE)

WATCH_TYPES = {'write': 2, 'read': 3, 'access': 4}
ROM_BASE, ROM_SIZE = 0x08000000, 0x02000000       # 32 MiB window; mirrors at 0x0A/0x0C
EWRAM, EWRAM_SIZE = 0x02000000, 0x40000
IWRAM, IWRAM_SIZE = 0x03000000, 0x8000
REG_NAMES = [f'r{i}' for i in range(13)] + ['sp', 'lr', 'pc']

PROFILES = {
    'mgba': {
        'label': 'mGBA', 'port': 2345, 'interrupt': True, 'read_chunk': 512, 'write_chunk': 256,
        'watch_width': False, 'rom_writes': True, 'mode_locked_breaks': False,
        'enable': 'In mGBA open Tools > Start GDB server..., leave the port at 2345 and press Start '
                  '(keep "Standard GDB" for write watchpoints), then connect.',
    },
    'vbam': {
        'label': 'VBA-M', 'port': 55555, 'interrupt': False, 'read_chunk': 256, 'write_chunk': 200,
        'watch_width': True, 'rom_writes': True, 'mode_locked_breaks': True, 'fortify_guard': True,
        'enable': 'In VBA-M choose the GDB submenu > Break into GDB (port 55555, set with Configure port...); '
                  'the game halts until Malory connects. Or start it with vbam -G tcp:55555.',
    },
}


def gba_stub_owned_by(pid: int, port: int) -> bool:
    """Fail closed unless the selected emulator PID owns localhost's GDB port.

    Multiple emulators can run simultaneously. Connecting to an unrelated GDB
    stub would let a patch modify the wrong game's RAM or ROM. Linux exposes
    socket ownership through read-only /proc/net/tcp{,6} and /proc/PID/fd.
    """
    if type(pid) is not int or pid <= 1 or type(port) is not int or not 1 <= port <= 65535:
        return False
    inodes = set()
    try:
        for table in ('/proc/net/tcp', '/proc/net/tcp6'):
            try:
                with open(table, encoding='ascii') as stream:
                    next(stream)
                    for line in stream:
                        parts = line.split()
                        if len(parts) >= 10 and parts[3] == '0A' and int(parts[1].split(':')[-1], 16) == port:
                            inodes.add(parts[9])
            except (OSError, ValueError):
                continue
        if not inodes:
            return False
        # /proc/self is reliable even in managed PID namespaces whose visible
        # numeric /proc/PID symlink is not the same namespace as os.getpid().
        fd_dir = '/proc/self/fd' if pid == os.getpid() else f'/proc/{pid}/fd'
        with os.scandir(fd_dir) as entries:
            for entry in entries:
                try:
                    target = os.readlink(entry.path)
                except (OSError, ValueError):
                    continue
                if target.startswith('socket:[') and target[8:-1] in inodes:
                    return True
    except (OSError, ValueError):
        return False
    return False



# --------------------------------------------------- VBA-M fortified-build guard
_FORTIFY_IMPORTS = (b'__snprintf_chk', b'__vsnprintf_chk', b'__sprintf_chk', b'__vsprintf_chk')


def elf_fortify_imports(path, limit=256 << 20):
    """Return the fortified-libc imports of an ELF64 executable (empty list: none, None: unreadable).

    VBA-M's GDB stub passes a moving pointer with the full buffer size to snprintf. On a build with
    _FORTIFY_SOURCE (the default on Debian/Ubuntu/Arch/Fedora toolchains) glibc then aborts the whole
    emulator on the first reply. Reading the dynamic symbol table is cheap and never touches the process.
    """
    import struct
    try:
        with open(path, 'rb') as handle:
            head = handle.read(64)
            if len(head) < 64 or head[:4] != b'\x7fELF' or head[4] != 2 or head[5] != 1:
                return None
            shoff, = struct.unpack_from('<Q', head, 0x28)
            shentsize, shnum = struct.unpack_from('<HH', head, 0x3A)
            if not shoff or shnum > 512 or shentsize < 64:
                return None
            handle.seek(shoff)
            table = handle.read(shentsize * shnum)
            sections = [struct.unpack_from('<IIQQQQIIQQ', table, i * shentsize) for i in range(shnum)]
            found = set()
            for name, kind, _flags, _addr, offset, size, link, *_ in sections:
                if kind != 11 or link >= shnum or size > limit:        # SHT_DYNSYM
                    continue
                strings = sections[link]
                handle.seek(strings[4])
                names = handle.read(min(strings[5], limit))
                for want in _FORTIFY_IMPORTS:
                    if want + b'\0' in names or names.endswith(want):
                        found.add(want.decode())
            return sorted(found)
    except (OSError, struct.error, ValueError):
        return None


def vbam_fortified(pid):
    """True / False when the running VBA-M executable can be read, None when it cannot."""
    return None if type(pid) is not int or pid <= 1 else (lambda r: None if r is None else bool(r))(
        elf_fortify_imports(f'/proc/{pid}/exe'))


_LOADER = re.compile(r'^(ld-.*\.so.*|ld\.so.*|ld-linux.*|ld64.*|lib(c|musl).*\.so.*)$')
_VBAM_NAME = re.compile(r'visualboyadvance|vbam|vba-m|vba_m', re.I)


def vbam_build_state(pid):
    """'fortified' | 'clean' | 'unknown' for the VBA-M process, from files only (nothing is sent to it).

    Packaged builds are often started through a bundled dynamic loader (AppImage/sharun/Flatpak launchers), so
    /proc/PID/exe is then the loader, which has no fortify imports and would wrongly look clean. The real
    program is found among the file-backed mappings by name, and 'unknown' is returned when nothing
    trustworthy can be read: callers must treat 'unknown' as unsafe.
    """
    if type(pid) is not int or pid <= 1:
        return 'unknown'
    paths = []
    try:
        exe = os.readlink(f'/proc/{pid}/exe').removesuffix(' (deleted)')
        if not _LOADER.match(os.path.basename(exe)):
            paths.append(f'/proc/{pid}/exe')
        elif _VBAM_NAME.search(exe):
            paths.append(exe)
    except OSError:
        pass
    try:
        with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as handle:
            for line in handle:
                parts = line.split(None, 5)
                if len(parts) == 6 and parts[5].startswith('/') and _VBAM_NAME.search(os.path.basename(parts[5].strip())):
                    path = parts[5].strip().removesuffix(' (deleted)')
                    if path not in paths:
                        paths.append(path)
    except OSError:
        pass
    verdicts = [elf_fortify_imports(path) for path in paths]
    if any(v for v in verdicts if v is not None):
        return 'fortified'
    if verdicts and all(v is not None for v in verdicts):
        return 'clean'
    return 'unknown'


class GbaDebugError(RuntimeError):
    pass


class PatchConflict(GbaDebugError):
    """The target changed at the write boundary; never report this as a staged success."""


# ---------------------------------------------------------------- packet parsing
def _le32(hexstr):
    return int.from_bytes(bytes.fromhex(hexstr), 'little')


def parse_gba_registers(packet):
    """Decode a 'g' reply from either stub into {r0..r12, sp, lr, pc, cpsr}."""
    if not re.fullmatch(r'[0-9a-fA-F]+', packet or ''):
        raise GbaDebugError('Unexpected register packet from the emulator')
    count = len(packet)
    if count == 17 * 8:                    # mGBA: r0-r14, pc, cpsr
        cpsr_at = 16 * 8
    elif count >= 16 * 8 + 8 * 24 + 8 + 8:  # VBA-M: ..., f0-f7 (24 hex each), fps, cpsr
        cpsr_at = 16 * 8 + 8 * 24 + 8
    else:
        raise GbaDebugError(f'Unrecognised register packet ({count} hex digits)')
    regs = {name: _le32(packet[i * 8:i * 8 + 8]) for i, name in enumerate(REG_NAMES)}
    regs['cpsr'] = _le32(packet[cpsr_at:cpsr_at + 8])
    return regs


def parse_stop(packet):
    """Classify an RSP stop reply.

    Returns {'kind': 'exit'|'stop', 'signal': int, 'reason': watch|break|interrupt|trap,
             'mode': watch|rwatch|awatch|None, 'address': int|None, 'registers': {...}|None}."""
    if not packet or packet[0] not in 'STWX':
        raise GbaDebugError('Unexpected stop reply: ' + (packet or '')[:60])
    if packet[0] in 'WX':
        return {'kind': 'exit', 'signal': 0, 'reason': 'exit', 'mode': None, 'address': None, 'registers': None}
    signal = int(packet[1:3], 16) if re.fullmatch(r'[0-9a-fA-F]{2}', packet[1:3] or '') else 5
    info = {'kind': 'stop', 'signal': signal, 'mode': None, 'address': None, 'registers': None,
            'reason': 'interrupt' if signal == 2 else 'trap'}
    if packet[0] == 'T':
        raw = {}
        for key, value in re.findall(r'([0-9A-Za-z_]+):([^;]*);', packet[3:]):
            if key in ('watch', 'rwatch', 'awatch'):
                if re.fullmatch(r'[0-9a-fA-F]+', value):
                    info['mode'], info['address'], info['reason'] = key, int(value, 16), 'watch'
            elif key in ('hwbreak', 'swbreak'):
                info['reason'] = 'break'
            elif re.fullmatch(r'[0-9a-fA-F]{2}', key) and re.fullmatch(r'(?:[0-9a-fA-F]{2}){4}', value):
                raw[int(key, 16)] = _le32(value)
        if 15 in raw and 25 in raw:        # VBA-M sends the register file inline
            regs = {}
            for i, name in enumerate(REG_NAMES):
                if i in raw:
                    regs[name] = raw[i]
            regs['cpsr'] = raw[25]
            if len(regs) == len(REG_NAMES) + 1:
                info['registers'] = regs
    return info


def is_console_packet(packet):
    """VBA-M interleaves 'O<hex>' console lines; a real reply never looks like this."""
    return bool(re.fullmatch(r'O(?:[0-9a-fA-F]{2})+', packet or ''))


# ------------------------------------------------------------ patch/export helpers
def rom_offset(address):
    """Offset of a GBA ROM address inside the .gba file, or None."""
    region = address >> 24
    if region in (0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D):
        return address & 0x01FFFFFF
    return None


def build_ips(records):
    """IPS patch bytes for [(file_offset, bytes), ...]. Both mGBA and VBA-M auto-load name.ips."""
    out = bytearray(b'PATCH')
    for offset, data in sorted(records):
        if offset > 0xFFFFFF or not data or len(data) > 0xFFFF:
            raise GbaDebugError('Patch is outside the IPS format limits')
        if offset == 0x454F46:  # 'EOF' lookalike offset; shift is not allowed, refuse
            raise GbaDebugError('This offset collides with the IPS end marker')
        out += offset.to_bytes(3, 'big') + len(data).to_bytes(2, 'big') + bytes(data)
    out += b'EOF'
    return bytes(out)


class GbaDebugger:
    """One serialized RSP connection to mGBA's or VBA-M's GDB stub."""

    LOOKBACK = 4
    MAX_CONTINUOUS_HITS = 500

    def __init__(self, emulator='mgba', service=None, port=None, host='127.0.0.1', patch_dir=None):
        if emulator not in PROFILES:
            raise ValueError('Unsupported emulator')
        self.emulator = emulator
        self.profile = PROFILES[emulator]
        self.service = service
        self.patch_dir = patch_dir
        self.host = host
        self.port = int(port or self.profile['port'])
        self._lock = threading.RLock()
        self._socket = None
        self._incoming = bytearray()
        self._state = 'disconnected'
        self._stop_reason = ''
        self._stop_pc = None
        self._stop = None
        self._trace = {'state': 'idle'}
        self._hits = []
        self._patches = {}
        self._breaks = {}
        self._regs = None
        self._console = []
        self._pending = []

    # ----------------------------------------------------------- transport
    def _byte(self):
        while not self._incoming:
            block = self._socket.recv(4096)
            if not block:
                raise ConnectionResetError(self.profile['label'] + ' closed the GDB connection')
            self._incoming.extend(block)
        item = self._incoming[0]
        del self._incoming[0]
        return item

    def _packet(self):
        """Read one checksummed packet (skipping '+'/'-'), acknowledge it, return its payload."""
        while True:
            if self._byte() != ord('$'):
                continue
            packet = bytearray()
            while True:
                b = self._byte()
                if b == ord('#'):
                    break
                packet.append(b)
                if len(packet) > 20000:
                    raise GbaDebugError('Oversize GDB packet')
            check = bytes((self._byte(), self._byte()))
            if sum(packet) & 255 != int(check, 16):
                self._socket.sendall(b'-')
                raise GbaDebugError('Corrupt GDB packet')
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

    def _recv(self):
        """Next real reply; console 'O' packets (VBA-M) are collected and skipped."""
        while True:
            packet = self._packet()
            if is_console_packet(packet):
                try:
                    self._console.append(bytes.fromhex(packet[1:]).decode('utf-8', 'replace').strip())
                    self._console = self._console[-8:]
                except ValueError:
                    pass
                continue
            return packet

    def _send(self, command, wait=True, expect_stop=False):
        data = command.encode('ascii')
        self._socket.sendall(b'$' + data + b'#' + f'{sum(data) & 255:02x}'.encode())
        if not wait:
            return ''
        while True:
            reply = self._recv()
            # A watchpoint can fire just as we interrupt, leaving a stray stop reply ahead of the
            # real answer. Hex data and 'OK' never look like one, so skip it (keeping real hits).
            if not expect_stop and re.match(r'[ST][0-9a-fA-F]{2}', reply or ''):
                try:
                    info = parse_stop(reply)
                except GbaDebugError:
                    info = None
                if info and info['reason'] == 'watch':
                    self._pending.append({'mode': info['mode'], 'address': info['address'], 'reason': 'watch'})
                continue
            break
        if re.fullmatch(r'E ?[0-9a-fA-F]{2}', reply):
            raise GbaDebugError(f"{self.profile['label']} GDB replied {reply} to {command[:12]}")
        return reply

    def _stopped(self, packet):
        info = parse_stop(packet)
        if info['kind'] == 'exit':
            self._state, self._stop_reason, self._stop = 'exited', 'Game exited', None
            return None
        self._state = 'stopped'
        self._stop = info
        self._stop_reason = packet[:160]
        self._regs = info['registers']
        if self._regs is None:
            try:
                self._regs = self._read_registers()
            except (GbaDebugError, OSError):
                self._regs = None
        self._stop_pc = self._regs['pc'] if self._regs else None
        return {'mode': info['mode'], 'address': info['address'], 'reason': info['reason']}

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
                raise ConnectionResetError(self.profile['label'] + ' closed the GDB connection')
            self._incoming.extend(block)
        begin = self._incoming.find(b'$')
        end = self._incoming.find(b'#', begin + 1) if begin >= 0 else -1
        if end >= 0 and len(self._incoming) >= end + 3:
            hit = self._stopped(self._recv())
            return {} if hit is None else hit
        return None

    def _require(self):
        if self._socket is None:
            raise GbaDebugError(f"Connect to {self.profile['label']} first. " + self.profile['enable'])

    def _cannot_interrupt(self):
        return GbaDebugError(
            "VBA-M's GDB stub cannot be interrupted remotely, so Malory can only work while the game is "
            'stopped. Choose GDB > Break into GDB in VBA-M, then try again.')

    def _pause(self):
        """Stop a running game. Returns True when it was running."""
        self._require()
        if self._state == 'stopped':
            return False
        if not self.profile['interrupt']:
            raise self._cannot_interrupt()
        self._socket.sendall(b'\x03')
        hit = self._wait_stop(3)
        if hit and hit.get('reason') == 'watch':
            # A watchpoint beat our interrupt; keep it and swallow the stub's trailing S02.
            self._pending.append(hit)
            self._drain_trailing_stop()
        return True

    def _drain_trailing_stop(self):
        self._socket.settimeout(0.25)
        try:
            self._recv()
        except (socket.timeout, TimeoutError):
            pass
        finally:
            self._socket.settimeout(5)

    def _ensure_stopped(self, what):
        if self._state == 'stopped':
            return False
        if self._state == 'running' and not self.profile['interrupt']:
            raise GbaDebugError(f"{what}: VBA-M cannot be paused remotely. Choose GDB > Break into GDB in VBA-M first.")
        return self._pause()

    def _continue(self):
        self._require()
        if self._state != 'stopped':
            return
        self._send('c', wait=False)
        self._await_ack()
        self._state = 'running'
        self._stop_pc = None
        self._regs = None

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
                        return
                    del self._incoming[0]
                    continue
                block = self._socket.recv(4096)
                if not block:
                    raise ConnectionResetError(self.profile['label'] + ' closed the GDB connection')
                self._incoming.extend(block)
        except socket.timeout:
            pass
        finally:
            self._socket.settimeout(5)

    def _close(self):
        sock, self._socket = self._socket, None
        self._incoming = bytearray()
        self._state = 'disconnected'
        self._stop = None
        self._stop_pc = None
        self._regs = None
        self._pending = []
        self._breaks = {}
        # Original bytes from a past game are never safe to restore into a
        # subsequent ROM, even when the emulator keeps its Linux PID.
        self._patches = {}
        self._hits = []
        if self._trace.get('state') in ('armed', 'stopping'):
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
            return {'ok': False, 'error': 'Unsupported GBA debugger request'}
        with self._lock:
            try:
                return {'ok': True, 'result': handler(args)}
            except (ConnectionError, socket.timeout, TimeoutError) as exc:
                self._close()
                hint = ''
                if self.emulator == 'vbam':
                    hint = (' VBA-M may have crashed: some Linux builds abort inside the GDB stub '
                            '("buffer overflow detected" from _FORTIFY_SOURCE). Restart VBA-M; if it repeats, '
                            'use a build compiled without that option.')
                return {'ok': False, 'error': f"Lost the {self.profile['label']} GDB connection: {exc}.{hint}"}
            except (GbaDebugError, ValueError, OSError) as exc:
                return {'ok': False, 'error': str(exc)}

    def close(self):
        with self._lock:
            if self._socket:
                try:
                    self._do_disconnect({})
                except Exception:
                    self._close()

    def _capabilities(self):
        p = self.profile
        return {'interrupt': p['interrupt'], 'rom_writes': p['rom_writes'], 'watch_width': p['watch_width'],
                'mode_locked_breaks': p['mode_locked_breaks'], 'architecture': 'ARM7TDMI (ARMv4T, ARM+Thumb)',
                'address_space': 'GBA guest'}

    def _status(self):
        return {'connected': self._socket is not None, 'state': self._state, 'port': self.port,
                'emulator': self.emulator, 'label': self.profile['label'],
                'stop': self._stop_reason, 'stop_reason': (self._stop or {}).get('reason'),
                'pc': f'0x{self._stop_pc:08X}' if self._stop_pc is not None else None,
                'trace': self._trace_view(), 'hits': self._hits[-8:],
                'patches': [f'0x{a:08X}' for a in self._patches],
                'breakpoints': [f'0x{a:08X}' for a in self._breaks],
                'capabilities': self._capabilities(), 'console': self._console[-3:],
                'enable': self.profile['enable'],
                'note': 'GBA code runs in an interpreter: the instruction that touched the address is the one '
                        'executed just before the reported PC, and it is shown with a check mark once its '
                        'effective address matches the registers.'}

    def _trace_view(self):
        view = {k: v for k, v in self._trace.items() if k not in ('point', 'started', 'by_pc')}
        if 'by_pc' in self._trace:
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
                raise GbaDebugError(f"Lost the {self.profile['label']} GDB connection: {exc}") from exc
        return self._status()

    def _do_connect(self, args):
        if self._socket is not None:
            return self._status()
        port = int(args.get('port') or self.port)
        if not 1 <= port <= 65535:
            raise ValueError('Invalid GDB port')
        if self.profile.get('fortify_guard') and not args.get('allow_fortified') and type(args.get('pid')) is int:
            build = vbam_build_state(args.get('pid'))
            if build == 'fortified':
                raise GbaDebugError(
                    'This VBA-M build uses glibc buffer checking (_FORTIFY_SOURCE). Its GDB stub has a bug that makes '
                    'glibc abort the whole emulator on the first reply, so Malory will not connect and risk your '
                    'game. Use Native mode instead (no GDB), mGBA, or a VBA-M built without _FORTIFY_SOURCE.')
            if build == 'unknown':
                raise GbaDebugError(
                    'Malory cannot read this VBA-M executable to check that its GDB stub is safe (AppImage and '
                    'Flatpak builds are often launched through a loader). VBA-M\'s GDB stub can abort the whole '
                    'emulator, so use Native mode, which never uses it.')
        try:
            sock = socket.create_connection((self.host, port), timeout=1.5)
        except OSError as exc:
            raise GbaDebugError(f"{self.profile['label']}'s GDB stub is not listening on port {port}. "
                                + self.profile['enable']) from exc
        sock.settimeout(5)
        self._socket, self.port = sock, port
        self._incoming = bytearray()
        self._console, self._pending = [], []
        try:
            self._send('qSupported:swbreak+;hwbreak+')
            self._stopped(self._send('?', expect_stop=True))
        except Exception:
            self._close()
            raise
        if self._state == 'exited':
            self._close()
            raise GbaDebugError(f"{self.profile['label']} reports no running game")
        # mGBA starts stopped (S02) until a debugger resumes it; VBA-M halts the game on connect.
        if args.get('resume', True):
            self._continue()
        return self._status()

    def _do_disconnect(self, _args):
        if self._socket is None:
            return self._status()
        try:
            if self._state == 'running' and self.profile['interrupt']:
                self._pause()
            if self._state == 'stopped':
                self._clear_watch()
                self._clear_breaks()
                self._send('D', wait=True)
        except (GbaDebugError, OSError):
            pass
        self._close()
        return self._status()

    def _do_pause(self, _args):
        self._pause()
        return self._status()

    def _do_continue(self, _args):
        self._continue()
        return self._status()

    def _do_profile_steps(self, args):
        """Bounded guest single-stepping. Never resume through another debugger stop."""
        self._require()
        if self.emulator not in ('mgba', 'vbam', 'duckstation', 'melonds') or self._capabilities().get('step') is False:
            raise ValueError('This adapter cannot single-step guest instructions')
        if self._state != 'stopped' or self._trace.get('state') in ('armed', 'stopping'):
            raise ValueError('Stop the watch and pause the game first')
        limit = args.get('limit', 16)
        if type(limit) is not int or not 1 <= limit <= 64:
            raise ValueError('Choose 1 to 64 steps')
        key = str(args.get('register', '')).strip().lower()
        op = args.get('operator', 'eq')
        tests = {'eq': lambda a, b: a == b, 'ne': lambda a, b: a != b,
                 'lt': lambda a, b: a < b, 'gt': lambda a, b: a > b}
        if not isinstance(op, str) or op not in tests:
            raise ValueError('Unsupported comparison')
        if key:
            raw = str(args.get('value', '')).strip()
            if not re.fullmatch(r'(?:0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10})', raw):
                raise ValueError('Enter an unsigned 32-bit decimal or hex value')
            value = int(raw, 16 if raw.lower().startswith('0x') else 10)
            if value > 0xffffffff:
                raise ValueError('Value exceeds 32 bits')
        counts = {}
        started = time.monotonic()
        reason = 'Step limit'
        regs = self._read_registers()
        steps = 0
        while True:
            if key:
                if type(regs.get(key)) is not int:
                    raise ValueError('Unknown CPU register')
                if tests[op](regs[key] & 0xffffffff, value):
                    reason = 'Condition met'
                    break
            if steps == limit:
                break
            if time.monotonic() - started >= 2:
                reason = 'Time limit'
                break
            pc = regs.get('pc')
            if pc is None or pc in self._breaks:
                reason = 'Breakpoint or unavailable PC'
                break
            self._do_step({})
            if self._state != 'stopped':
                reason = 'Target stopped responding or exited'
                break
            stop = self._stop or {}
            if stop.get('reason') in ('watch', 'break', 'interrupt') or stop.get('signal', 5) != 5:
                reason = 'Debugger stop'
                break
            steps += 1
            counts[pc] = counts.get(pc, 0) + 1
            regs = self._regs or self._read_registers()
        rows = [{'pc': f'0x{pc:08X}', 'count': count}
                for pc, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))]
        return {**self._status(), 'profile': {'steps': steps, 'reason': reason, 'rows': rows}}

    def _do_step(self, _args):
        self._require()
        if self._state != 'stopped':
            raise GbaDebugError('Pause the game before stepping')
        self._send('s', wait=False)
        self._await_ack()
        self._state = 'running'
        self._wait_stop(3)
        return self._status()

    def _read_registers(self):
        self._regs = parse_gba_registers(self._send('g'))
        return self._regs

    def _do_registers(self, _args):
        self._require()
        if self._state != 'stopped':
            raise GbaDebugError('Pause the game to read registers')
        regs = self._read_registers()
        return {'registers': format_registers(regs), 'pc': f"0x{regs['pc']:08X}",
                'thumb': bool(regs['cpsr'] & 0x20)}

    # ------------------------------------------------------------- memory
    def _gdb_read(self, address, length):
        out = bytearray()
        chunk = self.profile['read_chunk']
        while len(out) < length:
            take = min(chunk, length - len(out))
            reply = self._send(f'm{address + len(out):x},{take:x}')
            if not re.fullmatch(r'[0-9a-fA-F]*', reply) or len(reply) != take * 2:
                raise GbaDebugError(f'Cannot read GBA memory at 0x{address + len(out):08X}')
            out += bytes.fromhex(reply)
        return bytes(out)

    def _gdb_write(self, address, data):
        chunk = self.profile['write_chunk']
        for at in range(0, len(data), chunk):
            part = bytes(data[at:at + chunk])
            if self._send(f'M{address + at:x},{len(part):x}:{part.hex()}') != 'OK':
                raise GbaDebugError(f"{self.profile['label']} refused the memory write")

    def _read_code(self, address, length):
        """Read through the stub; the game is paused briefly when the emulator allows it."""
        self._require()
        was_running = False
        if self._state != 'stopped':
            if not self.profile['interrupt']:
                raise GbaDebugError('Break into GDB in VBA-M to read memory through the stub')
            was_running = self._pause()
        try:
            return self._gdb_read(address, length)
        finally:
            if was_running and self._state == 'stopped':
                self._continue()

    def _do_memory_read(self, args):
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Enter a GBA address (0x…)')
        length = min(max(int(args.get('length', 64)), 1), 4096)
        data = self._read_code(int(raw, 16), length)
        return {'address': raw, 'length': len(data), 'bytes': list(data)}

    # ---------------------------------------------------------------- tracing
    def _watch_points(self, address, length):
        """(address, length) pairs to arm. mGBA ignores the length and watches one byte."""
        return [(address, length if self.profile['watch_width'] else 1)]

    def _clear_watch(self):
        point = self._trace.get('point')
        if point and self._socket is not None and self._state == 'stopped':
            for at, size in point['points']:
                try:
                    self._send(f"z{point['type']},{at:x},{size:x}")
                except GbaDebugError:
                    pass
        self._trace.pop('point', None)

    def _do_trace_start(self, args):
        self._require()
        address = args.get('address')
        if not isinstance(address, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', address):
            raise ValueError('Enter a GBA address (0x…)')
        address = int(address, 16)
        length = args.get('length', 4)
        mode = args.get('mode', 'write')
        if length not in (1, 2, 4, 8) or mode not in WATCH_TYPES:
            raise ValueError('Choose a width of 1, 2, 4 or 8 bytes and write, read or access')
        seconds = min(max(int(args.get('seconds', 60)), 5), 300)
        after_hit = args.get('after_hit', 'pause')
        if after_hit not in ('pause', 'continue'):
            raise ValueError('After a hit: pause or continue')
        if self._trace.get('state') in ('armed', 'stopping'):
            raise GbaDebugError('A watchpoint is already armed; stop it first')
        pause_at = args.get('pause_at', 1)
        if type(pause_at) is not int or not 1 <= pause_at <= self.MAX_CONTINUOUS_HITS:
            raise ValueError('Choose a hit number from 1 to 500')
        if pause_at > 1 and (after_hit != 'pause' or self.emulator not in ('mgba', 'vbam', 'duckstation')):
            raise ValueError('This watch cannot pause on a hit count')
        self._ensure_stopped('Start a watchpoint')
        self._clear_watch()
        kind = WATCH_TYPES[mode]
        points = self._watch_points(address, length)
        armed = []
        try:
            for at, size in points:
                reply = self._send(f'Z{kind},{at:x},{size:x}')
                if reply != 'OK':
                    raise GbaDebugError(f"{self.profile['label']} refused the watchpoint ({reply or 'unsupported'})")
                armed.append((at, size))
        except GbaDebugError:
            for at, size in armed:
                try:
                    self._send(f'z{kind},{at:x},{size:x}')
                except GbaDebugError:
                    pass
            raise
        self._pending = []
        self._trace = {'state': 'armed', 'mode': mode, 'address': f'0x{address:08X}', 'length': length,
                       'seconds': seconds, 'started': time.monotonic(), 'after_hit': after_hit,
                       'total': 0, 'pause_at': pause_at, 'by_pc': {}, 'point': {'type': kind, 'points': armed},
                       'covers': 'first byte only' if not self.profile['watch_width'] else f'{length} bytes'}
        if mode == 'write' and self.emulator == 'mgba':
            self._trace['note'] = ('mGBA (Standard GDB mode) reports a write only when the stored value '
                                   'CHANGES; choose "Break on all writes" in its GDB window to see every store.')
        self._continue()
        self._start_watcher()
        return self._status()

    def _start_watcher(self):
        thread = getattr(self, '_watcher', None)
        if thread and thread.is_alive():
            return
        self._watcher = threading.Thread(target=self._watch_loop, name='gba-watch', daemon=True)
        self._watcher.start()

    def _watch_loop(self):
        while True:
            with self._lock:
                if self._socket is None or self._trace.get('state') not in ('armed', 'stopping'):
                    return
                try:
                    self._service_trace()
                except (ConnectionError, OSError, GbaDebugError, socket.timeout):
                    self._close()
                    return
            time.sleep(0.02)

    def _service_trace(self):
        state = self._trace.get('state')
        hit = self._pending.pop(0) if self._pending else self._poll()
        if hit is not None and state == 'armed':
            if self._trace.get('pause_at', 1) > 1 and hit.get('reason') != 'watch':
                self._clear_watch()
                self._end_trace('stopped')
                self._trace['note'] = 'Paused on a separate or unclassified stop.'
                return
            if self._trace.get('after_hit') == 'continue' or self._trace.get('total', 0) + 1 < self._trace.get('pause_at', 1):
                self._record_and_continue(hit)
            else:
                self._finish_hit(hit)
        elif hit is not None and state == 'stopping':
            # VBA-M cannot be paused: the watch is removed at the next stop it reports.
            self._clear_watch()
            self._end_trace(self._trace.get('then', 'stopped'))
            self._continue()
            return
        self._check_trace_timeout()

    def _record_and_continue(self, hit):
        record = self._hit_record(hit)
        self._hits.append(record)
        self._hits = self._hits[-16:]
        trace = self._trace
        trace['total'] += 1
        entry = trace['by_pc'].get(record['pc'])
        if entry:
            entry['count'] += 1
            entry['last'] = record
            if record.get('access') and (not entry.get('access') or record['access'].get('confirmed')):
                entry['access'] = record['access']
        else:
            trace['by_pc'][record['pc']] = {'pc': record['pc'], 'count': 1, 'thumb': record['thumb'],
                                            'first_time': record['time'], 'last': record,
                                            'access': record.get('access')}
        trace['hit'] = record
        if trace['total'] >= self.MAX_CONTINUOUS_HITS:
            self._clear_watch()
            self._continue()
            trace['state'] = 'limit'
            return
        self._continue()

    def _find_access(self, pc, regs, thumb, mode, data_address):
        """The instruction executed just before pc, checked against the stop registers. Always decoded afresh
        (alpha.68 audit, as PS1 since alpha.55): a writer cached by PC was reused even when another store stopped at
        the same PC with other registers."""
        step = 2 if thumb else 4
        length = int(self._trace.get('length') or 4)
        try:
            start = (pc - self.LOOKBACK * step) & 0xFFFFFFFF
            data = self._gdb_read(start, self.LOOKBACK * step)
            rows = decode_arm(data, start, thumb)
            if not rows:
                return None
            last = int(rows[-1]['address'], 16)
            found = locate_access(rows, last, regs, mode, data_address, length, thumb)
            if found:
                found['note'] = 'instruction executed just before the reported PC'
            return found
        except Exception:  # best effort: never lose the hit over the hint
            return None

    def _hit_record(self, hit):
        regs = self._regs if self._regs and self._stop_pc is not None else self._read_registers()
        pc = regs['pc']
        thumb = bool(regs['cpsr'] & 0x20)
        data_address = hit.get('address')
        if data_address is None and self._trace.get('address'):
            data_address = int(self._trace['address'], 16)
        mode = hit.get('mode') or self._trace.get('mode')
        access = None
        if data_address is not None:
            access = self._find_access(pc, regs, thumb, mode, data_address)
        return {'access': access, 'mode': mode,
                'data_address': f"0x{hit['address']:08X}" if hit.get('address') is not None else self._trace.get('address'),
                'pc': f'0x{pc:08X}', 'lr': f"0x{regs['lr']:08X}", 'thumb': thumb,
                'registers': format_registers(regs), 'time': time.strftime('%H:%M:%S')}

    def _finish_hit(self, hit):
        record = self._hit_record(hit)
        self._hits.append(record)
        self._hits = self._hits[-16:]
        self._clear_watch()
        if self._trace.get('pause_at', 1) > 1:
            trace = self._trace
            trace.update(state='hit', hit=record, total=trace['total'] + 1)
            row = trace['by_pc'].setdefault(record['pc'], {'pc': record['pc'], 'count': 0,
                'thumb': record.get('thumb', False), 'access': record.get('access'), 'first_time': record['time']})
            row.update(count=row['count'] + 1, last=record)
            return
        self._trace = {'state': 'hit', 'mode': record['mode'], 'address': self._trace.get('address'), 'hit': record,
                       'after_hit': 'pause'}

    def _check_trace_timeout(self):
        if self._trace.get('state') != 'armed':
            return
        if time.monotonic() - self._trace['started'] < self._trace['seconds']:
            return
        self._stop_trace('timed_out')

    def _stop_trace(self, final):
        """Remove the watch. Needs the game stopped; VBA-M defers it to its next stop."""
        if not self.profile['interrupt'] and self._state == 'running':
            self._trace['state'], self._trace['then'] = 'stopping', final
            self._trace['note'] = ('VBA-M cannot be paused remotely: the watchpoint is removed the next time '
                                   'the game stops (or choose GDB > Break into GDB).')
            return
        was_running = self._pause() if self._state == 'running' else False
        try:
            self._clear_watch()
            self._end_trace(final)
        except Exception:
            # alpha.68 audit: never leave the game paused because removing the watch failed half-way
            if was_running:
                try:
                    self._continue()
                except Exception:
                    pass
            raise
        if was_running:
            self._continue()

    def _end_trace(self, state):
        old = self._trace
        self._trace = {'state': state, 'address': old.get('address'), 'mode': old.get('mode'),
                       'after_hit': old.get('after_hit')}
        for key in ('total', 'by_pc', 'hit', 'sampled', 'skipped'):
            if key in old:
                self._trace[key] = old[key]

    def _do_trace_stop(self, _args):
        self._require()
        if self._trace.get('state') == 'armed':
            self._stop_trace('stopped')
        return self._status()

    # Shared debugger compatibility: the GBA stub owns only one active watch.
    def _do_watch_set(self, args):
        return self._do_trace_start(args)

    def _do_watch_clear(self, args):
        return self._do_trace_stop(args)

    # ------------------------------------------------------------ breakpoints
    def _do_break_set(self, args):
        """Execution breakpoint. VBA-M arms it for the CPU's current ARM/Thumb mode only."""
        self._require()
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Enter a GBA code address (0x…)')
        address = int(raw, 16)
        thumb = bool(args.get('thumb'))
        self._ensure_stopped('Set a breakpoint')
        if self.profile['mode_locked_breaks']:
            regs = self._regs or self._read_registers()
            if bool(regs['cpsr'] & 0x20) != thumb:
                raise GbaDebugError(
                    f"VBA-M arms a breakpoint for the mode the CPU is in now ({'Thumb' if regs['cpsr'] & 0x20 else 'ARM'}). "
                    f"Step until the game runs {'Thumb' if thumb else 'ARM'} code, then set it.")
        address &= ~1 if thumb else ~3
        if self._send(f"Z0,{address:x},{2 if thumb else 4:x}") != 'OK':
            raise GbaDebugError(f"{self.profile['label']} refused the breakpoint")
        self._breaks[address] = {'thumb': thumb}
        return self._status()

    def _do_break_clear(self, args):
        self._require()
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Select a breakpoint')
        address = int(raw, 16)
        item = self._breaks.get(address)
        if item is None:
            raise GbaDebugError('No Malory breakpoint at this address')
        self._ensure_stopped('Clear a breakpoint')
        self._send(f"z0,{address:x},{2 if item['thumb'] else 4:x}")
        del self._breaks[address]
        return self._status()

    def _clear_breaks(self):
        for address, item in list(self._breaks.items()):
            try:
                self._send(f"z0,{address:x},{2 if item['thumb'] else 4:x}")
            except GbaDebugError:
                pass
        self._breaks = {}

    # ------------------------------------------------------------ disassembly
    def _do_disassemble(self, args):
        raw = args.get('address')
        if raw in (None, '', 'PC'):
            if self._stop_pc is None:
                raise GbaDebugError('Pause the game or catch a watchpoint hit to use the current PC')
            address = self._stop_pc
        elif isinstance(raw, str) and re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            address = int(raw, 16)
        else:
            raise ValueError('Enter a GBA code address (0x…)')
        thumb = bool(args.get('thumb'))
        if 'thumb' not in args and self._regs and self._stop_pc == address:
            thumb = bool(self._regs['cpsr'] & 0x20)
        count = min(max(int(args.get('count', 10)), 1), 40)
        before = min(max(int(args.get('before', 0)), 0), 40)
        step = 2 if thumb else 4
        address &= ~(step - 1)
        start = address - before * step
        region = address >> 24
        if region in (2, 3) or rom_offset(address) is not None:
            start = max(start, (address >> 24) << 24)
        start = max(start, 0)
        before = (address - start) // step
        data = self._read_code(start, (before + count) * step + (2 if thumb else 0))
        rows = decode_arm(data, start, thumb)
        for row in rows:
            at = int(row['address'], 16)
            row['thumb'] = thumb
            if at in self._breaks:
                row['breakpoint'] = True
            if at in self._patches:
                row['staged'] = bool(self._patches[at].get('staged'))
                row['patched'] = not row['staged']
                row['original_hex'] = self._patches[at]['original'].hex().upper()
        return {'address': f'0x{address:08X}', 'start': f'0x{start:08X}', 'thumb': thumb,
                'rows': rows[:before + count], 'decoder': _capstone()[1]}

    # ---------------------------------------------------------------- patches
    def _patch_bytes(self, args):
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Select an instruction first')
        address = int(raw, 16)
        thumb = bool(args.get('thumb'))
        text = str(args.get('text', '')).strip()
        if not text and not args.get('nop'):
            raise ValueError('Enter an instruction or opcode')
        arm_nop, thumb_nop = bytes.fromhex('0000a0e1'), bytes.fromhex('c046')   # mov r0,r0 / mov r8,r8 (ARMv4T)
        if args.get('nop') or (args.get('mode') != 'hex' and re.fullmatch(r'nop', text, re.I)):
            # ARM7TDMI has no NOP hint instructions: assembler NOPs (E320F000, BF00) are not valid there.
            size = int(args.get('size') or (4 if not thumb else 2))
            if (not thumb and size != 4) or (thumb and size not in (2, 4)):
                raise ValueError('Unsupported instruction size for NOP')
            new = arm_nop if not thumb else thumb_nop * (size // 2)
        elif args.get('mode') == 'hex':
            digits = re.sub(r'\s+', '', text)
            if not re.fullmatch(r'(?:[0-9a-fA-F]{4}){1,2}', digits) or (not thumb and len(digits) != 8):
                raise ValueError('Enter the instruction word as 8 hex digits (4 or 8 in Thumb)')
            new = bytes.fromhex(digits)[::-1] if len(digits) == 8 and not thumb else \
                b''.join(bytes.fromhex(digits[i:i + 4])[::-1] for i in range(0, len(digits), 4))
        else:
            new = assemble_arm(text, address, thumb)
        if thumb:
            halves = [int.from_bytes(new[i:i + 2], 'little') for i in range(0, len(new), 2)]
            if len(new) == 4 and not (halves == [0x46C0, 0x46C0] or
                                      ((halves[0] & 0xF800) == 0xF000 and (halves[1] & 0xF800) in (0xF800, 0xE800))):
                raise GbaDebugError('That is a Thumb-2 instruction; the GBA CPU (ARMv4T) only has 16-bit Thumb and BL pairs')
            if len(new) == 2 and (halves[0] >> 8) == 0xBF:
                raise GbaDebugError('That is a Thumb-2 hint (IT/NOP.W family); the GBA CPU cannot run it. Use nop for mov r8, r8')
        if not thumb and len(new) != 4:
            raise GbaDebugError('ARM patches must be exactly one 4-byte instruction')
        if thumb and len(new) not in (2, 4):
            raise GbaDebugError('Thumb patches must be one 2- or 4-byte instruction')
        step = 2 if thumb else 4
        if address % step:
            raise GbaDebugError(f"{'Thumb' if thumb else 'ARM'} instructions must be {step}-byte aligned")
        self._check_isa(new, thumb)
        return address, thumb, new

    ARM_V5TE = False        # the GBA's ARM7TDMI is ARMv4T; melonDS's ARM9 sets this (ARMv5TE)

    def _check_isa(self, new, thumb):
        """Refuse encodings the guest CPU cannot run, typed or entered as hex (0.9.5-alpha.46, standalone QA finding
        4): the same encoding allow-list as RetroArch's GBA and DS (ARMv4T; ARMv5TE on the DS ARM9)."""
        from malory_retro_isa import IsaError, _check_arm
        v5 = self.ARM_V5TE and getattr(self, 'cpu', 'arm9') != 'arm7'
        try:
            _check_arm(('thumb9' if thumb else 'arm9') if v5 else ('thumb' if thumb else 'arm'), new)
        except IsaError as exc:
            raise GbaDebugError(str(exc)) from exc

    def _writable(self, address, size):
        region = address >> 24
        if region in (0x02, 0x03):
            limit = EWRAM + EWRAM_SIZE if region == 2 else IWRAM + IWRAM_SIZE
            if address + size > limit:
                raise GbaDebugError('The patch runs past the end of this RAM region')
            return 'ram'
        if rom_offset(address) is not None:
            return 'rom'
        raise GbaDebugError('Code patches are limited to ROM, EWRAM and IWRAM')

    def _do_patch_preview(self, args):
        address, thumb, new = self._patch_bytes(args)
        old = self._patches.get(address, {}).get('original') or self._read_code(address, len(new))
        return {'address': f'0x{address:08X}', 'thumb': thumb,
                'before_hex': old.hex().upper(), 'after_hex': new.hex().upper(),
                'before': (decode_arm(old, address, thumb) or [{'text': '?'}])[0]['text'],
                'after': (decode_arm(new, address, thumb) or [{'text': '?'}])[0]['text'],
                'region': 'rom' if rom_offset(address) is not None else 'ram'}

    def _patch_original(self, address, thumb, new, current, expected=None):
        """Separate the first original from the bytes expected at this write."""
        previous = self._patches.get(address)
        if previous:
            if (bool(previous.get('thumb')) != thumb or len(previous['patched']) != len(new)
                    or len(previous['original']) != len(new)):
                raise GbaDebugError('Instruction size/mode changed; restore the original before replacing this patch')
            allowed = (previous['original'], previous['patched'])
            if current not in allowed:
                raise GbaDebugError('Code changed outside Malory; refusing to overwrite it')
        original = previous['original'] if previous else current
        if expected and str(expected).upper() not in (current.hex().upper(), original.hex().upper()):
            raise GbaDebugError('Code changed since the preview; preview again')
        return original

    def _do_patch_apply(self, args):
        self._require()
        address, thumb, new = self._patch_bytes(args)
        region = self._writable(address, len(new))
        was_running = self._ensure_stopped('Apply a patch')
        try:
            current = self._gdb_read(address, len(new))
            original = self._patch_original(address, thumb, new, current, args.get('expected_hex'))
            self._gdb_write(address, new)
            if self._gdb_read(address, len(new)) != new:
                raise GbaDebugError('Code write did not verify')
            self._patches[address] = {'original': original, 'patched': new, 'thumb': thumb, 'region': region}
        finally:
            if was_running and self._state == 'stopped':
                self._continue()
        return {'address': f'0x{address:08X}', 'after_hex': new.hex().upper(), 'verified': True,
                'region': region, **self._status()}

    def _do_patch_cheat(self, args):
        """Export applied patches: an IPS patch for ROM edits; RAM code is listed for a later guarded re-apply."""
        wanted = args.get('address')
        if wanted:
            address = int(wanted, 16) if isinstance(wanted, str) else int(wanted)
            if address not in self._patches:
                raise GbaDebugError('Apply the patch first, then save it')
            chosen = [address]
        else:
            chosen = sorted(self._patches)
        if not chosen:
            raise GbaDebugError('No applied patches to save')
        records, ram, notes, warnings = [], [], [], []
        for address in chosen:
            item = self._patches[address]
            thumb = bool(item.get('thumb'))
            try:
                before = decode_arm(item['original'] + b'\0\0', address, thumb)[0]['text']
                after = decode_arm(item['patched'] + b'\0\0', address, thumb)[0]['text']
            except Exception:
                before, after = item['original'].hex().upper(), item['patched'].hex().upper()
            notes.append(f'0x{address:08X}{" (Thumb)" if thumb else ""}: {before} -> {after}')
            offset = rom_offset(address)
            if offset is not None:
                records.append((offset, item['patched']))
            else:
                ram.append({'address': f'0x{address:08X}', 'thumb': thumb, 'original_hex': item['original'].hex().upper(),
                            'patched_hex': item['patched'].hex().upper()})
                warnings.append(f'0x{address:08X} is RAM code. Malory has no GBA cheat-code export for RAM yet '
                                '(Action Replay v3 codes are encrypted and are not generated); the entry is '
                                'returned in ram_patches so a guarded re-apply can be built on it.')
        name = (f'Patch 0x{chosen[0]:08X}: {notes[0].split("-> ", 1)[1]}' if len(chosen) == 1
                else f'{len(chosen)} code patches')
        out = {'code': '', 'name': name[:80], 'notes': '\n'.join(notes), 'warnings': warnings,
               'addresses': [f'0x{a:08X}' for a in chosen], 'ram_patches': ram}
        if records:
            ips = build_ips(records)
            out.update({'ips': base64.b64encode(ips).decode('ascii'), 'ips_size': len(ips),
                        'ips_hint': 'Save as <your rom name>.ips next to the ROM; mGBA and VBA-M apply it when '
                                    'the game loads (restart the game).',
                        'rom_offsets': [f'0x{o:06X}' for o, _ in records]})
        return out

    def _do_patch_export(self, args):
        """Save an IPS beside the plugin settings for the user to copy to the ROM.

        Never overwrite an existing export or claim the emulator loaded it.
        RAM code cannot be represented by an IPS and stays in ram_patches.
        """
        if not self.patch_dir:
            raise GbaDebugError('IPS export is unavailable outside the installed plugin')
        contents = self._do_patch_cheat(args)
        if not contents.get('ips'):
            raise GbaDebugError('No ROM instruction patch to export as IPS; RAM code cannot be exported as IPS')
        code = str(args.get('game_code') or 'GBA').upper()
        code = re.sub(r'[^A-Z0-9_-]', '', code)[:16] or 'GBA'
        folder = os.path.join(self.patch_dir, self.emulator)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        filename = f'{code}-{time.time_ns()}.ips'
        path = os.path.join(folder, filename)
        with open(path, 'xb') as target:
            target.write(base64.b64decode(contents['ips'], validate=True))
        return {'path': path, 'size': contents['ips_size'], 'name': filename,
                'hint': 'Copy this file next to your .gba ROM and rename it to the ROM basename + .ips; restart the emulator to load it.'}

    # ---- Malory patch library (own format, per game; see malory_patch_library.py) ----
    def _library(self):
        if not self.patch_dir:
            raise GbaDebugError('The patch library is unavailable outside the installed plugin')
        return PatchLibrary(os.path.join(self.patch_dir, 'library'))

    def _library_where(self, args):
        platform = {'duckstation': 'ps1', 'melonds': 'ds', 'pcsx2': 'ps2'}.get(self.emulator, 'gba')
        try:
            return platform, game_key(args.get('game_code'), args.get('game'))
        except PatchLibraryError as exc:
            raise GbaDebugError(str(exc)) from exc

    def _library_view(self, data):
        rows = []
        for entry in data['patches']:
            live = self._patches.get(int(entry['address'], 16))
            matches = bool(live and live['patched'].hex().upper() == entry['patched_hex'])
            staged = bool(matches and live.get('staged'))
            applied = matches and not staged
            rows.append({**entry, 'applied': applied, 'staged': staged})
        return {'game': data.get('game', ''), 'game_version': data.get('game_version', ''),
                'key': data.get('key', ''), 'platform': data.get('platform', ''),
                'patches': rows, 'directory': os.path.join(self.patch_dir or '', 'library')}

    def _do_library_list(self, args):
        platform, key = self._library_where(args)
        try:
            return self._library_view(self._library().load(platform, key))
        except PatchLibraryError as exc:
            raise GbaDebugError(str(exc)) from exc

    def _do_library_save(self, args):
        """Save the applied patches (or one address) so they can be applied again in any later session."""
        platform, key = self._library_where(args)
        wanted = args.get('address')
        if wanted:
            addresses = [int(wanted, 16) if isinstance(wanted, str) else int(wanted)]
            if addresses[0] not in self._patches:
                raise GbaDebugError('Apply the patch first, then save it')
        else:
            addresses = sorted(a for a, p in self._patches.items() if not p.get('staged'))
        if not addresses:
            raise GbaDebugError('No applied patches to save')
        entries = []
        for address in addresses:
            item = self._patches[address]
            name = str(args.get('name') or '').strip() if len(addresses) == 1 else ''
            # Empty names must reach storage so re-saving preserves a user's
            # label. Storage supplies an architecture-neutral default for new entries.
            entries.append({'name': name, 'address': f'0x{address:08X}',
                            'thumb': bool(item.get('thumb')), 'original_hex': item['original'].hex(),
                            'patched_hex': item['patched'].hex(), 'keep': item.get('keep', True)})
        try:
            data = self._library().save(platform, key, args.get('game'), entries, args.get('game_version') or '')
        except (PatchLibraryError, OSError) as exc:
            raise GbaDebugError(str(exc)) from exc
        return {**self._library_view(data), 'saved': len(entries)}

    def _do_library_delete(self, args):
        platform, key = self._library_where(args)
        try:
            return self._library_view(self._library().delete(platform, key, str(args.get('id') or '')))
        except PatchLibraryError as exc:
            raise GbaDebugError(str(exc)) from exc

    def _do_library_rename(self, args):
        platform, key = self._library_where(args)
        try:
            return self._library_view(self._library().rename(platform, key, str(args.get('id') or ''), args.get('name')))
        except PatchLibraryError as exc:
            raise GbaDebugError(str(exc)) from exc

    def _do_library_apply(self, args):
        """Apply saved patches. Each is written only when the live code is still the saved original."""
        self._require()
        platform, key = self._library_where(args)
        try:
            data = self._library().load(platform, key)
        except PatchLibraryError as exc:
            raise GbaDebugError(str(exc)) from exc
        wanted = args.get('id')
        chosen = [p for p in data['patches'] if (not wanted or p['id'] == wanted) and p.get('kind', 'code') == 'code']
        if not chosen:
            raise GbaDebugError('No saved patches to apply')
        results = []
        for entry in chosen:
            address = int(entry['address'], 16)
            original, patched = bytes.fromhex(entry['original_hex']), bytes.fromhex(entry['patched_hex'])
            try:
                live = self._patches.get(address)
                now = self._peek_code(address, len(patched))
                if live and not live.get('staged') and live['patched'] == patched and now == patched:
                    results.append({'id': entry['id'], 'address': entry['address'], 'status': 'already'})
                    continue
                if now == patched:
                    status = 'adopted'          # the game already has this patch (earlier session); take it over
                elif now == original:
                    status = 'applied'
                else:
                    results.append({'id': entry['id'], 'address': entry['address'], 'status': 'differs',
                                    'message': 'Code here is different from the saved original (other game version or overlay)'})
                    continue
                outcome = self._do_patch_apply({'address': entry['address'], 'thumb': entry['thumb'], 'mode': 'hex',
                                      'text': word_digits(patched, entry['thumb']), 'keep': entry.get('keep', True),
                                      'expected_hex': now.hex().upper()})
                record = self._patches.get(address)
                if record is not None:
                    record['original'] = original      # keep the true original even when adopting
                if outcome.get('staged') or outcome.get('verified') is False:
                    results.append({'id': entry['id'], 'address': entry['address'], 'status': 'staged',
                                    'message': outcome.get('note') or 'Staged only; no live patch was applied'})
                else:
                    results.append({'id': entry['id'], 'address': entry['address'], 'status': status})
            except (GbaDebugError, ValueError) as exc:
                results.append({'id': entry['id'], 'address': entry['address'], 'status': 'failed', 'message': str(exc)})
        done = sum(r['status'] in ('applied', 'adopted', 'already') for r in results)
        # The debugger status has its own 'patches' (addresses); keep it nested so it cannot replace the library rows.
        return {**self._library_view(data), 'results': results, 'applied': done,
                'staged': sum(r['status'] == 'staged' for r in results), 'state': self._status()}

    def _peek_code(self, address, length):
        was_running = self._ensure_stopped('Read code')
        try:
            return self._gdb_read(address, length)
        finally:
            if was_running and self._state == 'stopped':
                self._continue()

    def _do_library_export(self, args):
        """Write a readable text copy next to the other exports (never overwrites)."""
        platform, key = self._library_where(args)
        try:
            data = self._library().load(platform, key)
        except PatchLibraryError as exc:
            raise GbaDebugError(str(exc)) from exc
        if not data['patches']:
            raise GbaDebugError('Nothing saved for this game yet')
        folder = os.path.join(self.patch_dir, self.emulator)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        path = os.path.join(folder, f'{key}-library-{time.time_ns()}.txt')
        with open(path, 'x', encoding='utf-8') as target:
            target.write(self._library().text(data))
        return {'path': path, 'count': len(data['patches'])}

    def _do_patch_restore(self, args):
        self._require()
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Select a patched instruction')
        address = int(raw, 16)
        patch = self._patches.get(address)
        if not patch:
            raise GbaDebugError('No Malory patch at this address')
        was_running = self._ensure_stopped('Restore a patch')
        try:
            original = patch['original']
            current = self._gdb_read(address, len(original))
            if current not in (original, patch['patched']):
                # Never write our old bytes over code the game put there since. Nothing of ours is left to undo, so
                # drop the stale record instead of leaving a row that can never be disabled.
                del self._patches[address]
                return {'address': f'0x{address:08X}', 'restored': False, **self._status(), 'note': GAME_REPLACED_NOTE}
            if current != original:
                self._gdb_write(address, original)
            if self._gdb_read(address, len(original)) != original:
                raise GbaDebugError('Restore did not verify')
            del self._patches[address]
        finally:
            if was_running and self._state == 'stopped':
                self._continue()
        return {'address': f'0x{address:08X}', 'restored': True, **self._status()}
