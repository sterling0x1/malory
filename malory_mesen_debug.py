"""Opt-in stock Mesen launcher and narrowly scoped NES watch preview."""
import hashlib
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import threading
import time

from malory_mesen import _mesen_start, bind_nes, clean_title, loaded_rom_path, prg_bytes_nes, snapshot_nes
from malory_mgba import Session
from malory_nes_asm import assemble, disassemble
from malory_process_finder import _target_uid

STOCK_EXE = '64bc63dc04ae9dfe78fc6089155d5321b68fd4e5198b3c973a80532a8e285334'
STOCK_SIZE = 83517872
SCRIPT = Path(__file__).with_name('malory_mesen_watch.lua')
GUI_ENV = ('DISPLAY', 'WAYLAND_DISPLAY', 'XAUTHORITY', 'DBUS_SESSION_BUS_ADDRESS',
           'XDG_SESSION_TYPE', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME',
           'XDG_DATA_DIRS', 'SDL_VIDEODRIVER', 'SDL_AUDIODRIVER')


class BridgeDisconnected(ValueError):
    def __init__(self, message, *, scan_reset=False):
        super().__init__(message)
        self.scan_reset = scan_reset


def _runtime(uid):
    return Path(f'/run/user/{uid}')


def _open_runtime(uid):
    directory = os.open(_runtime(uid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    info = os.fstat(directory)
    if info.st_uid != uid or info.st_mode & 0o077:
        os.close(directory)
        raise ValueError('Mesen needs a private SteamOS user runtime directory')
    return directory


def _publish(directory, name, data):
    temp = '.malory-' + secrets.token_hex(16)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o644, dir_fd=directory)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(data)
        os.replace(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
    finally:
        try:
            os.unlink(temp, dir_fd=directory)
        except FileNotFoundError:
            pass


def exchange(binding, operation, identity='bind', address=0, wait=1.6, extra=''):
    uid = _target_uid()
    pid, start = binding.pid, binding.start
    if _mesen_start(pid) != start:
        raise ValueError('Mesen process exited. Bind the game again.')
    stem = f'malory-mesen-watch-v4-{pid}-{start}'
    nonce = secrets.token_hex(16)
    request, reply = stem + '.request', stem + '.reply'
    directory = _open_runtime(uid)
    try:
        deadline = time.monotonic() + wait
        data = f'{nonce} {int(time.time()+wait)} {operation} {identity} {address} {extra}'.rstrip().encode('ascii')
        _publish(directory, request, data)
        while time.monotonic() < deadline and _mesen_start(pid) == start:
            try:
                fd = os.open(reply, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                time.sleep(0.04)
                continue
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != uid:
                    raise ValueError('Invalid Mesen script reply')
                message = stream.read(1025)
            if message.startswith(nonce.encode() + b'\n'):
                if len(message) > 1024:
                    raise ValueError('Oversized Mesen script reply')
                _, status, result = message.decode('utf-8', 'replace').split('\n', 2)
                if status == 'ok':
                    return result
                if result == 'NES game changed. Connect debug again.':
                    raise BridgeDisconnected(result)
                raise ValueError(result[:240])
            time.sleep(0.04)
        raise BridgeDisconnected('Mesen script did not answer. Resume the game and check I/O and OS access and Auto-start scripts on load.')
    finally:
        try:
            os.unlink(request, dir_fd=directory)
        except FileNotFoundError:
            pass
        finally:
            os.close(directory)


def publish_script(directory):
    # Mesen skips an already-open script path, including a stopped script.
    launch_id = secrets.token_hex(12)
    name = f'malory-mesen-watch-{launch_id}.lua'
    script = f'local launchId = "{launch_id}"\n'.encode('ascii') + SCRIPT.read_bytes()
    _publish(directory, name, script)
    return name, launch_id


def launch(binding, edits=()):
    uid = _target_uid()
    account = pwd.getpwuid(uid)
    proc = Path(f'/proc/{binding.pid}')
    if uid == 0 or os.geteuid() not in (0, uid):
        raise ValueError('Launch requires the SteamOS game user')
    exe = Path(os.readlink(proc / 'exe'))
    # Verify the selected existing executable, and avoid executing it as root.
    with (proc / 'exe').open('rb') as stream:
        if os.fstat(stream.fileno()).st_size != STOCK_SIZE or hashlib.file_digest(stream, 'sha256').hexdigest() != STOCK_EXE:
            raise ValueError('Debug launch requires the verified stock MesenCE 2.2.1 Linux x64 executable')
    rom = loaded_rom_path(binding, edits)
    raw_env = (proc / 'environ').read_bytes().split(b'\0')
    inherited = dict(item.decode('utf-8', 'surrogateescape').split('=', 1) for item in raw_env if b'=' in item)
    env = {key: inherited[key] for key in GUI_ENV if key in inherited}
    directory = _open_runtime(uid)
    try:
        name, launch_id = publish_script(directory)
    finally:
        os.close(directory)
    if _mesen_start(binding.pid) != binding.start:
        raise ValueError('Mesen process exited. Bind the game again.')
    env.update(HOME=account.pw_dir, USER=account.pw_name, LOGNAME=account.pw_name,
               XDG_RUNTIME_DIR=str(_runtime(uid)), PATH='/usr/bin:/bin')
    drop = dict(user=uid, group=account.pw_gid, extra_groups=[]) if os.geteuid() == 0 else {}
    child = subprocess.Popen([str(exe), str(rom), str(_runtime(uid) / name)], env=env,
                             cwd=account.pw_dir, start_new_session=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **drop)
    threading.Thread(target=child.wait, daemon=True).start()
    return launch_id


class MesenDebug:
    def __init__(self, scanner, patches=None):
        self.scanner = scanner
        self.patches = patches
        self.owner = None
        self.identity = None

    def request(self, action, args):
        try:
            with self.scanner.lock:
                return {'ok': True, 'result': self._perform(action, args)}
        except BridgeDisconnected as exc:
            return {'ok': False, 'disconnected': True, 'error': str(exc),
                    'scan_reset': exc.scan_reset}
        except (OSError, ValueError, TypeError, KeyError) as exc:
            return {'ok': False, 'error': str(exc)}

    def _perform(self, action, args):
        binding = self.scanner.bound
        if binding is None:
            raise ValueError('Bind the NES game in Find')
        if action == 'start':
            return self._start(binding)
        if action == 'status':
            if self.owner != binding or not self.identity:
                return {'connected': False}
            try:
                current = exchange(binding, 'hello', self.identity, wait=0.6).partition('\n')[0]
                connected = current == self.identity
            except BridgeDisconnected:
                connected = False
            if not connected:
                self.owner, self.identity = None, None
            return {'connected': connected}
        if self.owner != binding or not self.identity:
            raise BridgeDisconnected('Connect the Mesen debugger first')
        if action == 'code':
            address = self._address(args)
            return self._code(address, exchange(binding, 'code', self.identity, address))
        if action in ('preview', 'edit'):
            address = self._address(args)
            offset = int(args['offset'])
            original = self._bytes(args['expected'])
            decoded = disassemble(address, original)['rows']
            if len(decoded) != 1 or self._bytes(decoded[0]['bytes']) != original:
                raise ValueError('Select a complete instruction to edit')
            if args.get('mode') == 'asm':
                patched = assemble(str(args['value'])[:100], address, len(original))
            else:
                patched = self._bytes(args['value'])
            if action == 'preview':
                if len(patched) != len(original) or not 0 <= offset <= binding.layout.prg[1] - len(original):
                    raise ValueError('Replacement must fit the selected PRG span')
                return {'hex': patched.hex().upper(), 'text': ' / '.join(
                    row['text'] for row in disassemble(address, patched)['rows'])}
            self._patch(binding, offset, original, patched, address)
            return self._code(address, exchange(binding, 'code', self.identity, address))
        if action == 'live':
            return self._live()
        if action in ('patches', 'save', 'apply', 'restore', 'delete'):
            return self._patches(action, binding, args)
        if action == 'arm':
            snapshot_nes(binding, self.scanner.code_edits)
            address = int(str(args.get('address', '')), 16)
            if not 0 <= address < 2048:
                raise ValueError('Choose a NES internal RAM address (0000–07FF)')
            return {'state': exchange(binding, 'arm', self.identity, address)}
        if action == 'stop':
            return {'state': exchange(binding, 'stop', self.identity)}
        if action == 'poll':
            data = exchange(binding, 'poll', self.identity)
            if data in ('waiting', 'expired'):
                return {'state': data}
            if re.fullmatch(r'(observed|unattributed) [0-9A-F]{4} [0-9A-F]{2}', data):
                state, address, value = data.split()
                return {'state': state, 'address': address, 'value': value}
            head, _, code = data.partition('\n')
            if not re.fullmatch(r'[0-9A-F]{4} [0-9A-F]{4}(?: [0-9A-F]{2}){8}', head):
                raise ValueError('Invalid NES write event')
            pc, address, opcode, value, a, x, y, sp, ps, before = head.split()
            window = self._code(int(pc, 16), code)
            return {'state': 'hit', 'pc': pc, 'address': address, 'opcode': opcode,
                    'value': value, 'before': before, 'a': a, 'x': x, 'y': y, 'sp': sp, 'ps': ps,
                    'code': window}
        raise ValueError('Unsupported Mesen debugger action')

    def _start(self, binding):
        try:
            snapshot_nes(binding, self.scanner.code_edits)
            updated = binding
        except (OSError, ValueError):
            updated = bind_nes(binding.pid, binding.start)
        if updated.rom_id != binding.rom_id:
            raise BridgeDisconnected('Mesen loaded a different game. Bind it again in Find.')
        reloaded = updated != binding
        binding = self.scanner.bound = updated
        self.owner, self.identity = None, None
        if reloaded:
            self.scanner.code_edits.clear()
            self.scanner.session = Session()
        try:
            reply = exchange(binding, 'hello', wait=0.6)
        except BridgeDisconnected:
            # Mesen handles forwarded Lua arguments only after a ROM load.
            # The explicit Start Debug action authorizes this reload.
            launch_id = launch(binding, self.scanner.code_edits)
            self.scanner.session = Session()
            reloaded = True
            try:
                reply = exchange(binding, 'hello', launch_id, wait=8)
                updated = bind_nes(binding.pid, binding.start)
                if updated.rom_id != binding.rom_id:
                    raise ValueError('Mesen loaded a different game. Bind it again in Find.')
                self.scanner.bound = binding = updated
                self.scanner.code_edits.clear()
            except (OSError, ValueError) as exc:
                raise BridgeDisconnected(str(exc), scan_reset=True) from exc
        identity, _, title = reply.partition('\n')
        snapshot_nes(binding, self.scanner.code_edits)
        if not re.fullmatch(r'[0-9a-f]{24}-[\w-]+-[0-9a-f]{40}', identity, flags=re.ASCII):
            raise ValueError('Invalid Mesen script identity')
        self.owner, self.identity = binding, identity
        if clean_title(title):
            self.scanner.title = clean_title(title)
        return {'connected': True, 'reloaded': reloaded, 'title': self.scanner.title}

    @staticmethod
    def _address(args):
        address = int(str(args['address']), 16)
        if not (0 <= address < 0x2000 or 0x6000 <= address <= 0xFFFF):
            raise ValueError('Choose a CPU address in RAM or cartridge space')
        return address

    @staticmethod
    def _bytes(value):
        if not re.fullmatch(r'(?:[0-9A-Fa-f]{2} ?){1,3}', str(value)):
            raise ValueError('Enter 1 to 3 opcode bytes in memory order')
        return bytes.fromhex(value)

    @staticmethod
    def _code(address, reply):
        raw, _, mapping = reply.partition('\n')
        if not re.fullmatch(r'(?:[0-9A-F]{2}){1,30}', raw):
            raise ValueError('Invalid NES code bytes')
        offsets = [None if part == '-' else int(part, 16) for part in mapping.split()]
        data = bytes.fromhex(raw)
        if len(offsets) != len(data):
            raise ValueError('Invalid NES code mapping')
        return disassemble(address, data, offsets)

    def _patch(self, binding, offset, expected, replacement, address=65536):
        if len(expected) != len(replacement) or not 0 <= offset <= binding.layout.prg[1] - len(expected):
            raise ValueError('Replacement must fit the selected PRG span')
        if expected == replacement:
            raise ValueError('Patch does not change anything')
        snapshot_nes(binding, self.scanner.code_edits)
        edits = self.scanner.code_edits
        for other, (original, _) in edits.items():
            if max(offset, other) < min(offset + len(expected), other + len(original)):
                if other != offset or len(original) != len(expected):
                    raise ValueError('Restore the overlapping live edit in Patches first')
        original = edits.get(offset, (expected, None))[0]
        try:
            result = exchange(binding, 'patch', self.identity, offset,
                              extra=f'{address} {expected.hex()} {replacement.hex()}')
            if result != 'patched':
                raise ValueError('Unexpected response when editing NES code')
        except (OSError, BridgeDisconnected):
            # A lost reply can arrive after the emulator has written the bytes.
            # Recover the ledger only when the same cartridge now holds the edit.
            prospective = {**edits, offset: (original, replacement)}
            try:
                applied = prg_bytes_nes(binding, offset, len(replacement), prospective) == replacement
            except (OSError, ValueError):
                applied = False
            if not applied:
                raise
        if original == replacement:
            edits.pop(offset, None)
        else:
            edits[offset] = original, replacement

    def _patches(self, action, binding, args):
        key = binding.rom_id.upper()
        if action != 'patches' and self.patches is None:
            raise ValueError('Patch storage is unavailable')
        if action == 'save':
            offset = int(args['offset'])
            original, patched = self.scanner.code_edits[offset]
            from malory_game_identity import version_from_filename
            from malory_mesen import clean_title
            raw_title = self.scanner.title or ''
            self.patches.save('nes', key, clean_title(raw_title) or raw_title, [{
                'address': f'0x{offset:X}', 'name': args.get('name'), 'kind': 'nes-code',
                'original_hex': original.hex(), 'patched_hex': patched.hex(),
            }], version_from_filename(raw_title))
        elif action == 'delete':
            self.patches.delete('nes', key, args['id'])
        elif action == 'apply':
            data = self.patches.load('nes', key)
            entry = next((item for item in data['patches'] if item['id'] == args['id']), None)
            if entry is None:
                raise ValueError('Saved NES patch was not found')
            self._patch(binding, int(entry['address'], 16),
                        self._bytes(entry['original_hex']), self._bytes(entry['patched_hex']))
        elif action == 'restore':
            offset = int(args['offset'])
            original, live = self.scanner.code_edits[offset]
            self._patch(binding, offset, live, original)
        data = self.patches.load('nes', key) if self.patches else {'patches': []}
        return {'live': self._live(), 'saved': data['patches']}

    def _live(self):
        return [{'offset': offset, 'original': original.hex(' ').upper(), 'patched': patched.hex(' ').upper()}
                for offset, (original, patched) in sorted(self.scanner.code_edits.items())]

