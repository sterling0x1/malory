"""Best-effort, read-only game-file identification for emulators.

This helper never connects to a guest debugger, changes a process or assumes
the emulator's executable name is its loaded game. The result is intentionally
None when no unambiguous game file remains open. Metadata may be unavailable
for emulators that close their ROM file after loading it.
"""
from __future__ import annotations

import os
import re
from pathlib import PurePosixPath


SWITCH_FILES = {'.xci', '.nsp', '.xcz', '.nsz', '.nro'}


def switch_game_from_paths(paths) -> dict | None:
    """Resolve a unique likely loaded title from open-file symlink targets."""
    matches = {}
    for item in paths:
        if not isinstance(item, str) or not item.startswith('/'):
            continue
        cleaned = item.removesuffix(' (deleted)')
        path = PurePosixPath(cleaned)
        if path.suffix.lower() not in SWITCH_FILES:
            continue
        stem = path.stem.strip()
        if not stem:
            continue
        # Full game containers are stronger evidence than an NRO homebrew
        # executable when both are opened in the emulator process.
        priority = 0 if path.suffix.lower() in ('.xci', '.nsp', '.xcz', '.nsz') else 1
        matches[(priority, path.name)] = {'name': stem, 'file': path.name, 'version': version_from_filename(path.name),
                                          'source': 'open-game-file'}
    if not matches:
        return None
    ranked = sorted(matches)
    same_priority = [key for key in ranked if key[0] == ranked[0][0]]
    if len(same_priority) != 1:
        return None  # multiple equally plausible titles: never guess
    return matches[same_priority[0]]


_FILE_VERSION = re.compile(r'[(\[]\s*(Rev\s*[0-9A-Z.]+|v\s*\d+(?:\.\d+)*[a-z]?|Version\s*\d+(?:\.\d+)*)\s*[)\]]', re.I)


def version_from_filename(path) -> str:
    """A release named in a ROM file name, No-Intro / Redump style: "(Rev 1)", "(v1.1)", "[v131072]"; else ''."""
    match = _FILE_VERSION.search(os.path.basename(str(path or '')))
    return ' '.join(match.group(1).split()) if match else ''


def launch_paths(pid: int) -> list:
    """Files named on the emulator's command line (EmuDeck / Steam ROM Manager launch the game with its path) and
    files the emulator has mapped into memory. Absolute paths as the emulator sees them; relative arguments are
    resolved against its working directory. Read-only; empty when unavailable (0.9.5-alpha.52: Eden on the Deck
    keeps no game file open, so the open-file check alone found no title)."""
    out = []
    try:
        with open(f'/proc/{pid}/cmdline', 'rb') as f:
            args = [a for a in f.read(65536).split(b'\0') if a]
        cwd = os.readlink(f'/proc/{pid}/cwd')
    except (OSError, ValueError):
        args, cwd = [], ''
    for raw in args[1:]:
        arg = os.fsdecode(raw)
        if arg.startswith('-') or '/' not in arg and '.' not in arg:
            continue
        out.append(arg if arg.startswith('/') else os.path.join(cwd, arg) if cwd else arg)
    try:
        with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as f:
            for line in f:
                parts = line.split(None, 5)
                if len(parts) == 6 and parts[5].startswith('/'):
                    out.append(parts[5].strip())
    except OSError:
        pass
    return list(dict.fromkeys(out))


def open_paths(pid: int, *, max_fds=256) -> list | None:
    """Targets of at most max_fds open file descriptors (None when the process cannot be read)."""
    paths = []
    try:
        with os.scandir(f'/proc/{pid}/fd') as entries:
            for i, entry in enumerate(entries):
                if i >= max_fds:
                    break
                try:
                    paths.append(os.readlink(entry.path))
                except (OSError, ValueError):
                    continue
    except (OSError, ValueError):
        return None
    return paths


def detect_switch_game(pid: int, *, max_fds=256) -> dict | None:
    """The loaded Switch game from open files, else from the launch command line and mapped files."""
    if type(pid) is not int or pid <= 1:
        return None
    paths = open_paths(pid, max_fds=max_fds)
    if paths is None:
        return None
    return (switch_game_from_paths(paths) or switch_game_from_paths(launch_paths(pid)) or
            switch_game_from_log(pid, paths))


_LOG_NAMES = re.compile(r'/(eden|yuzu|suyu|sudachi|citron|torzu)[^/]*_log\.txt$', re.I)
_BOOT = re.compile(r'Booting game:?\s*(?:0x)?([0-9A-Fa-f]{16})\s*\|\s*([^|\r\n]*?)\s*(?:\|\s*([^|\r\n]*?)\s*)?$', re.M)
_PROGRAM = re.compile(r'(?:program[ _]?id|title[ _]?id)\D{0,12}(?:0x)?(01[0-9A-Fa-f]{14})', re.I)


def _log_files(pid, paths):
    found = [p for p in paths if _LOG_NAMES.search(p)]
    if found:
        return [f'/proc/{pid}/root{p}' for p in found]
    try:
        env = dict(item.split(b'=', 1) for item in open(f'/proc/{pid}/environ', 'rb').read().split(b'\0')
                   if b'=' in item)
    except OSError:
        return []
    home = os.fsdecode(env.get(b'HOME', b''))
    data = os.fsdecode(env.get(b'XDG_DATA_HOME', b'')) or (home + '/.local/share' if home else '')
    if not data:
        return []
    return [f'/proc/{pid}/root{data}/{name}/log/{name}_log.txt' for name in ('eden', 'yuzu', 'citron', 'suyu')]


def switch_game_from_log(pid: int, paths=()) -> dict | None:
    """The game Eden (a yuzu fork) logged when it booted: yuzu-family emulators log the title ID and game name
    at boot. Only the newest boot in the current log counts (0.9.5-alpha.53: Eden on the Deck keeps no game file
    open and is not launched with the ROM path)."""
    for log in _log_files(pid, list(paths)):
        try:
            with open(log, 'rb') as f:
                head = f.read(1 << 20)                  # the boot line is early in a fresh log ...
                f.seek(0, os.SEEK_END)
                size = f.tell()
                tail = b''
                if size > len(head):                    # ... a later boot (same Eden session) is near the end
                    f.seek(max(len(head), size - (1 << 20)))
                    tail = f.read()
                text = (head + b'\n' + tail).decode('utf-8', 'replace')
        except OSError:
            continue
        boots = list(_BOOT.finditer(text))
        if boots:
            title_id, name = boots[-1].group(1).upper(), boots[-1].group(2).strip()
            version = (boots[-1].group(3) or '').strip()
            return {'name': name or title_id, 'title_id': title_id, 'version': version, 'source': 'eden-log'}
        ids = _PROGRAM.findall(text)
        if ids:
            return {'name': ids[-1].upper(), 'title_id': ids[-1].upper(), 'source': 'eden-log'}
    return None


def same_ps1_game(now, bound):
    """Is the game DuckStation reports now still the one that was bound?

    identity = (name, serial). The name falls back to the serial when the disc file is not visible, and the serial is
    read from guest RAM, so either can flicker while the game runs. A change is only declared when both sides have a
    serial and they differ, or both sides have a real title (name different from the serial) and the titles differ.
    A momentarily unreadable identity is not a change: the process and its start time are verified separately.
    """
    if now is None:
        return True
    (name_now, code_now), (name_then, code_then) = tuple(now), tuple(bound)
    if code_now and code_then and code_now != code_then:
        return False
    serial = re.compile(r'[A-Z]{4}[_-]?\d{3}[.]?\d{2}')
    real_now = bool(name_now) and name_now != code_now and not serial.fullmatch(name_now)
    real_then = bool(name_then) and name_then != code_then and not serial.fullmatch(name_then)
    return not (real_now and real_then and name_now != name_then)



async def eden_game_label(eden_backend, typed, program_id):
    """(game name, version) recorded with a saved Switch patch (0.9.5-alpha.54): what Malory identified for the
    running game (Eden's log, game file or launch path), else what was typed, else the Program ID. Never needs
    typing. `eden_backend(action, args)` is the Eden service call (None in tests)."""
    found = None
    if eden_backend is not None:
        try:
            reply = await eden_backend('processes', {})
            result = (reply.get('result') or {}) if isinstance(reply, dict) else {}
            rows, selected = result.get('processes') or [], result.get('selected')
            for row in rows:
                game = row.get('game') if isinstance(row, dict) else None
                if not (isinstance(game, dict) and game.get('name')):
                    continue
                if selected not in (None, row.get('pid')) and len(rows) != 1:
                    continue
                norm = lambda v: re.sub(r'^0X', '', str(v).upper())       # Eden patches store '0x0100…'
                if game.get('title_id') and program_id and norm(game['title_id']) != norm(program_id):
                    continue                                   # another game than the one patched
                found = game
                break
        except Exception:                                      # noqa: BLE001 - a label is optional
            found = None
    typed = str(typed or '').strip()
    if typed.lower() in ('switch game', 'game'):
        typed = ''
    name = (found or {}).get('name') or typed or (f'Switch {program_id}' if program_id else 'Switch game')
    return name[:100], str((found or {}).get('version') or '')[:40]
