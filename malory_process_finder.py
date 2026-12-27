"""Optional process finder for launcher-hosted games.

Keeps Kayon's native Steam-process enumeration intact. The extended list is
read-only metadata about deck-owned executable processes, in Reroll's format.
Selection is still performed by Kayon's memscan.SelectGameProcess.
"""
import os
import pwd
import stat as statmod
import logging
import time
from pathlib import Path


def _target_uid():
    try:
        return pwd.getpwnam('deck').pw_uid
    except KeyError:
        return os.getuid()


def _stat(pid):
    data = Path(f'/proc/{pid}/stat').read_text()
    close = data.rfind(')')
    fields = data[close + 2:].split()
    if close < 0 or len(fields) < 22:
        raise ValueError('invalid proc stat')
    return fields


def parse_sfo(data: bytes) -> dict:
    """PS4 param.sfo -> {key: value} (strings and integers)."""
    import struct
    if len(data) < 0x14 or data[:4] != b'\0PSF':
        return {}
    keys, values, count = struct.unpack_from('<III', data, 8)
    out = {}
    for i in range(min(count, 256)):
        key_off, fmt, length, _max, data_off = struct.unpack_from('<HHIII', data, 0x14 + i * 16)
        key = data[keys + key_off:data.index(b'\0', keys + key_off)].decode('ascii', 'replace')
        raw = data[values + data_off:values + data_off + length]
        out[key] = int.from_bytes(raw[:4], 'little') if fmt == 0x0404 else raw.split(b'\0')[0].decode('utf-8', 'replace')
    return out


def ps4_game(argv):
    """{'id', 'title'} of the PS4 game a shadPS4 command line runs (from its param.sfo), or None."""
    import re
    import struct
    for arg in argv[1:]:
        path = arg.strip('"')
        if not path.startswith('/'):
            continue
        folder = os.path.dirname(path) if os.path.basename(path).lower().endswith(('.bin', '.elf')) else path
        for _ in range(3):
            sfo = os.path.join(folder, 'sce_sys', 'param.sfo')
            try:
                fd = os.open(sfo, os.O_RDONLY | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as f:
                    if not statmod.S_ISREG(os.fstat(f.fileno()).st_mode):
                        raise ValueError('param.sfo is not a regular file')
                    info = parse_sfo(f.read(65536))
                if info.get('TITLE_ID') or info.get('TITLE'):
                    return {'id': str(info.get('TITLE_ID') or ''), 'title': str(info.get('TITLE') or '')}
            except (OSError, ValueError, IndexError, struct.error):
                pass
            folder = os.path.dirname(folder)
        found = re.search(r'([A-Z]{4}\d{5})', path)
        if found:
            return {'id': found.group(1), 'title': ''}
    return None


def get_running_executables(appid, limit=1000):
    """Return original Reroll Process-shaped records, no process mutation.

    Skips kernel threads and system-owned daemons. Windows games under Proton
    typically expose their true .exe in /proc/PID/comm or cmdline, while
    /proc/PID/exe may point at wine64-preloader.
    """
    uid = _target_uid()
    candidates = []
    for p in Path('/proc').iterdir():
        if not p.name.isdecimal():
            continue
        pid = int(p.name)
        try:
            if p.stat().st_uid != uid:
                continue
            exe = os.readlink(p / 'exe')  # kernel threads have no executable
            stat = _stat(pid)
            if stat[0] in ('Z', 'X', 'x'):
                continue
            comm = (p / 'comm').read_text().strip()
            argv_bytes = (p / 'cmdline').read_bytes()
            argv = [arg.decode('utf-8', 'replace') for arg in argv_bytes.split(b'\x00') if arg]
            cmd = ' '.join(argv) or exe
            # Wine/Proton often shows its Linux preloader as /proc/PID/exe.
            # Prefer the real PE filename in argv, avoiding common Wine tasks.
            helpers = {'steam.exe','explorer.exe','services.exe','svchost.exe',
                       'wineserver.exe','winedevice.exe','start.exe','conhost.exe'}
            for arg in argv:
                name = arg.strip('"').replace('\\', '/').rsplit('/', 1)[-1]
                if name.lower().endswith('.exe') and name.lower() not in helpers:
                    comm = name
                    break
            ps4 = ps4_game(argv) if 'shadps4' in (os.path.basename(exe) + ' ' + comm).lower() else None
            candidates.append({
                **({'Name': f"PS4 · {ps4['title'] or ps4['id']}" + (f" ({ps4['id']})" if ps4['title'] and ps4['id'] else ''),
                    'Console': 'PS4', 'GameId': ps4['id']} if ps4 else {}),
                'AppID': int(appid), 'PID': pid, 'PPID': int(stat[1]),
                'PGRP': int(stat[2]), 'Comm': comm[:180] or os.path.basename(exe),
                'Command': cmd[:700], 'State': ord(stat[0]),
                'RSS': max(0, int(stat[21])),
            })
        except (OSError, PermissionError, ValueError, IndexError):
            continue
    # Newest (highest PID) first; the UI can re-sort by memory or name.
    candidates.sort(key=lambda entry: -entry['PID'])
    return candidates[:max(1, min(int(limit), 1000))]


def is_selectable_executable(pid):
    if not isinstance(pid, int) or pid <= 1:
        return False
    path = Path(f'/proc/{pid}')
    try:
        return path.stat().st_uid == _target_uid() and bool(os.readlink(path / 'exe')) and _stat(pid)[0] not in ('Z','X','x')
    except (OSError, ValueError, IndexError):
        return False


# --------------------------------------------------------------------- Steam game processes
# Kayon's memscan finds a Steam game only through Steam's launcher (`reaper SteamLaunch AppId=N`) as it expects it.
# Games started through another launcher, inside the Steam Linux Runtime container, from a non-Steam shortcut or by a
# newer Steam can be missed. Steam also marks every process of a game with environment variables; these are read too.
HELPERS = {
    'reaper', 'steam-launch-wrapper', 'pressure-vessel-wrap', 'pressure-vessel-adverb', 'pv-adverb', 'pv-bwrap',
    'bwrap', 'srt-bwrap', 'steam-runtime-launcher-service', 'steam-runtime-launch-client', 'wineserver',
    'steam.exe', 'explorer.exe', 'services.exe', 'svchost.exe', 'winedevice.exe', 'plugplay.exe', 'rpcss.exe',
    'start.exe', 'conhost.exe', 'tabtip.exe', 'rundll32.exe', 'wineboot.exe', 'winemenubuilder.exe',
    'python3', 'python', 'sh', 'bash', 'dash', 'proton', 'steamwebhelper', 'gameoverlayui', 'xdg-open',
    'crashpad_handler', 'unitycrashhandler64.exe', 'crashreportclient.exe', 'easyanticheat_eos_setup.exe',
    'pressure-vessel-launcher', 'srt-logger', 'logger', 'sleep', 'tee', 'cat', 'timeout',
}
ENV_KEYS = (b'SteamAppId', b'SteamGameId', b'STEAM_COMPAT_APP_ID', b'SteamOverlayGameId')


def _environ_match(pid, ids):
    try:
        data = Path(f'/proc/{pid}/environ').read_bytes()
    except OSError:
        return False
    for item in data.split(b'\0'):
        key, _, value = item.partition(b'=')
        if key in ENV_KEYS and value in ids:
            return True
    return False


def _children_map():
    kids = {}
    for p in Path('/proc').iterdir():
        if p.name.isdecimal():
            try:
                kids.setdefault(int(_stat(int(p.name))[1]), []).append(int(p.name))
            except (OSError, ValueError, IndexError):
                continue
    return kids


def find_steam_game_processes(appid):
    """Process records for a Steam (or non-Steam shortcut) game: descendants of its `AppId=` launcher, plus every
    process Steam tagged with the game's id. Helpers (launcher, container, Wine services) are left out."""
    appid = int(appid)
    if appid <= 0:
        return []
    ids = {str(appid).encode()}
    if appid < (1 << 32):
        ids.add(str((appid << 32) | 0x02000000).encode())        # non-Steam shortcut game id
    tag = f'AppId={appid}'
    roots = set()
    for p in Path('/proc').iterdir():
        if not p.name.isdecimal():
            continue
        try:
            argv = p.joinpath('cmdline').read_bytes().split(b'\0')
        except OSError:
            continue
        if any(a.decode('utf-8', 'replace') == tag for a in argv):
            roots.add(int(p.name))
    members = set()
    if roots:
        kids = _children_map()
        todo = list(roots)
        while todo:
            pid = todo.pop()
            for child in kids.get(pid, ()):
                if child not in members:
                    members.add(child)
                    todo.append(child)
    by_pid = {e['PID']: e for e in get_running_executables(appid)}
    for pid in by_pid:
        if pid not in members and _environ_match(pid, ids):
            members.add(pid)
    out = [by_pid[pid] for pid in members if pid in by_pid
           and by_pid[pid]['Comm'].lower() not in HELPERS and not by_pid[pid]['Comm'].lower().startswith('pressure-vessel')]
    out.sort(key=lambda e: (0 if e['Comm'].lower().endswith('.exe') else 1, -e['RSS'], -e['PID']))
    return out


def merge_game_processes(appid, memscan_list, discovered=None):
    """memscan's list first (unchanged), then Malory's own finds; RSS refreshed from /proc in pages for all."""
    out, seen = [], set()
    discovered = find_steam_game_processes(appid) if discovered is None else discovered
    metadata = {e['PID']: e for e in discovered if e.get('Console') == 'PS4'}
    for entry in list(memscan_list or []) + discovered:
        if not isinstance(entry, dict):
            continue
        pid = int(entry.get('PID', 0) or 0)
        if pid <= 0 or pid in seen:
            continue
        seen.add(pid)
        if pid in metadata:
            entry = {**entry, **{k: metadata[pid][k] for k in ('Name', 'Console', 'GameId')}}
        try:
            entry = {**entry, 'RSS': max(0, int(_stat(pid)[21]))}
        except (OSError, ValueError, IndexError):
            pass
        out.append(entry)
    return out


def best_game_process(appid, memscan_list=None):
    """The process to auto-select when memscan found none: the only real candidate, or the clear memory leader."""
    found = [e for e in find_steam_game_processes(appid) if not memscan_list]
    if not found:
        return None
    if len(found) == 1:
        return found[0]
    first, second = sorted(found, key=lambda e: -e['RSS'])[:2]
    return first if first['RSS'] >= 4 * max(1, second['RSS']) and first['RSS'] * 4096 >= (64 << 20) else None


def isolated_legacy_processes(appid):
    """Run alpha.5's enumerator in a fresh interpreter, never its active scanner."""
    import json
    import subprocess
    import sys
    code = ("import json,sys; from memscan import Memscan; "
            "print('MALORY_PROCESSES='+json.dumps(Memscan.get_game_processes(int(sys.argv[1]))))")
    try:
        reply = subprocess.run([sys.executable, '-c', code, str(int(appid))],
                               cwd=str(Path(__file__).resolve().parent),
                               capture_output=True, text=True, timeout=3.0, check=True)
        for line in reversed(reply.stdout.splitlines()):
            if line.startswith('MALORY_PROCESSES='):
                rows = json.loads(line.split('=', 1)[1])
                if rows is None:
                    return []
                if isinstance(rows, list):
                    return rows
        raise ValueError('missing process list')
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        logging.getLogger(__name__).warning('Isolated native enumeration failed: %s', exc)
        return []


def discover_native_processes(appid, legacy_get=None):
    """Merge original native detection with independent metadata, without scanner locks."""
    tagged = find_steam_game_processes(appid)
    rows = tagged
    if rows:
        return rows
    rows = [row for row in get_running_executables(appid)
            if row['Comm'].lower() not in HELPERS
            and not row['Comm'].lower().startswith('pressure-vessel')]
    rows.sort(key=lambda row: (row.get('Console') != 'PS4', -row['RSS'], -row['PID']))
    return rows


def discovery_report(appid):
    """Read-only evidence from the plugin's own process namespace; no memory access."""
    report = {'appid': appid, 'uid': os.geteuid(), 'target_uid': _target_uid(),
              'proc_count': 0, 'owned_count': 0, 'exe_denied': 0, 'matches': []}
    try:
        report['pid_namespace'] = os.readlink('/proc/self/ns/pid')
    except OSError as exc:
        report['namespace_error'] = str(exc)
    for p in Path('/proc').iterdir():
        if not p.name.isdecimal():
            continue
        report['proc_count'] += 1
        try:
            owner = p.stat().st_uid
            if owner == report['target_uid']:
                report['owned_count'] += 1
            comm = p.joinpath('comm').read_text().strip()
            try:
                exe = os.readlink(p / 'exe')
            except OSError as exc:
                report['exe_denied'] += 1
                exe = str(exc)
            if 'shad' in (comm + ' ' + exe).lower() or 'bb_launcher' in comm.lower():
                report['matches'].append({'pid': int(p.name), 'uid': owner, 'comm': comm, 'exe': exe})
        except OSError:
            continue
    try:
        rows = get_running_executables(appid)
        report['enumerated_count'] = len(rows)
        report['enumerated_shad'] = [row for row in rows if 'shad' in (row.get('Comm','') + row.get('Command','')).lower()]
    except Exception as exc:
        report['enumeration_error'] = str(exc)
    return report
