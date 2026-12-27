"""Inspect RPCS3's compiled PPU code cache for the running game (read-only). GPL-3.0-or-later.

Goal: a complete map of RPCS3's compiled code pieces. RPCS3 compiles each PS3 block into its own LLVM function named
``__0x<PS3 address>`` and saves the compiled modules under <cache dir>/cache/<serial>/ppu-*/ so later boots load
faster. If those object files are readable, every piece (not only the ones in RPCS3's lookup table) can be named.

This module only looks: it reports where the cache is, how the files are stored (plain ELF, gzip, zstd, other) and,
for readable ELF objects, how many ``__0x`` pieces they name. Nothing is changed.
"""
from __future__ import annotations

import gzip
import os
import re
import struct
import zlib

from malory_rpcs3 import _environ, log_path

PIECE = re.compile(rb'^__0x([0-9a-fA-F]{1,8})$')
MAX_FILES = 400
SAMPLE_FILES = 6
READ_LIMIT = 256 << 20


def cache_dirs(pid):
    """Candidate <rpcs3 cache>/cache folders, reachable from here (through /proc/<pid>/root for a Flatpak)."""
    root = f'/proc/{pid}/root'
    env = _environ(pid)
    home = env.get('HOME') or ''
    out = []
    log = log_path(pid)
    if log:
        out.append(os.path.join(os.path.dirname(log), 'cache'))
    for base in (env.get('XDG_CACHE_HOME'), home and home + '/.cache',
                 home and home + '/.var/app/net.rpcs3.RPCS3/cache'):
        if base:
            out.append(root + base + '/rpcs3/cache')
    return [p for p in dict.fromkeys(out) if os.path.isdir(p)]


def file_kind(head):
    if head[:4] == b'\x7fELF':
        return 'ELF'
    if head[:2] == b'\x1f\x8b':
        return 'gzip'
    if head[:4] == b'\x28\xb5\x2f\xfd':
        return 'zstd'
    if head[:1] == b'\x78' and len(head) > 1 and (head[0] << 8 | head[1]) % 31 == 0:
        return 'zlib'
    return 'other'


def elf_pieces(data):
    """Names of `__0x…` functions in a 64-bit little-endian ELF object: {PS3 address: (section index, value, size)}."""
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        return None
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum = struct.unpack_from('<HH', data, 0x3A)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    out = {}
    for sec in sections:
        if sec[1] != 2:                          # SHT_SYMTAB
            continue
        strtab = sections[sec[6]]
        str_off = strtab[4]
        for at in range(sec[4], sec[4] + sec[5], sec[9] or 24):
            name_off, info, _other, shndx, value, size = struct.unpack_from('<IBBHQQ', data, at)
            end = data.find(b'\0', str_off + name_off)
            match = PIECE.match(data[str_off + name_off:end])
            if match and (info & 0xF) == 2:      # STT_FUNC
                out[int(match.group(1), 16)] = (shndx, value, size)
    return out


def _decoded(path, kind):
    with open(path, 'rb') as f:
        raw = f.read(READ_LIMIT)
    if kind == 'gzip':
        return gzip.decompress(raw)
    if kind == 'zlib':
        return zlib.decompress(raw)
    return raw


def inspect(pid, serial):
    """Plain-language report of the compiled-code cache for this game: {'ok', 'detail', 'path', 'modules': [...]}."""
    dirs = cache_dirs(pid)
    if not dirs:
        return {'ok': False, 'detail': 'RPCS3\'s cache folder was not found (looked next to RPCS3.log and in '
                                       '~/.cache/rpcs3 and the Flatpak folder).', 'modules': []}
    game_dirs = [os.path.join(d, serial) for d in dirs if serial and os.path.isdir(os.path.join(d, serial))]
    if not game_dirs:
        names = sorted(os.listdir(dirs[0]))[:12]
        return {'ok': False, 'path': dirs[0], 'modules': [],
                'detail': f'No cache folder for {serial or "this game"} in {dirs[0].split("/root", 1)[-1]} '
                          f'(it has: {", ".join(names) or "nothing"}).'}
    folder = game_dirs[0]
    modules, kinds, files_seen, addresses = [], {}, 0, set()
    for name in sorted(os.listdir(folder)):
        sub = os.path.join(folder, name)
        if not os.path.isdir(sub) or not name.startswith('ppu-'):
            continue
        files = sorted(os.listdir(sub))[:MAX_FILES]
        files_seen += len(files)
        module = {'name': name, 'files': len(files), 'bytes': 0, 'kinds': {}, 'pieces': 0, 'sample': files[:3]}
        sampled = 0
        for fname in files:
            path = os.path.join(sub, fname)
            try:
                size = os.path.getsize(path)
                with open(path, 'rb') as f:
                    kind = file_kind(f.read(4))
            except OSError:
                continue
            module['bytes'] += size
            module['kinds'][kind] = module['kinds'].get(kind, 0) + 1
            kinds[kind] = kinds.get(kind, 0) + 1
            if kind in ('ELF', 'gzip', 'zlib') and sampled < SAMPLE_FILES:
                sampled += 1
                try:
                    pieces = elf_pieces(_decoded(path, kind))
                except (OSError, ValueError, struct.error, zlib.error, EOFError):
                    pieces = None
                if pieces:
                    module['pieces'] += len(pieces)
                    addresses.update(pieces)
        modules.append(module)
    if not modules:
        return {'ok': False, 'path': folder, 'modules': [],
                'detail': f'{folder.split("/root", 1)[-1]} has no ppu-* folders yet (boot the game once with '
                          'PPU LLVM so RPCS3 saves its compiled code).'}
    pieces = sum(m['pieces'] for m in modules)
    kind_text = ', '.join(f'{n} {k}' for k, n in sorted(kinds.items()))
    first = modules[0]
    detail = (f'{folder.split("/root", 1)[-1]}: {len(modules)} module folder(s), {files_seen} file(s) ({kind_text}); '
              f'named pieces read: {pieces:,}. First: {first["name"]} · {", ".join(first["sample"])}')
    if not pieces and kinds.get('zstd'):
        detail += ' · files are zstd-compressed (Malory needs a zstd reader for these).'
    return {'ok': pieces > 0, 'path': folder, 'modules': modules, 'detail': detail, 'addresses': addresses}
