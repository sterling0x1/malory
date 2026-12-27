"""Identify the 3DS game running in Azahar. GPL-3.0-or-later.

Azahar keeps the game file open for RomFS reads (FileSys::NCCHContainer::file), so the
file is reachable through /proc/<pid>/fd/<n> even inside Flatpak's mount namespace.
Supported containers: NCSD (.3ds/.cci), NCCH (.cxi, installed .app), 3DSX homebrew and
Z3DS (Azahar's Zstandard-compressed .zcci/.zcxi/.z3dsx; header from
src/common/file_derived.h). The title comes from the SMDH icon block in the ExeFS.

Layout references: 3dbrew NCSD / NCCH / ExeFS / SMDH pages; Azahar src/core/loader.
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.util
import os
import re
import struct
import zlib

MEDIA = 0x200
LANGS = ['ja', 'en', 'fr', 'de', 'it', 'es', 'zh-Hans', 'ko', 'nl', 'pt', 'ru', 'zh-Hant']
GAME_EXTS = ('.3ds', '.cci', '.cxi', '.app', '.3dsx', '.zcci', '.zcxi', '.z3dsx', '.cia')


class _Zstd:
    """Minimal streaming decoder over the system libzstd (present on SteamOS)."""

    class InBuf(ctypes.Structure):
        _fields_ = [('src', ctypes.c_void_p), ('size', ctypes.c_size_t), ('pos', ctypes.c_size_t)]

    class OutBuf(ctypes.Structure):
        _fields_ = [('dst', ctypes.c_void_p), ('size', ctypes.c_size_t), ('pos', ctypes.c_size_t)]

    def __init__(self):
        name = ctypes.util.find_library('zstd') or 'libzstd.so.1'
        lib = ctypes.CDLL(name)
        lib.ZSTD_createDStream.restype = ctypes.c_void_p
        lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
        lib.ZSTD_decompressStream.argtypes = [ctypes.c_void_p, ctypes.POINTER(self.OutBuf), ctypes.POINTER(self.InBuf)]
        lib.ZSTD_decompressStream.restype = ctypes.c_size_t
        lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
        lib.ZSTD_isError.restype = ctypes.c_uint
        self.lib = lib

    def decompress_prefix(self, handle, start, limit, chunk=1 << 20):
        """Decompress from file offset `start` until `limit` bytes are produced or EOF."""
        lib = self.lib
        stream = lib.ZSTD_createDStream()
        out = bytearray()
        try:
            handle.seek(start)
            dst = ctypes.create_string_buffer(1 << 20)
            while len(out) < limit:
                block = handle.read(chunk)
                if not block:
                    break
                src = ctypes.create_string_buffer(block, len(block))
                inb = self.InBuf(ctypes.cast(src, ctypes.c_void_p), len(block), 0)
                while inb.pos < inb.size and len(out) < limit:
                    outb = self.OutBuf(ctypes.cast(dst, ctypes.c_void_p), len(dst), 0)
                    ret = lib.ZSTD_decompressStream(stream, ctypes.byref(outb), ctypes.byref(inb))
                    if lib.ZSTD_isError(ret):
                        return bytes(out)  # trailing seek table or damage: keep what we have
                    out += dst.raw[:outb.pos]
        finally:
            lib.ZSTD_freeDStream(stream)
        return bytes(out[:limit])


class _Source:
    """Random access over a plain or Z3DS-compressed file (prefix only for Z3DS)."""

    PREFIX = 48 << 20  # enough for the NCCH header, ExeFS header and the icon in practice

    def __init__(self, handle):
        self.handle = handle
        self.compressed = False
        head = handle.read(0x20)
        handle.seek(0)
        if head[:4] == b'Z3DS':
            # magic[4] underlying_magic[4] u8 version u8 reserved u16 header_size u32 metadata_size ...
            header_size, metadata_size = struct.unpack_from('<HI', head, 10)
            self.data = _Zstd().decompress_prefix(handle, header_size + metadata_size, self.PREFIX)
            self.compressed = True
            self.underlying = head[4:8]

    def read(self, offset, length):
        if self.compressed:
            return self.data[offset:offset + length]
        self.handle.seek(offset)
        return self.handle.read(length)


def _utf16(raw):
    return raw.decode('utf-16-le', errors='replace').split('\x00', 1)[0].strip()


def _png(width, height, rgb):
    def chunk(kind, payload):
        return struct.pack('>I', len(payload)) + kind + payload + struct.pack('>I', zlib.crc32(kind + payload) & 0xFFFFFFFF)
    rows = b''.join(b'\x00' + rgb[y * width * 3:(y + 1) * width * 3] for y in range(height))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)) +
            chunk(b'IDAT', zlib.compress(rows, 9)) + chunk(b'IEND', b''))


def _icon_png(smdh):
    """Large 48x48 icon: RGB565, 8x8 tiles in Z-order (Morton) within each tile."""
    raw = smdh[0x24C0:0x24C0 + 48 * 48 * 2]
    if len(raw) < 48 * 48 * 2:
        return None
    rgb = bytearray(48 * 48 * 3)
    i = 0
    for ty in range(0, 48, 8):
        for tx in range(0, 48, 8):
            for k in range(64):
                x = (k & 1) | ((k >> 1) & 2) | ((k >> 2) & 4)
                y = ((k >> 1) & 1) | ((k >> 2) & 2) | ((k >> 3) & 4)
                px = raw[i] | (raw[i + 1] << 8)
                i += 2
                r, g, b = (px >> 11) & 0x1F, (px >> 5) & 0x3F, px & 0x1F
                at = ((ty + y) * 48 + tx + x) * 3
                rgb[at:at + 3] = bytes(((r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2)))
    return 'data:image/png;base64,' + base64.b64encode(_png(48, 48, bytes(rgb))).decode()


def parse_smdh(smdh):
    if len(smdh) < 0x2040 or smdh[:4] != b'SMDH':
        return None
    titles = {}
    for index, lang in enumerate(LANGS):
        base = 8 + index * 0x200
        short, long_, publisher = _utf16(smdh[base:base + 0x80]), _utf16(smdh[base + 0x80:base + 0x180]), \
            _utf16(smdh[base + 0x180:base + 0x200])
        if short or long_:
            titles[lang] = {'short': short, 'long': long_, 'publisher': publisher}
    return {'titles': titles, 'icon': _icon_png(smdh)}


def _ncch_info(src, base):
    head = src.read(base, 0x200)
    if len(head) < 0x200 or head[0x100:0x104] != b'NCCH':
        return None
    program_id, = struct.unpack_from('<Q', head, 0x118)
    product = head[0x150:0x160].split(b'\x00', 1)[0].decode('ascii', errors='replace')
    flags = head[0x188:0x190]
    encrypted = not (flags[7] & 0x4)
    exefs_off, exefs_size = struct.unpack_from('<II', head, 0x1A0)
    raw_version, = struct.unpack_from('<H', head, 0x112)            # NCCH "remaster version" of this content
    info = {'title_id': f'{program_id:016X}', 'product_code': product, 'encrypted': encrypted,
            'version': f'v{raw_version >> 10}.{(raw_version >> 4) & 0x3F}.{raw_version & 0xF}'}
    if encrypted or not exefs_off:
        return info
    exefs = base + exefs_off * MEDIA
    header = src.read(exefs, 0x200)
    for i in range(10):
        name = header[i * 16:i * 16 + 8].split(b'\x00', 1)[0]
        offset, size = struct.unpack_from('<II', header, i * 16 + 8)
        if name == b'icon' and size:
            smdh = parse_smdh(src.read(exefs + 0x200 + offset, min(size, 0x36C0)))
            if smdh:
                info.update(smdh)
            break
    return info


def identify_file(handle, path=''):
    """Return identification for an open game file, or None if it is not a 3DS title."""
    src = _Source(handle)
    head = src.read(0, 0x200)
    info = None
    if head[:4] == b'3DSX':
        header_size, = struct.unpack_from('<H', head, 4)
        info = {'title_id': None, 'product_code': 'homebrew', 'encrypted': False}
        if header_size >= 0x2C:
            smdh_off, smdh_size = struct.unpack_from('<II', head, 0x20)
            smdh = parse_smdh(src.read(smdh_off, min(smdh_size, 0x36C0))) if smdh_size else None
            if smdh:
                info.update(smdh)
    elif head[0x100:0x104] == b'NCSD':
        media_id, = struct.unpack_from('<Q', head, 0x108)
        part0, = struct.unpack_from('<I', head, 0x120)
        info = _ncch_info(src, part0 * MEDIA) or {'product_code': '', 'encrypted': True}
        info['title_id'] = info.get('title_id') or f'{media_id:016X}'
    elif head[0x100:0x104] == b'NCCH':
        info = _ncch_info(src, 0)
    if info is None:
        return None
    # Installed titles live under .../title/<high>/<low>/content/xxxxxxxx.app
    found = re.search(r'/title/([0-9a-fA-F]{8})/([0-9a-fA-F]{8})/content/', path)
    if found and not info.get('title_id'):
        info['title_id'] = (found.group(1) + found.group(2)).upper()
    titles = info.get('titles') or {}
    pick = titles.get('en') or next(iter(titles.values()), None)
    stem = os.path.splitext(os.path.basename(path))[0] if path else ''
    info['name'] = (pick or {}).get('long', '').replace('\n', ' ').strip() or (pick or {}).get('short') or stem or 'Unknown 3DS title'
    info['short_name'] = (pick or {}).get('short') or info['name']
    info['publisher'] = (pick or {}).get('publisher', '')
    info['compressed'] = src.compressed
    info['file'] = os.path.basename(path)
    return info


def _title_rank(info):
    tid = info.get('title_id') or ''
    high = tid[:8]
    # applications first; then demos; updates/DLC/system titles last
    return {'00040000': 0, '00040002': 1}.get(high, 2 if not tid else 3)


def game_files(pid):
    """Sorted tuple of the game files Azahar has open (cheap change detector)."""
    out = []
    try:
        names = os.listdir(f'/proc/{pid}/fd')
    except OSError:
        return ()
    for name in names:
        try:
            target = os.readlink(f'/proc/{pid}/fd/{name}')
        except OSError:
            continue
        lower = target.lower()
        if lower.endswith(GAME_EXTS) and '/sysdata/' not in lower:
            out.append(target)
    return tuple(sorted(out))


def identify_process(pid):
    """Inspect Azahar's open files: the running title and Azahar's user directory."""
    games, user_dir = [], None
    fd_dir = f'/proc/{pid}/fd'
    try:
        names = os.listdir(fd_dir)
    except OSError:
        return {'game': None, 'user_dir': None}
    for name in names:
        try:
            target = os.readlink(f'{fd_dir}/{name}')
        except OSError:
            continue
        lower = target.lower()
        if lower.endswith('/log/azahar_log.txt') or lower.endswith('/log/citra_log.txt') or lower.endswith('/log/lime3ds_log.txt'):
            user_dir = target.rsplit('/log/', 1)[0]
            continue
        if not lower.endswith(GAME_EXTS) or '/sysdata/' in lower:
            continue
        try:
            with open(f'{fd_dir}/{name}', 'rb') as handle:
                info = identify_file(handle, target)
        except (OSError, ValueError, struct.error):
            continue
        if info:
            info['path'] = target
            games.append(info)
    if not games:
        # No game file open (it can be read whole and closed): the launch command line or a mapped file names it.
        from malory_game_identity import launch_paths
        for path in launch_paths(pid):
            lower = path.lower()
            if not lower.endswith(GAME_EXTS) or '/sysdata/' in lower:
                continue
            try:
                with open(f'/proc/{pid}/root{path}', 'rb') as handle:
                    info = identify_file(handle, path)
            except (OSError, ValueError, struct.error):
                continue
            if info:
                info['path'] = path
                games.append(info)
    games.sort(key=_title_rank)
    return {'game': games[0] if games else None, 'user_dir': user_dir}
