"""Write files that an emulator (running as the desktop user) must read and rewrite. GPL-3.0-or-later.

The Decky backend runs as root. A plain temp-file + rename would leave the emulator's own file owned by root with
mode 0600, which the emulator then cannot read (RPCS3's patch files were affected). Here the replacement keeps the
old file's owner and mode; a new file, and any folder created for it, gets the owner of the nearest existing parent
folder and mode 0644 / 0755.
"""
from __future__ import annotations

import os
import stat
import tempfile


def _nearest_existing(path):
    folder = os.path.dirname(os.path.abspath(path))
    while folder and not os.path.isdir(folder):
        parent = os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    return folder


def _chown(path, uid, gid):
    try:
        if os.geteuid() == 0 and (uid, gid) != (0, 0):
            os.chown(path, uid, gid)
    except (OSError, AttributeError):
        pass


def make_dirs(folder):
    """os.makedirs, with every new folder owned like its nearest existing parent."""
    folder = os.path.abspath(folder)
    if os.path.isdir(folder):
        return
    anchor = _nearest_existing(os.path.join(folder, 'x'))
    owner = os.stat(anchor)
    os.makedirs(folder, exist_ok=True)
    walk = folder
    while walk and walk != anchor and walk.startswith(anchor):
        _chown(walk, owner.st_uid, owner.st_gid)
        try:
            os.chmod(walk, 0o755)
        except OSError:
            pass
        walk = os.path.dirname(walk)


def write_user_file(path, text, encoding='utf-8'):
    """Atomically replace ``path`` with ``text`` so its owner (the emulator's user) can still read and edit it."""
    folder = os.path.dirname(os.path.abspath(path))
    make_dirs(folder)
    parent = os.stat(folder)
    try:
        old = os.stat(path)
        uid, gid, mode = old.st_uid, old.st_gid, stat.S_IMODE(old.st_mode)
        if uid == 0 and parent.st_uid != 0:
            # Repair a file an older Malory left root-owned (0600) in the user's folder.
            uid, gid, mode = parent.st_uid, parent.st_gid, mode | 0o644
    except FileNotFoundError:
        uid, gid, mode = parent.st_uid, parent.st_gid, 0o644
    fd, tmp = tempfile.mkstemp(dir=folder, prefix='.malory-')
    try:
        with os.fdopen(fd, 'w', encoding=encoding, newline='') as stream:
            stream.write(text)
        os.chmod(tmp, mode)
        _chown(tmp, uid, gid)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
