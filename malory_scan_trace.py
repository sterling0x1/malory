"""Scan-stage tracing for the PC / shadPS4 engine (0.9.5-alpha.13).

Writes a small rolling log and keeps a progress snapshot that can be read WITHOUT taking the scan lock, so the UI (or
a log file) can show where a long first scan actually is. Nothing here changes scan behaviour.
"""
from __future__ import annotations

import os
import threading
import time

LOG_NAME = 'malory-scan-trace.log'
MAX_BYTES = 512 * 1024

_lock = threading.Lock()
_progress: dict = {'state': 'idle'}
_cancel = threading.Event()


def log_path():
    base = os.environ.get('DECKY_PLUGIN_LOG_DIR') or '/tmp'
    return os.path.join(base, LOG_NAME)


def trace(stage, **fields):
    """Append one line. Never raises: tracing must not break a scan."""
    try:
        path = log_path()
        try:
            if os.path.getsize(path) > MAX_BYTES:
                os.replace(path, path + '.1')
        except OSError:
            pass
        text = ' '.join(f'{k}={v}' for k, v in fields.items())
        with open(path, 'a', encoding='utf-8') as out:
            out.write(f'{time.strftime("%H:%M:%S")} {stage} {text}\n')
    except Exception:
        pass


def update(**fields):
    with _lock:
        _progress.update(fields)
        _progress['updated'] = time.time()


def begin(**fields):
    with _lock:
        _progress.clear()
        _progress.update(fields, state='running', started=time.time(), updated=time.time())
    _cancel.clear()


def finish(state, **fields):
    update(state=state, **fields)


def snapshot():
    with _lock:
        snap = dict(_progress)
    if snap.get('state') == 'running':
        snap['elapsed'] = round(time.time() - snap.get('started', time.time()), 1)
        snap['idle_for'] = round(time.time() - snap.get('updated', time.time()), 1)
    return snap


def request_cancel():
    """Stops a first scan BETWEEN pieces. A piece already inside the C scan call runs to its end (<= 256 MiB)."""
    _cancel.set()


def cancelled():
    return _cancel.is_set()
