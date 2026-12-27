"""Game identity tokens for Inspect (memory browser) pages. GPL-3.0-or-later.

An emulator can load another game without restarting, so process start time alone does not prove an open page still
shows the same game. Each backend puts `game` (a digest of everything that names the loaded game and its memory
layout) in its read reply; the UI sends it back with a write, and the write is refused when it no longer matches
(0.9.5-alpha.46, standalone QA finding 2).
"""
import hashlib

STALE = 'The game changed since this page was read; refresh it before editing'


def game_token(*parts):
    return 'g' + hashlib.sha256(repr(parts).encode()).hexdigest()[:20]


def require(args, current, error=ValueError):
    """Raise `error` unless the write carries the token of the game that is loaded now."""
    sent = args.get('game') if isinstance(args, dict) else None
    if not sent or str(sent) != current:
        raise error(STALE)
