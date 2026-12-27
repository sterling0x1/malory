"""App-scoped named addresses for the explicitly distinct memory spaces (host, guest, backing, 3ds).

Bookmarks are navigation hints, not auto-applied edits or stable pointer recipes.
"""
import json
import os
import re
import threading
from pathlib import Path


class MemoryBookmarks:
    def __init__(self, settings_dir):
        self.path = Path(settings_dir) / 'malory-memory-bookmarks.json'
        self.lock = threading.RLock()

    @staticmethod
    def _key(appid):
        try:
            number = int(appid)
            if not 0 < number < 1 << 63:
                raise ValueError()
            return str(number)
        except (TypeError, ValueError):
            raise ValueError('Select a Steam game before saving addresses') from None

    @staticmethod
    def _clean(items):
        if not isinstance(items, list) or len(items) > 100:
            raise ValueError('Bookmark limit is 100 addresses per game')
        result = []
        seen = set()
        for item in items:
            if not isinstance(item, dict):
                raise ValueError('Invalid bookmark entry')
            space, address, name = item.get('space'), item.get('address'), item.get('name')
            pattern = r'\+0[xX][0-9a-fA-F]{1,16}' if space == 'backing' else r'0[xX][0-9a-fA-F]{1,16}'
            if space not in ('host', 'guest', 'backing', '3ds', 'gba', 'ps1') or not isinstance(address, str) or \
                    not re.fullmatch(pattern, address) or not isinstance(name, str) or not 1 <= len(name.strip()) <= 48:
                raise ValueError('Invalid bookmark address, space or label')
            address = ('+' if space == 'backing' else '') + f'0x{int(address.lstrip("+"),16):X}'
            key = space, address
            if key in seen:
                continue
            seen.add(key)
            result.append({'space': space, 'address': address,
                           'name': name.strip().replace('\n', ' ')})
        return result

    def request(self, action, appid, items=None):
        if action not in ('load', 'save'):
            return {'ok': False, 'error': 'Unsupported bookmark action'}
        with self.lock:
            try:
                key = self._key(appid)
                try:
                    content = json.loads(self.path.read_text())
                except FileNotFoundError:
                    content = {}
                if not isinstance(content, dict):
                    raise ValueError('Bookmark file is invalid')
                if action == 'load':
                    return {'ok': True, 'bookmarks': self._clean(content.get(key, []))}
                clean = self._clean(items)
                content.pop(key, None)
                content = dict(list(content.items())[-31:])
                content[key] = clean
                self.path.parent.mkdir(parents=True, exist_ok=True)
                temporary = self.path.with_suffix('.tmp')
                temporary.write_text(json.dumps(content, separators=(',', ':')))
                os.replace(temporary, self.path)
                return {'ok': True, 'bookmarks': clean, 'count': len(clean)}
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as error:
                return {'ok': False, 'error': str(error)}
