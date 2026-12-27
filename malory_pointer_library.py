"""Small app-scoped library of module-relative pointer recipes.

Only pointer descriptions are saved; no absolute addresses or old process IDs
are replayed. Live verification must use the currently selected game process.
"""
import json
import os
import re
from pathlib import Path


class PointerLibrary:
    def __init__(self, settings_dir):
        self.path = Path(settings_dir) / 'malory-pointer-library.json'

    @staticmethod
    def _key(appid):
        try:
            n = int(appid)
            if not 0 < n < (1 << 63):
                raise ValueError()
            return str(n)
        except (ValueError, TypeError):
            raise ValueError('Select a valid Steam game first') from None

    @staticmethod
    def _clean(chains):
        if not isinstance(chains, list) or len(chains) > 80:
            raise ValueError('Invalid pointer chains')
        result = []
        for c in chains:
            if not isinstance(c, dict):
                raise ValueError('Invalid pointer chain entry')
            module = c.get('module', '')
            path = c.get('module_path', '')
            base = c.get('module_offset', '')
            offsets = c.get('offsets', [])
            if (not isinstance(module, str) or not re.fullmatch(r'[^/\x00]{1,128}', module)
                    or not isinstance(path, str) or not path.startswith('/') or len(path) > 1024
                    or not isinstance(base, str) or not re.fullmatch(r'0x[0-9A-Fa-f]{1,16}', base)
                    or not isinstance(offsets, list) or not 0 <= len(offsets) <= 7
                    or not all(isinstance(x, str) and re.fullmatch(r'0x[0-9A-Fa-f]{1,5}', x)
                               and int(x, 16) <= 0x10000 for x in offsets)):
                raise ValueError('Invalid pointer chain entry')
            name = c.get('name', '')
            width = c.get('pointer_size', 8)
            result.append({'module': module, 'module_path': path,
                           'module_offset': base, 'offsets': offsets,
                           'depth': len(offsets), 'pointer_size': 4 if width == 4 else 8,
                           'name': name[:80] if isinstance(name, str) else ''})
        return result

    def load(self, appid):
        try:
            key = self._key(appid)
            data = json.loads(self.path.read_text())
            if not isinstance(data, dict):
                return {'ok': True, 'chains': []}
            return {'ok': True, 'chains': self._clean(data.get(key, []))}
        except FileNotFoundError:
            return {'ok': True, 'chains': []}
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            return {'ok': False, 'error': str(exc)}

    def save(self, appid, chains):
        try:
            key = self._key(appid)
            clean = self._clean(chains)
            try:
                data = json.loads(self.path.read_text())
                if not isinstance(data, dict):
                    data = {}
            except (FileNotFoundError, ValueError, OSError):
                data = {}
            # Limit retained game entries to keep plugin settings small.
            data.pop(key, None)
            data = dict(list(data.items())[-31:])
            data[key] = clean
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix('.tmp')
            tmp.write_text(json.dumps(data, separators=(',', ':')))
            os.replace(tmp, self.path)
            return {'ok': True, 'count': len(clean)}
        except (ValueError, TypeError, OSError) as exc:
            return {'ok': False, 'error': str(exc)}
