"""0.9.5-alpha.61: the backend may only import standard-library modules that a release known to load on the
Steam Deck already imported (alpha.57). Decky runs plugins on its own bundled Python, which leaves out parts of
the standard library: alpha.58 added `from xml.etree import ElementTree` (Cemu), main.py stopped loading on the
Deck, and every call from the panel timed out ("discovery timed out" for every system). In the lab's full Python
the import worked, so nothing else caught it."""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Imported by alpha.57's backend (malory_*.py, main.py), which loads on the Deck. Add a module here only after
# checking it loads in Decky's Python on a Deck.
KNOWN_GOOD = {
    '__future__', 'array', 'asyncio', 'base64', 'bisect', 'collections', 'contextlib', 'ctypes', 'dataclasses',
    'datetime', 'errno', 'fcntl', 'functools', 'gzip', 'hashlib', 'importlib', 'itertools', 'json', 'logging', 'math',
    'mmap', 'os', 'pathlib', 'platform', 'pwd', 'queue', 'random', 're', 'secrets', 'select', 'signal', 'socket',
    'stat', 'struct', 'subprocess', 'sys', 'tempfile', 'threading', 'time', 'typing', 'uuid', 'weakref', 'zipfile',
    'zlib',
    'concurrent',            # asyncio itself imports concurrent.futures, so Decky's Python must have it
}


def stdlib_imports(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name.split('.')[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            out.add(node.module.split('.')[0])
    return {m for m in out if m in sys.stdlib_module_names}


class BackendImports(unittest.TestCase):
    def test_only_deck_proven_stdlib_modules(self):
        files = [ROOT / 'main.py'] + sorted(ROOT.glob('malory_*.py'))
        unknown = {}
        for path in files:
            for module in stdlib_imports(path) - KNOWN_GOOD:
                unknown.setdefault(module, []).append(path.name)
        self.assertEqual(unknown, {}, 'Standard-library modules not proven to load in Decky\'s Python')


if __name__ == '__main__':
    unittest.main()
