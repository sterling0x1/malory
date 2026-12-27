"""Flag release notes and in-app version labels that fall behind the package."""
import json
from pathlib import Path
import re
import unittest


class ReleaseNotes(unittest.TestCase):
    def test_release_versions(self):
        root = Path(__file__).resolve().parents[1]
        version = json.loads((root/'package.json').read_text())['version']
        for name in ('CHANGELOG.md', 'HANDOVER.md', 'README.md'):
            with self.subTest(name=name):
                heading = re.search(r'\bv?(\d+\.\d+\.\d+-alpha\.\d+)', (root/name).read_text())
                self.assertIsNotNone(heading)
                self.assertEqual(heading[1], version)
        self.assertIn('New in ' + version.split('-')[-1], (root/'ui/src/app.tsx').read_text())

    def test_reglatch_has_independent_version(self):
        helper = Path(__file__).resolve().parents[1]/'project/RegLatch'
        version = re.search(r'"version":\s*"([^"]+)"', (helper/'main.go').read_text())[1]
        self.assertIn(version,(helper/'CHANGELOG.md').read_text()[:120])
