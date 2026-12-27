"""Static release checks only: no live game process or device connection."""
import ast
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

class NoUnityRuntimeTest(unittest.TestCase):
    def test_runtime_feature_is_absent(self):
        for n in ('malory_unity.py', 'ui/src/assembly.tsx', 'bin/Malory.Unity.dll',
                  'project/Unity', 'vendor/unity', 'vendor/bepinex'):
            self.assertFalse((ROOT / n).exists(), n)
        main=ast.parse((ROOT/'main.py').read_text())
        methods={n.name for n in ast.walk(main) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))}
        self.assertFalse('malory_unity' in methods)
        self.assertTrue({'malory_target','malory_pc_debug','malory_request'}.issubset(methods))
        for f in ROOT.glob('*.py'):
            self.assertNotIn('from malory_unity import',f.read_text(),str(f))
        self.assertEqual(json.loads((ROOT/'package.json').read_text())['version'],'0.9.6')
        self.assertEqual(json.loads((ROOT/'plugin.json').read_text())['name'],'Malory')
    def test_frontend_compiled_no_unity_action(self):
        app=(ROOT/'ui/src/app.tsx').read_text()
        dist=(ROOT/'dist/index.js').read_text()
        for unwanted in ('AssemblyWindow','assemblyOpen','setAssemblyOpen','malory_unity','Unity · Assembly-CSharp'):
            self.assertNotIn(unwanted,app)
            self.assertNotIn(unwanted,dist)
        for n in ('Find','Debug','Inspect','Library','0.9.6'):
            self.assertIn(n,dist)
    def test_manifest_points_to_present_ui_snapshots(self):
        folder=ROOT/'recovered-source/vendor-reference'
        entries=json.loads((folder/'source-manifest.json').read_text())
        self.assertEqual({e['repo'] for e in entries},{'SteamDeckHomebrew/loader-api','SteamDeckHomebrew/decky-frontend-lib','zpao/qrcode.react','react-icons/react-icons'})
        for e in entries:
            self.assertTrue((folder/e['file']).is_file(), e['file'])

if __name__=='__main__':
    unittest.main()
