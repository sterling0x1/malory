"""Opt-in real Mesen test. MALORY_TEST_MESEN points to the official Linux executable."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from malory_mesen import MesenNes, snapshot_nes
from malory_mesen_debug import MesenDebug, SCRIPT, publish_script
from malory_patch_library import PatchLibrary


@unittest.skipUnless(os.getenv('MALORY_TEST_MESEN'), 'stock Mesen executable not supplied')
class MesenWatchTest(unittest.TestCase):
    def test_one_shot_watch_captures_exact_sta_and_registers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / 'Mesen'
            shutil.copy2(os.environ['MALORY_TEST_MESEN'], executable)
            (root / 'settings.json').write_text(json.dumps({
                'Debug': {'ScriptWindow': {'AllowIoOsAccess': True}},
            }))
            rom = root / 'watch.nes'
            prg = bytearray(0x4000)
            # Wait for vblank, store a constant at the $0840 mirror, push it onto the stack and repeat. Later
            # iterations write the same value, so polling would miss them.
            prg[:20] = bytes.fromhex('78 D8 2C 02 20 10 FB A9 49 8D 40 08 48 68 DE 41 00 4C 02 80')
            struct.pack_into('<HHH', prg, 0x3FFA, 0x8000, 0x8000, 0x8000)
            rom.write_bytes(b'NES\x1a\x01\x01' + bytes(10) + prg + bytes(8192))
            # The headless runner keeps playing the same ROM while a test
            # callback silences the first script, then loads a second copy.
            driver = root / 'driver.lua'
            driver.write_text("""
local addEvent = emu.addEventCallback
local stopped = false
emu.addEventCallback = function(callback, event)
    return addEvent(function(...)
        if not stopped then callback(...) end
    end, event)
end
assert(loadfile(os.getenv("MALORY_TEST_SCRIPT")))()
emu.addEventCallback = addEvent
local stage = os.getenv("XDG_RUNTIME_DIR") .. "/stage"
addEvent(function()
    local f = io.open(stage, "r")
    if not f then return end
    local command = f:read("*l")
    f:close()
    os.remove(stage)
    if command == "stop" then
        stopped = true
    else
        assert(loadfile(command))()
        -- Simulate the old script also restarting on the ROM reload.
        stopped = false
    end
end, emu.eventType.endFrame)
""")
            with subprocess.Popen([executable, '--testrunner', '--timeout=15', driver, rom],
                                  env={**os.environ, 'XDG_RUNTIME_DIR': directory, 'SDL_AUDIODRIVER': 'dummy',
                                       'MALORY_TEST_SCRIPT': str(SCRIPT)},
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as target:
                try:
                    scan = MesenNes()
                    debug = MesenDebug(scan, PatchLibrary(root / "patches"))
                    for _ in range(100):
                        reply = scan.request('select-process', {'pid': target.pid})
                        if reply['ok'] or target.poll() is not None:
                            break
                        time.sleep(0.05)
                    self.assertTrue(reply['ok'], reply)
                    with patch('malory_mesen_debug._runtime', return_value=root):
                        ready = debug.request('start', {})
                        self.assertTrue(ready['ok'], ready)
                        self.assertIn('watch', ready['result']['title'].lower())
                        armed = debug.request('arm', {'address': '0x0040'})
                        self.assertTrue(armed['ok'], armed)
                        for _ in range(16):
                            event = debug.request('poll', {})
                            if event.get('result', {}).get('state') != 'waiting':
                                break
                            time.sleep(0.03)
                        self.assertTrue(event['ok'], event)
                        captured = event['result'].copy()
                        code = captured.pop('code')
                        captured.pop('before')
                        self.assertEqual(captured, {
                            'state': 'hit', 'pc': '8009', 'address': '0840', 'opcode': '8D',
                            'value': '49', 'a': '49', 'x': '00', 'y': '00', 'sp': 'FD', 'ps': '04',
                        })
                        self.assertEqual(code['rows'][0]['text'], 'STA $0840')
                        self.assertTrue(debug.request('arm', {'address': '0x0041'})['ok'])
                        for _ in range(16):
                            event = debug.request('poll', {})
                            if event.get('result', {}).get('state') != 'waiting':
                                break
                            time.sleep(0.03)
                        dec = event['result']
                        self.assertEqual(dec['code']['rows'][0], {
                            'address': '0x800E', 'text': 'DEC $0041,X', 'bytes': 'DE 41 00', 'offset': 14,
                        })
                        self.assertEqual(int(dec['value'], 16), (int(dec['before'], 16) - 1) & 255)
                        params = {'address': '0x800E', 'offset': 14, 'expected': 'DE 41 00',
                                  'mode': 'asm', 'value': 'NOP'}
                        rejected = debug.request('edit', {**params, 'offset': 15})
                        self.assertFalse(rejected['ok'], rejected)
                        self.assertIn('bank changed', rejected['error'])
                        edit = debug.request('edit', params)
                        self.assertTrue(edit['ok'], edit)
                        self.assertEqual([row['text'] for row in edit['result']['rows'][:3]], ['NOP'] * 3)
                        safe_scan = scan.request('status', {})
                        self.assertTrue(safe_scan['ok'], safe_scan)
                        lives = snapshot_nes(scan.bound, scan.code_edits)[0x41]
                        time.sleep(0.05)
                        self.assertEqual(snapshot_nes(scan.bound, scan.code_edits)[0x41], lives)
                        saved = debug.request('save', {'offset': 14, 'name': 'Three-byte NOP'})
                        self.assertTrue(saved['ok'], saved)
                        saved_id = saved['result']['saved'][0]['id']
                        self.assertEqual(debug.patches.all()[0]['patches'][0]['id'], saved_id)
                        restored = debug.request('restore', {'offset': 14})
                        self.assertEqual(restored['result']['live'], [])
                        self.assertTrue(debug.request('arm', {'address': '0x0041'})['ok'])
                        for _ in range(16):
                            event = debug.request('poll', {})
                            if event.get('result', {}).get('state') != 'waiting':
                                break
                            time.sleep(0.03)
                        self.assertEqual(event.get('result', {}).get('pc'), '800E', event)
                        applied = debug.request('apply', {'id': saved_id})
                        self.assertEqual(applied['result']['live'][0]['patched'], 'EA EA EA')
                        self.assertTrue(debug.request('restore', {'offset': 14})['ok'])
                        self.assertTrue(debug.request('delete', {'id': saved_id})['ok'])
                        self.assertTrue(debug.request('arm', {'address': '0x01FD'})['ok'])
                        for _ in range(16):
                            event = debug.request('poll', {})
                            if event.get('result', {}).get('state') != 'waiting':
                                break
                            time.sleep(0.03)
                        self.assertEqual(event, {'ok': True, 'result': {
                            'state': 'observed', 'address': '01FD', 'value': '49',
                        }})
                        self.assertTrue(debug.request('stop', {})['ok'])
                        self.assertEqual(debug.request('poll', {})['result']['state'], 'expired')
                        original = debug.identity
                        (root / 'stage').write_text('stop')
                        for _ in range(100):
                            if not (root / 'stage').exists():
                                break
                            time.sleep(0.01)
                        self.assertEqual(debug.request('status', {}), {
                            'ok': True, 'result': {'connected': False},
                        })

                        def reload_script(binding, edits):
                            self.assertEqual(binding.pid, target.pid)
                            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                            try:
                                filename, launch_id = publish_script(directory)
                            finally:
                                os.close(directory)
                            (root / 'stage').write_text(str(root / filename))
                            return launch_id

                        with patch('malory_mesen_debug.launch', side_effect=reload_script) as launch:
                            ready = debug.request('start', {})
                            launch.assert_called_once()
                        self.assertTrue(ready['ok'], ready)
                        self.assertTrue(ready['result']['reloaded'])
                        self.assertNotEqual(debug.identity, original)
                        self.assertFalse(debug.identity.startswith('0' * 24))
                        self.assertEqual(debug.request('status', {})['result'], {'connected': True})
                        self.assertEqual(debug.request('arm', {'address': '0x0040'})['result'], {'state': 'armed'})
                        for _ in range(16):
                            event = debug.request('poll', {})
                            if event.get('result', {}).get('state') != 'waiting':
                                break
                            time.sleep(0.03)
                        self.assertEqual(event.get('result', {}).get('pc'), '8009', event)
                finally:
                    target.terminate()
                    target.wait(timeout=4)
