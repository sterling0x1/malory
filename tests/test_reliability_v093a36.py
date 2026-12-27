"""Regression scenarios from the alpha.35 review; no live emulator required."""
import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]
import test_duckstation_debug_wiring_v094 as wiring
import test_native_target_v092 as native_fixture
import test_azahar_repatch_v091a6 as az_fixture
import malory_library_all as library
from malory_gba_debug import GbaDebugger, GbaDebugError, PatchConflict
from malory_ps1_debug import Ps1Debugger
from malory_target_core import TargetRegistry
from malory_melonds_native_debug import MelonNativeDebugger
from malory_melonds_inject import CavePicker, LiveWriteConflict, live_write
from malory_patch_library import PatchLibrary
from malory_azahar_cheats import CheatLibrary

ADDRESS = 0x02000100
OLD, NEW, FOREIGN = b'AAAA', b'BBBB', b'CCCC'


def memory_debugger(cls=GbaDebugger, **kwargs):
    dbg = cls(**kwargs)
    memory = [OLD]
    writes = []
    dbg._require = lambda: None
    dbg._patch_bytes = lambda args: (ADDRESS, False, NEW)
    dbg._writable = lambda *args: 'ram'
    dbg._ensure_stopped = lambda *args: False
    dbg._gdb_read = lambda *args: memory[0]
    def write(at, data):
        writes.append(bytes(data))
        memory[0] = bytes(data)
    dbg._gdb_write = write
    return dbg, memory, writes


class BindingTests(unittest.IsolatedAsyncioTestCase):
    async def test_explicit_bind_drops_previous_game_records(self):
        p = wiring.Plugin.__new__(wiring.Plugin)
        p._duckstation = wiring.FakeScan()
        dbg = Ps1Debugger()
        p._gba_debug = {'duckstation': dbg}
        p._targets = TargetRegistry(start_probe=lambda pid: 'tick')
        p._targets.register('duckstation', scan=p._duckstation_backend, debug=p._duckstation_debug_backend)
        await p.malory_target('bind', {'target': 'duckstation', 'pid': 654})
        dbg._patches[ADDRESS] = {'original': OLD, 'patched': NEW, 'keep': True}
        dbg.close()                       # same-owner disconnect preserves undo bytes
        self.assertIn(ADDRESS, dbg._patches)
        same = await p.malory_target('bind', {'target': 'duckstation', 'pid': 654})
        self.assertTrue(same['ok'])
        self.assertIn(ADDRESS, dbg._patches, 'same verified game retains restoration bytes')
        p._duckstation.name, p._duckstation.code = 'Different game', 'SCUS_944.44'
        bound = await p.malory_target('bind', {'target': 'duckstation', 'pid': 654})
        self.assertTrue(bound['ok'])
        self.assertEqual(dbg._patches, {})

    async def test_rebind_cleanup_waits_for_inflight_request_and_revokes_token(self):
        registry = TargetRegistry(start_probe=lambda pid: 'tick')
        entered, finish = asyncio.Event(), asyncio.Event()
        order = []
        async def backend(action, args):
            if action == 'select-process':
                return {'ok': True, 'result': {'selected': args['pid']}}
            entered.set()
            await finish.wait()
            order.append('request finished')
            return {'ok': True, 'result': {}}
        registry.register('native', scan=backend)
        first = await registry.bind('native', 45, {'appid': 70})
        token = first['result']['token']
        command = asyncio.create_task(registry.call('native', 'scan', 'status', {}, token=token))
        await entered.wait()
        async def cleanup(): order.append('cleanup')
        bind = asyncio.create_task(registry.bind('native', 46, {'appid': 70}, before_bind=cleanup))
        await asyncio.sleep(0)
        self.assertEqual(order, [])
        finish.set()
        await command
        await bind
        self.assertEqual(order, ['request finished', 'cleanup'])
        self.assertFalse((await registry.call('native', 'scan', 'status', {}, token=token))['ok'])

    async def test_native_exact_rejects_comparison_instead_of_empty_exact_scan(self):
        fixture = native_fixture.NativeTargetTest()
        await fixture.asyncSetUp()
        token = await fixture.bind()
        await fixture.registry.call('native', 'scan', 'first', {'mode': 'exact', 'value': '77'},
                                    token=token, unified=True)
        for rule in ('increased', 'decreased', 'changed', 'unchanged'):
            before = list(fixture.memscan.calls)
            result = await fixture.registry.call('native', 'scan', 'next', {'mode': rule, 'value': ''},
                                                 token=token, unified=True)
            self.assertFalse(result['ok'])
            self.assertEqual(fixture.memscan.calls, before)


class PatchTests(unittest.TestCase):
    def test_repatch_refuses_foreign_bytes_even_with_tracking(self):
        dbg, memory, writes = memory_debugger()
        dbg._patches[ADDRESS] = {'original': OLD, 'patched': NEW, 'thumb': False}
        memory[0] = FOREIGN
        with self.assertRaisesRegex(GbaDebugError, 'outside Malory'):
            dbg._do_patch_apply({'expected_hex': OLD.hex()})
        self.assertEqual(writes, [])

    def test_repatch_preserves_original_and_checks_preview_and_size(self):
        dbg, memory, writes = memory_debugger()
        dbg._patches[ADDRESS] = {'original': OLD, 'patched': NEW, 'thumb': False}
        memory[0] = NEW
        with self.assertRaisesRegex(GbaDebugError, 'preview again'):
            dbg._do_patch_apply({'expected_hex': FOREIGN.hex()})
        dbg._do_patch_apply({'expected_hex': OLD.hex()})
        self.assertEqual(dbg._patches[ADDRESS]['original'], OLD)
        dbg._patch_bytes = lambda args: (ADDRESS, True, b'BB')
        with self.assertRaisesRegex(GbaDebugError, 'size/mode'):
            dbg._do_patch_apply({})

    def test_restore_forgets_on_foreign_code_without_writing_and_is_idempotent(self):
        dbg, memory, writes = memory_debugger()
        dbg._patches[ADDRESS] = {'original': OLD, 'patched': NEW}
        memory[0] = FOREIGN
        result = dbg._do_patch_restore({'address': hex(ADDRESS)})
        self.assertIs(result['restored'], False)
        self.assertIn('forgot the patch', result['note'])
        self.assertEqual(writes, [])
        self.assertNotIn(ADDRESS, dbg._patches)
        dbg._patches[ADDRESS] = {'original': OLD, 'patched': NEW}
        memory[0] = OLD
        dbg._do_patch_restore({'address': hex(ADDRESS)})
        self.assertEqual(writes, [])
        self.assertNotIn(ADDRESS, dbg._patches)

    def test_native_ds_restore_forgets_on_foreign_code(self):
        dbg, memory, writes = memory_debugger(MelonNativeDebugger)
        memory[0] = FOREIGN
        dbg._patches[ADDRESS] = {'original': OLD, 'patched': NEW, 'live': True}
        dbg._live_write = Mock()
        result = dbg._do_patch_restore({'address': hex(ADDRESS)})
        self.assertIs(result['restored'], False)
        self.assertIn('forgot the patch', result['note'])
        dbg._live_write.assert_not_called()
        self.assertNotIn(ADDRESS, dbg._patches)

    def test_azahar_restore_forgets_on_foreign_code(self):
        fixture = az_fixture.RepatchTest()
        fixture.setUp()
        self.assertTrue(fixture.patch('E3A00063')['ok'])
        fixture.memory[:] = bytes.fromhex('FF00A0E3')
        result = fixture.debugger.request('patch_restore', {'address': '0x00100000'})
        self.assertTrue(result['ok'], result)
        self.assertIs(result['result']['restored'], False)
        self.assertIn('forgot the patch', result['result']['note'])
        self.assertEqual(fixture.memory.hex().upper(), 'FF00A0E3')
        self.assertNotIn(0x00100000, fixture.debugger._patches)

    def test_keeper_rechecks_after_stop_and_does_not_count_a_skip(self):
        dbg, memory, writes = memory_debugger(Ps1Debugger, peek=lambda *args: OLD)
        dbg._patches[ADDRESS] = {'original': OLD, 'patched': NEW, 'keep': True}
        dbg._ensure_stopped = lambda *args: (memory.__setitem__(0, FOREIGN) or False)
        dbg._reapply(ADDRESS, dbg._patches[ADDRESS])
        self.assertEqual(writes, [])
        self.assertEqual(dbg._patches[ADDRESS].get('reapplied', 0), 0)
        self.assertFalse(dbg._reapply_direct(ADDRESS, dbg._patches[ADDRESS]))

    def test_keeper_refuses_changed_owner_and_pauses_on_unknown_identity(self):
        scan = wiring.FakeScan()
        dbg = Ps1Debugger(service=scan)
        dbg.set_owner(654, 'tick', (scan.name, scan.code))
        dbg._patches[ADDRESS] = {'original': OLD, 'patched': NEW, 'keep': True}
        with patch('malory_ps1_debug.process_start', return_value='tick'):
            self.assertTrue(dbg._keep_owner_current())
            scan.name, scan.code = '', ''
            self.assertFalse(dbg._keep_owner_current())
            self.assertIn(ADDRESS, dbg._patches)
            scan.name, scan.code = 'Different game', 'SCUS_944.44'
            self.assertFalse(dbg._keep_owner_current())
            self.assertEqual(dbg._patches, {})

    def test_native_ds_library_does_not_count_staging_as_applied(self):
        with tempfile.TemporaryDirectory() as temp:
            dbg, memory, _ = memory_debugger(MelonNativeDebugger, patch_dir=temp)
            dbg._live_write = Mock(side_effect=GbaDebugError('No safe boundary'))
            dbg._library().save('ds', 'TEST', 'Test', [{'address': hex(ADDRESS),
                'original_hex': OLD.hex(), 'patched_hex': NEW.hex()}])
            for _ in range(2):
                result = dbg._do_library_apply({'game': 'Test', 'game_code': 'TEST'})
                self.assertEqual((result['applied'], result['staged']), (0, 1))
                self.assertFalse(result['patches'][0]['applied'])
                self.assertTrue(result['patches'][0]['staged'])
                self.assertEqual(result['state']['patches'], [])
            self.assertEqual(dbg._live_write.call_count, 2)
            self.assertEqual(memory[0], OLD)

    def test_native_ds_restore_passes_current_bytes_to_boundary_and_preserves_record_on_conflict(self):
        dbg, memory, writes = memory_debugger(MelonNativeDebugger)
        memory[0] = NEW
        dbg._patches[ADDRESS] = {'original': OLD, 'patched': NEW, 'live': True}
        dbg._live_write = Mock(side_effect=PatchConflict('changed at boundary'))
        with self.assertRaises(PatchConflict):
            dbg._do_patch_restore({'address': hex(ADDRESS)})
        dbg._live_write.assert_called_once_with(ADDRESS, OLD, expected=NEW)
        self.assertIn(ADDRESS, dbg._patches)
        self.assertEqual(writes, [])

    def test_empty_name_and_save_all_preserve_custom_labels(self):
        with tempfile.TemporaryDirectory() as temp:
            dbg, _, _ = memory_debugger(patch_dir=temp)
            dbg._patches[ADDRESS] = {'original': OLD, 'patched': NEW}
            game = {'game': 'Test', 'game_code': 'TEST'}
            first = dbg._do_library_save({**game, 'address': hex(ADDRESS), 'name': 'Infinite HP'})
            for args in ({**game, 'address': hex(ADDRESS)}, game):
                result = dbg._do_library_save(args)
                self.assertEqual(result['patches'][0]['name'], 'Infinite HP')
                self.assertEqual(result['patches'][0]['id'], first['patches'][0]['id'])


class BoundaryGuardTests(unittest.TestCase):
    def run_write(self, interpreter, change):
        guest, host = 0x02000000, 0x100000
        ram = bytearray(0x4000)
        ram[0x100:0x104] = OLD
        writes = []
        class Parked:
            def read(self, at, size): return bytes(ram[at-host:at-host+size])
            def write(self, at, data):
                writes.append((at, bytes(data)))
                ram[at-host:at-host+len(data)] = data
            def release(self): pass
        class Boundary:
            def __init__(self, *args, **kwargs): pass
            def run(self, action, interpreter_action=None):
                if change: ram[0x100:0x104] = FOREIGN
                return (interpreter_action if interpreter else action)(Parked())
        with patch('malory_melonds_inject.Boundary', Boundary):
            if change:
                with self.assertRaises(LiveWriteConflict):
                    live_write(777, 0x900000, (guest, host, len(ram)), CavePicker(), [(guest+0x100, NEW)],
                        read_fn=lambda pid, at, size: bytes(ram[at-host:at-host+size]), write_fn=lambda *args: None,
                        checks=[(host+0x100, OLD)], direct_writes=[(host+0x100, NEW)])
                self.assertEqual(writes, [])
            else:
                result = live_write(777, 0x900000, (guest, host, len(ram)), CavePicker(), [(guest+0x100, NEW)],
                    read_fn=lambda pid, at, size: bytes(ram[at-host:at-host+size]), write_fn=lambda *args: None,
                    checks=[(host+0x100, OLD)], direct_writes=[(host+0x100, NEW)])
                self.assertTrue(result['done'])
                self.assertEqual(result['via'], 'interpreter')
                self.assertEqual(ram[0x100:0x104], NEW)

    def test_jit_guard_prevents_stub_scheduling_after_change(self): self.run_write(False, True)
    def test_interpreter_guard_prevents_write_after_change(self): self.run_write(True, True)
    def test_interpreter_writes_while_parked_when_expected_bytes_match(self): self.run_write(True, False)


class BackupTests(unittest.TestCase):
    def test_backup_keeps_full_functional_records_and_is_not_an_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            patches = PatchLibrary(f'{temp}/patches')
            code = patches.save('gba', 'TEST', 'Test', [{'address': '0x08000100', 'thumb': True,
                'original_hex': '0120', 'patched_hex': '0220', 'keep': False, 'name': 'Name'}])
            cheats = CheatLibrary(f'{temp}/cheats')
            title_id = '0004000000123400'
            cheats.save(title_id, {'title_id': title_id, 'name': 'Test', 'cheats': [
                {'id': 'c', 'name': 'HP', 'enabled': True, 'kind': 'gateway', 'code': '00100008 E3A00001'}]})
            switch = {'id': 's', 'game': 'Switch', 'name': 'Patch', 'address': '0x1000',
                'original_bytes': '1F2003D5', 'replacement_bytes': '00000000', 'context_sha256': 'fingerprint',
                'locator': {'offset': '0x10'}, 'program_id': '0100123456789000'}
            class Arm64:
                def list(self): return [switch]
            pointers = {'70': [{'module': 'game.exe', 'module_offset': '0x10', 'offsets': ['0x4', '0x8'], 'width': 8}]}
            path = Path(temp) / 'pointers.json'
            path.write_text(json.dumps(pointers))
            data = library.backup_snapshot(patches, Arm64(), cheats, str(path))
            saved = library.export_bundle(temp, data)
            output = json.loads(Path(saved['path']).read_text())
            self.assertEqual(output['version'], 2)
            self.assertEqual(output['records'], {'code_patches': [code], 'switch_patches': [switch],
                '3ds_titles': [cheats.load(title_id)], 'pc_pointers': pointers})
            with self.assertRaises(ValueError): library.export_bundle(temp, {'groups': [], 'total': 0})


if __name__ == '__main__': unittest.main()
