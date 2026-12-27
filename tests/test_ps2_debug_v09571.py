"""alpha.71: PS2 Debug like Wii U / GameCube / PS3 (keep-playing watch, exact writers, Code, Patches)."""
import asyncio
import os
import struct
import sys
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [_ROOT, os.path.join(_ROOT, 'vendor')]

import malory_pcsx2 as ps2
from malory_cemu_debug import host_access, host_order
from malory_mips import assemble_mips
from malory_ps2_debug import (Ps2Debug, RecTable, block_accesses, ee_registers, exact_ps2_writers, merge_enabled,
                              merge_pnach)


def words(text, at=0x00100000):
    data = b''.join(assemble_mips(line, at + 4 * i, cpu='ee') for i, line in enumerate(text.strip().splitlines()))
    return list(struct.unpack(f'<{len(data) // 4}I', data))


class BlockReplay(unittest.TestCase):
    def test_constant_address_is_known(self):
        code = words("""
            lui t0, 0x0030
            addiu t0, t0, 0x1230
            sw a0, 4(t0)
            sw a1, 0(a2)
            jr ra
            nop""")
        acc = block_accesses(code, 0x00100000)
        stores = [a for a in acc if a[2] == 'store']
        self.assertEqual(len(stores), 2)
        self.assertEqual(stores[0][4], 0x00301234)      # lui / addiu folded, like PCSX2
        self.assertIsNone(stores[1][4])                 # a2 unknown: a [rbp + reg] store
        self.assertEqual(stores[0][0], 0x00100008)

    def test_overwritten_register_is_forgotten(self):
        code = words("""
            lui t0, 0x0030
            lw t0, 0(a0)
            sw a1, 0(t0)""")
        stores = [a for a in block_accesses(code, 0x00100000) if a[2] == 'store']
        self.assertIsNone(stores[0][4])

    def test_shifts_and_logic(self):
        code = words("""
            ori t0, zero, 0x30
            sll t0, t0, 16
            sw a1, 8(t0)""")
        stores = [a for a in block_accesses(code, 0x00100000) if a[2] == 'store']
        self.assertEqual(stores[0][4], 0x00300008)


class Writers(unittest.TestCase):
    ACC = [(0x100, 'sw a0, 0(a2)', 'store', 4, None), (0x104, 'sw a1, 4(t0)', 'store', 4, 0x00301234),
           (0x108, 'sw a3, 0(a1)', 'store', 4, None), (0x10C, 'sh a3, 0(a1)', 'store', 2, None)]

    def test_kth_register_store(self):
        v, c = exact_ps2_writers(self.ACC, {'write': True, 'size': 4}, 0x1234, 4, 1, 2)
        self.assertEqual(v, [(0x108, 'sw a3, 0(a1)')])

    def test_count_mismatch_gives_no_tick(self):
        v, c = exact_ps2_writers(self.ACC, {'write': True, 'size': 4}, 0x1234, 4, 1, 3)
        self.assertEqual(v, [])
        self.assertEqual(len(c), 2)

    def test_constant_store_matched_by_address(self):
        v, _ = exact_ps2_writers(self.ACC, {'write': True, 'size': 4, 'rip_relative': True}, 0x00301234, 4, None)
        self.assertEqual(v, [(0x104, 'sw a1, 4(t0)')])
        v, c = exact_ps2_writers(self.ACC, {'write': True, 'size': 4, 'rip_relative': True}, 0x00400000, 4, None)
        self.assertEqual((v, c), ([], []))

    def test_no_k_no_tick_when_several(self):
        v, c = exact_ps2_writers(self.ACC, {'write': True, 'size': 4}, 0x1234, 4, None)
        self.assertEqual(v, [])


class HostCode(unittest.TestCase):
    def test_fastmem_store_order(self):
        # mov [rbp+rax], ecx ; mov [rbp+rdx], ecx ; mov [rax+rbp], ecx (rbp as index)
        code = bytes.fromhex('894c0500' '894c1500' '890c28')
        start = 0x7000_0000
        regs = {'rbp': 0x2_0000_0000, 'rax': 0x1000, 'rdx': 0x2000}
        end = start + 8
        acc = host_access(code[:8], end, regs, 0x2_0000_2000, 0x2_0000_2004, membase='rbp')
        self.assertTrue(acc and acc['write'] and acc['size'] == 4)
        self.assertEqual(host_order(code, start, end, acc, membase='rbp'), 1)
        self.assertEqual(host_order(code, start, start + 11, acc, membase='rbp'), 2)

    def test_constant_store_rip_relative(self):
        code = bytes.fromhex('890d00010000')            # mov [rip+0x100], ecx
        end = 0x5000_0006
        acc = host_access(code, end, {}, end + 0x100, end + 0x104)
        self.assertTrue(acc['rip_relative'])
        self.assertEqual(acc['ea'], end + 0x100)


class Table(unittest.TestCase):
    def test_lookup(self):
        t = RecTable(1, None)
        t.entries = [(0x1000, 0x100), (0x1400, 0x200)]
        self.assertEqual(t.lookup(0x1410), (0x200, 0x1400))
        self.assertEqual(t.lookup(0x1200), (0x100, 0x1000))
        self.assertIsNone(t.lookup(0x10))


class Registers(unittest.TestCase):
    def test_layout(self):
        raw = bytearray(ps2.REGS_SIZE)
        struct.pack_into('<Q', raw, ps2.GPR_OFF + 16 * 4, 0x1234)
        struct.pack_into('<I', raw, ps2.PC_OFF, 0x00100020)
        rows = dict(ee_registers(bytes(raw)))
        self.assertEqual(rows['pc'], '0x00100020')
        self.assertTrue(rows['a0 (r4)'].startswith('0x00001234'))
        self.assertIn('hi', rows)


class Patches(unittest.TestCase):
    E = [{'name': 'Inf HP', 'address': '0x00123450', 'after': '00000000', 'enabled': True},
         {'name': 'Off one', 'address': '0x20123460', 'after': '0100022401000224', 'enabled': False}]

    def test_pnach_keeps_others(self):
        text = 'gametitle=Test\n\n[Widescreen]\npatch=1,EE,00100000,word,00000000\n\n[Malory: old]\npatch=0,EE,1,word,2\n'
        out = merge_pnach(text, self.E)
        self.assertIn('[Widescreen]\npatch=1,EE,00100000,word,00000000', out)
        self.assertNotIn('Malory: old', out)
        self.assertIn('[Malory: Inf HP]', out)
        self.assertIn('patch=0,EE,00123450,word,00000000', out)
        self.assertIn('patch=0,EE,00123464,word,24020001', out)      # mirrored address, second word
        self.assertTrue(out.startswith('gametitle=Test'))

    def test_enabled_lines(self):
        ini = '[EmuCore]\nSpeedhacks = 1\n\n[Patches]\nEnable = Widescreen\nEnable = Malory: old\n'
        out = merge_enabled(ini, self.E)
        self.assertIn('Enable = Widescreen', out)
        self.assertIn('Enable = Malory: Inf HP', out)
        self.assertNotIn('Malory: old', out)
        self.assertNotIn('Malory: Off one', out)
        self.assertIn('[EmuCore]\nSpeedhacks = 1', out)
        self.assertEqual(merge_enabled('', []), '\n')

    def test_folders_and_paths(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, 'inis'))
            with open(os.path.join(root, 'inis', 'PCSX2.ini'), 'w') as f:
                f.write('[Folders]\nPatches = mypatches\nGameSettings = /abs/gs\n')
            d = Ps2Debug(None, None)
            self.assertEqual(d._folder(root, 'Patches', 'patches'), os.path.join(root, 'mypatches'))
            self.assertEqual(d._folder(root, 'GameSettings', 'gamesettings'), '/abs/gs')
            self.assertEqual(d._folder(root, 'Cheats', 'cheats'), os.path.join(root, 'cheats'))


class View(unittest.TestCase):
    def test_merges_same_writer(self):
        d = Ps2Debug(None, None)
        d.state = {'guest': 0x00123450, 'width': 4, 'mode': 'write', 'hits': 3, 'running': True, 'armed_at': 0,
                   'ended': '', 'last': '00000064', 'before': '00000064', 'order': [(1, 2), (3, 2), (5, 2)],
                   'sites': {(1, 2): {'rip': 1, 'count': 2, 'writer': {'verified': [(0x100, 'sw a0, 0(a1)')]}},
                             (3, 2): {'rip': 3, 'count': 1, 'writer': {'verified': [(0x100, 'sw a0, 0(a1)')]}},
                             (5, 2): {'rip': 5, 'count': 1, 'writer': {'kind': 'pcsx2', 'pc': 0x00200000}}}}
        w = d._view()['watch']
        self.assertEqual(len(w['sites']), 2)
        self.assertEqual(w['sites'][0]['count'], 3)
        self.assertTrue(w['sites'][0]['verified'])
        self.assertIn('PCSX2 itself', w['sites'][1]['note'])

    def test_late_hit_from_old_watch_ignored(self):
        d = Ps2Debug(None, None)
        d.state = {'hosts': [0x1000], 'main': 0x1000, 'seen': 0, 'sites': {}, 'order': [], 'hits': 0, 'width': 4}
        d._take([{'sequence': 1, 'kind': 'watchpoint', 'address': '0x2000', 'registers': {'rip': '0x5'}}])
        self.assertEqual(d.state['hits'], 0)


class Routing(unittest.TestCase):
    def test_main_routes_ps2_debug(self):
        src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'main.py')).read()
        self.assertIn('self._ps2_debug.request(name', src)
        self.assertIn('Ps2Debug(self._pcsx2', src)

    def test_unknown_action(self):
        d = Ps2Debug(None, None)
        r = asyncio.run(d.request('nope', {}))
        self.assertFalse(r['ok'])


if __name__ == '__main__':
    unittest.main()


class LibraryAll(unittest.TestCase):
    def test_pcsx2_patches_listed_as_ps2(self):
        import json
        import malory_library_all as lib
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, 'pcsx2-patches'))
            with open(os.path.join(d, 'pcsx2-patches', 'SLUS-20946_ABCD1234.json'), 'w') as f:
                json.dump([{'id': 'x', 'name': 'Inf HP', 'address': '0x00123450', 'before': '01000224',
                            'after': '00000000', 'enabled': True, 'game': 'Test Game'}], f)
            groups = lib._ps3_groups(d)
            self.assertEqual(len(groups), 1)
            self.assertIn('ps2', str(groups[0]))
            self.assertIn('Inf HP', str(groups[0]))


class SixteenBit(unittest.TestCase):
    """A 16-bit health value: written by sh, or covered by a wider sw / sq of the whole struct."""
    ACC = [(0x100, 'sh a0, 0(a1)', 'store', 2, None), (0x104, 'sq a2, 0(a3)', 'store', 16, None),
           (0x108, 'sw v0, 0(t0)', 'store', 4, 0x00301230)]

    def test_halfword_store(self):
        v, _ = exact_ps2_writers(self.ACC, {'write': True, 'size': 2}, 0x00301232, 2, 0, 1)
        self.assertEqual(v, [(0x100, 'sh a0, 0(a1)')])

    def test_struct_copy_covers_it(self):
        v, _ = exact_ps2_writers(self.ACC, {'write': True, 'size': 16}, 0x00301232, 2, 0, 1)
        self.assertEqual(v, [(0x104, 'sq a2, 0(a3)')])

    def test_wider_constant_store_overlaps(self):
        v, _ = exact_ps2_writers(self.ACC, {'write': True, 'size': 4, 'rip_relative': True}, 0x00301232, 2, None)
        self.assertEqual(v, [(0x108, 'sw v0, 0(t0)')])


LAB_F = 0x7F2293200000


class Views(unittest.TestCase):
    """Lab layout from real PCSX2 2.8.2: fastmem F + {0, 2, 3, 8, A}0000000 and F + 0xFFF80000, main RAM F + 4 GiB."""
    F = LAB_F
    VIEWS = tuple((LAB_F + d, ((0, ps2.EE_RAM_SIZE),)) for d in
                  (0x80000000, 0xA0000000, 0x100000000, 0, 0x20000000, 0x30000000, 0xFFF80000))

    def test_main_then_game_mirrors(self):
        from malory_ps2_debug import watch_hosts
        hosts, main = watch_hosts(self.VIEWS, 0x301232, 2, self.F + 0x80000000)
        self.assertEqual(main, self.F + 0x100000000 + 0x301232)
        self.assertEqual(hosts, [self.F + d + 0x301232 for d in (0x100000000, 0, 0x80000000, 0x20000000)])

    def test_unknown_layout_keeps_base_first(self):
        from malory_ps2_debug import watch_hosts
        hosts, main = watch_hosts(((0x1000, ((0, ps2.EE_RAM_SIZE),)), (0x9000, ((0, ps2.EE_RAM_SIZE),))), 0x10, 4, 0x9000)
        self.assertEqual((hosts, main), ([0x9010, 0x1010], 0x9010))


class SettingsName(unittest.TestCase):
    def test_disc_and_elf(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, 'inis'))
            open(os.path.join(root, 'inis', 'PCSX2.ini'), 'w').close()
            d = Ps2Debug(None, None)
            d._data_root = lambda pid: root
            disc = SimpleNamespace(pid=1, serial='SLUS-20946', crc='abcd1234')
            elf = SimpleNamespace(pid=1, serial='lab', crc='f9e4a921')
            self.assertTrue(d._settings_path(disc).endswith('gamesettings/SLUS-20946_ABCD1234.ini'))
            self.assertTrue(d._settings_path(elf).endswith('gamesettings/F9E4A921.ini'))
            self.assertTrue(d._pnach_path(elf).endswith('patches/lab_F9E4A921.pnach'))
