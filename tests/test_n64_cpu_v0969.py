"""N64 debugger step 0 (0.9.4-alpha.34): find the VR4300's state in the mupen64plus core's statics - the register
file, COP0, the PC and the code-change table (invalid_code) - against tests/fixtures/n64/fake_core.c, a model of the
core (NOT mupen64plus). Offsets are checked against the stand-in library's own symbol table."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import malory_n64_cpu as cpu  # noqa: E402
import malory_rmg as rmg  # noqa: E402

HERE = os.path.join(ROOT, 'tests', 'fixtures', 'n64')


@unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
class CpuRecon(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.mkdtemp()
        cls.lib = os.path.join(cls.build, 'libmupen64plus.so')
        subprocess.run(['cc', '-O1', '-fPIC', '-shared', '-o', cls.lib, os.path.join(HERE, 'fake_core.c')], check=True)
        cls.exe = os.path.join(cls.build, 'RMG')
        subprocess.run(['cc', '-O1', '-o', cls.exe, os.path.join(HERE, 'fake_rmg.c'), '-Wl,--no-as-needed',
                        '-L' + cls.build, '-lmupen64plus', '-Wl,-rpath,' + cls.build], check=True)
        cls.syms = cpu.elf_symbols(cls.lib, ('g_fake_r4300', 'g_fake_invalid_code'))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.build, True)

    def setUp(self):
        self.game = subprocess.Popen([self.exe, '8', 'words', 'fp', 'words', '128'], stdout=subprocess.PIPE, text=True)
        self.game.stdout.readline()
        self.addCleanup(self.game.wait)
        self.addCleanup(self.game.kill)
        rmg.forget(self.game.pid)
        self.addCleanup(rmg.forget, self.game.pid)
        time.sleep(0.1)
        self.rows = rmg.maps(self.game.pid)
        self.inst = rmg.locate_instance(self.game.pid)

    def test_symbols_read_from_the_library(self):
        self.assertEqual(set(self.syms), {'g_fake_r4300', 'g_fake_invalid_code'})
        self.assertEqual(self.syms['g_fake_invalid_code'][1], 0x100000)

    def test_finds_registers_cop0_pc_and_the_code_table(self):
        started = time.monotonic()
        found = cpu.recon(self.game.pid, self.inst, self.rows)
        self.assertLess(time.monotonic() - started, 0.5)
        r4300 = self.syms['g_fake_r4300'][0] + 0x88               # regs[] inside the hot state
        regs = found['gprs'][0]
        self.assertEqual((regs['offset'], regs['sp'], regs['ra']), (r4300, 0x801FFF00, 0x80100400))
        self.assertEqual(regs['regs'][0], 0)
        self.assertEqual(regs['regs'][27], -1 if 27 * 0x111 & 0x80000000 else 27 * 0x111)
        cop0 = found['cp0'][0]
        self.assertEqual((cop0['offset'], cop0['after_regs'], cop0['prid'], cop0['status'], cop0['config']),
                         (r4300 + 0x110, True, 0xB00, 0x34000001, 0x0006E463), 'Deck alpha.34: PRId is 0x0B00')
        self.assertGreater(cop0['count_step'], 0, 'Count rises while the game runs')
        self.assertEqual(len(found['cp0']), 1, 'no junk COP0 (Deck alpha.34 showed Status 0xB93D8944, Count +0)')
        pc = found['pc'][0]
        self.assertEqual((pc['from_regs'], pc['changed']), (-0x38, True), 'pcaddr, not the jump table after the regs')
        self.assertTrue(0x80100100 <= pc['value'] < 0x80100140)
        self.assertEqual([x['from_regs'] for x in found['before']], [-0x38])
        rising = {x['from_regs']: x['step'] for x in found['rising']}
        self.assertGreater(rising.get(0x110 + 9 * 4, 0), 0, 'Count (cp0 reg 9) is listed as rising (alpha.36)')
        self.assertIn(0x10, rising, 'v0 (the frame counter) rises too')
        self.assertEqual(found['markers']['PRId 0x0B00'][0], 1)
        self.assertEqual(found['markers']['PRId 0x0B00'][2], [0x110 + 15 * 4], 'raw marker, relative to the regs')
        self.assertEqual(found['markers']['Config 0x0006E463'][2], [0x110 + 16 * 4])
        table = [t for t in found['invalid'] if t['base'] is not None]
        self.assertEqual((table[0]['offset'], table[0]['compiled'], table[0]['pages']),
                         (self.syms['g_fake_invalid_code'][0], 0x300, 2048))

    def test_probe_lists_the_recon(self):
        steps = {s['step']: s for s in rmg.probe(self.game.pid)}
        for name in ('N64 CPU (debugger recon)', 'Core symbols', 'CPU registers (r0-r31, hi, lo)', 'COP0',
                     'Just before the registers', 'PC (best guesses)', 'Code-change table (invalid_code)'):
            self.assertIn(name, steps)
        for name in ('CPU registers (r0-r31, hi, lo)', 'COP0', 'Just before the registers', 'PC (best guesses)',
                     'Code-change table (invalid_code)'):
            self.assertTrue(steps[name]['ok'], steps[name])
        self.assertIn('sp 0x801FFF00 · ra 0x80100400', steps['CPU registers (r0-r31, hi, lo)']['detail'])
        self.assertIn('768 of 2048 RAM pages compiled', steps['Code-change table (invalid_code)']['detail'])
        self.assertTrue(steps['COP0']['detail'].startswith('regs+0x110 · PRId 0x0B00 · Status 0x34000001'))
        self.assertTrue(steps['PC (best guesses)']['detail'].startswith('regs-0x38 0x801001'))
        self.assertIn('regs+0x134 +', steps['Rising near the registers']['detail'])
        self.assertIn('PRId 0x0B00: 1x, nearest regs+0x14c', steps['COP0 markers (raw)']['detail'])

    def test_the_live_cpu_not_the_idle_copy(self):
        """alpha.37: the Deck core holds idle register copies (0 changed, ra 0); the live one has a running COP0."""
        cpu.forget_cpu()
        self.assertEqual(len(cpu.find_gprs(self.game.pid, self.rows, self.inst.size)), 2, 'live + idle copy')
        live = cpu.locate_cpu(self.game.pid, self.inst, self.rows)
        self.assertEqual(live.regs - cpu.core_library(self.game.pid, self.rows)[2], self.syms['g_fake_r4300'][0] + 0x88)
        self.assertEqual((live.cp0 - live.regs, live.pc_at - live.regs, live.how), (0x110, -0x38, 'register file with a live COP0'))
        self.assertEqual(cpu.locate_cpu(self.game.pid, self.inst, self.rows).how, 'remembered place')

    def test_registers_as_last_saved(self):
        cpu.forget_cpu()
        reply = cpu.registers(self.game.pid, self.inst, self.rows)
        regs = dict(reply['registers'])
        self.assertTrue(0x80100100 <= int(reply['pc'], 16) < 0x80100140)
        self.assertEqual((regs['r0'], regs['sp'], regs['ra'], regs['a0'], regs['Status'], regs['Config']),
                         ('0x00000000', '0x801FFF00', '0x80100400', '0x80100030', '0x34000001', '0x0006E463'))
        self.assertEqual(regs['lo'], '0xFFFFFFF0', 'sign-extended 32-bit values are shown as 32-bit')
        self.assertEqual([n for n, _v in reply['registers']][:3], ['pc', 'r0', 'at'])
        self.assertIn('last saved', reply['note'])

    def test_service_disassembles_and_reads_registers(self):
        from malory_mgba_direct import start_time
        svc = rmg.RmgService(settings_dir=tempfile.mkdtemp(), running_fn=lambda: [(self.game.pid, start_time(self.game.pid))])
        self.addCleanup(svc.close)
        cpu.forget_cpu()
        reply = svc.request('cpu_registers', {})
        self.assertTrue(reply['ok'], reply)
        view = svc.request('disassemble', {'address': '0x80000400', 'count': 4})['result']
        self.assertEqual([(r['address'], r['bytes'], r['text']) for r in view['rows']][:2],
                         [('0x80000400', '3C080000', 'lui t0, 0'), ('0x80000404', '3C087BBC', 'lui t0, 0x7bbc')])
        self.assertEqual(svc.request('disassemble', {'address': '0xA0000400', 'count': 1})['result']['rows'][0]['address'],
                         '0xA0000400', 'KSEG1 addresses stay KSEG1')
        self.assertFalse(svc.request('disassemble', {'address': '0x80000400', 'count': 99})['ok'])

    def test_without_the_core_it_says_so(self):
        rows = [r for r in self.rows if 'mupen64plus' not in r[3]]
        steps = cpu.probe_steps(self.game.pid, self.inst, [r for r in rows if r[3]])
        self.assertEqual(steps, [('N64 CPU (debugger recon)', False, 'the mupen64plus core is not loaded in RMG')])


class Vr4300Decode(unittest.TestCase):
    def test_n64_instructions(self):
        import struct
        from malory_mips import decode_mips
        words = [0x27BDFFE8, 0x0C00A3F0, 0x00000000, 0xDFA20018, 0x40024800, 0x46201000, 0x1440FFFB, 0x0062102D]
        rows = decode_mips(b''.join(struct.pack('<I', w) for w in words), 0x80026000, vr4300=True)
        self.assertEqual([r['text'] for r in rows], ['addiu sp, sp, -0x18', 'jal 0x80028fc0', 'nop', 'ld v0, 0x18(sp)',
                                                     'mfc0 v0, Count', 'add.d f0, f2, f0', 'bnez v0, 0x80026008',
                                                     'daddu v0, v1, v0'])
        self.assertEqual((rows[1]['target'], rows[2]['delay'], rows[7]['delay']), ('0x80028FC0', True, True))


if __name__ == '__main__':
    unittest.main()
