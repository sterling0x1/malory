"""0.9.5-alpha.62: Wii U Debug in Cemu. The writer of a watched value is found from Cemu's own recompiler jump
table (PPC block entry -> host code) and checked: a store whose address the block itself builds (lis / addi /
ori) and that covers the watched byte is verified; stores whose address can't be worked out are candidates.
Lab: Cemu 2.6 + Pokémon Pinball: Ruby & Sapphire (0x1003D04C <- 0x021D42C4 stw r12,-0x2fb4(r10))."""
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'vendor')]
import malory_cemu_debug as d  # noqa: E402

# The lab's block at 0x021D42B0 (Pokémon Pinball), as big-endian words
BLOCK = bytes.fromhex('3D401004' '3D601004' '818AD04C' '906BD050' '7D8C1A14' '918AD04C' '4E800020')


def code_at(base, data):
    return lambda at, n: data[at - base:at - base + n].ljust(n, b'\0')


class Decoding(unittest.TestCase):
    def test_store_forms_and_widths(self):
        regs = {3: 0x10000000, 4: 0x20, 30: 0x104CC5C0}
        cases = {'stw r6, 8(r30)': (0x104CC5C8, 4), 'stfd f13, 0x10(r30)': (0x104CC5D0, 8),
                 'stb r5, -1(r3)': (0x0FFFFFFF, 1), 'stwx r5, r3, r4': (0x10000020, 4),
                 'psq_st f1, 8(r3), 0, 0': (0x10000008, 8), 'sth r1, 0(r9)': (None, 2)}
        for text, want in cases.items():
            self.assertEqual(d.store_access(text, regs), want, text)
        self.assertIsNone(d.store_access('lwz r3, 0(r4)', regs))
        self.assertEqual(d.store_access('stmw r27, 0xc(r1)', {1: 0x1000}), (0x100C, 20))

    def test_block_constants_verify_the_writer(self):
        verified, candidates = d.block_writers(code_at(0x021D42B0, BLOCK), 0x021D42B0, 0x021D42CC, 0x1003D04C, {})
        self.assertEqual(verified, [(0x021D42C4, 'stw r12, -0x2fb4(r10)')])
        self.assertEqual(candidates, [])

    def test_unknown_base_gives_candidates_not_a_verdict(self):
        code = bytes.fromhex('937C0000' '48000004')               # stw r27, 0(r28); b +4
        verified, candidates = d.block_writers(code_at(0x022CF058, code), 0x022CF058, 0x022CF060, 0x104C2BC8,
                                               {28: 0x11111111})   # a stale saved r28
        self.assertEqual((verified, candidates), ([], [(0x022CF058, 'stw r27, 0(r28)')]))
        verified, _ = d.block_writers(code_at(0x022CF058, code), 0x022CF058, 0x022CF060, 0x104C2BC8,
                                      {28: 0x104C2BC8})            # the saved value fits
        self.assertEqual(verified, [(0x022CF058, 'stw r27, 0(r28)')])


class Jit(unittest.TestCase):
    def test_lookup_takes_the_closest_entry_before_the_hit(self):
        m = d.JitMap(1, None)
        m.entries = [(0x1000, 0x02000000), (0x1080, 0x02000010), (0x9000, 0x02300000)]
        self.assertEqual(m.lookup(0x1084), (0x02000010, None))
        self.assertEqual(m.lookup(0x1010), (0x02000000, 0x02000010))
        self.assertIsNone(m.lookup(0x500))
        self.assertIsNone(m.lookup(0x9000 + 0x20000))            # too far from any entry


if __name__ == '__main__':
    unittest.main()


import json as _json
import os as _os
import struct as _struct
import tempfile as _tempfile
from contextlib import contextmanager
import malory_cemu_code as code  # noqa: E402

LOG = ("[16:24:21.148] Loaded module 'm2engage' with checksum 0x1bb9a1b3\n"
       "[16:24:21.322] ------- Run title -------\n")


class FakeService:
    def __init__(self, log):
        self.mem = {}
        self.inst = type('I', (), {'pid': 1, 'base': 0x10000000000, 'serial': '0005000010183600',
                                   'title': 'Pinball', 'version': '0', 'log': log, 'started': 1})()
        self.read_fn = lambda pid, at, n: bytes(self.mem.get(at + i, 0) for i in range(n))
        self.write_fn = self._write

    def _write(self, pid, at, data):
        for i, b in enumerate(data):
            self.mem[at + i] = b

    def instance(self):
        return self.inst

    def _guest(self, raw):
        return int(str(raw), 16)


class Stopped:
    regs = {}


@contextmanager
def no_stop(pid, only=None):
    yield Stopped()


class CodeTools(unittest.TestCase):
    def setUp(self):
        self.dir = _tempfile.mkdtemp()
        log = _os.path.join(self.dir, 'Cemu', 'log.txt')
        _os.makedirs(_os.path.dirname(log))
        open(log, 'w').write(LOG)
        self.svc = FakeService(log)
        self.svc.write_fn(1, self.svc.inst.base + 0x021D42C4, bytes.fromhex('918AD04C'))
        self.tools = code.CemuCode(self.svc, _os.path.join(self.dir, 'settings'), stopper=no_stop)
        jit = type('J', (), {})()
        jit.pid, jit.table, jit.unvisited, jit.loaded = 1, 0x20000000000, 0xAAAA, 1e18
        jit.entries = [(0x7000, 0x021D42B0), (0x9000, 0x02400000)]       # the second is far away
        for host, ppc in jit.entries:
            self.svc.write_fn(1, jit.table + ppc * 2, _struct.pack('<Q', host))
        self.jit = jit
        self.tools._jit = lambda inst: self.jit
        code.rpx_name = lambda pid: 'm2engage'

    def slot(self, ppc):
        return _struct.unpack('<Q', self.svc.read_fn(1, self.jit.table + ppc * 2, 8))[0]

    def test_main_module_comes_from_the_log_even_before_run_title(self):
        self.assertEqual(code.main_module(LOG, 'm2engage'), ('m2engage', 0x1BB9A1B3))

    def test_live_nop_resets_nearby_compiled_entries_and_undo_restores(self):
        r = self.tools.live_apply({'address': '0x021D42C4', 'nop': True, 'expected': '918AD04C'})
        self.assertEqual((r['before'], r['after'], r['reset']), ('918AD04C', '60000000', 1))
        self.assertEqual(self.slot(0x021D42B0), 0xAAAA)                     # sent back to recompile
        self.assertEqual(self.slot(0x02400000), 0x9000)                     # far code untouched
        self.tools.live_undo({'address': '0x021D42C4'})
        self.assertEqual(self.svc.read_fn(1, self.svc.inst.base + 0x021D42C4, 4).hex().upper(), '918AD04C')

    def test_saved_patch_is_a_cemu_graphic_pack_for_this_module(self):
        r = self.tools.patch_save({'address': '0x021D42C4', 'nop': True, 'name': 'Freeze'})
        folder = _os.path.join(_os.path.dirname(self.svc.inst.log), 'graphicPacks', 'Malory_0005000010183600')
        rules = open(_os.path.join(folder, 'rules.txt')).read()
        asm = open(_os.path.join(folder, 'patch_malory.asm')).read()
        self.assertIn('titleIds = 0005000010183600', rules)
        self.assertIn('default = 1', rules)
        self.assertIn('moduleMatches = 0x1BB9A1B3', asm)
        self.assertIn('0x021D42C4 = .int 0x60000000', asm)
        p = r['patch']
        self.assertEqual((p['game'], p['game_version'], p['before']), ('Pinball', '0', '918AD04C'))
        off = self.tools.patch_toggle({'id': p['id']})
        self.assertNotIn('0x021D42C4', open(_os.path.join(folder, 'patch_malory.asm')).read())
        self.assertIn('Off in the running game now', off['note'])
        self.assertEqual(self.svc.read_fn(1, self.svc.inst.base + 0x021D42C4, 4).hex().upper(), '918AD04C')

    def test_registers_read_from_the_core_state(self):
        raw = bytearray(code.HCPU_SIZE)
        _struct.pack_into('<I', raw, 0, 0x02000100)
        _struct.pack_into('<32I', raw, 4, *range(32))
        _struct.pack_into('<3I', raw, 0x2B8, 0x02000200, 7, 0)
        regs = dict(code.hcpu_registers(bytes(raw)))
        self.assertTrue(regs['pc'].startswith('0x02000100'))
        self.assertTrue(regs['r3'].startswith('0x00000003'))
        self.assertTrue(regs['lr'].startswith('0x02000200'))


class ExactWriter(unittest.TestCase):
    """0.9.5-alpha.65: the host store that trapped names the Wii U instruction exactly (lab: 6 of 6 addresses)."""
    BASE = 0x7F0000000000

    def asm(self, text, at):
        import keystone
        ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
        return bytes(ks.asm(text, at)[0])

    def test_host_store_gives_offset_size_and_base_register(self):
        rip0 = 0x5000
        code = self.asm('nop; nop; movbe dword ptr [r13 + rax - 0x2fb4], ebx', rip0)
        end = rip0 + len(code)
        regs = {'r13': self.BASE, 'rax': 0x10040000}
        lo = self.BASE + 0x1003D04C
        access = d.host_access(code, end, regs, lo, lo + 4)
        self.assertEqual((access['disp'], access['size'], access['write'], access['index']), (-0x2fb4, 4, True, 0x10040000))
        self.assertIsNone(d.host_access(code, end, regs, lo + 8, lo + 12))       # does not touch the watch

    def test_exact_match_in_the_function(self):
        code = BLOCK + bytes.fromhex('900A0000')                                   # + stw r0, 0(r10)
        hits = d.exact_writers(code_at(0x021D42B0, code), 0x021D42B0, 0x021D42B0 + len(code),
                               {'disp': -0x2fb4, 'size': 4, 'write': True})
        self.assertEqual(hits, [(0x021D42C4, 'stw r12, -0x2fb4(r10)')])
        double = d.exact_writers(code_at(0x100, bytes.fromhex('D9BE0010')), 0x100, 0x104,   # stfd f13, 0x10(r30)
                                 {'disp': 0x14, 'size': 4, 'write': True})                 # its second word
        self.assertEqual(len(double), 1)

    def test_same_offset_twice_is_told_apart_by_host_order(self):
        rip0 = 0x9000
        first = self.asm('movbe dword ptr [r13 + rax], edx; add eax, 4', rip0)
        second = self.asm('movbe dword ptr [r13 + rbx], edx', rip0 + len(first))
        code = first + second
        access = {'disp': 0, 'size': 4, 'write': True}
        self.assertEqual(d.host_order(code, rip0, rip0 + len(first) - 3, access), 0)
        self.assertEqual(d.host_order(code, rip0, rip0 + len(code), access), 1)

    def test_thread_local_core_pointer_is_learnt_from_two_hits(self):
        dbg = d.CemuDebug.__new__(d.CemuDebug)
        dbg._tls_offset, dbg._tls_guess = None, None
        window = bytearray(d.CemuDebug.TLS_WINDOW)
        _struct.pack_into('<Q', window, d.CemuDebug.TLS_WINDOW - 0xC0, 0xAAAA0000)
        _struct.pack_into('<Q', window, 0x10, 0xAAAA0000)                          # a coincidence, once
        dbg._learn_tls({'_caps': [b'', b'', bytes(window)]}, 0xAAAA0000)
        self.assertIsNone(dbg._tls_offset)
        window2 = bytearray(d.CemuDebug.TLS_WINDOW)
        _struct.pack_into('<Q', window2, d.CemuDebug.TLS_WINDOW - 0xC0, 0xBBBB0000)
        dbg._learn_tls({'_caps': [b'', b'', bytes(window2)]}, 0xBBBB0000)
        self.assertEqual(dbg._tls_offset, -0xC0)
