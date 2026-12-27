"""0.9.5-alpha.56: RetroArch PS1 (SwanStation, Beetle PSX / HW) and Saturn (Beetle Saturn): Find layouts, the Saturn
scan byte order, the R3000 / SH-2 instruction sets, and the writer rules of each Debug profile. The lab runs
(tools/retroarch_lab: ps1rom.py, satrom.py, dbg_test.py, test_adapter.py) need the real BIOS files; these tests
need none."""
import ctypes
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'vendor')]
import malory_retro_isa as isa  # noqa: E402
import malory_retroarch as ra  # noqa: E402
import malory_retroarch_debug as rd  # noqa: E402


class Memory:
    """Host memory: a dict of {base: bytearray} blocks; the fd for code_written writes is a temp file mirror."""

    def __init__(self, blocks):
        self.blocks = {b: bytearray(d) for b, d in blocks.items()}
        self.rows = []

    def _find(self, at, size):
        for base, data in self.blocks.items():
            if base <= at and at + size <= base + len(data):
                return base, data
        return None, None

    def readable(self, at, size, write=False):
        return self._find(at, size)[0] is not None

    def read(self, at, size):
        base, data = self._find(at, size)
        return bytes(data[at - base:at - base + size])

    def u32(self, at):
        return struct.unpack('<I', self.read(at, 4))[0]


class Isa(unittest.TestCase):
    def test_r3000(self):
        code = isa.assemble('r3000', 'sw t1, 0x100(t0)', 0x8001007C, 4)
        self.assertEqual((code.hex(), isa.decode('r3000', code, 0x8001007C)), ('000109ad', (4, 'sw t1, 0x100(t0)')))
        for bad in ('ll t0, 0(t1)', 'ld t0, 0(t1)', 'movn v0, t0, t1'):
            with self.assertRaises(isa.IsaError):
                isa.assemble('r3000', bad, 0x80010000, 4)

    def test_sh2_big_endian_without_sh4_or_sh2a(self):
        self.assertEqual(isa.assemble('sh2', 'mov.l r3,@r4', 0x06002E4E, 2), b'\x24\x32')
        self.assertEqual(isa.decode('sh2', b'\xaf\xf8', 0x06002E56), (2, 'bra 0x6002e4a'))
        self.assertEqual(isa.assemble('sh2', 'nop', 0x06002E4E, 4), b'\x00\x09\x00\x09')
        for bad in ('fmov fr0,fr1', 'pref @r1', 'movmu.l @r15+,r0'):
            with self.assertRaises(isa.IsaError):
                isa.assemble('sh2', bad, 0x06002E4E, 2)
        self.assertTrue(isa.decode('sh2', b'\x40\xf4', 0)[1].startswith('.word'))     # SH-2A movmu.l


class Layouts(unittest.TestCase):
    def layout(self, name, size, pointer=0x10000):
        return ra._layout(name, {ra.MEMORY_SYSTEM: (pointer, size)}, [], None, None, 1)

    def test_ps1_cores(self):
        for core in ('swanstation', 'mednafen_psx', 'mednafen_psx_hw'):
            layout = self.layout(core, 0x200000)
            self.assertEqual((layout.system, layout.regions[0].guest, layout.swap), ('PS1', 0x80000000, 0))
        self.assertIn('SwanStation', ra.UNSUPPORTED['pcsx_rearmed'])

    def test_saturn_two_work_rams(self):
        layout = self.layout('mednafen_saturn', 0x200000)
        self.assertEqual([(r.name, r.guest, r.host) for r in layout.regions],
                         [('High WRAM', 0x06000000, 0x110000), ('Low WRAM', 0x00200000, 0x10000)])
        self.assertEqual(layout.swap, 2)
        self.assertEqual(ra.parse_address(layout, '0x06080100', 4), 0x80100)


class SaturnNativeOrder(unittest.TestCase):
    """The native scanner's byte-order mode 2 on memory in this process: 8/16/32-bit Saturn values."""

    def test_scan_and_edit(self):
        guest = bytearray(0x2000)
        guest[0x100:0x110] = b'MALORY-LAB-TEST!'
        struct.pack_into('>I', guest, 0x200, 0x11223344)
        host = bytearray(len(guest))
        host[0::2], host[1::2] = guest[1::2], guest[0::2]          # host-order 16-bit words
        buf = (ctypes.c_uint8 * 0x4000).from_buffer_copy(bytes(host) + bytes(0x2000))
        base = ctypes.addressof(buf)
        layout = ra.Layout('SATURN', 'SH-2', (ra.Region('High WRAM', 0x06000000, base, 0x2000),
                                              ra.Region('Low WRAM', 0x00200000, base + 0x2000, 0x2000)), swap=2)
        library = str(ROOT / 'bin' / 'azahar-scan.so')
        for bits, value, want in ((32, 0x11223344, '0x06000200'), (16, 0x4D41, '0x06000100'),
                                  (8, ord('Y'), '0x06000105')):
            scan = ra.SaturnScan(library, os.getpid(), layout)
            try:
                scan.first({8: 1, 16: 2, 32: 3}[bits], 'exact', str(value))
                rows = [r['address'] for r in scan.page(1)['rows']]
                self.assertIn(want, rows, (bits, rows))
                if bits == 32:
                    scan.edit('0x06000200', str(0x55667788), 3)
                    self.assertEqual(bytes(buf[0x200:0x204]), b'\x66\x55\x88\x77')
                if bits == 8:
                    scan.edit('0x06000105', '90', 1)
                    self.assertEqual(bytes(buf[0x104:0x106]), b'ZR')
            finally:
                scan.close()


def binding(core, layout, start=0x1000000):
    return SimpleNamespace(core=SimpleNamespace(start=start), layout=layout, core_name=core)


class SwanStationWriter(unittest.TestCase):
    def setUp(self):
        self.layout = ra.Layout('PS1', 'R3000A', (ra.Region('RAM', 0x80000000, 0x200000, 0x200000),))
        ram = bytearray(0x200000)
        loop = ['lw t1, 0x100(t0)', 'addiu t1, t1, 1', 'sh t1, 0x104(t0)', 'nop', 'sb t1, 0x108(t0)',
                'j 0x80010074', 'sw t1, 0x100(t0)']
        for i, text in enumerate(loop):
            ram[0x10074 + 4 * i:0x10078 + 4 * i] = isa.assemble('r3000', text, 0x80010074 + 4 * i, 4)
        self.ram = ram
        state = bytearray(0x1000)
        state[0x5EC + 4 * 7:0x5EC + 4 * 8] = struct.pack('<I', 0x80010070)
        self.mem = Memory({0x200000: ram, 0x1000000 + 0x66F50C: state, 0x1000000 + 0x72E345: b'\x00'})
        self.mem.blocks[0x1000000 + 0x66F50C][0x88:0x8C] = struct.pack('<I', 0x80010080)
        build = rd.SwanStation.builds[next(iter(rd.SwanStation.builds))]
        self.p = rd.SwanStation(binding('swanstation', self.layout), self.mem, build)

    def capture(self, cip, block=None):
        raw = bytearray(0xC8)
        regs = {8: 0x80100000, 9: 0x1234}
        for n, v in regs.items():
            raw[4 * n:4 * n + 4] = struct.pack('<I', v)
        raw[0x88:0x8C] = struct.pack('<I', block if block is not None else cip + 4)
        raw[0xC4:0xC8] = struct.pack('<I', cip)
        host = self.p.host_of(self.mem, cip)
        raw[0xC0:0xC4] = self.mem.read(host, 4) if host else bytes(4)
        return self.p.registers([bytes(raw)])

    def test_interpreter_names_the_executing_store(self):
        for cip, watched, text in ((0x8001007C, 0x80100104, 'sh t1, 0x104(t0)'),
                                   (0x80010084, 0x80100108, 'sb t1, 0x108(t0)'),
                                   (0x8001008C, 0x80100102, 'sw t1, 0x100(t0)')):
            regs, pc, flags = self.capture(cip)
            self.assertEqual(self.p.writer(self.mem, regs, pc, flags, watched, 1), (cip, 4, text, True))
            self.assertIsNone(self.p.writer(self.mem, regs, pc, flags, 0x80100200, 1))

    def test_recompiler_walks_the_block_to_its_delay_slot(self):
        regs, pc, flags = self.capture(0x12345678, block=0x80010074)
        flags['ciw'] = 'ffffffff'
        self.assertEqual(self.p.writer(self.mem, regs, pc, flags, 0x80100100, 4)[0], 0x8001008C)

    def test_modes_and_icache(self):
        self.assertEqual((self.p.jit, self.p.no_edits), (False, False))
        for mode, want in ((1, (False, True)), (2, (True, False))):
            self.mem.blocks[0x1000000 + 0x72E345][0] = mode
            p = rd.SwanStation(binding('swanstation', self.layout), self.mem, self.p.build)
            self.assertEqual((p.jit, p.no_edits), want)
        with tempfile.TemporaryFile() as f:
            f.write(bytes(0x2000))
            f.flush()
            self.p.state = 0
            self.mem.fd = f.fileno()
            self.mem.blocks[0] = bytearray(0x1000)
            self.mem.blocks[0][0x5EC + 28:0x5EC + 32] = struct.pack('<I', 0x80010070)
            os.pwrite(f.fileno(), struct.pack('<I', 0x80010070), 0x5EC + 28)
            self.p.code_written(self.mem, 0x8001007C, 4)
            self.assertEqual(struct.unpack('<I', os.pread(f.fileno(), 4, 0x5EC + 28))[0], 0x8001007F)
            self.p.code_written(self.mem, 0xA001007C, 4)                      # KSEG1: uncached, untouched
            self.assertEqual(struct.unpack('<I', os.pread(f.fileno(), 4, 0x5EC + 28))[0], 0x8001007F)


class BeetleWriters(unittest.TestCase):
    def test_psx_store_word_in_a_host_register_found_near_new_pc(self):
        layout = ra.Layout('PS1', 'R3000A', (ra.Region('RAM', 0x80000000, 0x200000, 0x200000),))
        ram = bytearray(0x200000)
        for i, text in enumerate(['lw t1, 0x100(t0)', 'addiu t1, t1, 1', 'sh t1, 0x104(t0)', 'nop',
                                  'sb t1, 0x108(t0)', 'j 0x80010074', 'sw t1, 0x100(t0)']):
            ram[0x10074 + 4 * i:0x10078 + 4 * i] = isa.assemble('r3000', text, 0x80010074 + 4 * i, 4)
        gpr = bytearray(128)
        gpr[32:36], gpr[36:40] = struct.pack('<I', 0x80100000), struct.pack('<I', 0x77)
        mem = Memory({0x200000: ram, 0x1000000 + 0xD125E0: gpr})
        p = rd.BeetlePsx(binding('mednafen_psx', layout), mem, {'gpr': 0xD125E0})
        word = lambda at: f'0x{int.from_bytes(ram[at & 0x1FFFFF:(at & 0x1FFFFF) + 4], "little"):X}'
        cases = ((0x80100100, {'r13': '0x80010074', 'r15': word(0x8001008C), 'r10': '0x8001007C'}, 0x8001008C),
                 (0x80100108, {'r13': '0x80010088', 'r15': word(0x80010084), 'r10': '0x8001007C'}, 0x80010084))
        for watched, host, want in cases:
            event = {'captures': ['00', gpr.hex()], 'registers': host}
            self.assertEqual(p.event_writer(mem, event, watched, 1)[0], want)
        event = {'captures': ['00', gpr.hex()], 'registers': {'r13': '0x80010088', 'r15': '0x0'}}
        self.assertIsNone(p.event_writer(mem, event, 0x80100300, 1))

    def test_saturn_store_before_pc_and_in_delay_slot(self):
        layout = ra.Layout('SATURN', 'SH-2', (ra.Region('High WRAM', 0x06000000, 0x300000, 0x100000),
                                              ra.Region('Low WRAM', 0x00200000, 0x200000, 0x100000)), swap=2)
        guest = bytearray(0x100000)
        for i, w in enumerate((0x6342, 0x7301, 0x6543, 0x7508, 0x2530, 0x0009, 0xAFF8, 0x2432)):
            struct.pack_into('>H', guest, 0x2E4A + 2 * i, w)
        host = bytearray(len(guest))
        host[0::2], host[1::2] = guest[1::2], guest[0::2]
        cpu = bytearray(0x44)
        mem = Memory({0x200000: bytes(0x100000), 0x300000: host, 0x1000000 + 0xBE3160: cpu})
        struct.pack_into('<I', cpu, 0x40, 0x06002E56)
        mem.blocks[0x1000000 + 0xBE3160][:] = cpu
        p = rd.BeetleSaturn(binding('mednafen_saturn', layout), mem, {'cpu': 0xBE3160})
        regs = bytearray(0x44)
        for n, v in ((3, 0x1234), (4, 0x06080100), (5, 0x06080108)):
            struct.pack_into('<I', regs, 4 * n, v)
        struct.pack_into('<I', regs, 0x40, 0x06002E56)                 # after mov.b r3,@r5 (0x06002E52)
        event = {'captures': ['00', regs.hex()], 'registers': {'r14': '0x2530'}}
        self.assertEqual(p.event_writer(mem, event, 0x06080108, 1)[:3], (0x06002E52, 2, 'mov.b r3,@r5'))
        struct.pack_into('<I', regs, 0x40, 0x06002E4C)                 # delay slot: PC = branch target + 2
        event = {'captures': ['00', regs.hex()], 'registers': {'r14': '0x2432'}}
        self.assertEqual(p.event_writer(mem, event, 0x26080102, 1)[:3], (0x06002E58, 2, 'mov.l r3,@r4'))
        event = {'captures': ['00', regs.hex()], 'registers': {'r14': '0x9'}}
        self.assertIsNone(p.event_writer(mem, event, 0x06080102, 1))


if __name__ == '__main__':
    unittest.main()
