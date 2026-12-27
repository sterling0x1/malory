"""RetroArch Find (0.9.5-alpha.40): libretro getter emulation, per-system layouts, byte order and GBA IWRAM rules.

Lab results against the real cores (harness frontend, see RETROARCH_ROADMAP.md) are recorded in the changelog;
these tests pin the logic without needing RetroArch.
"""
import os
import struct
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'vendor'))
from keystone import Ks, KS_ARCH_X86, KS_MODE_64  # noqa: E402

import malory_retroarch as ra  # noqa: E402
from malory_x86_emu import Emulator, EmuError, dynamic_symbols  # noqa: E402

CODE = 0x7F00_0000_0000
DATA = 0x5500_0000_0000
TABLE = CODE + 0x100000           # rodata of the same image (jump-table offsets are 32-bit)


class FakeProcess:
    """Sparse memory: {address: bytes}."""

    def __init__(self):
        self.blocks = {}

    def put(self, address, data):
        self.blocks[address] = bytes(data)

    def read(self, address, size):
        for start, data in self.blocks.items():
            if start <= address and address + size <= start + len(data):
                return data[address - start:address - start + size]
        return b''


def assemble(source, address=CODE):
    code, _ = Ks(KS_ARCH_X86, KS_MODE_64).asm(source, address)
    return bytes(code)


class X86Emulator(unittest.TestCase):
    def run_code(self, source, *args, data=None):
        proc = FakeProcess()
        code = assemble(source)
        proc.put(CODE, code + bytes(64))
        for address, blob in (data or {}).items():
            proc.put(address, blob)
        return Emulator(proc.read, CODE, CODE + len(code) + 64).call(CODE, *args)

    def test_pointer_chain_like_mesen(self):
        # mov rax,[global]; cmp edi,2; jne; mov rax,[rax+0x60]; mov rax,[rax+0x58]; ret
        src = f"""
            mov rax, qword ptr [{DATA:#x}]
            cmp edi, 2
            jne bad
            mov rax, qword ptr [rax + 0x60]
            mov rax, qword ptr [rax + 0x58]
            ret
        bad:
            xor eax, eax
            ret"""
        data = {DATA: struct.pack('<Q', DATA + 0x100), DATA + 0x160: struct.pack('<Q', DATA + 0x200),
                DATA + 0x258: struct.pack('<Q', 0xABCD000)}
        self.assertEqual(self.run_code(src, 2, data=data), 0xABCD000)
        self.assertEqual(self.run_code(src, 0, data=data), 0)

    def test_jump_table_and_call(self):
        src = f"""
            cmp edi, 3
            ja zero
            mov eax, edi
            movabs rdx, {TABLE:#x}
            movsxd rax, dword ptr [rdx + rax*4]
            add rax, rdx
            jmp rax
        zero:
            xor eax, eax
            ret"""
        code = assemble(src)
        # targets: a helper that returns 0x800 via a call
        helper_at = CODE + len(code)
        helper = assemble("""
            call inner
            ret
        inner:
            push rbx
            mov ebx, 0x800
            mov eax, ebx
            pop rbx
            ret""", helper_at)
        table = struct.pack('<4i', *(helper_at - TABLE,) * 4)
        proc = FakeProcess()
        proc.put(CODE, code + helper + bytes(32))
        proc.put(TABLE, table)
        emu = Emulator(proc.read, CODE, CODE + len(code) + len(helper) + 32)
        self.assertEqual(emu.call(CODE, 2), 0x800)

    def test_canary_refcount_sbb_and_xadd_never_write_the_target(self):
        src = f"""
            sub rsp, 0x18
            mov rax, qword ptr fs:[0x28]
            mov qword ptr [rsp + 8], rax
            movabs rdx, {DATA:#x}
            lock add dword ptr [rdx + 8], 1
            mov ecx, 1
            lock xadd dword ptr [rdx + 8], ecx
            cmp edi, 1
            sbb rax, rax
            and eax, 0x20000
            mov rcx, qword ptr [rsp + 8]
            xor rcx, qword ptr fs:[0x28]
            jne fail
            add rsp, 0x18
            ret
        fail:
            ud2"""
        proc = FakeProcess()
        code = assemble(src)
        proc.put(CODE, code + bytes(32))
        proc.put(DATA, bytes(16))
        before = proc.read(DATA, 16)
        self.assertEqual(Emulator(proc.read, CODE, CODE + len(code) + 32).call(CODE, 0), 0x20000)   # 0 < 1: carry
        self.assertEqual(Emulator(proc.read, CODE, CODE + len(code) + 32).call(CODE, 5), 0)
        self.assertEqual(proc.read(DATA, 16), before, 'the emulator must never write the target')

    def test_calls_out_of_the_core_and_loops_stop(self):
        with self.assertRaisesRegex(EmuError, 'leaves the core'):
            self.run_code('movabs rax, 0x1234\ncall rax\nret')
        with self.assertRaisesRegex(EmuError, 'step limit'):
            self.run_code('top:\njmp top')
        with self.assertRaisesRegex(EmuError, 'unsupported'):
            self.run_code('cpuid\nret')

    def test_dynamic_symbols_of_a_shared_object(self):
        path = os.path.join(ROOT, 'bin', 'memscan.so')
        found = dynamic_symbols(path, {'no_such_symbol_here'})
        self.assertEqual(found, {})


def layout(system, *regions, swapped=False):
    return ra.Layout(system, 'cpu', tuple(ra.Region(*r) for r in regions), (4 if system == 'N64' else 2) if swapped else 0)


class Layouts(unittest.TestCase):
    def test_addresses_round_trip(self):
        gba = layout('GBA', ('EWRAM', 0x02000000, 0, 0x40000), ('IWRAM', 0x03000000, 0, 0x8000))
        self.assertEqual(ra.address_text(gba, 0x40000), '0x3000000')
        self.assertEqual(ra.parse_address(gba, '0x03000010', 4), 0x40010)
        with self.assertRaises(ValueError):
            ra.parse_address(gba, '0x0203FFFE', 4)       # straddles the end of EWRAM
        snes = layout('SNES', ('WRAM', 0x7E0000, 0, 0x20000))
        self.assertEqual(ra.address_text(snes, 0x1FFFF), '0x7FFFFF')
        nes = layout('NES', ('RAM', 0, 0, 0x800))
        self.assertEqual(ra.address_text(nes, 0x10), '0x0010')
        gbc = layout('GB', ('WRAM', 0xC000, 0, 0x8000))
        for offset in (0, 0x1FFF, 0x2000, 0x7FFF):
            self.assertEqual(ra.parse_address(gbc, ra.address_text(gbc, offset), 1), offset)
        with self.assertRaises(ValueError):
            ra.parse_address(gbc, '0xE000', 1)          # echo RAM is not a WRAM address

    def test_mega_drive_scan_space_reads_68000_values(self):
        md = layout('MD', ('RAM', 0xFF0000, 0, 0x10000), swapped=True)
        guest = bytearray(0x10000)
        guest[0x10:0x14] = (0x12345678).to_bytes(4, 'big')
        guest[0x21] = 0x9A
        host = ra._swap16(bytes(guest))               # how GPGX / PicoDrive / BlastEm hold it
        space = ra.scan_bytes(md, host)
        for guest_offset, width, value in ((0x10, 4, 0x12345678), (0x10, 2, 0x1234), (0x12, 2, 0x5678),
                                           (0x21, 1, 0x9A), (0x11, 1, 0x34)):
            position = 0x10000 - guest_offset - width
            self.assertEqual(int.from_bytes(space[position:position + width], 'little'), value)
            self.assertEqual(ra.guest_offset(md, position, width), guest_offset)

    def test_guest_reads_and_writes_in_console_order(self):
        import tempfile
        with tempfile.TemporaryFile() as backing:
            guest = bytearray(range(256)) * 256
            backing.write(ra._swap16(bytes(guest)))                    # host-order words, as the MD cores keep it
            backing.flush()

            class Mem:
                fd = backing.fileno()

                def readable(self, address, size, write=False):
                    return 0 <= address and address + size <= 0x10000

                def read(self, address, size):
                    return os.pread(self.fd, size, address)
            md = layout('MD', ('RAM', 0xFF0000, 0, 0x10000), swapped=True)
            mem = Mem()
            self.assertEqual(ra.read_guest(mem, md, 0x21, 3), bytes([0x21, 0x22, 0x23]))
            ra.write_guest(mem, md, 0x21, b'\xAA\xBB')                 # odd start: neighbours must survive
            self.assertEqual(ra.read_guest(mem, md, 0x20, 4), bytes([0x20, 0xAA, 0xBB, 0x23]))
            self.assertEqual(os.pread(mem.fd, 4, 0x20), bytes([0xAA, 0x20, 0x23, 0xBB]))
            with self.assertRaises(ValueError):
                ra.read_guest(mem, md, 0xFFFF, 2)                       # past the end of RAM

    def test_layout_choice_by_core_and_size(self):
        class M:
            def readable(self, *a, **k):
                return True
        mem = M()
        self.assertEqual(ra._layout('snes9x', {2: (DATA, 0x20000)}, [], None, mem, 1).system, 'SNES')
        self.assertEqual(ra._layout('genesis_plus_gx', {2: (DATA, 0x2000)}, [], None, mem, 1).system, 'SMS')
        md = ra._layout('picodrive', {2: (DATA, 0x10000)}, [], None, mem, 1)
        self.assertTrue(md.swapped and md.regions[0].guest == 0xFF0000)
        self.assertEqual(ra._layout('sameboy', {2: (DATA, 0x8000)}, [], None, mem, 1).size, 0x8000)
        with self.assertRaisesRegex(ValueError, 'Snes9x'):
            ra._layout('bsnes', {}, [], None, mem, 1)
        with self.assertRaisesRegex(ValueError, 'linked console'):
            ra._layout('DoubleCherryGB', {2: (DATA, 0x2000)}, [], None, mem, 1)
        with self.assertRaisesRegex(ValueError, 'not supported yet'):
            ra._layout('nestopia', {2: (DATA, 0x1234)}, [], None, mem, 1)
        n64 = ra._layout('mupen64plus_next', {2: (DATA, 0x800000)}, [], None, mem, 1)          # alpha.43
        self.assertEqual((n64.system, n64.swap, n64.regions[0].guest), ('N64', 4, 0x80000000))
        ds = ra._layout('desmume', {2: (DATA, 0x400000)}, [], None, mem, 1)
        self.assertEqual((ds.system, ds.swap, ds.regions[0].guest), ('DS', 0, 0x02000000))
        with self.assertRaisesRegex(ValueError, 'melonDS or DeSmuME'):
            ra._layout('melondsds', {2: (DATA, 0x400000)}, [], None, mem, 1)

    def test_n64_rdram_word_order(self):
        n64 = layout('N64', ('RDRAM', 0x80000000, 0, 0x800000), swapped=True)
        guest = bytes(range(16))
        host = ra._swap(guest, 4)                     # how mupen64plus keeps RDRAM
        self.assertEqual(host[:4], bytes([3, 2, 1, 0]))
        self.assertEqual(ra._swap(host, 4), guest)
        self.assertEqual(ra.parse_address(n64, '0x80000300', 4), 0x300)


class FakeMemory:
    def __init__(self, proc):
        self.proc = proc

    def readable(self, address, size, write=False):
        return True

    def read(self, address, size):
        data = self.proc.read(address, size)
        if len(data) != size:
            raise ValueError('unmapped')
        return data

    def u64(self, address):
        return struct.unpack('<Q', self.read(address, 8))[0]

    def u32(self, address):
        return struct.unpack('<I', self.read(address, 4))[0]


class GbaIwram(unittest.TestCase):
    EWRAM, IWRAM = 0x5600_0000_0000, 0x5600_1000_0000

    def resolve(self, name, table_at, table):
        proc = FakeProcess()
        proc.put(table_at, table)
        original = ra._core_rw_spans
        ra._core_rw_spans = lambda rows, core: [(table_at, table_at + len(table))]
        try:
            return ra._gba_iwram(name, [], None, FakeMemory(proc), self.EWRAM, {})
        finally:
            ra._core_rw_spans = original

    def test_vba_memory_map_needs_both_masks(self):
        entry = lambda p, m: struct.pack('<QI4x', p, m)
        good = entry(0, 0x3FFF) + entry(0, 0) + entry(self.EWRAM, 0x3FFFF) + entry(self.IWRAM, 0x7FFF)
        self.assertEqual(self.resolve('vbam', DATA, good), self.IWRAM)
        bad = entry(self.EWRAM, 0x3FFFF) + entry(self.IWRAM, 0x3FF)
        self.assertIsNone(self.resolve('vba_next', DATA, bad))

    def test_gpsp_page_table_needs_eight_pages_and_the_mirror(self):
        pages = b''.join(struct.pack('<Q', self.EWRAM + 0x8000 * k) for k in range(8))
        table = pages + bytes(0x1000 - len(pages)) + struct.pack('<QQ', self.IWRAM, self.IWRAM)
        self.assertEqual(self.resolve('gpsp', DATA, table), self.IWRAM)
        broken = pages + bytes(0x1000 - len(pages)) + struct.pack('<QQ', self.IWRAM, 0)
        self.assertIsNone(self.resolve('gpsp', DATA, broken))

    def test_mgba_iwram_follows_ewram(self):
        self.assertEqual(ra._gba_iwram('mgba', [], None, FakeMemory(FakeProcess()), self.EWRAM, {}),
                         self.EWRAM + 0x40000)


class Discovery(unittest.TestCase):
    def test_content_title_from_command_line(self):
        original = ra.Path.read_bytes
        ra.Path.read_bytes = lambda self: (b'retroarch\0-L\0/x/cores/snes9x_libretro.so\0'
                                           b'/run/media/deck/SD/Emulation/roms/snes/Super Metroid (USA).sfc\0')
        try:
            self.assertEqual(ra.content_title(1), 'Super Metroid (USA)')
            self.assertEqual(ra.content_path(1).suffix, '.sfc')
        finally:
            ra.Path.read_bytes = original

    def test_mgba_needs_a_rom_suffix(self):
        original = ra.content_path
        try:
            ra.content_path = lambda pid: None
            with self.assertRaisesRegex(ValueError, 'GB or a GBA'):
                ra._mgba_platform(1)
            ra.content_path = lambda pid: ra.Path('/r/Pokemon Emerald.gba')
            self.assertEqual(ra._mgba_platform(1), 'GBA')
        finally:
            ra.content_path = original


if __name__ == '__main__':
    unittest.main()
