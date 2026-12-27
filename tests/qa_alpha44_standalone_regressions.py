"""From an extracted Malory source root, run python3 /path/to/standalone_regressions.py.
Uses local byte arrays and the bundled codecs. No running game or process access required.
"""
import asyncio
from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path.cwd()))
from malory_azahar_gdb import AzaharDebugger, AzaharDebugError
from malory_eden_guest import _assemble_arm64_patch
from malory_gba_debug import GbaDebugger, GbaDebugError
from malory_host_watch import find_writer
from malory_melonds_debug import MelonDebugger
from malory_n64_code import assemble as assemble_n64
import malory_nes_asm as nes
from malory_pc_debug import decode_x86
from malory_pcsx2_debug import Ps2Debugger
from malory_ppsspp_debug import assemble_psp, PspDebugError
from malory_ps1_debug import Ps1Debugger
from malory_rmg import RmgService, Instance, RmgError
from malory_rpcs3_debug import assemble_ppc, decode_ppc
from malory_vbam_native_debug import VbamNativeDebugger


def patch_bytes(cls, pc, text):
    return cls.__new__(cls)._patch_bytes({'address':hex(pc),'text':text})[2]


def guest_jump(case, encode, pc):
    for target in [(pc & 0xf0000000) | 0x1000, 0x90001000]:
        with case.subTest(pc=hex(pc), target=hex(target)):
            try:
                word = encode(pc, target)
            except (AzaharDebugError, PspDebugError, ValueError):
                case.assertNotEqual((pc+4)>>28, target>>28, "reachable jump refused")
                continue
            actual = ((pc+4) & 0xf0000000) | ((word & 0x03ffffff)<<2)
            case.assertEqual(hex(actual), hex(target), "encoded jump silently changes its destination")


class StandaloneQA(unittest.TestCase):
    def test_pc_writer_boundary(self):
        pc = 0x1000
        code = bytes.fromhex('48 89 03')  # mov qword ptr [rbx], rax
        async def fetch(_, args):
            index = int(args['address'],16)-pc
            rows = decode_x86(code[index:],pc+index,1) if 0 <= index < len(code) else []
            return {'ok':True, 'result':[dict(row, mnemonic=row['text']) for row in rows]}
        hit = asyncio.run(find_writer(fetch,pc+len(code),{'rbx':0x2000},0x2000,0x2001))
        if hit.get('verified'):
            self.assertEqual((int(hit['address'],16),hit['written_size']), (pc,8), hit)

    def test_mips_jump_destinations(self):
        for cls in [Ps1Debugger,Ps2Debugger]:
            with self.subTest(editor=cls.__name__):
                guest_jump(self,lambda pc,t: int.from_bytes(patch_bytes(cls,pc,f'j {hex(t)}'),'little'),0x80000100)
        for fn,pc,order in [(assemble_psp,0x08800100,'little'),(assemble_n64,0x80000100,'big')]:
            with self.subTest(editor=fn.__module__):
                guest_jump(self,lambda pc,t: int.from_bytes(fn(f'j {hex(t)}',pc),order),pc)

    def test_arm_cpu_limits(self):
        for cls in [GbaDebugger,VbamNativeDebugger,MelonDebugger]:
            with self.subTest(editor=cls.__name__):
                self.assertEqual(patch_bytes(cls,0x02000000,'mov r0,r0'), bytes.fromhex('0000a0e1'))
                with self.assertRaises((ValueError, GbaDebugError, AzaharDebugError)):
                    patch_bytes(cls,0x02000000,'uhadd8 r0,r1,r2')

    def test_ps1_cpu_limit(self):
        self.assertEqual(patch_bytes(Ps1Debugger,0x80001000,'nop'),bytes(4))
        with self.assertRaises((ValueError, AzaharDebugError)):
            patch_bytes(Ps1Debugger,0x80001000,'movn v0,t0,t1')

    def test_azahar_alignment(self):
        self.assertEqual(patch_bytes(AzaharDebugger,0x100000,'mov r0,r0'),bytes.fromhex('0000a0e1'))
        with self.assertRaises((ValueError, AzaharDebugError)):
            patch_bytes(AzaharDebugger,0x100001,'mov r0,r0')

    def test_rmg_stale_inspect(self):
        memory=bytearray(8)
        game=Instance(100,'1',0,4<<20,'11111111-11111111','Game A','A',0)
        service=RmgService.__new__(RmgService)
        service.instance=lambda:game
        service.read_fn=lambda pid,addr,n:bytes(memory[addr:addr+n])
        def write(pid,addr,data):
            memory[addr:addr+len(data)]=data
        service.write_fn=write
        view=service._do_browser_read({'address':'0x80000000','length':1})
        game=replace(game,game_id='22222222-22222222',title='Game B')
        try:
            service._do_browser_write({**view,'expected_hex':'00','new_hex':'77'})
        except (ValueError,RmgError):
            pass
        self.assertEqual(memory,bytearray(8),'stale page edited Game B')

    def test_nes_official_roundtrips(self):
        for opcode,name in enumerate(nes._NAMES):
            if opcode in nes._UNOFFICIAL:
                continue
            for pc,operand in [(0x8000,b'\x00\x00'),(0xfffe,b'\xfe\x7f')]:
                sizespec=nes._FORMAT[nes._MODES[opcode]]
                raw=(bytes([opcode])+operand)[:sizespec[0]]
                row=nes.disassemble(pc,raw)['rows'][0]
                with self.subTest(opcode=opcode,pc=pc):
                    self.assertEqual(nes.assemble(row['text'],pc,len(raw)),raw)

    def test_eden_and_ppu_encoding(self):
        self.assertEqual(_assemble_arm64_patch('asm','nop',0x1000),bytes.fromhex('1f2003d5'))
        self.assertEqual(assemble_ppc('li r3,1',0x10000),bytes.fromhex('38600001'))
        self.assertEqual(decode_ppc(bytes.fromhex('38600001'),0x10000)[0]['bytes'],'38600001')


if __name__=='__main__':
    unittest.main(verbosity=2)
