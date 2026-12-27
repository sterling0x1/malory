"""Local protocol/scan integration test with a fake mGBA Lua bridge.
Does not substitute for running the Lua bridge in the real mGBA emulator.
"""
import os
import socketserver
import sys
import threading
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from malory_mgba import MGBA, MEMORY, from_address

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    def __init__(self,addr,handler):
        super().__init__(addr,handler)
        self.banks = {k:bytearray(n) for k,(_,n) in MEMORY.items()}
        self.game='TEST'

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            request=self.rfile.readline(4096)
            if not request:return
            args=request.decode('ascii').strip().split(' ')
            if args==['VERSION']:
                self.wfile.write(b'MALORY 3\n')
            elif args==['PING']:
                self.wfile.write(f'GBA {self.server.game} Test Game\n'.encode())
            elif len(args)==3 and args[0]=='PROBE':
                bank,off=args[1],int(args[2])
                if bank not in self.server.banks or off>=len(self.server.banks[bank]):
                    self.wfile.write(b'ERR Bad probe\n');continue
                value=self.server.banks[bank][off]
                self.wfile.write(f'PROBE {value} {value}\n'.encode())
            elif len(args)==4 and args[0]=='READ':
                bank, off, size=args[1],int(args[2]),int(args[3])
                if bank not in self.server.banks or size>16384 or off+size>len(self.server.banks[bank]):
                    self.wfile.write(b'ERR Invalid read\n');continue
                self.wfile.write(f'DATA {size}\n'.encode()+self.server.banks[bank][off:off+size])
            elif len(args)==5 and args[0]=='WRITE':
                bank, off, bits, value=args[1],int(args[2]),int(args[3]),int(args[4])
                self.server.banks[bank][off:off+bits//8]=value.to_bytes(bits//8,'little')
                self.wfile.write(f'OK {value}\n'.encode())
            else:self.wfile.write(b'ERR Bad command\n')
            self.wfile.flush()

class MGBAIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=Server(('127.0.0.1',47777),Handler)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close()

    def setUp(self):
        for bank in self.server.banks:
            self.server.banks[bank][:] = b'\x00'*len(self.server.banks[bank])
        self.scanner=MGBA()

    def test_exact_refine_edit_and_guest_address(self):
        wram=self.server.banks['wram']
        wram[0x120:0x122]=(100).to_bytes(2,'little')
        a=self.scanner.request('first',{'bits':16,'mode':'exact','value':'100'})
        self.assertTrue(a['ok'],a)
        self.assertEqual(a['result']['count'],1)
        self.assertEqual(a['result']['rows'][0]['address'],'0x02000120')
        wram[0x120:0x122]=(125).to_bytes(2,'little')
        b=self.scanner.request('next',{'bits':16,'mode':'increased'})
        self.assertTrue(b['ok'],b)
        self.assertEqual(b['result']['rows'][0]['value'],125)
        edited=self.scanner.request('edit',{'address':'0x02000120','bits':16,'value':'150'})
        self.assertTrue(edited['ok'],edited)
        self.assertEqual(int.from_bytes(wram[0x120:0x122],'little'),150)
        self.assertTrue(edited['result']['verified'])

    def test_undo_returns_to_the_previous_scan(self):
        wram=self.server.banks['wram']
        wram[0x120:0x122]=(100).to_bytes(2,'little'); wram[0x130:0x132]=(100).to_bytes(2,'little')
        self.assertEqual(self.scanner.request('first',{'bits':16,'mode':'exact','value':'100'})['result']['count'],2)
        wram[0x120:0x122]=(120).to_bytes(2,'little')
        self.assertEqual(self.scanner.request('next',{'bits':16,'mode':'exact','value':'120'})['result']['count'],1)
        back=self.scanner.request('undo',{})
        self.assertTrue(back['ok'],back)
        self.assertEqual(back['result']['count'],2)
        self.assertFalse(self.scanner.request('undo',{})['ok'])

    def test_unknown_changed_in_iwram(self):
        p=self.scanner.request('first',{'bits':32,'mode':'unknown'})
        self.assertTrue(p['ok'],p)
        self.assertEqual(p['result']['count'],(0x40000+0x8000)//4)
        self.server.banks['iwram'][4:8]=(500).to_bytes(4,'little')
        n=self.scanner.request('next',{'bits':32,'mode':'changed'})
        self.assertEqual(n['result']['count'],1,n)
        self.assertEqual(n['result']['rows'][0]['address'],'0x03000004')

    def test_live_memory_diagnostics_and_unaligned_exact(self):
        self.server.banks['wram'][0x125:0x127]=(1200).to_bytes(2,'little')
        result=self.scanner.request('diagnose',{})
        self.assertTrue(result['ok'],result)
        self.assertIn('bus/domain probes 6/6',result['result']['diagnostics'])
        self.assertIn('native self-test passed',result['result']['diagnostics'])
        found=self.scanner.request('first',{'bits':16,'mode':'exact','value':'1200'})
        self.assertTrue(found['ok'],found)
        self.assertEqual(found['result']['count'],1,found)
        self.assertEqual(found['result']['rows'][0]['address'],'0x02000125')
        self.server.banks['wram'][0x125:0x127]=(1234).to_bytes(2,'little')
        follow=self.scanner.request('next',{'bits':16,'mode':'increased'})
        self.assertTrue(follow['ok'],follow)
        self.assertEqual(follow['result']['rows'][0]['value'],1234)

    def test_game_change_discards_old_scan_and_bad_edits_rejected(self):
        self.assertTrue(self.scanner.request('first',{'bits':8,'mode':'exact','value':'1'})['ok'])
        self.server.game='OTHER'
        n=self.scanner.request('next',{'bits':8,'mode':'exact','value':'1'})
        self.assertFalse(n['ok'])
        self.assertIn('game changed',n['error'])
        self.server.game='TEST'
        err=self.scanner.request('edit',{'address':'0x04000000','bits':8,'value':'3'})
        self.assertFalse(err['ok'])
        with self.assertRaises(ValueError):from_address(0x0203FFFF,2)

    def test_universal_xor_16bit_bag_quantity_and_edit(self):
        ram=self.server.banks['wram']
        for bits,off,before,after,key in [(8,0x301,20,18,0xA9),(16,0x320,30,28,0xBEEF),(32,0x340,5000,4700,0xAABBCCDD)]:
            width=bits//8
            ram[off:off+width]=(before^key).to_bytes(width,'little')
            scanner=MGBA()
            first=scanner.request('first',{'bits':bits,'mode':'xor','value':str(before)})
            self.assertTrue(first['ok'],first)
            self.assertTrue(first['result']['awaiting'])
            ram[off:off+width]=(after^key).to_bytes(width,'little')
            second=scanner.request('next',{'bits':bits,'mode':'xor','value':str(after)})
            self.assertTrue(second['ok'],second)
            target=f'0x{0x02000000+off:08X}'
            self.assertIn(target,[r['address'] for r in second['result']['rows']],second)
            edited=scanner.request('edit',{'bits':bits,'address':target,'value':'25'})
            self.assertTrue(edited['ok'],edited)
            self.assertEqual(int.from_bytes(ram[off:off+width],'little')^key,25)
            # Roll this region back to avoid overlapping test candidates.
            ram[off:off+width]=b'\x00'*width

    def test_xor_money_finds_encrypted_emerald_value_and_edit(self):
        addr=0x02002040
        offset=addr-0x02000000
        key=0xAABBCCDD
        ram=self.server.banks['wram']
        ram[offset:offset+4]=(5000 ^ key).to_bytes(4,'little')
        first=self.scanner.request('first',{'bits':32,'mode':'xor-money','value':'5000'})
        self.assertTrue(first['ok'],first)
        self.assertTrue(first['result']['awaiting'],first)
        self.assertEqual(first['result']['count'],0)
        ram[offset:offset+4]=(4700 ^ key).to_bytes(4,'little')
        second=self.scanner.request('next',{'bits':32,'mode':'xor-money','value':'4700'})
        self.assertTrue(second['ok'],second)
        self.assertEqual(second['result']['count'],1,second)
        self.assertEqual(second['result']['rows'][0]['address'],f'0x{addr:08X}')
        self.assertEqual(second['result']['rows'][0]['value'],4700)
        edited=self.scanner.request('edit',{'address':hex(addr),'bits':32,'value':'50000'})
        self.assertTrue(edited['ok'],edited)
        self.assertEqual(int.from_bytes(ram[offset:offset+4],'little'),50000 ^ key)
        page=self.scanner.request('page',{'page':1})
        self.assertTrue(page['ok'],page)
        self.assertEqual(page['result']['rows'][0]['value'],50000)

    def test_xor_money_requires_balance_change(self):
        first=self.scanner.request('first',{'bits':32,'mode':'xor-money','value':'1500'})
        self.assertTrue(first['ok'],first)
        second=self.scanner.request('next',{'bits':32,'mode':'xor-money','value':'1500'})
        self.assertFalse(second['ok'],second)
        self.assertIn('Change money',second['error'])
        self.assertTrue(self.scanner.request('page',{'page':1})['result']['awaiting'])

if __name__=='__main__':unittest.main()

