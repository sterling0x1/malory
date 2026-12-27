"""Run with: python -m unittest discover -s tests -p test_mgba_direct.py"""
import os
import pathlib
import shutil
import struct
import subprocess
import tempfile
import unittest
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import malory_mgba_direct as direct
from malory_mgba import MGBA

# A separate named process with the allocation and the wram/iwram pointer
# relationship from upstream src/gba/memory.c.  This isn't real mGBA, but it
# exercises Linux process_vm APIs and the complete Malory native scan path.
C_SOURCE = r'''
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void){
    uint8_t *data=mmap(NULL,0x48000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(data==MAP_FAILED)return 3;
    struct {void *bios,*wram,*iwram,*rom;} *memory=calloc(1,sizeof(*memory));
    memory->wram=data; memory->iwram=data+0x40000;
    *(uint32_t*)(data+0x12340)=(5000 ^ 0xABCDEF12u);
    data[0x40000+0x73]=65;
    printf("%llu\n",(unsigned long long)(uintptr_t)data);fflush(stdout);
    char buf[100];
    while(fgets(buf,sizeof(buf),stdin)){
       if(!strncmp(buf,"spend",5)){*(uint32_t*)(data+0x12340)=(4700 ^ 0xABCDEF12u);puts("OK");fflush(stdout);}
       else if(!strncmp(buf,"exit",4))break;
    }
    return memory->wram == data ? 0 : 1;
}'''

class DirectTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('gcc'):
            raise unittest.SkipTest('gcc required')
        cls.tmp=tempfile.TemporaryDirectory()
        src=pathlib.Path(cls.tmp.name)/'fixture.c'
        src.write_text(C_SOURCE)
        cls.binary=pathlib.Path(cls.tmp.name)/'mgba-qt'
        subprocess.run(['gcc','-O0',str(src),'-o',str(cls.binary)],check=True)
        cls.p=subprocess.Popen([str(cls.binary)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        cls.base=int(cls.p.stdout.readline().strip())
    @classmethod
    def tearDownClass(cls):
        if hasattr(cls,'p'):
            cls.p.stdin.write('exit\n');cls.p.stdin.flush()
            try:cls.p.communicate(timeout=3)
            except subprocess.TimeoutExpired:cls.p.kill();cls.p.communicate()
        if hasattr(cls,'tmp'):cls.tmp.cleanup()
    def test_01_find_verified_ram(self):
        self.assertEqual(direct.find_ram(self.p.pid),self.base)
        with direct.DirectBridge() as b:
            self.assertEqual(b.base,self.base)
            self.assertEqual(b.probe(),6)
            self.assertEqual(len(b.snapshot()),0x48000)
            self.assertEqual(b.snapshot()[0x40000+0x73],65)
    def test_02_guest_write_readback(self):
        with direct.DirectBridge() as b:
            b.write(0x03000073,8,66)
            self.assertEqual(b.snapshot()[0x40000+0x73],66)
            b.write(0x03000073,8,65)
    def test_03_xor_money_flow(self):
        m=MGBA()
        status=m.request('status',{})
        self.assertTrue(status['ok'],status)
        self.assertIn('native',status['result']['transport'].lower())
        first=m.request('first',{'mode':'xor-money','bits':32,'value':'5000'})
        self.assertTrue(first['ok'],first)
        self.p.stdin.write('spend\n');self.p.stdin.flush()
        self.assertEqual(self.p.stdout.readline().strip(),'OK')
        next_scan=m.request('next',{'mode':'xor-money','bits':32,'value':'4700'})
        self.assertTrue(next_scan['ok'],next_scan)
        self.assertGreater(next_scan['result']['count'],0)
        money_rows=[r for r in next_scan['result']['rows'] if r['address']=='0x02012340']
        self.assertTrue(money_rows, next_scan['result']['rows'])
        self.assertEqual(money_rows[0]['value'],4700)

if __name__=='__main__':unittest.main()
