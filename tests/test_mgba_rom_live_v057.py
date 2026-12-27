"""Run direct ROM-header to GBAMemory detection through a live Linux process."""
import pathlib
import shutil
import subprocess
import tempfile
import sys
import unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import malory_mgba_direct as direct
import malory_mgba_rom as rom
from test_mgba_rom_v057 import make_header
from malory_mgba import MGBA

C_SOURCE='''
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
static const unsigned char header[] = { HEADER_LITERAL };
struct Memory {void *bios, *wram, *iwram, *rom;};
static struct Memory *memory;
int main(void){
 unsigned char *wram=mmap(NULL,0x48000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 unsigned char *rom=mmap(NULL,0x200000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(wram==MAP_FAILED||rom==MAP_FAILED)return 3;
 memcpy(rom,header,sizeof(header));
 memory=calloc(1,sizeof(*memory));
 memory->wram=wram;memory->iwram=wram+0x40000;memory->rom=rom;
 *(uint32_t*)(wram+0x12340)=(5000 ^ 0xABCDEF12u);
 printf("%llu %llu\\n",(unsigned long long)(uintptr_t)wram,(unsigned long long)(uintptr_t)rom);
 fflush(stdout);
 char buf[64];
 while(fgets(buf,sizeof(buf),stdin)){
  if(!strncmp(buf,"spend",5)){
   *(uint32_t*)(wram+0x12340)=(4700 ^ 0xABCDEF12u);puts("OK");fflush(stdout);
  }else if(!strncmp(buf,"exit",4))break;
 }
 return 0;
}'''

class LiveRomTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  if not shutil.which('gcc'):raise unittest.SkipTest('gcc not installed')
  cls.tmp=tempfile.TemporaryDirectory()
  source=pathlib.Path(cls.tmp.name)/'fixture.c'
  header=','.join(str(b) for b in make_header())
  source.write_text(C_SOURCE.replace('HEADER_LITERAL',header))
  exe=pathlib.Path(cls.tmp.name)/'mgba-qt'
  subprocess.run(['gcc','-O0',str(source),'-o',str(exe)],check=True)
  cls.p=subprocess.Popen([str(exe)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
  cls.wram,cls.rombase=(int(x) for x in cls.p.stdout.readline().split())
 @classmethod
 def tearDownClass(cls):
  if hasattr(cls,'p'):
   cls.p.stdin.write('exit\n');cls.p.stdin.flush()
   try:cls.p.communicate(timeout=3)
   except subprocess.TimeoutExpired:cls.p.kill();cls.p.communicate()
  cls.tmp.cleanup()
 def test_01_rom_anchor_live(self):
  found=rom.locate_native_ram(self.p.pid,direct.maps_for(self.p.pid),direct.read_process)
  self.assertEqual(found.ram_base,self.wram)
  self.assertEqual(found.rom_base,self.rombase)
 def test_02_native_bridge_and_xor(self):
  with direct.DirectBridge() as b:
   self.assertEqual(b.base,self.wram)
   self.assertIsNotNone(b.rom_id)
   self.assertEqual(b.probe(),6)
   self.assertEqual(len(b.snapshot()),0x48000)
  m=MGBA()
  first=m.request('first',{'mode':'xor-money','bits':32,'value':'5000'})
  self.assertTrue(first['ok'],first)
  self.p.stdin.write('spend\n');self.p.stdin.flush()
  self.assertEqual(self.p.stdout.readline().strip(),'OK')
  result=m.request('next',{'mode':'xor-money','bits':32,'value':'4700'})
  self.assertTrue(result['ok'],result)
  self.assertTrue(any(row['address']=='0x02012340' for row in result['result']['rows']),result)
