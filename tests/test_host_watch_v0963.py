"""PC watchpoints, end to end against the real bin/reglatch and a small C program (alpha.24):
- a value written only by a thread the game starts AFTER the watch is set is caught (RegLatch 0.1.2-alpha.2 fix;
  the game is not this test's RegLatch's child, like on a Deck);
- an unaligned value can be watched (RegLatch alone refuses it) and the hit is checked against the real writer;
- the reported writer is the instruction whose target, worked out from the captured registers, is the value;
- a hit from a neighbouring byte of a widened window is flagged as a neighbour, not passed off as the value's writer.
Skipped where there is no C compiler or ptrace is not allowed."""
import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from malory_bridge import MaloryBridge  # noqa: E402
from malory_host_watch import WatchKeeper, aligned_windows, written_range  # noqa: E402

REGLATCH = os.path.join(ROOT, 'bin', 'reglatch')
FIXTURE = r'''
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
struct __attribute__((packed)) S { uint8_t pad; uint32_t odd; } s;
volatile uint32_t gold = 0, neighbour = 0, tonly = 0;
__attribute__((noinline)) void main_write(void) { __asm__ volatile("addl $1, %0" : "+m"(gold)); }
__attribute__((noinline)) void neighbour_write(void) { __asm__ volatile("movl $5, %0" : "=m"(neighbour)); }
__attribute__((noinline)) void odd_write(void) { __asm__ volatile("movl $9, %0" : "=m"(s.odd)); }
__attribute__((noinline)) void tonly_write(void) { __asm__ volatile("movl $3, %0" : "=m"(tonly)); }
static void *worker(void *x) { for (;;) { tonly_write(); usleep(100000); } }
int main(int argc, char **argv) {
  printf("%p %p %p %p\n", (void*)&gold, (void*)&neighbour, (void*)&s.odd, (void*)&tonly); fflush(stdout);
  for (int i = 0;; i++) {
    main_write(); neighbour_write(); odd_write();
    if (i == 10) { pthread_t t; pthread_create(&t, 0, worker, 0); }
    usleep(100000);
  }
}
'''


class Units(unittest.TestCase):
    def test_aligned_windows(self):
        self.assertEqual(aligned_windows(0x1000, 4), [(0x1000, 4)])
        self.assertEqual(aligned_windows(0x1001, 4), [(0x1000, 8)])
        self.assertEqual(aligned_windows(0x1001, 1), [(0x1001, 1)])
        self.assertEqual(aligned_windows(0x1007, 2), [(0x1000, 8), (0x1008, 8)])
        self.assertEqual(aligned_windows(0x1006, 2), [(0x1006, 2)])

    def test_written_range(self):
        regs = {'rax': '0x2000', 'rbx': '0x10', 'rsp': '0x7000', 'rdi': '0x3008', 'eflags': '0x202'}
        self.assertEqual(written_range({'mnemonic': 'mov dword ptr [rax+rbx*4+0x8], ecx'}, regs, 0x500), (0x2048, 4))
        self.assertEqual(written_range({'mnemonic': 'mov dword ptr [rip+0x10], 0x3'}, regs, 0x500), (0x510, 4))
        self.assertIsNone(written_range({'mnemonic': 'mov eax, dword ptr [rax]'}, regs, 0x500))
        self.assertIsNone(written_range({'mnemonic': 'cmp dword ptr [rax], 0x1'}, regs, 0x500))
        self.assertEqual(written_range({'mnemonic': 'lock cmpxchg qword ptr [rax], rbx'}, regs, 0x500), (0x2000, 8))
        self.assertEqual(written_range({'mnemonic': 'bts dword ptr [rax], 0x3'}, regs, 0x500), (0x2000, 4))
        self.assertEqual(written_range({'mnemonic': 'push rbx'}, regs, 0x500), (0x7000, 8))
        self.assertEqual(written_range({'mnemonic': 'rep stosd dword ptr [rdi], eax'}, regs, 0x500), (0x3004, 4))
        self.assertEqual(written_range({'mnemonic': 'mov qword ptr fs:[0x28], rax'}, regs, 0x500), 'unknown')


@unittest.skipUnless(shutil.which('cc') and os.access(REGLATCH, os.X_OK), 'needs a C compiler and bin/reglatch')
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        src = os.path.join(cls.dir, 'game.c')
        with open(src, 'w') as f:
            f.write(FIXTURE)
        cls.exe = os.path.join(cls.dir, 'game')
        subprocess.run(['cc', '-O1', '-no-pie', '-pthread', '-o', cls.exe, src], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, True)

    def run_watch(self, pick, length, seconds=3.0, wait_first=0.0):
        async def go():
            game = subprocess.Popen([self.exe], stdout=subprocess.PIPE, text=True)
            names = dict(zip(('gold', 'neighbour', 'odd', 'tonly'), game.stdout.readline().split()))
            time.sleep(wait_first)
            bridge = MaloryBridge(REGLATCH, self.dir)
            keeper = WatchKeeper(bridge.request)
            try:
                with open(f'/proc/{game.pid}/stat') as f:
                    start = f.read().rsplit(')', 1)[1].split()[19]
                await bridge.request('select', {'pid': game.pid, 'starttime': start})
                attached = await bridge.request('debug_attach', {})
                if not attached.get('ok'):
                    self.skipTest(f'ptrace not allowed here: {attached.get("error")}')
                address = hex(int(names[pick], 16) + (pick == 'gold' and length == 2) * 3)
                async with keeper.lock:
                    armed = await keeper.set({'address': address, 'slot': 0, 'length': length, 'mode': 'write'}, [])
                self.assertTrue(armed.get('ok'), armed)
                await bridge.request('debug_continue', {})
                hits, until = [], time.time() + seconds
                while time.time() < until and not hits:
                    await asyncio.sleep(0.1)
                    reply = await bridge.request('debug_events', {})
                    rows = reply.get('result') or []
                    async with keeper.lock:
                        await keeper.check(rows)
                        await keeper.annotate(rows)
                    hits = [e for e in rows if e.get('kind') == 'watchpoint']
                return hits, armed, keeper, names
            finally:
                await bridge.request('debug_detach', {})
                game.kill()
                game.wait()
                if bridge.proc:
                    bridge.proc.kill()
                    await bridge.proc.wait()
        return asyncio.run(go())

    def test_thread_started_after_the_watch_is_caught(self):
        hits, _, keeper, _ = self.run_watch('tonly', 4, seconds=4.0)
        self.assertTrue(hits, 'a write from a thread started after the watch was missed (RegLatch 0.1.2-alpha.2)')
        self.assertFalse(hasattr(keeper, 'rearmed'), 'caught by RegLatch itself, no re-arm from Malory')
        writer = hits[0]['writer']
        self.assertTrue(writer['verified'], writer)
        self.assertIn('0x3', writer['mnemonic'])

    def test_unaligned_value_is_watched_and_checked(self):
        hits, armed, _, names = self.run_watch('odd', 4)
        self.assertIn('aligned', armed['note'])
        self.assertTrue(hits)
        writer = hits[0]['writer']
        self.assertTrue(writer['verified'], writer)
        self.assertEqual(int(writer['written'], 16), int(names['odd'], 16))
        self.assertIn('0x9', writer['mnemonic'])

    def test_aligned_value_writer_is_verified(self):
        hits, armed, _, names = self.run_watch('neighbour', 4)
        self.assertIsNone(armed['note'])
        writer = hits[0]['writer']
        self.assertTrue(writer['verified'], writer)
        self.assertEqual(int(writer['written'], 16), int(names['neighbour'], 16))

    def test_neighbour_in_a_widened_window_is_flagged(self):
        # 2 bytes at gold+3 cross an 8-byte boundary: two 8-byte windows that also hold gold / s.odd / neighbour.
        hits, armed, _, _ = self.run_watch('gold', 2)
        self.assertEqual(len(armed['slots']), 2)
        writer = hits[0]['writer']
        if writer.get('verified'):           # gold's own add covers gold+3: a real write to the watched bytes
            self.assertIn('add', writer['mnemonic'])
        else:
            self.assertTrue(writer.get('neighbour'), writer)


if __name__ == '__main__':
    unittest.main()
