"""0.9.5-alpha.70: PS2 Find reads the live EE RAM, never a stale full copy (a save-state / backup buffer) that
matches PCSX2 only where the game's code sits."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'vendor')]
import malory_pcsx2 as ps2  # noqa: E402

SIZE = ps2.EE_RAM_SIZE
STALE, LIVE = 0x10000000, 0x40000000


class World:
    def __init__(self):
        live = bytearray(SIZE)
        for i in range(0, SIZE, 4096):                       # recognisable content everywhere
            live[i:i + 16] = (i // 4096).to_bytes(4, 'little') * 4
        live[0x00100000:0x00100100] = bytes(range(256))         # the anchor block (code: same in both)
        stale = bytearray(live)
        for i in range(0x00100100, SIZE, 0x1000):               # what changed since the copy was taken,
            if (i - 0x00100000) % 0x7A120 >= 16:                # away from the static code samples
                stale[i:i + 16] = b'\xEE' * 16
        self.mem = {STALE: bytes(stale), LIVE: bytes(live)}
        self.live = bytes(live)

    def read(self, pid, at, n):
        for base, data in self.mem.items():
            if base <= at and at + n <= base + SIZE:
                return data[at - base:at - base + n]
        raise OSError('unmapped')

    def maps(self, pid):
        return [(STALE, STALE + SIZE, 'rw-p', 0, ''), (LIVE, LIVE + SIZE, 'rw-s', 0, '/dev/shm/pcsx2 (deleted)')]


class Pine:
    def __init__(self, live):
        self.live = live

    def read_bytes(self, address, length):
        return self.live[address:address + length]


class LiveRam(unittest.TestCase):
    def test_live_copy_wins_over_an_earlier_stale_one(self):
        world = World()
        found = ps2.locate_ram(1, Pine(world.live), world.read, world.maps)
        self.assertEqual(found[0], LIVE)


if __name__ == '__main__':
    unittest.main()
