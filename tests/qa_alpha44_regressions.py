"""Run from the Malory source root: python3 /path/to/alpha44_regressions.py"""
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

root = Path.cwd()
sys.path[:0] = [str(root), str(root / "vendor"), str(root / "tests")]
import malory_retro_isa as isa
import malory_retroarch as ra
import malory_retroarch_debug as debug
from test_retroarch_wave3_v09544 import FlycastWriter


def snes():
    profile = debug.Snes9x.__new__(debug.Snes9x)
    code = bytes.fromhex("8d8500")
    profile.read_code = lambda _, addr, size: code[addr-0x8000:addr-0x8000+size]
    regs = dict(D=0x85, DB=0, X=0, Y=0)
    found = profile.writer(None, regs, 0x8003, dict(m16=False, x16=False), 0x85, 1)
    return found is None or found[0] == 0x8000, found


def dreamcast():
    case = FlycastWriter()
    profile, pc = case.profile(bytes.fromhex("01893222"))  # bt skips mov.l when T=1
    found = profile.writer(None, case.regs(r2=0x8c100100), pc, {}, 0x8c100100, 4)
    return found is None, found


def arm(cpu):
    try:
        encoded = isa.assemble(cpu, "uhadd8 r0, r1, r2", 0x1000, 4)
    except isa.IsaError as exc:
        return True, str(exc)
    return False, encoded.hex()


def neighbor():
    import os
    with tempfile.TemporaryFile() as file:
        file.write(bytes(4))
        file.flush()
        class Memory:
            fd = file.fileno()
            def read(self, at, size):
                return os.pread(self.fd, size, at)
            def readable(self, *args, **kwargs):
                return True
        layout = ra.Layout("N64", "mips", (ra.Region("test", 0, 0, 4),), 4)
        original = os.pwrite
        def write(fd, payload, at):
            original(fd, b"\x55", 0)  # guest updates a different byte before the editor commits
            return original(fd, payload, at)
        with patch.object(os, "pwrite", write):
            ra.write_guest(Memory(), layout, 0, b"\x77")
        actual = os.pread(file.fileno(), 4, 0)
        return actual == bytes.fromhex("55000077"), actual.hex()


if __name__ == "__main__":
    failures = 0
    for label, check in [("SNES instruction boundary", snes), ("SH4 conditional branch", dreamcast),
                         ("GBA ISA", lambda: arm("arm")), ("DS ISA", lambda: arm("arm9")),
                         ("N64 neighboring byte preserved", neighbor)]:
        passed, observed = check()
        print(f"{'PASS' if passed else 'FAIL'} {label}: {observed}")
        failures += not passed
    sys.exit(bool(failures))
