# RetroArch lab (source ZIP only; not part of the plugin)

A minimal libretro frontend (`harness.c`) that loads a real core and a test ROM, runs it, prints where the core
says its RAM is (ground truth), and with `HARNESS_STAY=1` keeps running so Malory's adapter can be tested on a
live process exactly as it would attach to RetroArch.

Layout expected: `../cores/<name>_libretro.so` (copy the cores from the Deck:
`~/.var/app/org.libretro.RetroArch/config/retroarch/cores`), test ROMs in `roms/`.

    gcc -O1 -o harness harness.c -ldl
    PYTHONPATH=../../vendor python3 roms.py          # roms/lab.{nes,sfc,gb,sms,md,gba}
    python3 probe_emu.py snes9x:sfc mgba:gba ...     # emulated getters == core's own answer, marker offset
    python3 test_adapter.py snes9x:sfc picodrive:md  # malory_retroarch end to end: bind, scan, edit
    python3 find_iwram.py gba vbam gpsp              # where IWRAM lives (marker + live counter)
    python3 find_ptrs.py vbam vba_next gpsp          # which core tables point at EWRAM/IWRAM

Each ROM copies `MALORY-LAB-TEST!` into RAM and increments a counter forever (addresses in roms.py's docstring).
The GB header logo is read from a core binary at build time, not stored here.
`bin/mgba-fastscan` must be executable (it is, as shipped).

## Debug profiles (alpha.42)

    PYTHONPATH=../../vendor python3 profile_roms.py   # roms/prof.{nes,sfc,md,sms,gba,gb}, roms/mbc5.gb / mbc6.gb
    python3 dbg_test.py snes9x roms/prof.sfc 0x7E0010 # watch -> verified writer, code, live NOP, restore, patch
    python3 find_state.py <core> <rom> 1234,5678,9abc 801e,8021   # where a core keeps 16-bit registers
    python3 find_regs32.py <core> <rom> d0d00000,d0d00010,...     # 32-bit register files

The profiling ROMs load distinctive register values (A=1234 X=5678 …, D0-D7 = D0D000n0, R4-R12 = Ann000n0)
and loop on one RAM write; a core's register struct is where those values sit together, confirmed live by a
RegLatch watch capture at the write (PC right after the writer). Loops have odd cycle counts so frame ends land
on different PCs. dbg_test.py needs RegLatch (bin/reglatch) and ptrace rights.

## Wave 2 (alpha.43)

    python3 n64rom.py      # roms/lab.z64: own boot code (VI timing, then the loop is built in RDRAM at 0x80001000)
    python3 ndsrom.py      # roms/lab.nds: ARM9 homebrew (header logo read from a lab core), direct boot
    HARNESS_SYSDIR=/tmp/rasys python3 test_adapter.py mupen64plus_next:z64 desmume:nds
    python3 dbg_test.py mupen64plus_next roms/lab.z64 0x80000303      # Pure Interpreter (default in dbg_test)
    python3 dbg_test.py desmume roms/lab.nds 0x02100100               # CPU Mode: Interpreter

Mupen64Plus-Next needs the angrylion RDP + HLE RSP in the harness (no GL). melonDS DS exposes no RAM; classic
melonDS does not boot this homebrew (real games are fine).

## PS1 and Saturn (alpha.56)

Both need real BIOS dumps in /tmp/rasys (never stored here): scph5501.bin (also as SCPH5501.BIN for SwanStation)
and mpr-17933.bin.

    PYTHONPATH=../../vendor python3 ps1rom.py                 # roms/lab.exe (PS-X EXE side-loaded by the BIOS)
    PS1VARIANT=2 PYTHONPATH=../../vendor python3 ps1rom.py    # roms/lab2.exe: sh, sb, and sw in a jump delay slot
    python3 satrom.py; SATVARIANT=2 python3 satrom.py         # roms/satlab{,2}.cue: IP.BIN AIP (security code and
                                                              # US area segment copied from the BIOS at build time)
    python3 test_adapter.py swanstation:exe mednafen_psx:exe mednafen_psx_hw:exe mednafen_saturn:cue
    PS1CPU=Interpreter|CachedInterpreter|Recompiler python3 dbg_test.py swanstation roms/lab2.exe 0x80100108
    python3 dbg_test.py mednafen_psx roms/lab2.exe 0x80100100
    python3 dbg_test.py mednafen_saturn roms/satlab2.cue 0x06080108

harness.c: HARNESS_NOPTRS=1 skips the global-pointer listing (SwanStation has unreadable pages in its image).
SwanStation needs swanstation_GPU_Renderer=Software in the harness. Kronos needs a GL 4.3 context (not tested).
ps1_regs.py / sat_regs.py find the register files; ps1_hit.py / sat_hit.py show them and the host registers at a
RegLatch watch hit; ps1_icache.py finds the emulated instruction caches; swan_mode.py found the execution-mode byte.
