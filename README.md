# Malory

Experimental, controller-first Steam Deck memory scanner and debugger for
Decky Loader. Built on [Kayon's Reroll](https://github.com/kayon/decky-reroll)
and its [memscan](https://github.com/kayon/memscan) engine, with substantial
independent extensions. Malory installs as a **separate** Decky plugin.

**[Download Malory v0.9.6](https://github.com/sterling0x1/malory/releases/tag/v0.9.6)** · Experimental prerelease

Malory is a functional plugin developed through months of hands-on testing and
iteration by its maintainer. This is the full implementation source tree, not
the UI-only preview. The release includes a downloadable Decky test installer;
this Git source checkout itself is not an installer.

This controller-first project is intended for authorized offline single-player
development and diagnostics. Complete independent testing of this exact package
on physical Steam Deck hardware remains outstanding, and some emulator-specific
features are experimental. The separate console/PS5 implementation is not
included. Some features require root privileges and can pause or change a
selected process. Do not attach to unauthorized processes, online/anti-cheat-
protected games, or systems you do not own or have permission to modify. Back
up settings and saves before testing.

For prerequisites, pinned build inputs, the deliberate omission of generated
binaries, and how to build a matching local development package, see
[BUILD-SOURCE.md](BUILD-SOURCE.md) and [SOURCE-PRERELEASE.md](SOURCE-PRERELEASE.md).
For attribution, see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

### Native Known Auto performance

The alpha.98 compact known-value baseline and sparse-page fast path preserve
8-, 16-, and 32-bit candidate widths without copying full pages for exact matches.
Fixed-width native memscan is unchanged. Elapsed search time is visible.

### Eden exact helper

The optional legacy Go helper was replaced with a new source-backed build based
on Kayon's memscan. It reads only the validated read-only HostMemory descriptor,
checks bounded ranges, and uses proven file extents only for nonzero search values.
The existing C/Python fallback handles unavailable or failed helpers and saturated
result sets. This is a new implementation, not a reproduction of the old binary.
Live Eden hardware performance is not yet verified.

### Large PC scans

Native PC and Proton **Unknown → Auto** can use up to 4 GiB of RAM for snapshot data while keeping a 4 GiB estimated memory reserve. The rest uses a private temporary file in the Decky settings filesystem for scans over 4 GiB and up to 12 GiB. Space is reserved before reading game data. With no spare RAM, a 5,203 MiB scan needs about 6.2 GiB of storage plus mapping overhead and a 2 GiB free-space reserve. See Find for progress and actual usage. Close the scan with **New scan** to free the space. Disk mode has no Undo and can take longer. Memory pressure still depends on the game and the OS file cache. This fallback does not apply to emulator, single-width or XOR scans.

### PC Debug → Code

Choose the instruction mode for the game code. x86-64 is the default. For 32-bit code select x86-32. This changes the Code decoder and assembler only.

- **Replace → Auto fit** selects the fewest complete instructions that fit your assembly or hex. Preview code shows every original instruction to be removed, the replacement bytes, NOP padding and next address. A seven-byte edit fits a 3 + 4 pair exactly. A 4 + 4 pair leaves one NOP. The other instruction's effect is lost unless your replacement reproduces it.
- Use **+ 1 row** or **− 1 row** for an exact count. **Preview NOP** fills the selected range. Auto fit starts a NOP edit at one instruction. Use **Apply patch** to commit the preview or **Save as patch** to keep it in Library. **Undo patch** restores the whole range.
- **Code Cave** is a temporary x86-64 object filter. Choose who should skip the selected instruction. Check the suggested object base from a verified watch hit or enter it yourself. Preview shows which neighbours the helper moves and still executes. Applying stops the watch. Undo or debugger detach restores the original. The existing filter can change flags, so avoid sites where following code depends on the previous flags. A new game session may use different object addresses.

Use this with an offline game you can modify. Confirm the starting instruction and any branches entering the range. Checking nearby rows cannot detect every external entry point. Pause the game during changes. Live writes are verified but are not atomic across game threads. Auto fit is limited to eight instructions and 32 bytes. The classic debugger retains its original single-instruction editor.

In native Find, leave the editor open for three seconds after Apply value.
Malory reads the selected result again and shows the latest check. A matching
read confirms only that address at the sample time. Compare with the game
after resuming. In Watch, check the address and width above the hit list.
Possible instructions can overlap the watched bytes without being the exact
instruction that ran.

For currency, start with **Known → i32** and enter your balance. Spend or earn
a small amount. With 1–99 results, live updates can suggest changed amounts.
Pick your new balance to filter the list and fill Compare. Use **Next scan**
to narrow the actual scan. Repeat with a different transaction. Matching
values can include display copies. Avoid changing multiple addresses at once.

In Find, choose **Unknown → Auto → Take snapshot**. Change a value in the game,
then choose Changed, Same, ↑, ↓ or Exact and select Next scan. Each result
shows its width. One address may match several widths. Auto covers 8-, 16-
and 32-bit integers. Choose a specific type for floats, 64-bit values or XOR.
Mesen NES uses 8 bits and RetroArch uses the selected width.

For ordinary native PC and Proton games, Kayon's memscan handles fixed-width
Exact and Unknown. Malory's scanner handles Auto, XOR and shadPS4. Unknown
needs a snapshot. If native Auto exceeds the 4 GiB scan limit, try a fixed
width on PC or Proton. The shadPS4 route always uses Malory's scanner.

See the [release notes](CHANGELOG.md) and [release validation](RELEASE-VALIDATION.md).

## Platforms and emulators

| Target | System |
| --- | --- |
| Native Linux / Proton | PC |
| mGBA, VBA-M | Game Boy Advance |
| melonDS | Nintendo DS |
| Azahar | Nintendo 3DS |
| Eden | Nintendo Switch |
| Mesen | NES (preview) |
| RMG | Nintendo 64 |
| Dolphin | GameCube / Wii |
| Cemu | Wii U |
| DuckStation | PlayStation |
| PCSX2 | PlayStation 2 |
| RPCS3 | PlayStation 3 |
| shadPS4 | PlayStation 4 (scanner route) |
| PPSSPP | PSP |
| xemu | Original Xbox |
| RetroArch | Multiple classic console cores |

Capabilities differ by target; several adapters and advanced debugger paths are
still experimental. See the platform-specific limitations below and the
[release notes](https://github.com/sterling0x1/malory/releases/tag/v0.9.6).

## Features

- Fast PC Exact and Fuzzy/Unknown scans with the original DigitRoller.
- PC debugger, bounded trace/watchpoints, disassembler, ASM edits, patches,
  saved cheats and pointer chains.
- Script-free native mGBA/VBA-M GBA searches, including Universal XOR modes.
- **DuckStation / PlayStation 1 (experimental Phase 2):** shared Find process
  selection, 2 MiB/8 MiB guest RAM scanning (Exact, Unknown, XOR), unsigned
  8/16/32-bit values and verified memory edits via DuckStation's host memory
  mapping. ROM/process changes invalidate scans and GDB sessions. The shared
  Debug view now connects to DuckStation's GDB server (enable it under Settings
  > Advanced > Debugging, default port 2345), with pause/continue/step, PS1
  MIPS registers, hardware watchpoints, fifth-row highlighted hit disassembly,
  breakpoints and verified main-RAM instruction patches. The supplied Phase-3
  MIPS helper also enables NOP/ASM/hex changes and manual GameShark-code export
  as text (never an IPS ROM patch). The debugger checks that the listening port
  belongs to the bound DuckStation PID and that the game identity is unchanged.
  **Using a watchpoint/breakpoint switches DuckStation to the slower interpreter.**
  PS1 Inspect and persistent cheat Library remain unavailable. The supplied
  debugger is protocol-tested with a fake server, **not yet tested against a
  running DuckStation on physical Steam Deck hardware**; save before debugging.
- **PCSX2 / PlayStation 2 (new, experimental):** works with a stock PCSX2; turn on
  PINE (Settings > Advanced > PINE). Find scans the 32 MiB EE RAM (Exact, Unknown,
  XOR, 8/16/32-bit). Debug needs no GDB setup and keeps the normal recompiler (full
  speed): Malory runs its own GDB server, uses CPU debug registers for watches and
  short code loops (written and removed through PINE) for breakpoints, pause, step
  and proving which instruction wrote a value. Patches export as PCSX2 `.pnach`
  cheats. Lab-tested against a model of PCSX2, **not yet against a real PCSX2**.
- **melonDS / Nintendo DS (experimental):** native RAM scanning with Exact,
  Unknown and XOR for unsigned 8/16/32-bit values. The shared Debug view has
  an ARM9/ARM7 selector, six-row hex/decimal register reader, hardware-assisted
  watchpoints, ARM/Thumb disassembler and guarded Action Replay export.
  **Auto** selects Native when no owned GDB stub is listening (JIT on), or GDB
  when an owned stub is available (JIT off). Native can read CPU registers,
  edit registers at JIT block boundaries and attempt verified live RAM-code
  patches through an emulated CPU bus-write stub; a refused patch is explicitly
  **staged**, not live. Native cannot pause, step or set execution breakpoints.
  GDB mode (ARM9 3333, ARM7 3334) retains those controls with JIT off. Main
  RAM and shared/ARM7 WRAM are covered; VRAM, TCM and DSi NWRAM are not.
  Native JIT-on mode and its temporary guest RAM stub are **high risk and
  unverified on stock Steam Deck melonDS builds**. Save your game first,
  test offline and stop watches before attempting live edits.
- Experimental mGBA/VBA-M ARM7TDMI debugger integrated into the same Debug
  section. mGBA uses its GDB stub; **VBA-M now defaults to Native** (direct
  verified guest memory plus host-assisted write/access watchpoints), which
  avoids VBA-M's crash-prone GDB replies on fortified Linux builds. Native
  mode provides live registers when the CPU state is confidently located,
  ARM/Thumb disassembly, write tracing, instruction preview/apply/restore and
  IPS export; pause, single-step, execution breakpoints and reads-only watches
  are not available. An Advanced VBA-M GDB option is guarded by executable
  inspection and rejects fortified/unknown builds. **Native requires real
  Steam Deck AppImage validation**; it also uses ptrace and can interfere with
  a running game. Save first and verify tracing detaches. No GBA cheat-file
  export for RAM yet.
- Eden Switch emulator HostMemory scanning: Exact, Unknown and XOR; full
  backing coverage or selected windows; native mmap/Zstd Unknown/XOR capture,
  disk-backed candidates and live values. Unknown/XOR show their current
  capture engine, throughput, native/fallback coverage and fallback reason.
- Eden Float32/Float64 Exact and Unknown scanning, incremental refinements,
  guarded editing and guest ARM64 debugger/Keystone `.rpatch` workflow.
- **Azahar (3DS)**: native page-table-aware FCRAM search with guest addresses, edit,
  freeze; game name/icon/title ID; per-game cheat library run by Malory (value cheats and
  Gateway codes, import/export with Azahar's cheats file); ARM11 debugger via Azahar's GDB stub (watchpoints,
  registers, ARM/Thumb disassembly, Keystone patches); live 3DS memory browser.
- Task-based Game Mode UI (Find · Inspect · Debug · Library), fully
  controllable from the Deck, with colour-coded host / guest / backing addresses.
- Unified Find uses one full-width game-process box with an expandable,
  controller-navigable process list, explicit Bind and compact Refresh controls;
  no cramped previous/next PID arrow buttons.
- X on a shared Find result opens a **top-level native Address sheet** with
  the same Steam D-pad focusable Grid/Btn template as existing PC/ARM actions.
  Edit, Copy, Find what writes and Disassemble follow platform capabilities;
  A continues to use the inline value editor. Both editors stay open after a
  verified edit so you can change a value repeatedly without another scan.
  B leaves edit mode first, then returns to Find with the same result set.
- **New, experimental unified UI:** choose PC/mGBA/VBA-M/DS/PS1/Switch/3DS once in
  Find. All seven use the same process selection, numeric type, Known/Unknown/XOR
  scan, refinement, results and edit controls. Inspect and Debug follow the
  selected target, subject to the capabilities actually implemented. The
  original scanners and debuggers remain underneath; see [ARCHITECTURE.md](ARCHITECTURE.md).
- Compact Memory Browser-style result rows and a shared current-game header:
  native Steam name/icon, GBA ROM titles, Azahar 3DS title/icon/Title ID, and
  best-effort read-only detection of open Switch game files in Eden.
  Azahar can show the highlighted title before Bind (marked as a preview),
  and GBA game titles come from validated cartridge headers, never emulator
  PID/process labels.
- Experimental read-only Azahar guest-pointer search available through the
  backend RPC, with explicit mapped-memory coverage and candidate sampling.
  **Not yet exposed in the UI or confirmed on a Steam Deck.**

## Controls

| Deck control | Action |
| --- | --- |
| LB / RB (bumpers) | Previous / next section (Find, Inspect, Debug, Library) |
| LT / RT (triggers) | Previous / next page in a section (Watch / Code in Debug) |
| D-pad | Navigate controls and results |
| A | Activate / edit numeric value |
| B | Back / close address actions |
| X | Open actions for a selected scan result |

Sections: **Find** (Exact, Unknown, mGBA, VBA-M, Switch, 3DS), **Inspect** (memory
browser: Host, Guest, Backing, 3DS), **Debug** (PC x86, Switch ARM64 or 3DS ARM11) and
**Library** (Cheats, Pointers, Patches). The strip under the sections shows the
game and PID; press A on it to change process.

## Installation status

1. Download the [experimental Decky ZIP](https://github.com/sterling0x1/malory/releases/download/v0.9.6/Malory-Decky-v0.9.6-EXPERIMENTAL.zip) from the release page.
2. In Decky Loader, enable Developer Mode, then choose **Install Plugin from ZIP**.
3. Select the downloaded ZIP and keep a backup of your previous working installer and settings.

Do not install GitHub's generated source archive directly. To build locally,
see [BUILD-SOURCE.md](BUILD-SOURCE.md). The packager deliberately refuses
incomplete source checkouts and any public-named unreviewed artifact. The
release asset retains the previous experimental test installer bytes unchanged.

Actual Steam Deck behavior may differ from synthetic tests. The maintainer has
used earlier builds over months, but complete independent physical device
validation of this exact package, and every adapter, is outstanding.

## Development and validation

- `ui/src/` is the frontend source. Build the shipped bundle with
  `npm ci --prefix ui` once, then `npm run build` (`node ui/build.mjs --check`
  verifies the shipped bundle). The small UI lockfile pins esbuild 0.25.12. `src/` is the pre-0.8 reference tree and is not built.
- Run `npm test` for the compiled UI and Python suites, or run either suite directly.
  Real emulator/ptrace tests skip when dependencies or permissions are unavailable.
  Export all uses bundle version 2 with complete records; importing is not implemented.
- `malory_eden.py` is the Eden service; shared anonymous candidate storage
  lives in `malory_eden_candidates.py` and `malory_eden_xor.py`.
- `native/eden_compare.c` is the optional native Unknown comparison helper;
  build it on Linux x86-64 with:

  ```sh
  cc -O3 -fPIC -shared -o bin/eden-compare.so native/eden_compare.c
  ```

- `native/azahar_scan.c` is the Azahar search engine:

  ```sh
  cc -O3 -march=x86-64-v2 -mtune=znver2 -fPIC -shared -o bin/azahar-scan.so native/azahar_scan.c -lm
  ```

  For the 3DS debugger, enable Azahar's GDB stub (Emulation › Configure › Debug,
  port 24689). Search works without it.

- `native/eden_capture.c` is the optional two-worker Unknown/XOR capture
  helper (requires the system `libzstd.so.1` at runtime):

  ```sh
  cc -O3 -fPIC -shared -pthread -o bin/eden-capture.so native/eden_capture.c -ldl
  ```

- Run `python3 -m unittest tests.test_eden_native_capture_v0711 tests.test_eden_full_unknown_xor_float_v0710`
  and `node tests/test_eden_fullscan_float_ui_v0710.cjs`, plus the existing
  scanner/controller suites. See `RELEASE-VALIDATION.md` for release checks.

## Licence and upstream credit

GPL-3.0-or-later; preserve original Kayon/Reroll and memscan attribution,
the included `LICENSE`, `MEMSCAN_GPL_3_LICENSE.txt`, and bundled dependency
licences/provenance. This project is not an official Decky Store Reroll build.
