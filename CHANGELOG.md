# 0.9.6 — private no-Unity full-plugin candidate

27 December 2026

Removed optional Unity-specific UI, RPC, companion and managed-assembly
dependencies. Other existing runtime sources and native installer payloads
are unchanged. Original fixture generators and dependency provenance are
retained; generated fixtures and obsolete local lab scripts are excluded.
Seven standard scanner helpers have fresh reproducible build evidence, but
the shipping runtime bytes are not swapped on synthetic validation alone.
Still private: physical clean-install/rollback, scoped safety/functional
review and remaining source/licence checks are not complete.

All older entries below are historical descriptions, not current support
claims; the Unity entries refer to removed functionality.

# 0.9.5-alpha.99 — source-backed Eden helper

25 December 2026

Includes alpha.98 native Known Auto performance fix. Replaces the optional
legacy Eden memscan executable with a new source-backed read-only helper based on
Kayon's scanner library. Retains the existing capped helper protocol and native
C / Python complete-range fallback. Success requires complete accounted read
and skipped bytes. Adds source/build provenance and third-party notices; not a
bit-identical reconstruction of the historical helper. Lab tests only; real Deck
and Eden smoke test required before public release.

# 0.9.5-alpha.98 — Known Auto native PC search performance

25 December 2026

Native PC/Proton Known Auto now retains a compact scalar baseline for exact matches and per-width candidate bitmaps. A fresh exact scan uses a sparse-page low-byte fast path where applicable and existing SIMD otherwise. No candidate cap or change in scan coverage; relative refinement and Undo are retained. Scan logs distinguish cleanup, legacy reset, engine setup, read time and comparison/state time. Results display elapsed time and Known Auto refinement progress. Legacy fixed-width memscan and emulator behavior are unchanged.

Synthetic native adapter fixture (256 MiB, one 8 in each 4 KiB page): after forced Unknown disk reset, median fresh Known 8 0.263s → 0.123s with equal 196,608 hits; added resident memory about 316 → 60 MiB. On the dense synthetic fixture three iterations of 8→7 previously also improved, but not a measured game. Physical Deck performance remains unverified. Copy saves and keep alpha.97 for rollback.

# 0.9.5-alpha.97 — Faster large PC Unknown Auto scans

23 December 2026

Large native Auto scans keep up to 4 GiB of snapshot data and candidate maps in RAM when available, leaving an estimated 4 GiB free. Remaining regions use reserved temporary storage. Fully readable pages start with implicit candidates for all three widths. Changed, Same and directional filters skip redundant comparisons on identical pages. Reads resume beyond an unreadable page and exclude missing bytes. Results include elapsed scan time and storage split. Undo stays off for large scans.

# 0.9.5-alpha.96 — Large native Unknown Auto scans

22 December 2026

Native PC Unknown Auto snapshots above 4 GiB use a preallocated temporary file for both previous values and width bitmaps, up to 12 GiB of game regions. Disk mode reserves 2 GiB of free space, reports progress and disables Undo. Reset, rebind and cancelled first scans release their storage. Rebuild bin/azahar-scan.so with the command in native/azahar_scan.c. Run the 5,203 MiB synthetic regression with MALORY_LARGE_TEST=1 PYTHONPATH=tests python -m unittest test_disk_auto_v09596 on a machine with at least 9 GiB free.

# 0.9.5-alpha.95 — PC range edits and guided Code Cave

16 December 2026

- PC Debug → Code now offers Replace and Code Cave. Auto fit previews the minimum whole-instruction range. Manual row counts and NOP previews use the same verification path. Saved PC patches retain their full byte range and decode width.
- The guided x86-64 cave editor suggests a base register and value from a verified watch hit when possible. It previews conditional and preserved instructions and keeps type matching under Advanced. The existing RegLatch cave engine still handles relocation.
- Code supports manual x86-32 and x86-64 selection. Watch and classic mode are unchanged. Undo retains its records if restoration fails. The Unity Code editor was included in that historical alpha.

# 0.9.5-alpha.94 — Unity method editor

15 December 2026

Unity → Code searches managed methods by name and return type, displays IL, marks direct field access and calls, and supports numeric operands and return-only replacements for eligible void methods. Preview, closed-game checks, backup and restore are shared with File. The companion is unchanged. Historical older-build documentation and tests are retained in its archived private source.

# 0.9.5-alpha.93 — Unity setup on Proton

15 December 2026

Live offers a combined BepInEx 5.4.23.6 and companion install for clean Windows Mono game folders. The game executable determines the architecture. Steam launch options stay under user control. Search stays hidden until detection confirms both files. Historical setup/removal instructions were included in the older private build.

# 0.9.5-alpha.92 — One-click Unity companion install

15 December 2026

PC Find → Unity → Live installs the bundled companion into the detected game with BepInEx 5 Mono. Restart the game after installing. Existing different copies are preserved. Historical prerequisites were documented in the older private build.

# 0.9.5-alpha.91 — Unity Mono window

15 December 2026

PC Find adds Assembly-CSharp detection, a Live tab for numeric component fields through the optional BepInEx 5 companion, and a File tab for a single numeric constant with preview, backup and restore. Historical setup and limitations were documented in the older private build.

# 0.9.5-alpha.90 — Native edit checks and float watch hits

15 December 2026

- Native Find checks the result at about 0.25, 1 and 3 seconds after Apply value while the editor stays open. The latest reading can match, revert, change again or be unavailable. The checks leave the input digits and scan history alone.
- PC and shadPS4 watch analysis corrects reversed access flags on unmasked SIMD moves. Both Kernel and Debugger use this correction. Without a confirmed instruction boundary, ambiguous hits remain candidates. Watch details distinguish the same range from a partial overlap.
- A warning appears if displayed results belong to different watch settings. Native paged edits stay on the selected page.

# 0.9.5-alpha.89 — Native results and balance matching

15 December 2026

- Unified Find requests addresses for all 1–99 native hits. The classic view keeps its saved threshold. Reload addresses can retry a count-only response without refining the scan.
- For native PC and Proton Known searches with a fixed integer width, live results group changed amounts by value. Up to three of the most frequent new amounts are shown. Choosing one fills Compare and filters the visible rows. Next scan applies the refinement.
- The page filter accepts an exact whole amount such as `=988`. Filtering keeps the original edit indices. Invalid native rows stop processing to prevent index shifts.

# 0.9.5-alpha.88 — Unknown searches with Auto

15 December 2026

- Find can start Unknown with Auto on all 14 targets that offer Auto, including native PC, Proton and shadPS4 through the native target. Use Changed, Same, Increased, Decreased or Exact to narrow the list. Each result keeps its own width, including matches at the same address.
- The native scanner shares a snapshot across 8-, 16- and 32-bit integers. Switch reads each baseline chunk once for all three widths. GBA, DS, PS1, PS2 and Xbox use compact candidate masks for Unknown.
- Fixed a packed offset bug in Auto Exact that could confuse addresses above 16 MiB with width tags on PS2 and Xbox.
- Fixed-width Exact and Unknown on ordinary native PC and Proton still use Kayon's memscan. Existing snapshot limits apply to Auto Unknown. Mesen NES and RetroArch keep their existing width controls. XOR requires one integer width.
- Updated the in-app release note, README and handover. RegLatch remains at 0.1.4-alpha.4 and has its own version history.

## Release history coverage

The available Malory release notes jump from alpha.73 to the combined alpha.80 build. Separate entries for alpha.74 through alpha.79 could not be verified. Historical entries describe their release at the time. The earlier 0.9.4 summary from the README is archived below.

# 0.9.5-alpha.87 — Live scan results

- Find refreshes the displayed page every 1.5 seconds across all 16 targets, including native PC and shadPS4. The Live updates toggle remembers your choice. Results appear below 100 matches as before.
- Changed values flash in the results list. Was keeps the last distinct value. Live updates pause during scans and edits, skip hidden documents and never queue overlapping reads.
- Switch uses its numeric live preview. Both edit paths check the original candidate and the displayed value against memory before writing. PC and 3DS XOR previews decode current bytes using the saved scan snapshot.
- DS, PS1, PS2 and Xbox use small reads for displayed candidates instead of copying RAM every refresh. A failed or mismatched page stops live updates and leaves the previous results available.

# 0.9.5-alpha.86 — PC and shadPS4 watch evidence

- Kernel and Debugger now share an x86-64 access checker. The active engine is displayed, including fallback. Watches crossing an eight-byte boundary can use two Debugger slots. Debugger can slow the game substantially. Kernel remains the default.
- Reads + writes can identify explicit memory reads, writes and read-modify-write instructions. The checker calculates the byte range per sample. A match means a compatible decoding and address, not proof of game semantics. Missing registers, competing candidates and unsupported address forms can leave an unconfirmed PC. A proven instruction boundary can resolve ambiguity when unwind metadata exists.
- Candidate rows open in Code at the chosen address. This avoids decoding forward from an arbitrary byte 16 bytes earlier. Candidate and unconfirmed markers stay distinct. Capture details show available kernel counters, with lost samples and throttling warnings.
- Debugger ignores repeated sequences and foreign watch slots or windows. Manual Stop drains pending events. The normal decode path collects one bounded 30-byte window per distinct stop per poll. Incomplete reads use the previous decoder for writes and keep mixed accesses unresolved.
- Check on Deck with the same game, address, size and action across both engines. Start with Kernel and Writes. Check the actual engine and loss indicators. For a comparison use a brief Debugger watch and check the matched instruction, access width and effective address. A different thread or count alone does not disprove a match.
- QA on 15 December 2026. 91 JavaScript test files passed. 54 of 63 focused Python tests passed including 11 new tests. Seven live checks skipped and two pre-existing PS4 probe checks failed in the restricted environment. No shadPS4 hardware or frame-time validation. For the 500-event synthetic fixture, 250 writes matched and 250 neighbours were filtered using one bulk disassembly request for the batch. The legacy fallback fixture also covers the failed bulk attempt.

# 0.9.5-alpha.85 — Watchpoint accuracy and controller navigation

- Recheck PC register-dependent write targets per hit. Distinguish mixed accesses, candidate instructions, blocks and stop PCs.
- Keep captured register samples and values together. Correct stale and interleaved samples on RPCS3, N64 and PSP. Show separate PSP background samples.
- Stop unnecessary watch polling, ignore late results and reuse decoded instructions. B closes instruction editors across platforms.
- See Malory-audit-alpha.85.md for coverage, limitations and outstanding device tests.

# 0.9.5-alpha.84 — Steam workspace and memory browser

- R3 opens a dedicated Steam page when routing is available. R3 or Escape goes back. Older hosts retain the in-panel fallback.
- Inspect now centres on Values and Hex. Tools contains display settings, saved addresses and history. Live refresh preserves address input.
- Manage saved patches in Library. Debug retains instruction editing and saving. Fixed Library jumping back to Values.
- Compare up to eight recent register snapshots, pin a baseline, filter changes and copy a snapshot. Restored platform details including 3DS access information and Switch instruction timing where provided.

# 0.9.5-alpha.83 — Watchpoint hit panels

Built on alpha.82, including the fullscreen fix. UI changes only.

- Follow the RPCS3 hit layout across the debugger views. A opens site details. Select Edit › on the instruction to open Code. Available value changes appear before the hex and decimal register table. B collapses the register table first. B on a selected site card closes details or follows the latest hit.
- N64 starts on Watch. N64, PCSX2, Dolphin and Cemu keep a shortcut with X for sites that can open Code.
- GBA, DS, PS1, 3DS and Eden use the same trace rows and site profile. Choosing a row uses the snapshot supplied for that site. The debugger can report only a stop PC or an approximate instruction. Mesen and RetroArch show the single captured hit directly.
- Common action menus, register panels and library submenus share spacing and wrapping. B backs out of a rename before closing the library menu. Toggle labels can wrap in compact mode.

## Coverage

The 89 JavaScript test files passed with simulated input and backend responses. The new test exercises the compiled PC, PS2, PS3, GameCube/Wii, Wii U, N64 and PSP views with identical sample data. Updated controller fixtures cover the instruction row in the PS1, GBA, PSP, RetroArch, Mesen, 3DS and PS3 flows.

## Differences to expect on hardware

- No xemu debugger in this build. PS4 uses the PC tools where available. The classic host view keeps its separate history and manual register controls.
- Only supported operations are shown. PSP needs register capture enabled. Some systems omit the previous value, thread, candidate list or register snapshot. Host and guest addresses remain distinct.
- The tests do not establish visual parity on a physical Deck. Check compact and R3 modes, long addresses, focus after B and emulator-specific connection, patch and diagnostic windows. No changes to scan or debug backends.

# 0.9.5-alpha.82 — R3 fullscreen fix

- Fit the full Steam browser viewport even when the Quick Access menu uses CSS zoom.
- Use a native dialog when popovers are unavailable or blocked. Keep the active panel mounted across both transitions.
- Size the panes to the remaining space below the header. Each pane scrolls independently.

## Validation

Chromium with a simulated transformed and clipped Quick Access panel passed 20 layout checks across 800 × 600, 1280 × 720, 1280 × 800 and 1920 × 1080. Tests cover normal, scaled, missing and rejected popovers, returning to compact mode and Escape. The physical Deck and Steam overlay still need confirmation.

Run the browser regression with React 18 and React DOM 18 available to esbuild. Bundle ui/preview/harness.tsx as ESM into ui/preview/harness.js and run python ui/preview/test_fullscreen.py with Playwright and CHROMIUM pointing to the browser executable.

# 0.9.5-alpha.81 — Experimental debugger and Find update

- Find → Scan tools & history → Paired search runs two exact u32 or f32 searches on one snapshot in PCSX2 or xemu. Replace A + B overwrites both session slots on success. Load either slot to continue. The budget applies to saved data and peak worker memory can be higher.
- Reconnect once after exit is off by default. Arm it under Scan tools for a recognised game. Keep Find open. Recovery requires one matching game code on the same adapter and Steam app context, followed by a fresh identity check. Process discovery must supply the code. The backend supports mGBA, VBA-M, melonDS, DuckStation, PCSX2 and xemu. Saved ON values may resume under existing binding rules. Old scan results and debugger stops are discarded.
- Debug → Step profile & condition counts guest instruction addresses over up to 64 single steps on paused GDB sessions with stepping support on mGBA, VBA-M, DuckStation and melonDS. Register comparisons use unsigned 32-bit values before each step. A two-second limit is checked between steps. Individual emulator replies may take longer. The condition expires at the end of the run.
- GDB watch controls on mGBA, VBA-M and DuckStation can pause on a chosen hit number. The site profile in PC, PS2, PS3, PSP, N64, Dolphin and Wii U watch panels ranks reported sites, filters by hit count and copies the filtered list. These counts cover watched accesses only.

# 0.9.5-alpha.80 — Combined experimental build

Built directly from alpha.73. Version numbers 74 through 79 were skipped.

- R3 toggles a wide workspace. On supported targets the second pane shows Inspect next to Find or Debug. Compact remains the default.
- L3 opens scan tools in bound Find. Added result filtering, optional page refresh, previous-value highlighting, presets, recent edits and multi-step undo where supported.
- PS2 and Xbox get rounded f32 searches, ranges, signed percentage refinements and two temporary scan slots. PC scan cancellation is available when the native engine reports progress.
- Fixed Memory handoffs for multiple consoles. PS2 Inspect reads bounded EE pages via PINE after identity checks.
- Shared registers can collapse and highlight differences. PS2 Watch displays average hits per second.
- Added shared list search, Y favourites, per-game saved-value transfer, one-generation backups and a bulk off action. Imported entries start off.
- Added a system check, copyable report, panel recovery and cleanup of temporary freezes on reset and recognised game switches.
- See docs/QA_ALPHA80.md in the source for scope, tests and outstanding work.

# 0.9.5-alpha.73 — Find and reset fixes

- Find shows the round, search mode, value type and result count together during a scan. The PC process picker now has room for its label.
- Unknown starts with Changed. Auto is available for Known only. PS2 and Xbox hide f32 for XOR and remember the preferred type when switching back.
- Float results keep enough precision to reuse the value. A width of 32 bits no longer overrides the active float type when editing or opening actions. Auto still uses the width of each result.
- An empty PS2 or Xbox refinement suggests Undo. An expired game session clears the selected editor and undo depth.
- Reset Everything gives the N64 watch five seconds to close before reporting a partial reset and continuing with other targets.
- Rebuilt the shipped UI from source. The alpha.72 ZIP had an alpha.71 title.
- See docs/QA_ALPHA73.md in the source package for tests and limitations.

# 0.9.5-alpha.72 — PS2 Find searches floats

- **New: Float (f32) search on PS2 (and Xbox).** PS2 Find only had 8, 16 and 32-bit whole numbers, but many PS2 games keep health, stamina and timers as 32-bit floats. Baldur's Gate: Dark Alliance is one: its public health cheat writes 46C80000, which is 25600.0. A whole-number search could then only find a 16-bit copy the game rebuilds from the float every frame. Watching that copy gave hundreds of hits within seconds, and freezing it didn't hold, because the game overwrote it from the float.
  - Find › Value type now has **f32** for PS2 and Xbox, with Exact, Unknown, Changed, Same, Increased and Decreased.
  - Edit, Keep / Freeze, saved values, Watch and Code work on float results.
  - If no float equals your number exactly, Find says so: the game may keep decimals the screen hides, so use Unknown, then Decreased.
- Lab, real PCSX2 2.8.2:
  - Exact 87.375 found the planted HP float; Unknown → Decreased → Decreased → Exact narrowed it to that one address.
  - Edit wrote 250.0, and Freeze held 999.5 against a simulated hit.
  - A 16-bit write was also checked: it changed exactly those two bytes, so Freeze on whole numbers was never broken.

# Archived 0.9.4 development notes

v0.9.4-alpha.48 — N64 Watch: RMG's whole heap searched for its block lists, every possible writer selectable, no checkpoint shown; alpha.47: N64 Watch narrows recompiler writers with RMG's x86 store (exact N64 address and store size); alpha.46: N64 Watch names writers in the Dynamic Recompiler from the registers at the hit (all compiled code searched), without RMG's block table; alpha.45: N64 Code view marks a recompiler checkpoint as a checkpoint, not a watch hit; alpha.44: ARM64 instruction hints in every code view (N64 and 3DS added; the default for every future platform); alpha.43: N64 live code edits and patches on RMG's default Dynamic Recompiler, through RMG's own cheat engine (RegLatch 0.1.3 remote call; lab-tested); alpha.42: N64 Watch writers in the Dynamic Recompiler; alpha.41: N64 code view on par with the other platforms (live edits in RMG's interpreters); alpha.40: N64 Watch takes any address; alpha.39: N64 Watch exact writers in the Cached Interpreter (lab-tested); alpha.38: N64 Watch (RegLatch 0.1.3-alpha.1); alpha.37: N64 Code view and CPU registers; alpha.36: N64 recon round 3 (COP0 pinned on Deck); alpha.35: N64 recon round 2 (PC field before the registers confirmed on Deck); alpha.34: N64 debugger step 0: Probe finds the CPU state in the core (registers + code-change table confirmed on Deck); alpha.33: N64: finding RAM takes milliseconds (native, remembered, 7 ms on Deck); alpha.32: N64 RAM read from the mupen64plus core, no search (confirmed on Deck); alpha.31: N64: fast process list and RAM search; alpha.30: N64 RAM found whatever RMG's byte order; alpha.29: N64 in RMG: Find, Keep, Memory, saved values, Probe (lab-tested); alpha.28: "Go to address in Code" works from inside Debug (PSP / PS3 patches); alpha.27: PSP: turning a saved patch OFF takes all of it out; X closes the instruction menu from inside; alpha.26: the plugin always starts on Find (Scan); alpha.25: RegLatch 0.1.2-alpha.2: PC watches no longer crash games on fast-changing values and catch writes from new threads; alpha.24: PC watchpoints: catch writes from threads started later, unaligned values, verified writer instruction; partial scans reported; alpha.23: every saved patch shows in Library › All (PC patches added; PS3/PSP deletable, renamable and exported); alpha.22: saved PS3/PSP patches apply live; X opens the instruction menu; alpha.21: reliability and session safety (audit fixes), engine.js split; PSP (PPSSPP) support: Find, saved values, Memory, watches, MIPS code view, live code edits and CWCheat patches (lab-tested); PS3 (RPCS3) live edits confirmed on device.
PS1 patches stay with their verified game/process; changed code is protected on
re-patch and Disable; automatic PS1 re-apply pauses briefly to recheck bytes;
melonDS distinguishes staged from applied patches; Export all includes complete
saved records; PC refinement choices match the engine; re-saving keeps patch names.
The Simple Find interface and alpha.35 background melonDS attach are retained.
