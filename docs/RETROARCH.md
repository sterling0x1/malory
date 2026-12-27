# Malory and RetroArch — the rules in one place

Current as of Malory 0.9.5-alpha.57.

## The short version

1. Start a game in RetroArch, open Malory, pick **RetroArch** under **Running now**.
2. **Find, Freeze, Library and Inspect work with no RetroArch settings at all**, on every core listed below.
3. **Debug (Watch, Code view, live edits)** works on one or two cores per console, sometimes with one core
   option changed. The table says which.
4. Debug is tied to the exact core version on your Deck. If RetroArch updates a core, Debug for that core
   stops with a clear message until Malory is updated. Find keeps working.

## Which cores work

| Console | Find / Freeze / Library / Inspect | Debug (Watch, Code, edits) | Core setting Debug needs |
|---|---|---|---|
| NES | Mesen, Nestopia, FCEUmm, QuickNES | Mesen | none |
| SNES | Snes9x (all versions), Mesen-S | Snes9x | none |
| Game Boy / Color | Gambatte, SameBoy, Gearboy, TGB Dual, mGBA | SameBoy | none |
| GBA | mGBA, VBA-M, VBA Next, gpSP | mGBA | none |
| Master System / Game Gear | Genesis Plus GX, PicoDrive, Gearsystem, SMS Plus | Genesis Plus GX | none |
| Mega Drive / Genesis | Genesis Plus GX (+ Wide), PicoDrive, BlastEm | Genesis Plus GX | none |
| N64 | Mupen64Plus-Next, ParaLLEl N64 | Mupen64Plus-Next | CPU Core: Dynamic Recompiler (default) or Pure Interpreter. Live edits need Pure Interpreter |
| DS | melonDS (classic), DeSmuME, DeSmuME 2015 | DeSmuME | CPU Mode: Interpreter |
| PSP | PPSSPP | PPSSPP | CPU Core: Interpreter |
| Dreamcast | Flycast | Flycast | none (edits in some code areas are refused, see below) |
| PS1 | SwanStation, Beetle PSX, Beetle PSX HW | all three | SwanStation: CPU Execution Mode: Interpreter for edits. Beetle PSX: Dynamic Recompiler off (default) |
| Saturn | Beetle Saturn | Beetle Saturn | none |

Core options are in RetroArch: **Quick Menu > Core Options**. Restart the game after changing one.

## Cores that do not work, and what to use instead

| Core | Why | Use instead |
|---|---|---|
| bsnes (every version) | does not give RetroArch its RAM | Snes9x or Mesen-S |
| melonDS DS | does not give RetroArch its RAM | melonDS (classic) or DeSmuME |
| PCSX ReARMed | does not give RetroArch its RAM | SwanStation or Beetle PSX |
| DoubleCherryGB | shows a linked console's RAM, not your game's | Gambatte, SameBoy or Gearboy |
| 32X cores | dropped | — |
| Kronos (Saturn) | not tested | Beetle Saturn |

Any other core shows "The … core is not supported yet".

## What Debug can and cannot do, per console

**Watch** stops when something writes the address and names the instruction that wrote it.
"Verified" means Malory checked that instruction really stores to the watched address.

- **NES, SNES, GB, GBA, SMS/GG, MD:** every writer named. Live edits run straight away.
- **N64 (Mupen64Plus-Next):**
  - Dynamic Recompiler: writers from game code in RDRAM are named. Writes through I/O or uncached (0xA0…)
    addresses and DMA are not.
  - Pure Interpreter: every writer named, and live edits work.
  - Cached Interpreter: Debug refuses (registers not live).
- **DS (DeSmuME):** needs CPU Mode: Interpreter. ARM9 code in main RAM.
- **PSP (PPSSPP):** needs CPU Core: Interpreter to name writers.
- **Dreamcast (Flycast):** always recompiles. The writer is the one store in the running block that fits.
  Code edits go through Flycast's own "code changed" path. Where that cannot be used, the edit is refused
  rather than silently not running.
- **PS1, SwanStation:**
  - Interpreter: every writer named, live edits run.
  - Cached Interpreter: writers named; edits refused.
  - Recompiler: the writer is the one store in the running block that fits; registers hidden; edits refused.
  - Not yet checked on the Deck: whether a watch fires at all in Recompiler mode.
- **PS1, Beetle PSX / HW:** every writer named, including stores in a branch delay slot. Edits run.
- **Saturn (Beetle Saturn):** main SH-2 only. Writes by the second SH-2 or by DMA show as "no writer named".
  Edits run.

## Addresses Malory shows

Malory shows the console's own addresses, not PC memory addresses.

| Console | Main RAM shown as |
|---|---|
| NES | 0x0000–0x07FF |
| SNES | 0x7E0000–0x7FFFFF |
| GB / GBC | 0xC000–0xDFFF |
| GBA | 0x02000000 (EWRAM), 0x03000000 (IWRAM) |
| SMS / GG | 0xC000–0xDFFF |
| MD | 0xFF0000–0xFFFFFF |
| N64 | 0x80000000– |
| DS | 0x02000000– |
| PSP | 0x08000000– |
| Dreamcast | 0x8C000000– |
| PS1 | 0x80000000–0x801FFFFF |
| Saturn | 0x06000000 (high work RAM, where games run), 0x00200000 (low work RAM) |

## Hardware watch limits

- 4 watch slots at once, shared by everything in Malory.
- A value at an odd address is split into exact pieces. For example, 4 bytes at …53 uses 3 slots.
  If there are not enough free slots, Malory says how many it needs.
- Each watch runs up to 60 seconds or 16 hits.

## Status of the open Deck reports

- **Game freezes on quit:** fixed in alpha.57 for the debugger cause found in the lab (threads left attached
  after Watch or an edit). Not yet confirmed on the Deck. Find alone did not freeze in the lab.
- **SNES watch on an odd address:** fixed in alpha.55, not yet confirmed on the Deck.
- **PS1 and Saturn:** new in alpha.56, lab-tested only.
