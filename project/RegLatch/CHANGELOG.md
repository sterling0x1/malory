# Changelog

## 0.1.4-alpha.4 — 2026-12-05

- Watchpoint register snapshots also carry `fs_base` (the thread pointer). Malory uses it to find Cemu's
  thread-local Wii U core state when a write comes from Cemu's own code (memcpy and similar).

## 0.1.4-alpha.3 — 2026-12-04

- **Games froze on exit after a debug session.** A detach could leave threads traced: threads the game created
  around the detach, threads a timed-out release continued instead of detaching, and seized threads a failed
  attach could not detach while running. Nobody waited on them, so when the game quit they stopped at their exit
  event and the process never finished exiting. Lab: a thread-churning process plus 60 attach/watch/detach
  cycles left threads traced and hung on exit every time.
  - New engine/strays.go: `ReleaseStrays` detaches (or reaps) every thread of a formerly debugged process that
    still names RegLatch as its tracer. It runs for 150 ms after every detach, on the idle heartbeat (every
    250 ms while no session is active), and before every attach.
  - `Attach` tolerates thread churn: threads that end before they are seized are skipped, threads started
    meanwhile are picked up by re-listing, and a thread still traced by us (EPERM) is released and retried.
  - `detachAttached` interrupts and detaches running seized threads instead of a plain detach that failed.

## 0.1.4-alpha.2 — 2026-12-02

- `watch_set` with `n64_ram`: the stock-block attribution (`n64_block` in watchpoint events) now also accepts
  RetroArch's Mupen64Plus-Next core (`mupen64plus_next_libretro.so`), which carries the same new_dynarec as stock
  RMG's libmupen64plus.so (same entry stubs, same verify_code prologue; lab-checked). Nothing else changed.
- Tests: TestN64CoreModules.

## 0.1.4-alpha.1 — 2026-11-21

- `code_cave_apply` {id, address, register, match "address"|"type", value, when "match"|"other"}: patches a shared
  instruction (a game's damage routine used by the player and every enemy) for ONE object. The instruction and
  the ones after it (>= 5 bytes, none relative) are moved into a cave. The cave is memory mapped by an mmap system
  call run on a paused game thread, within +-2 GiB so rel32 jumps reach. The cave compares the object register (or
  its type pointer, qword [reg]) and runs or skips the instruction. A thread paused inside the moved bytes is moved
  to the same instruction in the cave. `code_patch_restore {id}` puts the original bytes back; the cave stays
  mapped.
- Tests: engine/cave_test.go (encodings; relative code refused; a running child whose damage routine matches the
  Deck game's: only the chosen object stops taking damage, by address and by type, and the inverse).

## 0.1.3-alpha.1 — 2026-11-19

- `watch_set` takes optional `max_hits` (1..1000, default 1: the bounded first-write trace), `seconds` (1..60,
  default 30) and `captures` (up to 4 × {address, length ≤ 512}): memory read at each hit while the triggering thread
  is still stopped (up to 512 bytes each: a whole emulated register file), returned as hex strings in the event's `captures`. For Malory's N64 watch (RMG): the watched
  value and the emulator's saved PC at that very hit. Defaults are unchanged for PC watches.
- `debug_events` takes optional `since` (only newer events) and `brief` (no register snapshots), so a watch with
  hundreds of hits can be polled cheaply.
- Test: engine/watch_captures_test.go (5 hits, each capture matching its own write).
- `call`: run one function inside the traced process ({address, args: [n | {"blob": i}], blobs: [hex], tid,
  alone_ms, total_ms} -> {rax}); others stopped meanwhile, return to address 0 caught as a SIGSEGV stop, registers
  restored (interrupted system calls restart). For Malory's N64 live edits (mupen64plus's CoreAddCheat). Test:
  engine/call_test.go.

## 0.1.2-alpha.2 — 2026-11-18

- **Watchpoints now catch writes from threads the game starts after the watch
  is armed.** When a new thread's first stop was reported before its parent's
  clone event (the normal order when RegLatch is not the game's parent, as on
  a Deck), the thread was resumed without debug registers, so none of its writes
  were seen. Such a thread is now set up on its first stop.
- **Watching a fast-changing value no longer crashes the game.** While the
  first-hit trace was being released, further writes to the value queued
  hardware SIGTRAPs on the game's threads, and detaching delivered them to the
  game (exit status 133; 10 of 20 runs in testing). They are now dropped first
  (`drainWatchTraps`), and a trap whose DR6 names a watch slot is never
  forwarded to the game, even after that slot was removed.
- New ptrace integration tests with non-child targets
  (`watch_new_threads_test.go`, `watch_hot_value_test.go`).

## 0.1.2-alpha.1 — 2026-11-01

- **Repeatable instruction editing:** allow a patch ID to be revised at its
  original address without detaching, preserving its first original bytes.
- **NOP-safe spans:** `code_instruction_preview` uses the tracked original
  instruction width, so a 5-byte MOV turned into 5 one-byte NOPs can be
  changed back to a 5-byte MOV without an incorrect 1-byte size limit.
- Refuse stale previews, changed memory, wrong address/width and overlapping
  active patches. Read back edited and restored executable bytes.
- Successful Restore Original deletes the old ID; `debug_state` publishes
  `code_patches` for compact frontend status.
- Added deterministic validation tests and a controlled ptrace integration
  test covering MOV → NOPs → MOV → Restore → MOV, all in one attachment.

## 0.1.1-alpha.1 — 2026-10-31

- Added **PointerMap v2**, a read-only bounded two-pass pointer-chain
  scanner for 32-bit and 64-bit host pointers, prioritizing main game/module
  roots and reporting actual map coverage, truncation and pointer count.
- Added asynchronous JSON actions `pointer_chain_start`, `pointer_chain_status`
  and `pointer_chain_cancel`, plus synchronous `pointer_chain_scan` and
  `pointer_chain_verify`. Cancellation and process changes stop background
  work; the debugger remains responsive.
- Fixed pointer-search loss from overloaded library result sets and from
  collapsing multiple backward paths to the same intermediate pointer slot.
- Tested a known module-rooted chain with 32/64-bit local fixtures, plus
  end-to-end JSON action dispatch, cancellation and chain verification.
- Emulator guest virtual and physical backing memory is not handled by the
  host-pointer scanner. Device testing is pending.

## 0.1.0-alpha.1 — 2026-10-31

- Recovered Malory Go native debugger with hardware watchpoints, safe
  bounded tracing, disassembly and instruction editing.
- Capture an immutable x86-64 register snapshot **inside the ptrace stop**
  before any thread resumes or is detached.
- Include snapshots in JSON watchpoint events and retain them in hit history.
- Add unit test for stable registers and JSON preservation; extend the
  73-thread ptrace integration test to check captured register values.
- Package as a standalone Go module with GPL licensing, attribution, tests,
  build instructions and GitHub Actions CI.
