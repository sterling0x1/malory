# RegLatch

**A self-contained Linux x86-64 hardware-watchpoint debugger and pointer-map
engine written in Go.**

RegLatch is the standalone, source-backed debugger that powers Malory's host
x86 debugger. It uses Linux `ptrace` and the CPU's four debug-register slots;
neither GDB nor LLDB is required. Its defining feature is **register snapshots
at the watchpoint hit**, captured before the triggering thread resumes.

## Status

Experimental **v0.1.3-alpha.1**. Tested on a controlled 73-thread Linux process,
32/64-bit static-pointer fixtures and repeatable five-byte instruction revisions;
**real Steam Deck / Proton Game Mode testing is still required**. Do not attach
to anti-cheat-protected or online multiplayer games.

## Build and test

Prerequisites: Linux x86-64, Go 1.23+; GCC/Clang for the opt-in ptrace tests.
No third-party Go dependencies or runtime installations are needed.

```bash
go test ./...
go vet ./...
go build -trimpath -o reglatch .
```

Optional controlled-process watchpoint test (only where ptrace is permitted):

```bash
MALORY_PTRACE_TEST=1 go test ./engine -run TestBoundedTraceAutoDetachesBusySeventyThreeThreadGame -count=1 -v
```

Optional controlled pointer-map integration tests:

```bash
MALORY_POINTER_V2_TEST=1 go test ./... -run 'TestPointer' -count=1 -v
```

## How it works

RegLatch communicates with a front end through **newline-delimited JSON over
standard input/output**. Each request has an integer `id`, an `action`, and
an `args` object; the response mirrors the `id` and reports `ok`.

The debugger attaches to a user-selected PID (with process-start identity
checking), installs a bounded write/access watchpoint, records the stop RIP,
thread ID, memory address, and a full register snapshot, and resumes the game.
Hardware tracing automatically stops after its first hit or 30 seconds.

A watchpoint event resembles:

```json
{
  "sequence": 7,
  "kind": "watchpoint",
  "tid": 4321,
  "rip": "0x7F001234",
  "address": "0x600040",
  "registers": {
    "tid": "4321",
    "rax": "0x36B",
    "r8": "0x2A",
    "rip": "0x7F001234",
    "eflags": "0x202"
  }
}
```

`registers` includes all general-purpose x86-64 registers and flags; the
example is abbreviated. The snapshot is immutable once emitted, and remains
available even after automatic detach. For a **data** watchpoint, RIP is usually
the address **after** the triggering instruction, not necessarily its start.

## PointerMap v2

RegLatch can also build **module-anchored 32-bit and 64-bit pointer chains**.
It reads a bounded sample of writable host virtual memory (default 512 MiB),
indexes plausible pointer slots, then searches backward from a known target.
Unlike the original scanner, pointer collection is never stopped merely by
the number of paths found in system libraries; results are ranked with game
module roots first. Actual bytes read, eligible bytes, indexed pointer slots,
depth reached and truncation reasons are returned.

These additional actions are available:

| Action | Args | Behaviour |
| --- | --- | --- |
| `pointer_chain_start` | `address`, `max_depth`, `max_offset`, `budget_mb`, `pointer_size` | Starts an asynchronous scan; returns immediately |
| `pointer_chain_status` | none | Returns state `idle`, `scanning`, `done`, `cancelled` or `error`, with progress and finished results |
| `pointer_chain_cancel` | none | Cancels an active scan |
| `pointer_chain_verify` | `chains` | Resolves saved module-offset chains against the currently selected PID |
| `pointer_chain_scan` | same as start | Synchronous compatibility action (bounded) |

Example request (after selecting a PID):

```json
{"id":2,"action":"pointer_chain_start","args":{"address":"0x7FFE12345678","max_depth":3,"max_offset":4096,"budget_mb":256,"pointer_size":8}}
```

This is a **host-address scanner**. It does not interpret Nintendo Switch
ARM64 guest pointers or Eden's physical `HostMemory` offsets; those require
emulator-specific guest virtual→physical mapping. Partial coverage and path
limits are explicitly reported. No cross-restart rescan yet.

## Supported debugger actions

`select`, `debug_attach`, `debug_detach`, `debug_state`, `debug_events`,
`debug_poll`, `debug_pause`, `debug_continue`, `debug_step`, `debug_step_over`,
`debug_regs`, `watch_set`, `watch_remove`, `break_set`, `break_remove`,
`disasm`, `disasm_bytes`, `code_instruction_preview`,
`code_instruction_patch`, `code_patch_apply`, `code_patch_restore`.

### Revisable x86 instruction slots (v0.1.2)

For an existing code patch, send the same stable `id` and `address` in
`code_instruction_preview`. It recognises the **original instruction length**
even if the previous edit has become several one-byte NOPs, and returns
`tracked: true`, `before`, `after` and `size`. Submit the returned byte strings
to `code_instruction_patch` with that same ID. You may repeat this any number
of times, without detaching.

Each revision checks that memory still equals the previous replacement,
rejects overlapping patch slots, and preserves the **very first original
bytes** for `code_patch_restore`. Restoring deletes the stale patch ID so a
new edit can immediately reuse it. `debug_state.code_patches` exposes the
active slots to the UI. A normal detach still restores every tracked slot.

For controlled integration testing run
`MALORY_PTRACE_TEST=1 go test ./...` on a machine permitting ptrace.

The native engine originated in Malory and retains scanner, cheat and patch
utility modules for compatibility. **RegLatch's public focus is the debugger
and PointerMap v2**. Malory owns the Gaming Mode UI, fast exact/fuzzy/XOR
value scanning, saved pointer-chain library and cheat profiles.

## Integration with Malory

Build for Linux x86-64 and install the executable as `Malory/bin/reglatch`.
Malory automatically uses RegLatch for host debugging and asynchronous
pointer-chain searches while preserving its existing `bin/malory` helper
for fast value scans, legacy pointer utilities, cheats and profiles.
If `reglatch` is absent, the plugin uses the original helper.

The emulator's ARM64 guest debugger remains a separate system. Host RIPs from
an emulator's JIT must never be labelled as guest ARM64 program counters.

## Safety

- Only trace processes you own or are authorized to debug.
- Bounded tracing resumes and detaches automatically to reduce game stalls.
- The debugger holds exclusive `ptrace` ownership; do not attach another
  debugger to the same PID concurrently.
- Keep backups of game saves and a last-known-good Malory installer.
- If a tool becomes unresponsive, stop tracing and detach before retrying.

## Licensing and origins

RegLatch is licensed under **GNU GPL-3.0-or-later** (see `LICENSE`).
It is based on the Malory Go native backend v0.2.9-alpha.1, with modifications
for captured-at-hit register snapshots and standalone distribution.
The vendored `x86asm` package from `golang.org/x/arch/x86/x86asm` retains its
BSD-style license in `x86asm/LICENSE`. See `NOTICE.md`.

RegLatch has no affiliation with GDB, LLVM/LLDB, Decky Loader or Valve.

## Publishing

This folder is ready to become its own GitHub repository; the `go.mod` module
path defaults to `github.com/sterling0x1/reglatch`. If publishing under another
account, update the module path and imports. The GitHub Actions workflow builds
and tests on Linux; it does not run privileged ptrace tests on public runners.
