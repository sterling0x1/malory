# Malory shared backend — incremental implementation

This document describes the shared backend and first default shared UI in
v0.9.3-alpha.36. The original scanner/debugger engines remain authoritative;
the default Find interface now uses `malory_target`. See `README.md` for
deployment and rollback notes.

## Patch lifecycle additions in alpha.36

- Bind cleanup and ownership publication run inside the registry's per-target request lock.
- PS1 retained patches belong to a verified PID/starttime/game. Same-owner reconnects retain originals; new owners clear them. Automatic writes validate that owner and compare original bytes after stopping.
- Shared replacement checks current bytes and instruction mode/length. Restore checks last patched/original bytes before writing; native DS checks again while parked. Byte readback alone is not permission to overwrite code.
- Native DS staged records are separate from active status. Library actions propagate verified/staged outcomes and do not count unexecuted edits as applied.
- Library backup version 2 contains complete records under records, alongside the compact groups overview. Existing per-platform storage is not migrated and no importer is provided.

## Structure

- `ui/src/unified-find.js`: reusable target-aware Find panel (one workflow).
- `ui/src/app.tsx` and `ui/src/engine.js`: four-section shell, target-aware
  Inspect/Debug/Library navigation; `dist/index.js` is the rebuilt bundle.
- `ui/src/theme.ts` defines one `.rp-disasm-*` presentation for the active
  PC, Eden, Azahar and GBA code listings. Each renderer uses focusable 22 px
  `address | mnemonic | opcode bytes` rows and an expanded editor below the
  selected row; platform adapters still own CPU-specific decode and writes.
- `main.py`: Decky transport and existing services; new `malory_target` RPC.
- `malory_target_core.py`: pure Python registry, capabilities, PID/starttime
  sessions, common scan commands, standard results; no Decky imports.
- `malory_native_adapter.py`: existing native `Memscan`/RegLatch facade,
  requiring explicit Steam AppID and selected game PID.
- `malory_gba_debug.py`: Claude's imported mGBA/VBA-M ARM7TDMI GDB RSP
  client. `ui/src/gba-debug.js` presents watchpoints, CPU/disassembly and
  patches in the same Debug section; debug requests route via the bound target
  token, not a separate emulator RPC.
- Existing services: native memscan/RegLatch, GBA, Eden and Azahar remain the
  actual owners of scan candidate sets, debugging and memory writes.
- `malory_guest_pointers.py`: optional read-only pointer reference engine;
  Azahar maps its FCRAM pages to guest VAs for the first adapter.
- Title metadata: Azahar's discovered process may carry an unbound read-only
  `game` preview. Bound `scan.status` reports a verified game title where
  available. GBA scan `rom_title`/`rom_code` are ROM-header metadata;
  `game`/`code` in the original GBA scanner reply are internal session
  labels/keys and must never be shown directly as cartridge titles.
- Before Bind, mGBA/VBA-M process discovery checks the current cartridge ROM
  header using read-only process memory; Eden exposes the current game file
  from its existing open-descriptor lookup; Azahar supplies the original
  3DS title and icon. None of these observations causes attachment or patching.
- VBA-M GDB connect has a guarded ELF import probe for `_FORTIFY_SOURCE`-
  related libc checking functions. The probe is a safety heuristic, not a
  complete upstream fix; it doesn't alter ordinary VBA-M scans.
- Eden Exact `first` with `auto:true` maps to the existing fast
  `numeric-auto-start` worker (`auto_status`/`auto_stop`). Unknown/XOR
  continue through bounded `numeric-more` windows and partial refinements.

## Unified RPC (for future clients)

Call `malory_target('catalog', {})` to receive version 1 and descriptors
with architecture, address spaces, scan modes and `unified_channels`.

Call `malory_target('discover', {target:'azahar'})` to list processes without
binding, attaching a debugger or altering an existing scan. `discover` takes
the Steam AppID for native targets (`{target:'native', appid:123456}`).

Select a platform from that catalog and call:

```js
const selected = await malory_target('bind', {
  target: 'azahar', pid: 12345
});
// Bind explicitly selects that emulator PID and resets its scan snapshots.
const token = selected.result.token;

const first = await malory_target('request', {
  target: 'azahar', token, channel: 'scan', command: 'first',
  params: { value_type: 'u32', mode: 'exact', value: '100' }
});

const next = await malory_target('request', {
  target: 'azahar', token, channel: 'scan', command: 'next',
  params: { value_type: 'u32', mode: 'increased', value: '' }
});

const pointers = await malory_target('request', {
  target: 'azahar', token, channel: 'pointers', command: 'scan',
  params: { address: '0x08000100', depth: 3,
            max_offset: '0x400', budget_mib: 32 }
});

await malory_target('release', {target: 'azahar', token});
```

Native/Proton uses the same commands but includes the Steam AppID when binding:

```js
const bound = await malory_target('bind', {
  target: 'native', pid: 9876, appid: 123456
});
// Exact and Unknown call the original fast Memscan engine, never Python scans.
const reply = await malory_target('request', {
  target: 'native', token: bound.result.token, channel: 'scan', command: 'first',
  params: { mode: 'exact', value_type: 'u32', value: '100' }
});
```

The `scan` channel understands `first`, `next`, `page`, `reset`, `edit`,
`status` and `processes`, with platform-specific `more`/`live` where supported.
First scan accepts `value_type` as `u8/u16/u32/u64/f32/f64` (or signed variants),
`mode`, `value` and backend-specific optional window/budget fields. The
registry translates to existing commands: e.g. Eden `numeric-first` vs Azahar
`first`. GBA supports unsigned 8/16/32 only. The common reply includes:

```json
{
  "ok": true,
  "result": {
    "target": "eden", "system": "Switch", "architecture": "ARM64",
    "channel": "scan", "operation": "first", "address_space": "backing",
    "count": 1, "page": 1, "pages": 1,
    "rows": [{"address": "+0x1234", "value": "100", "address_space": "backing"}],
    "backend_result": {"...": "original Eden response retained"}
  }
}
```

Debug commands pass through unchanged to each debugger; Eden's existing
host/guest attach collision guard remains intact. The `memory` channel offers
`read` and `write` for Eden/Azahar, calling the existing *guarded* browser
methods. No implicit memory write occurs during bind, catalog or scanning.
Native/Proton additionally offers a guarded native memory browser and existing
RegLatch pointer/debug services, with verified PID/AppID/starttime context.
Native unified debug deliberately rejects `select` and `session_reset`:
only `bind` can change the selected game.

For GBA, the debugger channel supports `connect`, `disconnect`, `status`,
`pause`, `continue`, `step`, `registers`, `memory_read`, `trace_start`,
`trace_stop`, `break_set`, `break_clear`, `disassemble`, `patch_preview`,
`patch_apply`, `patch_restore`, `patch_cheat` and `patch_export`. Raw responses
remain under `result.backend_result` (common result metadata is unaffected).
The attached mGBA or VBA-M GDB server must be started by the user; the default
ports are 2345 and 55555 respectively. `connect` validates the server socket
belongs to the bound emulator PID, and every debug action rechecks ROM identity.

## Safety and migration

- `bind` verifies the selected running PID and its Linux process start tick.
  New bound requests require its opaque token; a PID restart invalidates it.
- Bound requests are serialized with rebinding/release for the *same adapter*.
- Process identity does **not** prove a game or emulator memory mapping stayed
  unchanged inside the same process. Existing emulator services still verify
  their game/page-table identity and expected bytes. Do not delete those checks.
- GBA debug additionally records ROM name/code at bind. Switching ROMs under
  one emulator PID rejects guest debugger operations until rebind; debugger
  disconnect clears stale undo bytes. Exports are unique `.ips` files in
  plugin settings, and require deliberate copying to the matching ROM.
- The original UI calls `malory_eden`, `malory_azahar`, etc., without
  tokens. They retain their old schemas and responses during migration.
- PC native is registered behind the same **opt-in** API, with explicit AppID
  and PID. The original UI still uses its working legacy native functions.
- Process discovery is separate from binding, so users explicitly choose the
  actual game executable; no guessing from most-recent PID.
- The **default frontend** now uses the registry for shared Find controls,
  but additional emulators still need a registered backend adapter with
  shared scan operations, plus Inspect/Debug capability routing. The Find
  system picker derives names from the catalog. Full backend-only new
  emulator support is an architectural goal, not yet fully realised.

## Guest pointers — experimental

The Azahar adapter uses the FCRAM reverse mapping to read 4-byte pointers at
mapped **guest virtual addresses**. It searches backward for chains satisfying
`next_address = pointer_value + positive_offset` (depth 1–4). A bounded scan
samples mapped pages over the full FCRAM span, rather than filling its result
cap in the earliest pages. Each level reports scanned MiB, count, sampling and
budget; overall coverage is reported independently.

This is a correctness-first Python reference, not the planned fast native
guest pointer index. Results may be sampled, incomplete or unstable after a
reboot/save load. It performs **no memory writes** and does not save or apply
cheats automatically. Confirm address chains against multiple game sessions
before treating them as persistent. Eden pointer support requires a verified
guest-virtual mapping; physical HostMemory offsets must never be guessed to
be ARM64 pointers.

## Next milestones

1. Physical Deck verification of the new registry's legacy adapters and
   Azahar bounded pointer reads; time/coverage diagnostics and lock behaviour.
2. Verify native x86 AppID/PID bind, Exact/Unknown, guarded memory browser,
   RegLatch attach and pointer request on Steam Deck across game relaunch.
3. Proper native pointer indexer and verification across restarts for 3DS,
   then verified Eden guest mapping.
4. Continue capability-driven Inspect/Debug/Library (currently target-aware
   for existing platforms) so new emulators really require only adapters.
   `node ui/build.mjs --check` now works with the separately installed build
   dependency. Do not hand-edit compiled bundle again.
5. Keep the core pure Python/C so a separate desktop frontend can reuse it;
   no desktop application is built in this release.
