const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');
// PS3 (RPCS3): Find sends the full type set, Debug shows Watch / Code / Patches, Library lists saved values,
// Inspect offers the PS3 space. Backend calls are checked, not rendered strings only.
const pid = 3003;
const targets = ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'eden', 'azahar', 'rpcs3'];
const calls = [];
const frozen = new Set();
let lastWatch = null;
let liveEdits = [];
const rows = [{ address: '0x20000100', value: '123456', previous: '123456', region: 'user memory' }];
const backend = {
  malory_target: async (action, args) => {
    if (action === 'catalog') return { ok: true, result: { targets: targets.map(id => ({ id, name: id, system: id,
      architecture: 'x', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan'] })) } };
    if (action === 'discover') return { ok: true, result: { processes: [{ pid, name: 'rpcs3' }] } };
    if (action === 'bind') return { ok: true, result: { token: 't', pid } };
    if (action === 'request' && args.channel === 'scan') {
      calls.push(['scan', args.command, args.params]);
      return { ok: true, result: { count: 1, page: 1, pages: 1, rows, backend_result: { round: 1, undo_depth: 0 } } };
    }
    return { ok: true, result: {} };
  },
  malory_rpcs3_debug: async (action, args) => {
    calls.push(['debug', action, args]);
    if (action === 'status') return { ok: true, result: { title: 'Game', serial: 'BLUS30001', exe_hash: 'PPU-' + 'a'.repeat(40) } };
    if (action === 'watch_hits' || action === 'watch_start') return { ok: true, result: { watch: action === 'watch_hits' && !lastWatch ? null : lastWatch = {
      address: args.address || lastWatch.address, length: 4, mode: 'write', hits: 3, running: true, elapsed: 1, dropped: 0, ended: null,
      sites: [{ id: '7F0-0', rip: '0x7F0', thread: 'PPU[0x1000000]', instruction: 'mov dword ptr [rax], ecx', count: 3, after: '000003E8',
        registers: [['pc', '0x00010404 · 66564'], ['r3', '0x20000100 · 536871168 · from the hit']],
        registers_note: 'Registers of the PPU thread at this hit.',
        ps3: { kind: 'function', function: '0x00010400', note: 'Written by PS3 function 0x00010400. It has one store of this size: that is the instruction.',
          candidates: [{ address: '0x00010404', mnemonic: 'stw', op_str: 'r4, 0(r3)', bytes: '90830000' }] } }] } } };
    if (action === 'disassemble') return { ok: true, result: { address: args.address, region: 'main memory (ELF)',
      decoder: 'Capstone', rows: args.address === '0x000103F4'
        ? [{ address: '0x000103F4', bytes: '60000000', mnemonic: 'nop', op_str: '' }, { address: '0x00010404', bytes: '90830000', mnemonic: 'stw', op_str: 'r4, 0(r3)' }]
        : [{ address: '0x00010000', bytes: '38600001', mnemonic: 'li', op_str: 'r3, 1' }] } };
    if (action === 'assemble') return { ok: true, result: { address: args.address, hex: '38800000', rows: [{ mnemonic: 'li', op_str: 'r4, 0' }] } };
    if (action === 'registers') return { ok: true, result: { note: '2 PPU thread(s) read.', threads: [
      { thread: 'PPU[0x1000000]', state: 'waiting in RPCS3', registers: [['r1 (sp)', '0xD00FFF00 · 3490709248'], ['r3', '0x00000001 · 1']] },
      { thread: 'PPU[0x1000001]', state: 'running compiled code', registers: [['r1 (sp)', '0xD01FFF00 · 3491757824']] }] } };
    if (action === 'probe') return { ok: true, result: { steps: [{ step: 'RPCS3 process', ok: true, detail: 'x' },
      { step: 'Compiled-code cache (for full live edits)', ok: true, detail: 'cache report' }] } };
    if (action === 'decode') return { ok: true, result: { address: args.address, hex: args.hex, rows: [{ text: 'nop' }] } };
    if (action === 'live_apply') { liveEdits = [{ address: args.address, before: '38600001', after: '60000000', full: true }];
      return { ok: true, result: { note: 'Live: this code now runs through RPCS3\'s interpreter.', live: { edits: liveEdits } } }; }
    if (action === 'live_undo' || action === 'live_undo_all') { liveEdits = []; return { ok: true, result: { note: 'Live edit undone.', live: { edits: [] } } }; }
    if (action === 'live_list') return { ok: true, result: { live: { edits: liveEdits } } };
    if (action === 'patch_save') return { ok: true, result: { note: 'Saved to RPCS3.' } };
    if (action === 'patch_list') return { ok: true, result: { patches: [{ id: 'p1', name: 'Skip', address: '0x00010000',
      before: '38600001', after: '60000000', enabled: true, exe_hash: 'PPU-' + 'a'.repeat(40) }] } };
    return { ok: true, result: {} };
  },
  malory_rpcs3: async (action, args) => {
    calls.push(['ps3', action, args]);
    if (action === 'cheats') return { ok: true, result: { serial: 'BLUS30001', cheats: [{ id: 'c1', name: 'Lives',
      address: '0x20000D00', type: 2, value: '99', enabled: true }] } };
    if (action === 'freeze') frozen.add(args.address);
    if (action === 'unfreeze') frozen.delete(args.address);
    if (action === 'freezes') return { ok: true, result: { freezes: [...frozen].map(address => ({ address, value: '1', type: 3 })) } };
    if (action === 'browser-read') return { ok: true, result: { pid, starttime: '1', address: args.address, length: 128,
      bytes: Array(128).fill(0), region: 'PS3 user memory', permissions: 'rw-' } };
    return { ok: true, result: {} };
  },
};
const roller = s => s.nodes().filter(n => n.component && n.type?.name === 'DigitRoller').at(-1);
const field = (s, i = 0) => s.nodes().filter(n => n.type === 'TextField')[i];
const seg = (s, label) => s.nodes().find(n => n.component && n.type?.name === 'Seg' && n.props.label === label);
(async () => {
  const s = createShell({ unified: true, backend });
  await s.settle();
  for (let i = 0; i < targets.indexOf('rpcs3'); i++) s.pad(PAD.R2);
  await s.settle();
  await s.button('Bind rpcs3 (3003)').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('PS3: Exact, Unknown, XOR and Auto'), 'PS3 Find note');
  for (const t of ['Auto', 'i8', 'i16', 'i32', 'i64', 'f32', 'f64']) assert(s.button(t), 'PS3 offers ' + t);
  await s.button('f32').props.onClick(); await s.settle();
  roller(s).props.onChange('12.5'); await s.settle();
  await s.button('First scan').props.onClick(); await s.settle();
  const first = calls.filter(c => c[1] === 'first').at(-1);
  assert.equal(first[2].value_type, 'f32', 'PS3 sends floats');

  // X on a result: PS3 Keep actions
  const result = s.nodes().find(n => n.type === 'Focusable' && n.props.className === 'rp-unified-result-row' && s.text(n).includes('0x20000100'));
  result.props.onSecondaryButton(); await s.settle();
  await s.button('Freeze').props.onClick(); await s.settle();
  const froze = calls.filter(c => c[0] === 'ps3' && c[1] === 'freeze').at(-1)[2];
  assert.deepEqual(JSON.parse(JSON.stringify(froze)), { address: '0x20000100', type: 5, value: '123456' });
  assert(s.button('Unfreeze'), 'the same button now unfreezes');
  await s.button('Unfreeze').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'unfreeze').at(-1)[2].address, '0x20000100');
  assert(s.button('Freeze'), 'and back to Freeze');
  await s.button('Save to Library').props.onClick(); await s.settle();
  assert(calls.some(c => c[1] === 'cheat_save'), 'Save value goes to the PS3 Library');
  await s.button('Browse memory').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('PS3'), 'Inspect opens on the PS3 space');
  assert(calls.some(c => c[0] === 'ps3' && c[1] === 'browser-read' && c[2].address === '0x20000100'), 'memory read through RPCS3');
  await s.button('u32 ▾').props.onClick(); await s.settle();
  assert(s.button('Big-endian'), 'PS3 memory shows big-endian values');
  s.pad(PAD.L1); await s.settle();      // Inspect → Debug

  // Debug
  assert(s.button('Start watch'), 'PS3 Debug opens on Watch');
  assert(calls.some(c => c[0] === 'debug' && c[1] === 'status'));
  field(s).props.onChange({ target: { value: '0x20000100' } }); await s.settle();
  await s.button('Start watch').props.onClick(); await s.settle();
  const watch = calls.filter(c => c[1] === 'watch_start').at(-1);
  assert.deepEqual(JSON.parse(JSON.stringify(watch[2])), { address: '0x20000100', length: 4, mode: 'write' });
  assert(s.text(s.tree).includes('PPU[0x1000000]'), 'hit names the PPU thread');
  assert(s.text(s.tree).includes('PS3 fn 0x00010400'), 'hit row names the PS3 function');
  const hit = s.nodes().find(n => n.type === 'Focusable' && n.props.className?.startsWith('rp-unified-result-row') && s.text(n).includes('PPU[0x1000000]'));
  assert(hit?.props.onOKButton, 'a watch hit can be selected');
  hit.props.onOKButton(); await s.settle();
  assert(s.text(s.tree).includes('RPCS3: mov dword ptr [rax], ecx at 0x7F0'), 'hit details show the host instruction');
  await s.button('Freeze value').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'freeze').at(-1)[2].type, 3, '4-byte watch freezes as 32-bit');
  await s.button('Unfreeze value').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'unfreeze').at(-1)[2].address, '0x20000100');
  assert(s.button('Freeze value'));
  assert(s.text(s.tree).includes('Written by PS3 function 0x00010400'), 'hit names the PS3 function');
  assert(s.text(s.tree).includes('PS3 registers at this hit') && s.text(s.tree).includes('from the hit'), 'registers at the hit');
  const cand = s.nodes().find(n => n.type === 'Focusable' && n.props.className?.includes?.('rp-hit-instruction') && s.text(n).includes('stw r4, 0(r3)'));
  cand.props.onOKButton(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'disassemble').at(-1)[2].address, '0x000103F4', 'Code opens around the instruction');
  const edit = s.nodes().filter(n => n.type === 'TextField').find(n => n.props.value === 'stw r4, 0(r3)');
  assert(edit, 'the PS3 store is selected and ready to edit');
  edit.props.onChange({ target: { value: 'li r4, 0' } }); await s.settle();
  await s.button('Instruction tools ▾').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('STW · PowerPC'), 'instruction hint, like the other debuggers');
  assert(s.text(s.tree).includes('arm64: REV + STR Wt'), 'ARM64 idea in the editor');
  assert(s.text(s.tree).includes('◀ CANDIDATE') && !s.text(s.tree).includes('◀ HIT'),
    'a function-level candidate is not a confirmed instruction');
  await s.button('Preview code').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('0x00010404: 90830000 → 38800000'), 'preview shows before → after');
  assert(s.button('Apply patch') && s.button('Save as patch'), 'Save stays its own button after Preview');
  assert(!s.button('Save NOP as patch'), 'one NOP button only');
  await s.button('Save as patch').props.onClick(); await s.settle();
  const patch = calls.filter(c => c[1] === 'patch_save').at(-1)[2];
  assert.deepEqual([patch.address, patch.hex, patch.before], ['0x00010404', '38800000', undefined],
    'the backend reads the original (the full length of the patch) itself');
  assert(s.text(s.tree).includes('✓ Saved'), 'save confirmed in the editor');
  edit.props.onChange({ target: { value: 'li r4, 5' } }); await s.settle();
  await s.button('Save as patch').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'patch_save').at(-1)[2].text, 'li r4, 5', 'Save works without Preview');
  // L2 / R2 step through the debugger pages (the app leaves triggers to the debugger in Debug).
  s.pad(PAD.R2); await s.settle();
  assert.equal(seg(s, 'Debugger page').props.value, 'watch', 'R2: Code → Watch');
  s.pad(PAD.L2); await s.settle(); s.pad(PAD.L2); await s.settle();
  assert.equal(seg(s, 'Debugger page').props.value, 'watch', 'L2 twice: Watch → Code → Watch');
  seg(s, 'Debugger page').props.onChange('watch'); await s.settle();

  seg(s, 'Debugger page').props.onChange('code'); await s.settle();
  assert(calls.some(c => c[1] === 'disassemble'), 'Code page disassembles');
  await s.button('Read registers').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('PPU[0x1000000] · waiting in RPCS3'), 'first PPU thread shown');
  seg(s, 'PPU thread').props.onChange('PPU[0x1000001]'); await s.settle();
  assert(s.text(s.tree).includes('PPU[0x1000001] · running compiled code'), 'thread picker');
  field(s).props.onChange({ target: { value: '0x00010000' } }); await s.settle();
  await s.button('Disassemble').props.onClick(); await s.settle();
  const row = s.nodes().find(n => n.type === 'DialogButton' && n.props.className?.startsWith('rp-disasm-insn') && s.text(n).includes('li r3, 1'));
  assert(row, 'rows use the shared disassembler row');
  assert(s.text(row).includes('arm64: mov'), 'ARM64 equivalent shown on the row, like PS1');
  assert.equal(calls.filter(c => c[1] === 'disassemble').at(-1)[2].count, 10, '10 instructions per page');
  assert(s.text(row).includes('PATCH') && row.props.className.includes('patched'), 'saved patch marked on its row');
  row.props.onClick(); await s.settle();
  assert(!s.button('Remove saved patch'));
  seg(s, 'Patch input format').props.onChange('hex'); await s.settle();
  assert(s.nodes().some(n => n.type === 'TextField' && n.props.value === '38600001'), 'Opcode hex mode shows the word');
  await s.button('Preview code').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'decode').at(-1)[2].hex, '38600001');
  await s.button('Apply NOP').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'live_apply').at(-1)[2].nop, true, 'Apply NOP is a live edit');
  assert(s.text(s.tree).includes('Live edits · 1'), 'active live edits listed');
  assert(s.text(s.nodes().find(n => n.type === 'DialogButton' && n.props.className?.startsWith('rp-disasm-insn') && s.text(n).includes('0x00010000'))).includes('LIVE'), 'row marked LIVE');
  await s.button('Undo patch').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'live_undo').at(-1)[2].address, '0x00010000');
  assert(!s.text(s.tree).includes('Live edits ·'), 'live list cleared after undo');
  await s.button('Apply NOP').props.onClick(); await s.settle();
  await s.button('Save as patch').props.onClick(); await s.settle();
  const saved = calls.filter(c => c[1] === 'patch_save').at(-1)[2];
  assert.equal(saved.live, true, 'after a live edit, Save as patch saves that edit');
  assert(s.text(s.tree).includes('Saved to RPCS3.'));
  await s.button('Undo patch').props.onClick(); await s.settle();
  if(!s.button('Send to Watch')) { s.button('Instruction tools ▾').props.onClick(); await s.settle(); }
  await s.button('Send to Watch').props.onClick(); await s.settle();
  assert.equal(field(s).props.value, '0x00010000', 'Send to Watch fills the watch address');

  assert(!s.button('Patches')); s.pad(PAD.R1); await s.settle(); s.pad(PAD.R1); await s.settle(); s.button('Patches').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('0x00010000 · 38600001 → 60000000'), 'saved RPCS3 patch listed');
  const lib = s.nodes().find(n => n.type === 'Focusable' && n.props.className === 'rp-lib-row on');
  lib.props.onOKButton(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'patch_toggle').at(-1)[2].id, 'p1');

  s.button('Values').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('Lives'), 'PS3 saved values listed');
  assert(s.text(s.tree).includes('0x20000D00 · u16 = 99'));

  // Library value → X → Find what writes: Debug opens on Watch with the address and the value's size filled in.
  const lives = s.nodes().find(n => n.type === 'Focusable' && ['rp-lib-row', 'rp-lib-row on'].includes(n.props.className) && s.text(n).includes('Lives'));
  lives.props.onSecondaryButton(); await s.settle();
  await s.button('Find what writes').props.onClick(); await s.settle();
  assert.equal(field(s).props.value, '0x20000D00', 'watch address copied from the Library value');
  assert.equal(seg(s, 'Watch size').props.value, '2', 'a 16-bit value is watched as 2 bytes');
  await (s.button('Start watch') || s.button('Restart watch')).props.onClick(); await s.settle();
  const started = calls.filter(c => c[1] === 'watch_start').at(-1)[2];
  assert.deepEqual([started.address, started.length], ['0x20000D00', 2]);

  // Memory (PS3 space) → Set watchpoint: same, through the memory viewer.
  s.pad(PAD.R1); await s.settle();                          // Debug → Inspect
  const memRow = s.nodes().find(n => n.type === 'DialogButton' && s.text(n).trim().startsWith('0x20000104'));
  (memRow.props.onSecondaryButton || memRow.props.onContextMenu)({ preventDefault() {} }); await s.settle();
  await s.button('Set watchpoint').props.onClick(); await s.settle();
  assert(s.button('Start watch') || s.button('Restart watch'), 'PS3 Debug opened on Watch');
  assert.equal(field(s).props.value, '0x20000104', 'memory address copied into the watch box');
  await s.button('Diagnostics ▾').props.onClick(); await s.settle();
  await s.button('Probe RPCS3 (what works here)').props.onClick(); await s.settle();
  assert(calls.some(c => c[0] === 'debug' && c[1] === 'probe'), 'Probe runs the debugger probe (all checks)');
  assert(s.text(s.tree).includes('Compiled-code cache (for full live edits)'), 'cache line shown');
  console.log('PASS PS3: Find types, Debug Watch/Code/Patches calls, Library values, Library/Memory → Watch hand-off');
})().catch(e => { console.error(e); process.exit(1); });
