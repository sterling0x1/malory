const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');
// PSP (PPSSPP): Find target and Keep actions, Inspect PSP space, Debug Watch (hit rows → Code), Code editor
// (Preview / Apply patch / Apply NOP / Save as patch, MIPS hints), Patches, Library values, L2/R2 page switching.
const pid = 4004;
const targets = ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'eden', 'azahar', 'rpcs3', 'ppsspp'];
const calls = [];
const frozen = new Set();
let liveEdits = [];
let watch = null;
const rows = [{ address: '0x08A00100', value: '999', previous: '999', region: 'user RAM' }];
const backend = {
  malory_target: async (action, args) => {
    if (action === 'catalog') return { ok: true, result: { targets: targets.map(id => ({ id, name: id, system: id,
      architecture: 'x', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan'] })) } };
    if (action === 'discover') return { ok: true, result: { processes: [{ pid, name: 'PPSSPPSDL' }] } };
    if (action === 'bind') return { ok: true, result: { token: 't', pid } };
    if (action === 'request' && args.channel === 'scan') {
      calls.push(['scan', args.command, args.params]);
      return { ok: true, result: { count: 1, page: 1, pages: 1, rows, backend_result: { round: 1, undo_depth: 0 } } };
    }
    return { ok: true, result: {} };
  },
  malory_ppsspp_debug: async (action, args) => {
    calls.push(['debug', action, args]);
    if (action === 'status') return { ok: true, result: { title: 'Need for Speed', serial: 'ULUS10041', exe_hash: 'ULUS10041', cheats_enabled: false } };
    if (action === 'watch_start') watch = { address: args.address, length: args.length, mode: args.mode, hits: 3,
      running: true, elapsed: 0, dropped: 0, ended: null, method: 'log', sites: [{ id: '08804010', pc: '0x08804010',
      count: 3, instruction: 'sw v0, 0(a0)', access: 'store', before: '000003E7', after: '000003E8', changes: 1,
      registers: args.registers ? [['v0 · stored value', '0x000003E8 · 1000'], ['a0 · address base', '0x08A00100 · 144703744']] : undefined,
      registers_check: args.registers ? 'Store at a0 +0x0 = 0x08A00100: ✓ the watched address, so these registers are from the moment of the hit.' : undefined }],
      capture: Boolean(args.registers), method: args.registers ? 'pause' : 'log' };
    if (action === 'registers') return { ok: true, result: { registers: [['zero', '0x00000000 · 0'], ['v0', '0x00000063 · 99']],
      note: 'Registers read live.' } };
    if (action.startsWith('watch_')) return { ok: true, result: { watch } };
    if (action === 'disassemble') return { ok: true, result: { address: args.address, region: 'PSP user RAM', decoder: 'PPSSPP',
      rows: [{ address: '0x08804008', bytes: '0000023C', mnemonic: 'lui', operands: 'v0, 0x0', text: 'lui v0, 0x0' },
        { address: '0x0880400C', bytes: '00000000', mnemonic: 'nop', operands: '', text: 'nop' },
        { address: '0x08804010', bytes: '000082AC', mnemonic: 'sw', operands: 'v0, 0(a0)', text: 'sw v0, 0(a0)' }] } };
    if (action === 'assemble') return { ok: true, result: { address: args.address, hex: 'FF00023CFFFF4234',
      rows: [{ text: 'lui v0, 0xff' }, { text: 'ori v0, v0, 0xffff' }] } };
    if (action === 'live_apply') { liveEdits = [{ address: args.address, before: '000082AC', after: '00000000', full: true }];
      return { ok: true, result: { note: 'Live: PPSSPP recompiles this code with your edit.', live: { edits: liveEdits } } }; }
    if (action === 'live_undo' || action === 'live_undo_all') { liveEdits = []; return { ok: true, result: { note: 'Live edit undone.', live: { edits: [] } } }; }
    if (action === 'live_list') return { ok: true, result: { live: { edits: liveEdits } } };
    if (action === 'patch_save') return { ok: true, result: { note: 'Saved as a CWCheat code.',
      patch: { name: args.name || 'Patch', before: '000082AC', after: '00000000' } } };
    if (action === 'patch_list') return { ok: true, result: { patches: [{ id: 'p1', name: 'Cash', address: '0x08804010',
      before: '000082AC', after: '00000000', enabled: true, exe_hash: 'ULUS10041' }] } };
    if (action === 'probe') return { ok: true, result: { steps: [{ step: 'Remote debugger', ok: true, detail: 'ws://127.0.0.1:1/debugger' }] } };
    return { ok: true, result: {} };
  },
  malory_ppsspp: async (action, args) => {
    calls.push(['psp', action, args]);
    if (action === 'cheats') return { ok: true, result: { serial: 'ULUS10041', cheats: [{ id: 'c1', name: 'Nitro',
      address: '0x08A00200', type: 3, value: '100', enabled: true }] } };
    if (action === 'freeze') frozen.add(args.address);
    if (action === 'unfreeze') frozen.delete(args.address);
    if (action === 'freezes') return { ok: true, result: { freezes: [...frozen].map(address => ({ address, value: '1', type: 3 })) } };
    if (action === 'browser-read') return { ok: true, result: { pid, starttime: '1', address: args.address, length: 128,
      bytes: Array(128).fill(0), region: 'PSP user RAM', permissions: 'rw-' } };
    return { ok: true, result: {} };
  },
};
const roller = s => s.nodes().filter(n => n.component && n.type?.name === 'DigitRoller').at(-1);
const field = (s, i = 0) => s.nodes().filter(n => n.type === 'TextField')[i];
const seg = (s, label) => s.nodes().find(n => n.component && n.type?.name === 'Seg' && n.props.label === label);
(async () => {
  const s = createShell({ unified: true, backend });
  await s.settle();
  for (let i = 0; i < targets.indexOf('ppsspp'); i++) s.pad(PAD.R2);
  await s.settle();
  await s.button('Bind PPSSPPSDL (4004)').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('PSP: Exact, Unknown, XOR and Auto'), 'PSP Find note');
  for (const t of ['Auto', 'i8', 'i16', 'i32', 'i64', 'f32', 'f64']) assert(s.button(t), 'PSP offers ' + t);
  roller(s).props.onChange('999'); await s.settle();
  await s.button('First scan').props.onClick(); await s.settle();
  assert(calls.some(c => c[0] === 'scan' && c[1] === 'first'), 'first scan sent');

  const result = s.nodes().find(n => n.type === 'Focusable' && n.props.className === 'rp-unified-result-row' && s.text(n).includes('0x08A00100'));
  result.props.onSecondaryButton(); await s.settle();
  await s.button('Freeze').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[0] === 'psp' && c[1] === 'freeze').at(-1)[2].address, '0x08A00100', 'PSP freeze');
  assert(s.button('Unfreeze'));
  await s.button('Save to Library').props.onClick(); await s.settle();
  assert(calls.some(c => c[0] === 'psp' && c[1] === 'cheat_save'), 'Save value goes to the PSP Library');
  await s.button('Browse memory').props.onClick(); await s.settle();
  assert(calls.some(c => c[0] === 'psp' && c[1] === 'browser-read' && c[2].address === '0x08A00100'), 'memory read through PPSSPP');
  s.pad(PAD.L1); await s.settle();      // Inspect → Debug

  // Debug › Watch
  assert(s.button('Start watch'), 'PSP Debug opens on Watch');
  assert(s.text(s.tree).includes('PPSSPP "Enable cheats" is off'), 'status warns when PPSSPP cheats are off');
  field(s).props.onChange({ target: { value: '0x08A00100' } }); await s.settle();
  await s.button('Start watch').props.onClick(); await s.settle();
  assert.deepEqual(JSON.parse(JSON.stringify(calls.filter(c => c[1] === 'watch_start').at(-1)[2])), { address: '0x08A00100', length: 4, mode: 'write', registers: false });
  const first = s.nodes().find(n => n.type === 'Focusable' && n.props.className?.startsWith('rp-unified-result-row') && s.text(n).includes('0x08804010'));
  first.props.onOKButton(); await s.settle();
  assert(s.text(s.tree).includes('choose Registers at hits'), 'without capture, the hit explains how to get registers');
  seg(s, 'At each hit').props.onChange('on'); await s.settle();
  await s.button('Restart watch').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'watch_start').at(-1)[2].registers, true, 'Registers at hits sent');
  const hit = s.nodes().find(n => n.type === 'Focusable' && n.props.className?.startsWith('rp-unified-result-row') && s.text(n).includes('0x08804010'));
  assert(hit, 'hit row names the PSP instruction address');
  assert(s.text(hit).includes('sw v0, 0(a0)'));
  hit.props.onOKButton(); await s.settle();
  assert(s.text(s.tree).includes('This instruction writes the value.'));
  assert(s.text(s.tree).includes('Registers at this hit'), 'registers shown at the hit');
  assert(s.text(s.tree).includes('✓ the watched address'), 'register check shown');
  assert(s.text(s.tree).includes('v0 · stored value'), 'value register labelled');
  assert(s.text(s.tree).includes('0x08A00100'), 'a0 at the hit');
  await s.nodes().find(n=>n.props?.className?.includes?.('rp-hit-instruction')).props.onClick(); await s.settle();

  // Debug › Code
  await s.button('Read registers').props.onClick(); await s.settle();
  assert(calls.some(c => c[1] === 'registers'), 'manual register read');
  assert(s.text(s.tree).includes('CPU registers (hex · decimal)') && s.button('Read registers again'));
  assert.equal(calls.filter(c => c[1] === 'disassemble').at(-1)[2].count, 10, '10 instructions per page');
  // X on a disassembly row opens / closes the instruction menu (as A does)
  const rowBtn = () => s.nodes().find(n => n.type === 'DialogButton' && String(n.props.className || '').includes('rp-disasm-insn') && s.text(n).includes('0x08804010'));
  assert.equal(rowBtn().props.actionDescriptionMap[3], 'Close menu', 'X hint on the open row');
  rowBtn().props.onSecondaryButton(); await s.settle();
  assert(!s.nodes().some(n => n.type === 'TextField' && n.props.value === 'sw v0, 0(a0)'), 'X closes the instruction menu');
  assert.equal(rowBtn().props.actionDescriptionMap[3], 'Instruction menu');
  rowBtn().props.onSecondaryButton(); await s.settle();
  const edit = s.nodes().filter(n => n.type === 'TextField').find(n => n.props.value === 'sw v0, 0(a0)');
  assert(edit, 'the hit instruction is selected for editing');
  await s.button('Instruction tools ▾').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('SW · MIPS (Allegrex)'), 'MIPS instruction hint');
  assert(s.text(s.tree).includes('arm64:'), 'ARM64 idea shown');
  // alpha.27: X pressed on a button INSIDE the open menu closes it too (the menu is the focus group that hears it)
  const menu = () => s.nodes().find(n => String(n.props?.className || '').includes('rp-disasm-editor'));
  assert.equal(menu().type, 'Focusable', 'the instruction menu is a focus group');
  assert.equal(menu().props.actionDescriptionMap[3], 'Close menu', 'X hint inside the menu');
  menu().props.onSecondaryButton(); await s.settle();
  assert(!menu(), 'X inside the menu closes it');
  rowBtn().props.onSecondaryButton(); await s.settle();
  assert(menu(), 'reopened from the row');
  assert(!s.button('Save NOP as patch') && s.button('Apply NOP') && s.button('Save as patch') && s.button('Preview code'));
  edit.props.onChange({ target: { value: 'lui v0, 0xFF; ori v0, v0, 0xFFFF' } }); await s.settle();
  await s.button('Preview code').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('0x08804010: 000082AC → FF00023CFFFF4234'), 'preview before → after');
  await s.button('Apply patch').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'live_apply').at(-1)[2].hex, 'FF00023CFFFF4234', 'Apply patch uses the preview');
  await s.button('Apply NOP').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'live_apply').at(-1)[2].nop, true);
  assert(s.text(s.tree).includes('Live edits · 1'));
  await s.button('Save as patch').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'patch_save').at(-1)[2].live, true, 'saves the live edit');
  assert(s.text(s.tree).includes('✓ Saved'), 'save confirmed');
  await s.button('Undo patch').props.onClick(); await s.settle();
  assert.equal(calls.filter(c => c[1] === 'live_undo').at(-1)[2].address, '0x08804010');

  // L2 / R2 step through the pages
  s.pad(PAD.R2); await s.settle();
  assert.equal(seg(s, 'Debugger page').props.value, 'watch', 'R2: Code → Watch');
  assert(!s.button('Patches')); s.pad(PAD.R1); await s.settle(); s.pad(PAD.R1); await s.settle(); s.button('Patches').props.onClick();await s.settle();
  assert(s.text(s.tree).includes('0x08804010 · 000082AC → 00000000'), 'saved CWCheat patch listed');
  // alpha.27: X menu › "Go to address in Code" from Debug › Patches (already in Debug) lands on that instruction
  const patchRow = s.nodes().find(n => /^rp-lib-row( on)?$/.test(String(n.props?.className || '')) && s.text(n).includes('Cash'));
  patchRow.props.onSecondaryButton(); await s.settle();
  await s.button('Go to address in Code').props.onClick(); await s.settle();
  assert.equal(seg(s, 'Debugger page').props.value, 'code', 'Go to address in Code opens Code');
  assert.equal(rowBtn().props['aria-pressed'], true, 'with the patched instruction selected');
  const app = require('node:fs').readFileSync(require('node:path').join(__dirname, '../ui/src/app.tsx'), 'utf8');
  assert(!/toolsEpoch\.n\+\+;(?!\s*toolsEpoch\.listeners)/.test(app.replace(/export function bumpTools\(\) \{ toolsEpoch\.n\+\+;/, '')),
    'every debugger jump goes through bumpTools (a bare counter does not re-render from inside Debug)');
  assert(app.includes('toolsEpoch.listeners.add(setToolsTick)'), 'the debugger host re-renders on a jump');
  s.pad(PAD.R2); await s.settle();
  assert.equal(seg(s, 'Debugger page').props.value, 'watch');
  s.pad(PAD.L2); await s.settle(); s.pad(PAD.L2); await s.settle();
  assert.equal(seg(s, 'Debugger page').props.value, 'watch', 'L2 twice: Watch → Code → Watch');
  await s.button('Diagnostics ▾').props.onClick(); await s.settle();
  await s.button('Probe PPSSPP (what works here)').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('Remote debugger'));

  // Library
  s.pad(PAD.R1); await s.settle(); s.pad(PAD.R1); await s.settle();
  s.button('Values').props.onClick();await s.settle();
  assert(s.text(s.tree).includes('Nitro'), 'PSP saved values listed');
  assert(s.text(s.tree).includes('0x08A00200 · u32 = 100'));
  console.log('PASS PSP: Find, Keep, Memory, Debug Watch/Code/Patches, L2/R2, Library');
})().catch(e => { console.error(e); process.exit(1); });
