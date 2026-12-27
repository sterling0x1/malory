const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');
const fmt = n => '0x' + n.toString(16).toUpperCase().padStart(8, '0');
const renames = [];
let patched = false, connected = false; const cmds = [];
const status = () => ({ connected, emulator: 'duckstation', state: 'running', port: 2345, trace: { state: 'idle' },
  patches: patched ? ['0x80001010'] : [], breakpoints: [], capabilities: { interrupt: true, architecture: 'MIPS R3000A' } });
const backend = { malory_target: async (action, args) => {
  if (action === 'catalog') return { ok: true, result: { targets: ['native','mgba','vbam','melonds','duckstation','eden','azahar'].map(id => ({ id, name: id, system: 'PS1', architecture: 'MIPS R3000A', scan_modes: ['exact'], unified_channels: ['scan','debug'] })) } };
  if (action === 'discover') return { ok: true, result: { processes: [{ pid: 2112, name: 'DuckStation.AppImage', game: { name: 'Diablo', product_code: 'SCUS_1', source: 'duckstation' } }] } };
  if (action === 'bind') return { ok: true, result: { token: 't', pid: 2112 } };
  if (action !== 'request') return { ok: true, result: {} };
  cmds.push(args.command);
  if (args.command === 'library_rename') renames.push(args.params);
  if (args.channel === 'scan') return { ok: true, result: {} };
  if (args.command === 'connect') connected = true;
  if (args.command === 'disassemble') { const a = 0x80001010; return { ok: true, result: { backend_result: { address: fmt(a), start: fmt(a-16), thumb: false,
    rows: Array.from({length: 14}, (_, i) => { const ad = a - 16 + i*4; return { address: fmt(ad), bytes: ad===a&&patched?'00000000':'000082AC', size: 4, thumb: false, text: ad===a&&patched?'nop':'sw v0, 0(a0)', patched: ad===a&&patched, original_hex: '000082AC', kept: ad===a&&patched, reapplied: 0 }; }) } } }; }
  if (args.command === 'patch_preview') return { ok: true, result: { backend_result: { address: args.params.address, before_hex: '000082AC', after_hex: '00000000', before: 'sw', after: 'nop' } } };
  if (args.command === 'patch_apply') { patched = true; return { ok: true, result: { backend_result: { address: '0x80001010', after_hex: '00000000', verified: true, kept: true, ...status() } } }; }
  if (args.command === 'patch_restore') { patched = false; return { ok: true, result: { backend_result: { address: '0x80001010', restored: true, ...status() } } }; }
  if (args.command === 'library_list' || args.command === 'library_save') return { ok: true, result: { backend_result: { game: 'Diablo', saved: 1, patches: [{ id: 'b'.repeat(32), name: 'No store', address: '0x80001010', thumb: false, original_hex: '000082AC', patched_hex: '00000000', keep: true }] } } };
  return { ok: true, result: { backend_result: status() } };
} };
(async () => {
  const s = createShell({ unified: true, backend }); await s.settle();
  for (let i = 0; i < 4; i++) s.pad(PAD.R2); await s.settle();
  await s.button('Bind DuckStation.AppImage (2112)').props.onClick(); await s.settle();
  s.pad(PAD.R1); await s.settle();
  await s.button('Connect debugger').props.onClick(); await s.settle();
  await s.button('Code').props.onClick(); await s.settle();
  const f = s.nodes().find(n => n.type === 'TextField' && /0x8000/.test(n.props.placeholder||''));
  f.props.onChange({ target: { value: '0x80001010' } }); s.update();
  await s.button('Disassemble').props.onClick(); await s.settle();
  const rows = s.nodes().filter(n => n.props?.className?.includes?.('rp-disasm-insn'));

  await s.button('Preview code').props.onClick(); await s.settle();
  await s.button('Apply patch').props.onClick(); await s.settle();
  assert(s.button('Undo patch'), 'a patched instruction offers Disable');
  assert(!s.button('Restore original'), 'no confusing Restore label');
  assert(!s.button('Patches'), 'patches only in Library');
  await s.button('Undo patch').props.onClick(); await s.settle();
  assert(cmds.includes('patch_restore') && !s.button('Undo patch'), 'disable restores and the button goes away');
  await s.button('Preview code').props.onClick(); await s.settle();
  await s.button('Apply patch').props.onClick(); await s.settle();
  assert(!s.button('Patches')); s.pad(PAD.R1); await s.settle(); s.pad(PAD.R1); await s.settle(); await s.button('Patches').props.onClick(); await s.settle();
  const libRow = () => s.nodes().find(n => String(n.props?.className || '').split(' ').includes('rp-lib-row'));
  assert(s.text(libRow()).includes('ON'), 'an applied saved patch shows ON in the library');
  const before = cmds.filter(c => c === 'patch_restore').length;
  libRow().props.onClick(); await s.settle();                       // A switches it off
  assert.equal(cmds.filter(c => c === 'patch_restore').length, before + 1, 'A on an ON patch restores the original');
  libRow().props.onSecondaryButton(); await s.settle();              // X opens the menu
  for (const label of ['Go to address in Code', 'Rename', 'Export (cheat file)', 'Delete'])
    assert(s.button(label), 'X menu has ' + label);
  assert(!s.button('Go to address in Memory'), 'a code patch has no Memory entry (alpha.73: only what applies)');
  await s.button('Rename').props.onClick(); await s.settle();
  const nameField = s.nodes().filter(n => n.type === 'TextField').at(-1);
  nameField.props.onChange({ target: { value: 'Infinite HP' } }); s.update();
  await s.button('Save name').props.onClick(); await s.settle();
  const rename = renames.at(-1);
  assert(rename && rename.name === 'Infinite HP' && rename.id === 'b'.repeat(32), 'Rename sends the typed name');
  console.log('PASS patch Disable (row + library A on/off, X menu rename) and collapsed library');
})().catch(e => { console.error(e); process.exitCode = 1; });
