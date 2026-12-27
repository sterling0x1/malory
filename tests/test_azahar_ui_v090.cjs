/** v0.9 Azahar UI on the BUILT dist/index.js: Find › 3DS, address sheet, debugger handoff,
 * Debug › 3DS engine, Inspect › 3DS space. Backend calls are recorded and mocked. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

const rows = [{ offset: '+0x4000100', address: '0x08000100', vaddr: 0x08000100, value: '1500', previous: '1234', changed: true, frozen: false }];
const page = { rows, count: 1, page: 1, pages: 1, round: 2, type: 3, mode: 'exact', scope: 'game pages', ms: 1.2, mib: 0.1, mib_s: 80 };
let debugState = { connected: false, state: 'disconnected', port: 24689, trace: { state: 'idle' }, patches: [], hits: [] };

const backend = {
  malory_azahar: (action, args) => {
    if (action === 'status') return { ok: true, result: { pid: 77, starttime: '9', kind: 'azahar', page_table: '0x1000', mapped_mib: 9.2, round: 0, count: 0 } };
    if (action === 'first' || action === 'next' || action === 'page') return { ok: true, result: page };
    if (action === 'freeze') return { ok: true, result: { frozen: true, message: 'Frozen at 1500 (100 ms refresh)' } };
    if (action === 'cheats-export') return { ok: true, result: { exported: 1, kept: 0, path: '/x' } };
    if (action === 'gateway') return { ok: true, result: { code: '[Malory 0x08000100]\n08000100 000005DC' } };
    if (action === 'browser-read') return { ok: true, result: { pid: 77, starttime: '9', address: args.address, length: 128, bytes: Array(128).fill(1), region: '3DS heap', permissions: 'rw-' } };
    return { ok: true, result: {} };
  },
  malory_azahar_debug: (action, args) => {
    if (action === 'connect') debugState = { ...debugState, connected: true, state: 'running' };
    if (action === 'trace_start') debugState = { ...debugState, trace: { state: 'armed', mode: args.mode, address: args.address } };
    if (action === 'disassemble') return { ok: true, result: { address: args.address, start: args.address, thumb: false, rows: [
      { address: '0x00100000', text: 'mov r0, #1', bytes: '0100A0E3', size: 4, target: null }] } };
    if (action === 'patch_preview') return { ok: true, result: { address: args.address, before_hex: '0100A0E3', after_hex: '6300A0E3', before: 'mov r0, #1', after: 'mov r0, #0x63' } };
    if (action === 'patch_cheat') return { ok: true, result: { code: '50100000 E3A00001\n00100000 E3A00063\nD0000000 00000000', name: 'Patch 0x00100000: mov r0, #0x63', notes: '0x00100000: mov r0, #1 -> mov r0, #0x63', addresses: [args.address] } };
    if (action === 'patch_restore') { debugState = { ...debugState, patches: [] }; return { ok: true, result: { ...debugState, address: args.address } }; }
    if (action === 'patch_apply') { debugState = { ...debugState, patches: [args.address] }; return { ok: true, result: { ...debugState, address: args.address, verified: true } }; }
    return { ok: true, result: debugState };
  },
};

(async () => {
  const s = createShell({ backend });
  // Args come from the bundle's VM realm: normalise through JSON before comparing.
  const calls = name => JSON.parse(JSON.stringify(s.calls.filter(c => c.name === name).map(c => [c.args[0], c.args[1]])));
  const tabNow = () => s.text(s.nodes().find(n => n.props?.role === 'tab' && n.props['aria-current'] === true));
  const pressedSeg = () => s.nodes().filter(n => n.props?.className?.includes?.('rp-seg-btn') && n.props['aria-pressed'] === true).map(s.text);

  // ---- Find › 3DS is the sixth Find mode (L2/R2) ----
  while (!pressedSeg().includes('3DS')) s.pad(PAD.R2);
  await s.settle();
  const st = calls('malory_azahar').find(c => c[0] === 'status');
  assert.deepEqual(st, ['status', { force: true, hint: 0 }], 'connects on open with the Malory process as a hint');
  assert(calls('malory_azahar').some(c => c[0] === 'processes'), 'lists emulator processes');
  assert(s.text(s.tree).includes('Azahar · PID 77') && s.text(s.tree).includes('9.2 MiB of game memory'));
  console.log('PASS Find › 3DS mounts and discovers Azahar');

  // ---- First scan sends type / mode / value ----
  const roller = s.nodes().find(n => n.props?.onChange && n.props.type === 3 && 'isError' in n.props);
  roller.props.onChange('1234'); s.update();
  s.button('First scan').props.onClick(); await s.settle();
  assert.deepEqual(calls('malory_azahar').find(c => c[0] === 'first'), ['first', { type: 3, mode: 'exact', value: '1234' }]);
  assert(s.text(s.tree).includes('0x08000100') && s.text(s.tree).includes('1 result · scan 2 · i32'));
  // refine rule cycling and Next scan
  s.button('Exact ▸').props.onClick(); s.update();
  assert(s.button('Changed ▸'), 'refine rule cycles');
  s.button('Next scan').props.onClick(); await s.settle();
  assert.equal(calls('malory_azahar').filter(c => c[0] === 'next').at(-1)[1].op, 'changed');
  console.log('PASS 3DS first scan / refine rule / next scan');

  // ---- A (or X) on a result opens the 3DS address sheet ----
  const row = s.nodes().find(n => n.props?.className === 'rp-az-row');
  assert.equal(typeof row.props.onSecondaryButton, 'function', 'X opens the sheet too');
  row.props.onClick(); s.update();
  assert(s.text(s.tree).includes('3DS address') && s.button('Edit value') && s.button('Find what writes'));
  s.button('Freeze').props.onClick(); await s.settle();
  assert.deepEqual(calls('malory_azahar').find(c => c[0] === 'freeze'), ['freeze', { address: '0x08000100', type: 3 }]);
  assert(s.button('Unfreeze'), 'freeze state reflected');
  s.button('Address tools ▾').props.onClick(); await s.settle();
  s.button('Copy Gateway cheat').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('08000100 000005DC'), 'Gateway code shown');
  console.log('PASS 3DS address sheet: freeze + Gateway code');

  // ---- Find what writes → Debug › 3DS engine, auto-connect, watchpoint armed ----
  s.button('Find what writes').props.onClick(); s.update(); await s.settle();
  assert.equal(tabNow(), 'Debug');
  const engine = s.nodes().find(n => n.props?.className === 'rp-quick' && s.text(n).includes('3DS'));
  assert(engine, 'debugger offers the 3DS engine');
  assert.equal(s.nodes().find(n => n.type === 'DialogButton' && s.text(n) === '3DS' && n.props['aria-pressed'] !== undefined).props['aria-pressed'], true);
  const dbg = calls('malory_azahar_debug').map(c => c[0]);
  assert(dbg.includes('connect') && dbg.includes('trace_start'), 'auto-connect then arm: ' + dbg);
  assert.deepEqual(calls('malory_azahar_debug').find(c => c[0] === 'trace_start')[1], { address: '0x08000100', length: 4, mode: 'write', after_hit: 'continue' }, 'keep playing is the default');
  assert(s.text(s.tree).includes('Watching 0x08000100 for writes'));
  assert(!s.text(s.tree).includes('Attach to the game selected by original Reroll'), 'PC status hidden in 3DS view');
  console.log('PASS sheet → Debug › 3DS auto watch');

  // ---- L2/R2 flips Watch / Code inside the 3DS debugger; code patch flow ----
  // One-press swap button: Watch → Code → Watch, and back to Code via L2/R2 below.
  s.button('Code').props.onClick(); s.update(); await s.settle();
  assert(s.button('Disassemble'), 'shared Code tab opens disassembly');
  s.button('Watch').props.onClick(); s.update(); await s.settle();
  assert(s.button('Start watch') && s.button('Keep playing on hit'), 'shared Watch tab returns to Watch');
  // On the Deck the trigger reaches the debugger's own handler before the shell.
  const tools = s.nodes().find(n => n.props?.className === 'rp-tools');
  tools.props.onButtonDown({ detail: { button: PAD.R2, is_repeat: false }, stopPropagation() {} });
  s.update(); await s.settle();
  assert(s.button('Disassemble'), 'Code page');
  const field = s.nodes().find(n => n.type === 'TextField' && n.props.placeholder === '0x00100000');
  field.props.onChange({ target: { value: '0x00100000' } }); s.update();
  s.button('Disassemble').props.onClick(); await s.settle();
  const insn = s.nodes().find(n => n.props?.className?.split?.(' ').includes('rp-disasm-insn'));
  assert(s.text(insn).includes('0x00100000') && s.text(insn).includes('01 00 A0 E3'), '3DS code row uses shared address | mnemonic | bytes layout');
  insn.props.onClick(); s.update();
  const edit = s.nodes().find(n => n.type === 'TextField' && n.props.value === 'mov r0, #1');
  edit.props.onChange({ target: { value: 'mov r0, #99' } }); s.update();
  assert(s.button('Preview code') && !s.button('Apply patch'), 'preview is the only commit button before validation');
  s.button('Preview code').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('mov r0, #0x63'));
  assert(!s.button('Preview code') && s.button('Apply patch'), 'Preview codes into Apply on success');
  s.button('Apply patch').props.onClick(); await s.settle();
  assert.deepEqual(calls('malory_azahar_debug').find(c => c[0] === 'patch_apply')[1],
    { address: '0x00100000', mode: 'asm', text: 'mov r0, #99', thumb: false, expected_hex: '0100A0E3' });
  assert(s.text(s.tree).includes('Save this edit'), 'Eden-style save card on a patched instruction');
  assert(!s.button('Preview code') && s.button('Undo patch'), 'one action while patched');
  s.button('Undo patch').props.onClick(); await s.settle();
  s.button('Preview code').props.onClick(); await s.settle();
  const reedit = s.nodes().find(n => n.type === 'TextField' && n.props.value === 'mov r0, #99');
  reedit.props.onChange({ target: { value: 'nop' } }); s.update();
  assert(!s.button('Apply patch'), 'editing invalidates the previous preview');
  s.button('Preview code').props.onClick(); await s.settle();
  s.button('Apply patch').props.onClick(); await s.settle();
  assert.equal(calls('malory_azahar_debug').filter(c => c[0] === 'patch_apply').length, 2);
  s.button('Save + export to Azahar').props.onClick(); await s.settle();
  assert.deepEqual(calls('malory_azahar_debug').find(c => c[0] === 'patch_cheat')[1], { address: '0x00100000' });
  assert.deepEqual(calls('malory_azahar').find(c => c[0] === 'cheat-add-gateway')[1],
    { name: 'Patch 0x00100000: mov r0, #0x63', code: '50100000 E3A00001\n00100000 E3A00063\nD0000000 00000000', notes: '0x00100000: mov r0, #1 -> mov r0, #0x63', enabled: true }, 'guarded Gateway cheat saved');
  assert(calls('malory_azahar').some(c => c[0] === 'cheats-export'), 'and exported');
  assert(s.text(s.tree).includes('and exported to Azahar'));
  assert(s.button('Apply NOP'), 'one-press Apply NOP on the 3DS disassembler');
  s.button('Apply NOP').props.onClick(); await s.settle();
  assert.deepEqual(calls('malory_azahar_debug').filter(c => c[0] === 'patch_apply').at(-1)[1],
    { address: '0x00100000', mode: 'asm', text: 'nop', thumb: false }, 'NOP through the verified patch path (already patched: no expected bytes)');
  console.log('PASS Debug › 3DS › Code: disassemble, preview, apply, Apply NOP');

  // ---- Inspect › 3DS space routes the browser to malory_azahar ----
  s.pad(PAD.R1); await s.settle();
  assert.equal(tabNow(), 'Inspect');
  while (!pressedSeg().includes('3DS')) s.pad(PAD.R2);
  await s.settle();
  assert(s.text(s.tree).includes('Azahar 3DS guest addresses'));
  const input = s.nodes().find(n => n.type === 'TextField' && n.props.placeholder === '0x...');
  input.props.onChange({ target: { value: '0x08000100' } }); s.update();
  s.button('Go').props.onClick(); await s.settle();
  assert.deepEqual(calls('malory_azahar').filter(c => c[0] === 'browser-read').at(-1)[1].address, '0x08000100');
  console.log('PASS Inspect › 3DS reads guest memory through Azahar');
})().catch(e => { console.error(e); process.exitCode = 1; });
