/** v0.9.1-alpha.2: Debug › 3DS › Code opens at the hit PC (instruction), never the watched
 * data address, even when Code already held another address; the hit strip jumps back. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');
const rows = [{ offset: '+0x4000100', address: '0x08000100', value: '1500', previous: '1234', changed: true, frozen: false }];
let dbg = { connected: false, state: 'disconnected', port: 24689, trace: { state: 'idle' }, patches: [], hits: [] };
const hit = { mode: 'watch', data_address: '0x08000100', pc: '0x0010A2C4', lr: '0x0010A2B8', thumb: false, registers: [['r0', '1']], time: '08:00:01',
  access: { address: '0x0010A2BC', text: 'str r1, [r0]', confirmed: true, skid: 2, thumb: false } };
let armed = false;
const backend = {
  malory_azahar: a => a === 'status' ? { ok: true, result: { pid: 77, kind: 'azahar', page_table: '0x1', mapped_mib: 9, round: 0, count: 0 } }
    : a === 'first' ? { ok: true, result: { rows, count: 1, page: 1, pages: 1, round: 1, type: 3, mode: 'exact', scope: 'x', ms: 1, mib: 1, mib_s: 1 } } : { ok: true, result: {} },
  malory_azahar_debug: (a, args) => {
    if (a === 'connect') dbg = { ...dbg, connected: true, state: 'running' };
    if (a === 'trace_start') { armed = true; dbg = { ...dbg, trace: { state: 'armed', after_hit: 'continue', mode: 'write', address: args.address, total: 0, by_pc: [] } }; }
    if ((a === 'status' || a === 'trace_stop') && armed) dbg = { ...dbg, trace: { ...dbg.trace, total: 3, by_pc: [{ pc: hit.pc, count: 3, thumb: false, access: hit.access }], hit } };
    if (a === 'disassemble') return { ok: true, result: { address: args.address, start: args.address, thumb: false, rows: [{ address: args.address, text: 'str r1, [r0]', bytes: '001080E5', size: 4 }] } };
    return { ok: true, result: dbg };
  },
};
(async () => {
  const s = createShell({ backend });
  const pressed = () => s.nodes().filter(n => n.props?.className?.includes?.('rp-seg-btn') && n.props['aria-pressed'] === true).map(s.text);
  // alpha.59 moved Watch / Code to the shared DebugTabs (kit.tsx); alpha.68 points this test at them.
  const tab = label => s.nodes().find(n => n.props?.className?.includes?.('rp-seg-btn') && s.text(n).trim() === label);
  const field = () => s.nodes().find(n => n.type === 'TextField' && n.props.placeholder === '0x00100000');
  while (!pressed().includes('3DS')) s.pad(PAD.R2); await s.settle();
  s.nodes().find(n => n.props?.onChange && n.props.type === 3 && 'isError' in n.props).props.onChange('1500'); s.update();
  s.button('First scan').props.onClick(); await s.settle();
  s.nodes().find(n => n.props?.className === 'rp-az-row').props.onClick(); s.update();
  s.button('Find what writes').props.onClick(); s.update(); await s.settle();

  // Before any hit: put the DATA address into Code by hand, then go back to Watch.
  tab('Code').props.onClick(); s.update(); await s.settle();
  field().props.onChange({ target: { value: '0x08000100' } }); s.update();
  s.button('Disassemble').props.onClick(); await s.settle();
  tab('Watch').props.onClick(); s.update(); await s.settle();

  // A hit arrives (the harness stubs intervals, so Stop's status reply carries it).
  s.button('Stop').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('Instructions that wrote'), 'hit arrived');
  tab('Code').props.onClick(); s.update(); await s.settle();
  assert.equal(field().props.value, '0x0010A2BC', 'Code opens at the store that hit (skid corrected), not the watched address');
  const dis = s.calls.filter(c => c.name === 'malory_azahar_debug' && c.args[0] === 'disassemble').map(c => c.args[1].address);
  assert.equal(dis.at(-1), '0x0010A2BC');
  const t = s.text(s.tree);
  assert(t.includes('Latest hit · 0x0010A2BC') && t.includes('str r1, [r0] ✓') && t.includes('wrote 0x08000100') && t.includes('Reported PC 0x0010A2C4'), t.slice(0, 600));
  console.log('PASS swap opens Code at the instruction that hit');

  // Browse elsewhere, then one press returns to the hit PC.
  field().props.onChange({ target: { value: '0x00100000' } }); s.update();
  s.button('Disassemble').props.onClick(); await s.settle();
  s.button('Go to hit 0x0010A2BC').props.onClick(); await s.settle();
  assert.equal(field().props.value, '0x0010A2BC');
  console.log('PASS Go to hit');

  // Watch page list names the real instruction.
  tab('Watch').props.onClick(); s.update(); await s.settle();
  const row = s.nodes().find(n => n.props?.className==='rp-unified-result-row' && n.type==='Focusable');
  assert(s.text(row).includes('0x0010A2BC') && s.text(row).includes('str r1, [r0]') && s.text(row).includes('✓'));
  row.props.onOKButton(); await s.settle();
  assert(s.button('Follow latest'), 'A selects the site before opening Code');
  const edit=s.nodes().find(n=>n.props?.className?.includes?.('rp-hit-instruction'));
  assert(edit && s.text(edit).includes('0x0010A2BC'));
  edit.props.onOKButton(); await s.settle();
  assert.equal(field().props.value,'0x0010A2BC');
  console.log('PASS hit list and detail open the corrected instruction');
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
