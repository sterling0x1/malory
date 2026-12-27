/** v0.9.1 Library › 3DS on the BUILT dist/index.js: game header, toggle, cheat sheet,
 * Gateway add, Azahar import/export, other games; Find card name; Save as cheat; patch → cheat. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

const game = { title_id: '0004000000055D00', name: 'Pokémon X', short_name: 'Pokémon X', publisher: 'Nintendo',
  product_code: 'CTR-P-EKJA', icon: 'data:image/png;base64,AAAA', file: 'x.3ds', encrypted: false, compressed: false };
let cheats = [
  { id: 'a1', kind: 'value', name: 'Money', address: '0x08000100', type: 3, value: '999999', enabled: true, runtime: { ok: true } },
  { id: 'p3', kind: 'gateway', name: 'Money patch', code: '50100000 E3A00001\n00100000 E3A00063\nD0000000 00000000', lines: 3, code_patch: true, revertible: true, enabled: true,
    targets: [{ address: '0x00100000', kind: 'code' }] },
  { id: 'b2', kind: 'gateway', name: 'Moon jump', code: 'DD000000 00000002\n08000200 00000063\nD2000000 00000000', lines: 3, joker: true, code_patch: false, enabled: false, runtime: null },
];
const payload = (title_id = game.title_id) => ({ title_id, game: title_id === game.title_id ? game : { title_id, name: 'Zelda' },
  cheats: title_id === game.title_id ? cheats : [], others: title_id === game.title_id ? [{ title_id: '0004000000033500', name: 'Zelda', count: 2, enabled: 0 }] : [],
  azahar_file: '/x/cheats/0004000000055D00.txt', azahar_count: 4, running: title_id === game.title_id });

const backend = {
  malory_azahar: (action, args) => {
    if (action === 'status') return { ok: true, result: { pid: 77, starttime: '9', kind: 'azahar', page_table: '0x1000', mapped_mib: 9.2, round: 0, count: 0, game } };
    if (action === 'cheats') return { ok: true, result: payload(args.title_id) };
    if (action === 'cheat-toggle') { const was = cheats.find(c => c.id === args.id); cheats = cheats.map(c => c.id === args.id ? { ...c, enabled: args.enabled } : c); return { ok: true, result: { cheat: cheats.find(c => c.id === args.id), restored: was.code_patch && was.enabled && !args.enabled ? 1 : 0 } }; }
    if (action === 'browser-read') return { ok: true, result: { pid: 77, starttime: '9', address: args.address, length: 128, bytes: Array(128).fill(0), region: '3DS', permissions: 'r-x' } };
    if (action === 'cheat-update') { cheats = cheats.map(c => c.id === args.id ? { ...c, ...args } : c); return { ok: true, result: {} }; }
    if (action === 'cheat-delete') { cheats = cheats.filter(c => c.id !== args.id); return { ok: true, result: { deleted: args.id } }; }
    if (action === 'cheat-add-gateway') { const c = { id: 'n' + cheats.length, kind: 'gateway', name: args.name, code: args.code, lines: 1, enabled: true }; cheats = [...cheats, c]; return { ok: true, result: { cheat: c } }; }
    if (action === 'cheat-from-address') return { ok: true, result: { cheat: { id: 'z', name: '0x08000100 = 1500' } } };
    if (action === 'cheats-import') return { ok: true, result: { imported: 3, found: 4 } };
    if (action === 'cheats-export') return { ok: true, result: { exported: cheats.length, kept: 1, path: '/x' } };
    if (action === 'first') return { ok: true, result: { rows: [{ offset: '+0x4000100', address: '0x08000100', value: '1500', previous: '1234', changed: true, frozen: false }], count: 1, page: 1, pages: 1, round: 1, type: 3, mode: 'exact', scope: 'game pages', ms: 1, mib: 0.1, mib_s: 80 } };
    return { ok: true, result: {} };
  },
  malory_azahar_debug: (action, args) => action === 'disassemble'
    ? { ok: true, result: { address: args.address, start: args.address, thumb: false, rows: [{ address: args.address, text: 'mov r0, #0x63', bytes: '6300A0E3', size: 4 }] } }
    : { ok: true, result: { connected: false, state: 'disconnected', trace: { state: 'idle' }, patches: [], hits: [] } },
};

(async () => {
  const s = createShell({ backend });
  const calls = name => JSON.parse(JSON.stringify(s.calls.filter(c => c.name === name).map(c => [c.args[0], c.args[1]])));
  const last = action => calls('malory_azahar').filter(c => c[0] === action).at(-1)?.[1];
  const pressedSeg = () => s.nodes().filter(n => n.props?.className?.includes?.('rp-seg-btn') && n.props['aria-pressed'] === true).map(s.text);
  const has = t => s.text(s.tree).includes(t);

  // ---- Find › 3DS card shows the game ----
  while (!pressedSeg().includes('3DS')) s.pad(PAD.R2);
  await s.settle();
  assert(has('Pokémon X') && has('0004000000055D00'), 'game name and title ID on the Find card');
  assert(s.nodes().some(n => n.type === 'img' && n.props.className === 'rp-az-icon'), 'game icon');
  console.log('PASS Find › 3DS shows game name, icon, title ID');

  // ---- Save as cheat from a result ----
  const roller = s.nodes().find(n => n.props?.onChange && n.props.type === 3 && 'isError' in n.props);
  roller.props.onChange('1500'); s.update();
  s.button('First scan').props.onClick(); await s.settle();
  s.nodes().find(n => n.props?.className === 'rp-az-row').props.onClick(); s.update();
  s.button('Save as cheat').props.onClick(); await s.settle();
  assert.deepEqual(last('cheat-from-address'), { address: '0x08000100', type: 3, value: '1500', enabled: true });
  assert(s.button('Saved as cheat') && has('Library › 3DS'));
  console.log('PASS address sheet › Save as cheat');

  // ---- Library › 3DS ----
  s.pad(PAD.L1); await s.settle(); // Find → Library (wraps)
  while (!pressedSeg().includes('3DS')) s.pad(PAD.R2);
  await s.settle();
  assert(has('Pokémon X') && has('3 cheats · 2 on'), 'header and counts');
  const row = name => s.nodes().find(n => n.props?.className?.includes?.('rp-az-cheat') && s.text(n).includes(name));
  assert.equal(row('Money').props['aria-pressed'], true);
  assert(s.text(row('Money')).includes('999999') && s.text(row('Moon jump')).includes('3 lines'));
  row('Moon jump').props.onClick(); await s.settle();
  assert.deepEqual(last('cheat-toggle'), { id: 'b2', enabled: true }, 'A toggles');
  assert.equal(row('Moon jump').props['aria-pressed'], true);
  console.log('PASS Library › 3DS lists and toggles cheats');

  // X opens the sheet; joker note; rename + delete
  row('Moon jump').props.onSecondaryButton(); s.update();
  s.button('Edit value / code').props.onClick(); await s.settle();
  assert(has('Gateway cheat') && has('button combo'), 'sheet with joker note');
  s.nodes().find(n => n.type === 'TextField' && n.props.value === 'Moon jump').props.onChange({ target: { value: 'High jump' } }); s.update();
  s.button('Save changes').props.onClick(); await s.settle();
  assert.equal(last('cheat-update').name, 'High jump');
  s.button('Delete cheat').props.onClick(); s.update();
  s.button('Press again to delete').props.onClick(); await s.settle();
  assert.deepEqual(last('cheat-delete'), { id: 'b2' });
  assert(has('2 cheats · 2 on'), 'back on the list after delete');
  console.log('PASS cheat sheet: rename, two-step delete');

  // Value cheat sheet edits the kept value
  row('Money').props.onSecondaryButton(); s.update();
  s.button('Edit value / code').props.onClick(); await s.settle();
  s.nodes().find(n => n.props?.onChange && n.props.type === 3 && 'isError' in n.props).props.onChange('5000'); s.update();
  s.button('Save changes').props.onClick(); await s.settle();
  assert.deepEqual(last('cheat-update'), { id: 'a1', name: 'Money', value: '5000' });
  s.button('Done').props.onClick(); s.update();

  // Add Gateway code
  s.button('Add Gateway code').props.onClick(); s.update();
  const tf = ph => s.nodes().find(n => n.type === 'TextField' && n.props.placeholder === ph);
  tf('Infinite money').props.onChange({ target: { value: 'Max HP' } }); s.update();
  tf('08000100 0098967F').props.onChange({ target: { value: '08000300 000003E7' } }); s.update();
  s.button('Add and switch on').props.onClick(); await s.settle();
  assert.deepEqual(last('cheat-add-gateway'), { name: 'Max HP', code: '08000300 000003E7', enabled: true });
  assert(row('Max HP'), 'new cheat listed');
  console.log('PASS add Gateway code');

  // Import / export
  s.button('Import from Azahar (4)').props.onClick(); await s.settle();
  assert(has('Imported 3 of 4'));
  s.button('Export to Azahar').props.onClick(); await s.settle();
  assert(calls('malory_azahar').some(c => c[0] === 'cheats-export') && has('kept 1'));
  console.log('PASS import from / export to Azahar');

  // Other games
  s.nodes().find(n => n.props?.className?.startsWith?.('rp-az-row') && s.text(n).includes('Zelda')).props.onClick(); await s.settle();
  assert.deepEqual(last('cheats'), { title_id: '0004000000033500' });
  assert(has('not running') && s.button('← Running game'));
  s.button('← Running game').props.onClick(); await s.settle();
  assert.deepEqual(last('cheats'), {});
  console.log('PASS other games');

  // ---- switching a code patch off restores the original; Go to code / memory ----
  row('Money patch').props.onClick(); await s.settle();
  assert(has('Off: Money patch · restoring the original code (1 place)'), 'restore reported');
  row('Money patch').props.onSecondaryButton(); s.update();
  s.button('Edit value / code').props.onClick(); await s.settle();
  assert(has('puts the original instructions back') && s.button('Code 0x00100000') && s.button('Memory 0x00100000'));
  s.button('Code 0x00100000').props.onClick(); s.update(); await s.settle();
  assert.equal(s.text(s.nodes().find(n => n.props?.role === 'tab' && n.props['aria-current'] === true)), 'Debug');
  assert.equal(calls('malory_azahar_debug').filter(c => c[0] === 'disassemble').at(-1)?.[1].address, '0x00100000', 'Code opens at the cheat address');
  console.log('PASS Go to code from a saved patch cheat');

  s.pad(PAD.L1); await s.settle(); s.pad(PAD.L1); await s.settle(); // Debug → Find → Library (still on the 3DS page, sheet closed)
  while (!pressedSeg().includes('3DS')) s.pad(PAD.R2);
  await s.settle();
  if (s.button('Done')) { s.button('Done').props.onClick(); s.update(); } // the harness keeps the sheet mounted
  row('Money').props.onSecondaryButton(); s.update();
  s.button('Edit value / code').props.onClick(); await s.settle();
  assert(s.button('Memory 0x08000100') && s.button('Find what writes'));
  s.button('Memory 0x08000100').props.onClick(); await s.settle();
  assert.equal(s.text(s.nodes().find(n => n.props?.role === 'tab' && n.props['aria-current'] === true)), 'Inspect');
  assert.equal(calls('malory_azahar').filter(c => c[0] === 'browser-read').at(-1)?.[1].address, '0x08000100');
  console.log('PASS Go to memory from a value cheat');
})().catch(e => { console.error(e); process.exitCode = 1; });
