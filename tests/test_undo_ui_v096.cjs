const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');
// Auto type: GBA/DS/PS1 offer Auto + 8/16/32-bit, send value_type 'auto', and edit rows at their own width.
const pid = 2112;
const targets = ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'eden', 'azahar'];
const calls = [];
const rows = [{ address: '0x80019000', value: 100, bits: 8 }, { address: '0x80019200', value: 100, bits: 32 }];
const backend = {
  malory_target: async (action, args) => {
    if (action === 'catalog') return { ok: true, result: { targets: targets.map(id => ({ id, name: id,
      system: id === 'duckstation' ? 'PS1' : 'GBA', architecture: 'x', scan_modes: ['exact', 'unknown', 'xor'],
      unified_channels: ['scan', 'debug'] })) } };
    if (action === 'discover') return { ok: true, result: { processes: [{ pid, name: 'Game' }] } };
    if (action === 'bind') return { ok: true, result: { token: 't', pid } };
    if (action === 'request' && args.channel === 'scan' && (calls.push(args), ['first', 'page', 'next', 'undo'].includes(args.command)))
      return { ok: true, result: { count: 2, page: 1, pages: 1, rows, backend_result: {} } };
    return { ok: true, result: {} };
  },
};
const digitRoller = s => s.nodes().filter(n => n.component && n.type?.name === 'DigitRoller').at(-1);
async function open(target) {
  const s = createShell({ unified: true, backend });
  await s.settle();
  for (let i = 0; i < targets.indexOf(target); i++) s.pad(PAD.R2);
  await s.settle();
  await s.button('Bind Game (2112)').props.onClick(); await s.settle();
  return s;
}
(async () => {
  let s = await open('duckstation');
  assert(s.button('Undo'), 'PS1 offers Undo');
  assert(s.button('Undo').props.disabled, 'nothing to undo before a refinement');
  digitRoller(s).props.onChange('100'); await s.settle();
  await s.button('First scan').props.onClick(); await s.settle();
  assert(s.button('Undo').props.disabled, 'a first scan has nothing to go back to');
  digitRoller(s).props.onChange('120'); await s.settle();
  await s.button('Next scan').props.onClick(); await s.settle();
  assert(!s.button('Undo').props.disabled, 'a refinement can be undone');
  await s.button('Undo').props.onClick(); await s.settle();
  assert(calls.some(c => c.command === 'undo'), 'Undo asks the backend to step back');
  assert(s.button('Undo').props.disabled, 'one refinement, one undo');
  assert(s.text(s.tree).includes('Went back one scan step'));
  for (const target of ['native', 'mgba', 'melonds']) { s = await open(target); assert(s.button('Undo'), target + ' offers Undo'); }
  for (const target of ['eden', 'azahar']) {
    s = await open(target); assert(s.button('Undo'), target + ' offers Undo');
    assert(s.button('Undo').props.disabled, target + ': nothing to undo yet');
  }
  console.log('PASS Undo: enabled after a refinement, steps back, offered on Switch and 3DS too');
})().catch(e => { console.error(e); process.exit(1); });
