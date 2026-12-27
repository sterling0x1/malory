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
    if (action === 'request' && args.channel === 'scan' && (calls.push(args), ['first', 'page', 'next'].includes(args.command)))
      return { ok: true, result: { count: 2, page: 1, pages: 1, rows, backend_result: {} } };
    return { ok: true, result: {} };
  },
};
const digitRoller = s => s.nodes().filter(n => n.component && n.type?.name === 'DigitRoller').at(-1);
(async () => {
  const s = createShell({ unified: true, backend });
  await s.settle();
  for (let i = 0; i < targets.indexOf('duckstation'); i++) s.pad(PAD.R2);
  await s.settle();
  await s.button('Bind Game (2112)').props.onClick(); await s.settle();
  for (const label of ['Auto', '8-bit', '16-bit', '32-bit']) assert(s.button(label), label + ' type button');
  await s.button('Auto').props.onClick(); await s.settle();
  digitRoller(s).props.onChange('100'); await s.settle();
  await s.button('First scan').props.onClick(); await s.settle();
  const first = calls.find(c => c.command === 'first');
  assert.equal(first.params.value_type, 'auto');
  const row = s.nodes().filter(n => n.props?.className === 'rp-unified-result-row')[1];
  row.props.onClick(); await s.settle();
  digitRoller(s).props.onChange('250'); await s.settle();
  await s.button('Apply value').props.onClick(); await s.settle();
  const edit = calls.find(c => c.command === 'edit');
  assert.equal(edit.params.value_type, 'u32', 'edit uses the row width, not Auto');
  console.log('PASS Auto value type for PS1: picker, auto first scan, per-row edit width');
})().catch(e => { console.error(e); process.exit(1); });
