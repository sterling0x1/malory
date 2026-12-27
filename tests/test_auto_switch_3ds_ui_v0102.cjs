const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');
// Auto chip on Switch and 3DS (alpha.44); PC supports both fixed widths and Auto.
const pid = 2112;
const targets = ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'eden', 'azahar'];
const calls = [];
const rows = [{ address: '+0x40', value: 300, bits: 16 }, { address: '+0x40', value: 300, bits: 32 }];
const backend = {
  malory_target: async (action, args) => {
    if (action === 'catalog') return { ok: true, result: { targets: targets.map(id => ({ id, name: id, system: id,
      architecture: 'x', scan_modes: ['exact', 'unknown'], unified_channels: ['scan'] })) } };
    if (action === 'discover') return { ok: true, result: { processes: [{ pid, name: 'Game' }] } };
    if (action === 'bind') return { ok: true, result: { token: 't', pid } };
    if (action === 'request' && args.channel === 'scan') {
      calls.push(args);
      return { ok: true, result: { count: 2, page: 1, pages: 1, rows, backend_result: { round: 1, undo_depth: 0 } } };
    }
    return { ok: true, result: {} };
  },
};
const roller = s => s.nodes().filter(n => n.component && n.type?.name === 'DigitRoller').at(-1);
async function open(target) {
  const s = createShell({ unified: true, backend });
  await s.settle();
  for (let i = 0; i < targets.indexOf(target); i++) s.pad(PAD.R2);
  await s.settle();
  await s.button('Bind Game (2112)').props.onClick(); await s.settle();
  return s;
}
(async () => {
  for (const target of ['azahar', 'eden']) {
    const s = await open(target);
    assert(s.button('Auto'), target + ' offers Auto');
    for (const t of ['i8', 'i16', 'i32', 'i64', 'f32', 'f64']) assert(s.button(t), target + ' keeps ' + t);
    await s.button('Auto').props.onClick(); await s.settle();
    assert(s.text(s.tree).includes('8, 16 and 32-bit at once'));
    roller(s).props.onChange('300'); await s.settle();
    await s.button('First scan').props.onClick(); await s.settle();
    const first = calls.filter(c => c.command === 'first').at(-1);
    assert.equal(first.params.value_type, 'auto', target + ' sends Auto');
    assert(s.text(s.tree).includes('2 results'), 'summary line shows the count');
    assert(s.button('Change'), 'bound header with Change');
  }
  const pc = await open('native');
  assert(pc.button('Auto'), 'PC offers Auto (own engine)');
  assert(pc.button('i32'));
  await pc.button('Unknown').props.onClick(); await pc.settle();
  await pc.button('Auto').props.onClick(); await pc.settle();
  await pc.button('Take snapshot').props.onClick(); await pc.settle();
  const request = calls.filter(c => c.target === 'native' && c.command === 'first').at(-1);
  assert.equal(request.params.value_type, 'auto');
  assert.equal(request.params.mode, 'unknown');
  console.log('PASS Auto chip on Switch and 3DS sends value_type auto; PC keeps fixed types; compact header + summary');
})().catch(e => { console.error(e); process.exit(1); });
