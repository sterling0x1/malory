const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

async function check(target) {
  const calls = [];
  const targets = ['native', target].map(id => ({
    id, name: id, scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'debug'],
  }));
  const backend = { malory_target: async (action, args) => {
    const ok = result => ({ ok: true, result });
    if (action === 'catalog') return ok({ targets });
    if (action === 'discover') return ok({ processes: [{ pid: 2112, name: 'Game' }] });
    if (action === 'bind') return ok({ token: 't', pid: 2112 });
    if (action === 'request') {
      calls.push(args);
      if (['first', 'page', 'next'].includes(args.command))
        return ok({ count: 1, rows: [{ address: '0x1000', value: '12.25', bits: 32, type: 'f32' }],
          backend_result: { round: 1 } });
    }
    return ok({});
  }};
  const s = createShell({ unified: true, backend });
  const click = async label => {
    assert(s.button(label), label);
    await s.button(label).props.onClick();
    await s.settle();
  };
  await s.settle();
  s.pad(PAD.R2);
  await s.settle();
  await click('Bind Game (2112)');
  await click('Auto');
  await click('Unknown');
  assert(s.button('Auto'));
  await click('f32');
  await click('XOR');
  assert(!s.button('f32'));
  await click('Unknown');
  await click('Take snapshot');
  assert.equal(calls.find(c => c.command === 'first').params.value_type, 'f32');
  assert(!s.nodes().some(n => n.component && n.type?.name === 'DigitRoller'), 'Unknown starts on Changed');
  const summary = s.nodes().find(n => n.props?.className === 'rp-find-summary');
  assert.match(s.text(summary), /f32.*1 result$/);
  s.nodes().find(n => n.props?.className === 'rp-unified-result-row').props.onClick();
  await s.settle();
  const roller = s.nodes().filter(n => n.component && n.type?.name === 'DigitRoller').at(-1);
  assert.equal(roller.props.type, 5);
  roller.props.onChange('9.75');
  await s.settle();
  await click('Apply value');
  assert.equal(calls.find(c => c.command === 'edit').params.value_type, 'f32');
}
(async () => { for (const target of ['pcsx2', 'xemu']) await check(target); })()
  .catch(e => { console.error(e); process.exitCode = 1; });
