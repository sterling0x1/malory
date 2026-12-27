/** alpha.18: Debug sits next to Find; the Tester button resets everything behind a two-step confirm. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

(async () => {
  const s = createShell({ backend: {
    malory_reset_all: async () => ({ ok: true, partial: [] }),
  } });
  const tabs = () => s.nodes().filter(n => n.props?.role === 'tab').map(s.text);
  const current = () => s.text(s.nodes().find(n => n.props?.role === 'tab' && n.props['aria-current'] === true));
  const rpcCalls = name => s.calls.filter(c => c.name === name);

  assert.deepEqual(tabs(), ['Find', 'Debug', 'Inspect', 'Library']);
  assert.equal(current(), 'Find');
  s.pad(PAD.R1); await s.settle();
  assert.equal(current(), 'Debug', 'Debug is one bumper press from Find');
  s.pad(PAD.L1); await s.settle();
  assert.equal(current(), 'Find');
  s.pad(PAD.L1); await s.settle();
  assert.equal(current(), 'Library', 'L1 from Find wraps to Library');
  s.pad(PAD.R1); await s.settle();
  console.log('PASS tab order Find, Debug, Inspect, Library');

  s.pad(PAD.R1); await s.settle();
  assert.equal(current(), 'Debug');
  assert(s.button('Reset everything'), 'Tester button lives in Debug');
  assert.equal(rpcCalls('malory_reset_all').length, 0);
  await s.button('Reset everything').props.onClick(); s.update();
  assert.equal(rpcCalls('malory_reset_all').length, 0, 'first press only arms the button');
  assert(s.button('Press again to reset everything'));
  await s.button('Press again to reset everything').props.onClick(); await s.settle();
  assert.equal(rpcCalls('malory_reset_all').length, 1, 'second press calls the backend reset once');
  assert.equal(current(), 'Find', 'reset returns to Find');
  assert(s.text(s.tree).includes('Everything was reset.'), 'the user is told it worked');
  console.log('PASS Tester reset: two-step confirm, backend call, back to Find');
})().catch(e => { console.error(e); process.exitCode = 1; });
