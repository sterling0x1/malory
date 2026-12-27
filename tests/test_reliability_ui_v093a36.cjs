const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');
const systems = ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'eden', 'azahar'];
const catalog = () => ({ ok: true, result: { targets: systems.map(id => ({
  id, name: id, scan_modes: ['exact', 'unknown'], unified_channels: ['scan', 'debug'] })) } });

(async () => {
  const native = createShell({ unified: true, backend: { malory_target: async (action, args) => {
    if (action === 'catalog') return catalog();
    if (action === 'discover') return { ok: true, result: { processes: [{ pid: 45, name: 'Game' }] } };
    if (action === 'bind') return { ok: true, result: { token: 'native' } };
    return { ok: true, result: { count: 0, rows: [], backend_result: { round: 1 } } };
  } } });
  await native.settle();
  await native.button('Bind Game (45)').props.onClick(); await native.settle();
  native.nodes().find(n => n.component && n.type?.name === 'DigitRoller').props.onChange('77');
  native.update();
  await native.button('First scan').props.onClick(); await native.settle();
  const rules = () => native.nodes().find(n => n.component && n.props?.label === 'Refinement rule').props.options.map(x => x.id);
  assert.deepEqual(Array.from(rules()), ['exact'], 'Exact PC scan only offers implemented refinement');
  await native.button('New scan').props.onClick(); await native.settle();
  await native.button('Unknown').props.onClick(); native.update();
  await native.button('Take snapshot').props.onClick(); await native.settle();
  assert.deepEqual(Array.from(rules()), ['increased', 'decreased', 'changed', 'unchanged'], 'Unknown retains comparisons');

  let staged = false;
  const entry = () => ({ id: 'saved', name: 'No store', address: '0x02000100', applied: false, staged });
  const ds = createShell({ unified: true, backend: { malory_target: async (action, args) => {
    if (action === 'catalog') return catalog();
    if (action === 'discover') return { ok: true, result: { processes: [{ pid: 88, name: 'melonDS' }] } };
    if (action === 'bind') return { ok: true, result: { token: 'ds' } };
    if (args.channel === 'scan') return { ok: true, result: {} };
    const state = { connected: true, state: 'running', patches: [], staged_patches: staged ? ['0x02000100'] : [], trace: { state: 'idle' } };
    let data = state;
    if (args.command === 'library_list') data = { game: 'DS test', patches: [entry()] };
    if (args.command === 'library_apply') {
      staged = true;
      data = { patches: [entry()], applied: 0, staged: 1, results: [{ status: 'staged' }], state };
    }
    return { ok: true, result: { backend_result: data } };
  } } });
  await ds.settle();
  for (let i = 0; i < 3; i++) ds.pad(PAD.R2);
  await ds.settle();
  await ds.button('Bind melonDS (88)').props.onClick(); await ds.settle();
  for (let i = 0; i < 3; i++) ds.pad(PAD.R1);
  await ds.settle();
  ds.pad(PAD.R2); await ds.settle();                          // Library opens on Values (alpha.73); R2 → Patches
  const libRow = () => ds.nodes().find(n => String(n.props?.className || '').split(' ').includes('rp-lib-row'));
  assert(libRow(), 'saved patch is listed in Library');
  libRow().props.onClick(); await ds.settle();               // A switches it on
  assert(ds.text(ds.tree).includes('1 staged only (not active)'));
  assert(ds.text(ds.tree).includes('0 patches active'));
  assert(ds.text(libRow()).includes('STAGED') && !ds.text(libRow()).includes('ON'), 'staged is never drawn as ON');
  console.log('PASS PC refinement capabilities and DS staged library state');
})().catch(error => { console.error(error); process.exitCode = 1; });
