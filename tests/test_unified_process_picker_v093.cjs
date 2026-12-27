/** Shared Find process picker: one full-width selector, no arrow-cycling buttons. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { createShell, PAD } = require('./bench_harness.cjs');

const calls = [];
const targets = ['native', 'mgba', 'vbam', 'melonds', 'eden', 'azahar'];
const backend = {
  malory_target: async (action, args) => {
    calls.push({ action, args });
    if (action === 'catalog') return { ok: true, result: { targets: targets.map(id => ({
      id, name: id, system: id.toUpperCase(), architecture: 'test',
      scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan'],
    })) } };
    if (action === 'discover') return { ok: true, result: { processes: [
      { pid: 140, name: 'VBA-M first game', game: { name: 'Emerald', product_code: 'BPEE' } },
      { pid: 141, name: 'VBA-M second game', game: { name: 'Ruby', product_code: 'AXVE' } },
      { pid: 142, name: 'helper', kind: 'helper' },
    ] } };
    if (action === 'bind') return { ok: true, result: { token: 'bound-' + args.pid } };
    if (action === 'request') return { ok: true, result: { rows: [], count: 0, page: 1, pages: 1 } };
    return { ok: true, result: {} };
  },
};

(async () => {
  const s = createShell({ unified: true, backend });
  await s.settle();
  s.pad(PAD.R2); s.pad(PAD.R2); await s.settle();
  const processPicker = () => s.nodes().find(n => n.props?.className === 'rp-find-process-selector');
  assert(processPicker()?.type === 'DialogButton' && processPicker()?.props?.onButtonDown,
    'one controller-focusable, full-width process picker is present');
  assert(!s.button('‹') && !s.button('›'), 'the two arrow-cycling buttons are removed');
  assert(s.text(processPicker()).includes('VBA-M first game') &&
    s.text(processPicker()).includes('PID 140'), 'first candidate and PID are readable');
  assert(!s.nodes().some(n => n.props?.className === 'rp-find-process-list'),
    'process list is folded to keep the Find layout compact');

  processPicker().props.onClick(); s.update();
  assert(s.nodes().some(n => n.props?.className === 'rp-find-process-list'),
    'A opens the expandable list of processes');
  const options = s.nodes().filter(n => n.props?.className === 'rp-find-process-option');
  assert.equal(options.length, 2, 'helper processes are excluded');
  assert(options.every(n => n.type === 'DialogButton' && n.props.onButtonDown),
    'each process is a controller-selectable native button');
  options[1].props.onClick(); s.update();
  assert(s.text(processPicker()).includes('VBA-M second game') &&
    !s.nodes().some(n => n.props?.className === 'rp-find-process-list'),
    'selecting a row updates the full-width box and closes the list');
  assert.equal(calls.filter(c => c.action === 'bind').length, 0,
    'choosing a process does not silently reset the bound scan session');

  assert(s.button('Bind VBA-M second game (141)'), 'Bind action remains explicit');
  await s.button('Bind VBA-M second game (141)').props.onClick(); await s.settle();
  assert(calls.some(c => c.action === 'bind' && c.args.pid === 141 && c.args.target === 'vbam'),
    'binding targets the chosen process');
  assert(s.button('Change'), 'bound: compact header with Change');
  s.button('Change').props.onClick(); await s.settle();
  assert(s.text(processPicker()).includes('Bound'), 'current bound process is identifiable');
  processPicker().props.onClick(); s.update();
  s.nodes().find(n => n.props?.className === 'rp-find-process-option' && s.text(n).includes('PID 140'))
    .props.onClick(); s.update();
  assert(s.text(s.tree).includes('Current scan remains on PID 141'),
    'selecting a different PID warns that a new Bind is required');
  assert(s.button('Refresh'), 'compact refresh remains available');
  console.log('PASS one expandable process box, explicit binding, two-PID selection and controller focus');

  const css = fs.readFileSync(__dirname + '/../ui/src/theme.ts', 'utf8');
  assert(css.includes('.rp-find-process-list') && css.includes('max-height: 144px'),
    'long process lists remain bounded and scrollable');
})().catch(error => { console.error(error); process.exitCode = 1; });
