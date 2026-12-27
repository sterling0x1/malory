/** DuckStation appears in shared Find and routes Debug to its MIPS GDB adapter. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

const calls = [];
const targets = ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'eden', 'azahar'];
const backend = {
  malory_target: async (action, args) => {
    calls.push([action, args]);
    if (action === 'catalog') return { ok: true, result: { targets: targets.map(id => ({
      id, name: id === 'duckstation' ? 'DuckStation' : id, system: id === 'duckstation' ? 'PS1' : id,
      architecture: id === 'duckstation' ? 'MIPS R3000A' : '',
      scan_modes: ['exact', 'unknown', 'xor'],
      unified_channels: ['scan', 'debug'],
    })) } };
    if (action === 'discover') return { ok: true, result: { processes: [{
      pid: 2222, name: 'DuckStation.AppImage', game: {
        name: 'Crash Bandicoot 2', product_code: 'SCUS_941.54', source: 'duckstation',
      },
    }] } };
    if (action === 'bind') return { ok: true, result: { token: 'ps1-bound', pid: 2222 } };
    if (action === 'request') {
      if (args.channel === 'debug') {
        if (args.command === 'status') return { ok: true, result: { backend_result: {
          connected: false, state: 'disconnected', port: 2345, label: 'DuckStation',
          enable: 'Enable GDB Server in DuckStation Advanced Settings',
        } } };
        return { ok: true, result: { backend_result: {} } };
      }
      if (args.command === 'status') return { ok: true, result: { game: {
        name: 'Crash Bandicoot 2', product_code: 'SCUS_941.54', source: 'duckstation',
      } } };
      if (args.command === 'first') return { ok: true, result: { count: 1, page: 1, pages: 1,
        rows: [{ address: '0x80000100', value: 77, address_space: 'guest' }], backend_result: {} } };
      if (args.command === 'page') return { ok: true, result: { count: 1, page: 1, pages: 1,
        rows: [{ address: '0x80000100', value: 99, address_space: 'guest' }] } };
      if (args.command === 'edit') return { ok: true, result: {
        verified: true, backend_result: { note: 'This address is on a translated code page.' },
      } };
      return { ok: true, result: {} };
    }
    throw Error('Unexpected RPC: ' + action);
  },
};

(async () => {
  const s = createShell({ unified: true, backend });
  await s.settle();
  for (let i = 0; i < 4; i++) s.pad(PAD.R2);
  await s.settle();
  assert(s.text(s.tree).includes('PS1 · MIPS R3000A'), 'DuckStation is in the same Find system selector');
  assert(s.button('Bind DuckStation.AppImage (2222)'), 'PS1 uses the shared process picker');
  await s.button('Bind DuckStation.AppImage (2222)').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('Crash Bandicoot 2'), 'PS1 header uses the actual game title');
  const roller = s.nodes().find(n => n.component && n.type?.name === 'DigitRoller');
  roller.props.onChange('77'); s.update();
  await s.button('First scan').props.onClick(); await s.settle();
  assert(calls.some(([action, args]) => action === 'request' && args.target === 'duckstation' &&
    args.channel === 'scan' && args.command === 'first' && args.params.value === '77'));
  const hit = s.nodes().find(n => n.props?.role === 'option' && s.text(n).includes('0x80000100'));
  assert(hit, 'PS1 KSEG0 address appears in shared compact results');
  hit.props.onOKButton(); s.update();
  const debugAction = s.nodes().find(n => n.type === 'DialogButton' && s.text(n) === 'Debug' &&
    n.props?.role !== 'tab');
  assert.equal(debugAction?.props.disabled, false, 'Phase 2 makes MIPS Debug available for bound PS1 games');
  const editor = s.nodes().filter(n => n.component && n.type?.name === 'DigitRoller').at(-1);
  editor.props.onChange('99'); s.update();
  await s.button('Apply value').props.onClick(); await s.settle();
  assert(calls.some(([action, args]) => action === 'request' && args.command === 'edit' &&
    args.target === 'duckstation' && args.params.address === '0x80000100' && args.params.value === '99'));
  assert(s.text(s.tree).includes('translated code page'),
    'PS1 code-page edit caveats are visible after a verified write');
  console.log('PASS PS1 binds, scans and edits through the shared Find interface with Debug enabled');

  debugAction.props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('MIPS R3000A'), 'Debug displays MIPS architecture');
  assert(s.button('Connect debugger'), 'PS1 uses the shared debugger with DuckStation GDB server');
  assert(!s.text(s.tree).includes('Thumb · 16-bit'), 'MIPS never shows ARM Thumb mode');
  console.log('PASS PS1 Debug section mounts MIPS watch and disassembler controls');
})().catch(error => { console.error(error); process.exitCode = 1; });
