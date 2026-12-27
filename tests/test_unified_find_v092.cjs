/** Production-default shared scanner: run the actual Decky bundle, not JSX text. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

const keys = ['native', 'mgba', 'vbam', 'eden', 'azahar'];
const names = ['PC / Proton', 'mGBA', 'VBA-M', 'Switch', '3DS'];
const calls = [];
const gbaBreaks = new Set();
const gbaPatched = new Set();
let edenWindows = 0;
let edenPolls = 0;
const gbaConnected = { mgba: false, vbam: false };
const reply = async (action, args) => {
  calls.push([action, args]);
  if (action === 'catalog') return { ok: true, result: { targets: keys.map((id, i) => ({
    id, name: names[i], system: names[i], architecture: 'test',
    scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan'],
  })) } };
  if (action === 'discover') return { ok: true, result: {
    processes: [{ pid: args.target === 'native' ? 45 : 88, name: 'Game process',
      ...(args.target === 'azahar' ? { game: { name: 'Listed 3DS Game', title_id: '0004000000999900' } } : {}) }],
  } };
  if (action === 'bind') return { ok: true, result: { token: 'bound-' + args.target } };
  if (action === 'request') {
    if (args.channel === 'debug' && ['mgba', 'vbam'].includes(args.target)) {
      if (args.command === 'connect') gbaConnected[args.target] = true;
      if (args.command === 'disconnect') gbaConnected[args.target] = false;
      const base = { connected: gbaConnected[args.target], state: gbaConnected[args.target] ? 'stopped' : 'disconnected',
        port: 2345, trace: { state: 'idle' }, capabilities: { interrupt: true },
        enable: 'Start GDB server in the selected emulator' };
      if (args.command === 'memory_read') return gbaConnected[args.target]
        ? { ok: true, result: { backend_result: { address: args.params.address, length: args.params.length,
            bytes: Array.from({ length: args.params.length }, (_, i) => i & 255) } } }
        : { ok: false, error: 'GBA debugger is not connected' };
      if (args.command === 'patch_preview') return { ok: true, result: { backend_result: {
        address: '0x08000000', before_hex: '0000A0E1', after_hex: '0000A0E1',
        before: 'mov r0, r0', after: 'nop', region: 'rom',
      } } };
      if (args.command === 'patch_apply') gbaPatched.add(args.params.address);
      if (args.command === 'patch_restore') gbaPatched.delete(args.params.address);
      if (args.command === 'break_set') gbaBreaks.add(args.params.address);
      if (args.command === 'break_clear') gbaBreaks.delete(args.params.address);
      if (args.command === 'disassemble') return { ok: true, result: { backend_result: {
        address: args.params.address, start: args.params.address, thumb: false,
        rows: [{ address: args.params.address, text: 'mov r0, r0', bytes: '0000A0E1', size: 4, thumb: false,
          ...(gbaBreaks.has(args.params.address) ? { breakpoint: true } : {}) },
        { address: '0x08000004', text: 'b #0x8000100', bytes: '3E0000EA', size: 4, thumb: false, target: '0x08000100',
          ...(gbaPatched.has('0x08000004') ? { patched: true } : {}) }],
      } } };
      return { ok: true, result: { backend_result: base } };
    }
    if (args.target === 'eden' && args.channel === 'scan' && args.command === 'first' && args.params.auto) {
      edenPolls = 0;
      return { ok: true, result: { count: 0, page: 1, pages: 1, rows: [], backend_result: {
        scan_kind: 'exact', scan_round: 1, scan_more: true, scan_count: 0,
        scan_cursor_mib: 0, scan_total_mib: 768, scan_auto_running: true } } };
    }
    if (args.target === 'eden' && args.channel === 'scan' && args.command === 'auto_status') {
      edenPolls += 1;
      const done = edenPolls >= 2;
      return { ok: true, result: {
        count: done ? 1 : 0, page: 1, pages: 1,
        rows: done ? [{ address: '+0x2000', value: '741923', address_space: 'backing' }] : [],
        backend_result: { hint: 'Guest VA inferred from validated fastmem reservation. Real Deck/game validation is still required.',
          scan_kind: 'exact', scan_round: 1, scan_more: !done, scan_count: done ? 1 : 0,
          scan_cursor_mib: done ? 768 : 256, scan_total_mib: 768, scan_auto_running: !done },
      } };
    }
    if (args.target === 'eden' && args.channel === 'scan' && ['first', 'more'].includes(args.command)) {
      edenWindows += 1;
      const last = edenWindows >= 3;
      return { ok: true, result: { count: 0, page: 1, pages: 1, rows: [],
        backend_result: { scan_kind: 'unknown', scan_round: 1, scan_more: !last, scan_count: 0,
          scan_cursor_mib: edenWindows * 256, scan_total_mib: 768 } } };
    }
    if (args.command === 'status') return { ok: true, result: {
      game: args.target === 'mgba' ? { name: 'Pokémon Emerald', product_code: 'BPEE' }
        : args.target === 'azahar' ? { name: '3DS Demo Game', title_id: '0004000000123400',
          icon: 'data:image/png;base64,AA' } : null,
    } };
    if (args.command === 'first') return { ok: true, result: {
      count: 1, page: 1, pages: 1, rows: [{ address: '0x1000', value: '77', address_space: 'host' }],
      backend_result: { round: 1 },
    } };
    if (args.command === 'edit') return { ok: true, result: {
      rows: [{ address: '0x1000', value: args.params.value }], count: 1, page: 1, pages: 1,
    } };
    return { ok: true, result: { rows: [], count: 0, page: 1, pages: 1 } };
  }
  throw Error('Unexpected RPC ' + action);
};

(async () => {
  const s = createShell({ unified: true, backend: { malory_target: reply } });
  await s.settle();
  const presses = () => s.nodes().filter(n => n.props?.className?.includes?.('rp-seg-btn') &&
    n.props['aria-pressed']).map(s.text);
  assert.deepEqual(s.nodes().filter(n => n.props?.role === 'tab').map(s.text),
    ['Find', 'Debug', 'Inspect', 'Library']);
  assert(presses().includes('PC'), 'Find starts at Native within system selector');
  assert(s.button('First scan'), 'shared value scanner appears');
  assert(!s.button('Browse Switch memory'), 'no separate Switch Find panel');
  console.log('PASS Find has one target-driven scanner, not emulator screens');

  const bind = s.button('Bind Game process (45)');
  assert(bind, 'native process is discoverable and explicitly bound');
  await bind.props.onClick();
  await s.settle();
  assert(calls.some(([action, args]) => action === 'bind' && args.target === 'native' && args.appid === 70 && args.pid === 45));
  const roller = s.nodes().find(n => n.component && n.type?.name === 'DigitRoller');
  assert(roller, 'numeric editing still uses controller DigitRoller');
  roller.props.onChange('77');
  s.update();
  await s.button('First scan').props.onClick();
  await s.settle();
  assert(calls.some(([action, args]) => action === 'request' && args.target === 'native' &&
    args.channel === 'scan' && args.command === 'first' && args.params.value === '77'));
  const hit = s.nodes().find(n => n.props?.role === 'option' && s.text(n).includes('0x1000'));
  assert(hit, 'normalised address hit is a compact focusable row');
  assert.equal(hit.type, 'Focusable', 'hit must not be a full-size DialogButton');
  assert(s.nodes().some(n => n.props?.className === 'rp-unified-results-head'),
    'Address, Value and Previous column header is shown');
  console.log('PASS native bind → first scan → unified hit');

  hit.props.onOKButton(); s.update();
  assert(s.button('Apply value') && s.button('Cancel'), 'same inline editor for every target');
  const editRoller = s.nodes().filter(n => n.component && n.type?.name === 'DigitRoller').at(-1);
  editRoller.props.onChange('88'); s.update();
  await s.button('Apply value').props.onClick();
  assert(calls.some(([action, args]) => action === 'request' && args.command === 'edit' &&
    args.params.indexes[0] === 0 && args.params.value === '88'));
  console.log('PASS native hit uses index-based Memscan edit');

  s.engine.globalState.game = { appid: 71, gameid: '71', display_name: 'Second Game' };
  s.update(); await s.settle();
  assert(calls.some(([action, args]) => action === 'release' && args.target === 'native' &&
    args.token === 'bound-native'), 'switching Steam game must release the old bound token');
  assert(s.button('First scan')?.props.disabled, 'cannot scan previous game under new AppID');
  console.log('PASS switching Steam games invalidates native hits and binding');

  s.pad(PAD.R2); await s.settle();
  assert(presses().includes('mGBA'), 'R2 changes the backend, not the scan layout');
  assert(s.button('Bind Game process (88)'), 'mGBA now has identical process selector');
  await s.button('Bind Game process (88)').props.onClick();
  await s.settle();
  assert(s.text(s.tree).includes('Pokémon Emerald'), 'GBA header shows actual ROM title');
  s.button('Unknown').props.onClick(); s.update();
  assert(s.button('Take snapshot'));
  await s.button('Take snapshot').props.onClick();
  assert(calls.some(([action, args]) => action === 'request' && args.target === 'mgba' &&
    args.command === 'first' && args.params.mode === 'unknown'));
  console.log('PASS L2/R2 target switch, GBA uses same Unknown UI and backend contract');

  s.pad(PAD.R1); s.pad(PAD.R1); await s.settle();
  assert(s.text(s.tree).includes('GBA/DS guest address'), 'Inspect offers the GBA guest space');
  assert(!s.text(s.tree).includes('Choose game process'), 'GBA Inspect never asks for a PC process');
  const gbaField = s.nodes().find(n => n.type === 'TextField' && n.props.placeholder === '0x...');
  gbaField.props.onChange({ target: { value: '0x02000000' } }); s.update();
  await s.button('Go').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('Connect the debugger in Debug first'), 'unconnected read explains what to do');
  s.pad(PAD.L1); await s.settle();
  assert(s.text(s.tree).includes('mGBA · ARM7TDMI'),
    'Debug should mount the common GBA controller UI');
  assert(s.button('Connect debugger'), 'GBA Debug has an explicit GDB connect action');
  await s.button('Connect debugger').props.onClick(); await s.settle();
  assert(calls.some(([action, args]) => action === 'request' && args.target === 'mgba' &&
    args.channel === 'debug' && args.command === 'connect' && args.token === 'bound-mgba'));
  s.pad(PAD.R1); await s.settle(); // Inspect again, now with the debugger connected
  const connectedField = s.nodes().find(n => n.type === 'TextField' && n.props.placeholder === '0x...');
  connectedField.props.onChange({ target: { value: '0x02000000' } }); s.update();
  await s.button('Go').props.onClick(); await s.settle();
  assert(calls.some(([action, args]) => action === 'request' && args.target === 'mgba' && args.channel === 'debug' &&
    args.command === 'memory_read' && args.params.address === '0x02000000' && args.params.length === 128), 'Inspect reads through memory_read');
  assert(s.text(s.tree).includes('0x2000000') && s.nodes().some(n=>n.props?.className==='rp-memory-row'), 'bytes are shown');
  s.pad(PAD.L1); await s.settle();
  assert(s.button('Start watch'), 'watchpoint controls share Debug');
  // alpha.59: the shared DebugTabs replaced the 'Code / patches' button (alpha.68 test update)
  s.nodes().find(n => n.props?.className?.includes?.('rp-seg-btn') && s.text(n).trim() === 'Code').props.onClick(); s.update();
  assert(s.button('Disassemble'), 'GBA has disassembly in the shared Debug section');
  const textFields = s.nodes().filter(n => n.type === 'TextField');
  // alpha.59 layout: the address field is always there; the assembler appears once an instruction is selected.
  assert(textFields.length >= 1, 'GBA code/address inputs remain controller-accessible');
  const codeAddress = textFields.find(n => n.props.value === 'PC');
  assert(codeAddress, 'Code defaults to current guest PC');
  codeAddress.props.onChange({ target: { value: '0x08000000' } }); s.update();
  await s.button('Disassemble').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('mov r0, r0'), 'ARM instruction rows render');
  const gbaRow = s.nodes().find(n => n.props?.className?.includes?.('rp-disasm-insn') && s.text(n).includes('0x08000000'));
  assert(gbaRow && s.text(gbaRow).includes('00 00 A0 E1'), 'GBA shares the compact address | mnemonic | opcode row');
  await s.button('Preview code').props.onClick(); await s.settle();
  assert(s.button('Apply patch'), 'Preview button becomes Apply after a verified preview');
  await s.button('Apply patch').props.onClick(); await s.settle();
  assert(calls.some(([action, args]) => action === 'request' && args.target === 'mgba' &&
    args.channel === 'debug' && args.command === 'patch_apply' &&
    args.params.expected_hex === '0000A0E1'), 'Apply uses original bytes from the preview');
  assert(!s.button('Apply patch'), 'Apply resets preview to avoid a stale second write');
  console.log('PASS GBA Debug connects, watches and disassembles through the target registry');

  // ---- row actions: pick an instruction, then act on THAT instruction
  const rowFor = address => s.nodes().find(n => n.props?.className?.includes?.('rp-disasm-insn') &&
    s.text(n).includes(address));
  const debugCalls = command => calls.filter(([a, args]) => a === 'request' && args.target === 'mgba' &&
    args.channel === 'debug' && args.command === command);
  assert(s.nodes().some(n => n.props?.className?.includes?.('rp-disasm-editor')),
    'Disassemble auto-selects the requested row and expands its inline editor');
  rowFor('0x08000004').props.onClick(); s.update();
  assert(s.nodes().some(n => n.props?.className?.includes?.('rp-disasm-editor')) && s.text(s.tree).includes('3E 00 00 EA'),
    'picking a row shows its bytes and text');
  await s.button('Apply NOP').props.onClick(); await s.settle();
  const nopCall = debugCalls('patch_apply').at(-1)[1].params;
  assert.deepEqual([nopCall.address, nopCall.nop, nopCall.size, nopCall.expected_hex],
    ['0x08000004', true, 4, '3E0000EA'], 'NOP targets the picked row with its size and original bytes');
  await s.button('Set breakpoint').props.onClick(); await s.settle();
  assert.equal(debugCalls('break_set').at(-1)[1].params.address, '0x08000004');
  await s.button('Undo patch').props.onClick(); await s.settle();
  assert.equal(debugCalls('patch_restore').at(-1)[1].params.address, '0x08000004');
  s.button('Instruction tools ▾').props.onClick(); await s.settle();
  assert(s.button('Follow branch'), 'branch rows offer Follow');
  await s.button('Follow branch').props.onClick(); await s.settle();
  assert.equal(debugCalls('disassemble').at(-1)[1].params.address, '0x08000100');
  if (!s.button('Back')) { s.button('Instruction tools ▾').props.onClick(); await s.settle(); }
  assert(s.button('Back'), 'Back returns from a followed branch');
  console.log('PASS GBA disassembly rows select, NOP, breakpoint, restore and follow');

  s.pad(PAD.L1); await s.settle();
  for (let i = 0; i < 2; i++) { s.pad(PAD.R2); await s.settle(); }
  assert(presses().includes('Switch'), 'backend selector reaches Eden');
  await s.button('Bind Game process (88)').props.onClick(); await s.settle();
  s.nodes().find(n => n.component && n.type?.name === 'DigitRoller').props.onChange('741923'); s.update();
  await s.button('First scan').props.onClick(); await s.settle();
  const edenCmds = () => calls.filter(([a, args]) => a === 'request' && args.target === 'eden' && args.channel === 'scan')
    .map(([, args]) => args.command);
  assert.deepEqual(edenCmds().slice(-3), ['first', 'auto_status', 'auto_status'],
    'Eden Exact first scan uses the fast auto worker and only polls progress');
  assert.equal(calls.filter(([a, args]) => args.target === 'eden' && args.command === 'first').at(-1)[1].params.auto, true);
  assert(!edenCmds().includes('more'), 'fast path does not use the slower windowed scan');
  assert(s.nodes().some(n => n.props?.role === 'option' && s.text(n).includes('+0x2000')),
    'hits found by the fast worker are shown');
  assert(!s.text(s.tree).includes('Real Deck/game validation'), 'scan notice is progress, not the discovery disclaimer');
  console.log('PASS Eden Exact first scan runs on the fast worker and shows its hits');

  // Unknown-value baselines have no fast worker: keep scanning remaining windows until covered.
  await s.button('New scan').props.onClick(); await s.settle();
  s.button('Unknown').props.onClick(); s.update();
  await s.button('Take snapshot').props.onClick(); await s.settle();
  assert.deepEqual(edenCmds().slice(-3), ['first', 'more', 'more'],
    'Eden Unknown baseline keeps capturing remaining memory windows until covered');
  console.log('PASS Eden Unknown baseline covers all memory windows');
  s.pad(PAD.R2); await s.settle();
  assert(presses().includes('3DS'), 'backend selector reaches Azahar');
  assert(s.text(s.tree).includes('Listed 3DS Game'), 'header identifies the highlighted 3DS game before Bind');
  await s.button('Bind Game process (88)').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('3DS Demo Game'), 'Azahar header restores the game name');
  assert(s.text(s.tree).includes('0004000000123400'), 'Azahar header restores Title ID');
  assert(s.nodes().some(n => n.type === 'img' && n.props?.src === 'data:image/png;base64,AA'),
    'Azahar header restores its SMDH icon');
  s.pad(PAD.R1); await s.settle();
  assert(s.text(s.tree).includes('AZAHAR · ARM11'), 'Debug auto-selects ARM11');
  assert(!s.nodes().some(n => n.props?.className?.includes?.('rp-seg-btn') && s.text(n) === 'PC'),
    'no PC/Switch/3DS debugger picker in the unified UI');
  s.pad(PAD.R1); await s.settle();
  assert(presses().includes('3DS') && !presses().includes('Host'),
    'Inspect address space follows selected 3DS backend');
  s.pad(PAD.R1); await s.settle();
  assert(s.nodes().some(n => n.props?.className?.includes?.('rp-seg-btn') && s.text(n) === 'Cheats'));
  assert(!s.nodes().some(n => n.props?.className?.includes?.('rp-seg-btn') && s.text(n) === '3DS'),
    'Azahar cheats live under Library > Cheats, not a separate 3DS tab');
  console.log('PASS Inspect, Debug, Library follow Azahar without separate platform tabs');
})().catch(e => { console.error(e); process.exitCode = 1; });
