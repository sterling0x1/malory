/** Native melonDS JIT-on controls stay inside the shared Debug UI. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

const requests = [];
let connected = false;
let locating = true;
let mode = 'native';
const registers = [['r0', '0x00000494 · 1172'], ['r1', '0x00000000 · 0'],
  ['pc', '0x02000010 · 33554448'], ['cpsr', '0x0000001F · ARM SYS']];
const backend = {
  malory_target: async (action, args) => {
    if (action === 'catalog') return { ok: true, result: { targets: [
      'native', 'mgba', 'vbam', 'melonds', 'eden', 'azahar'].map(id => ({
        id, name: id, scan_modes: ['exact'], unified_channels: ['scan', 'debug'],
      })) } };
    if (action === 'discover') return { ok: true, result: { processes: [{ pid: 7788,
      name: 'melonDS JIT', game: { name: 'DS Native Test', product_code: 'RRPT', source: 'melonds' } }] } };
    if (action === 'bind') return { ok: true, result: { token: 'ds-native-token' } };
    if (action !== 'request') return { ok: true, result: {} };
    if (args.channel === 'scan') return { ok: true, result: { game: {
      name: 'DS Native Test', product_code: 'RRPT', source: 'melonds' } } };
    requests.push({ command: args.command, params: args.params });
    if (args.command === 'connect') { connected = true; mode = args.params.mode === 'gdb' ? 'gdb' : 'native'; }
    if (args.command === 'disconnect') connected = false;
    const capabilities = mode === 'native'
      ? { native: true, register_edit: true, live_patch: true, breakpoints: false,
          watch_modes: ['write', 'access'] }
      : { native: false, interrupt: true, breakpoints: true, watch_modes: ['write', 'access'] };
    const base = { connected, state: connected ? 'running' : 'disconnected',
      cpu: args.params.cpu, trace: { state: 'idle' }, capabilities,
      ...(mode === 'native' && connected && locating ? { locating: { percent: 42 } } : {}) };
    const result = args.command === 'registers' ? { ...base, registers }
      : args.command === 'registers_set' ? { ...base, registers,
        note: 'Applied at a block boundary', live: true }
      : args.command === 'patch_apply' ? { ...base, staged: true, live: false,
        note: 'Cannot find an empty RAM slot' }
      : args.command === 'disassemble' ? { address: '0x02000010', start: '0x02000000',
        thumb: false, rows: Array.from({ length: 24 }, (_, i) => ({
          address: '0x' + (0x02000000 + i * 4).toString(16).padStart(8, '0').toUpperCase(),
          text: 'mov r0, r0', bytes: '0000A0E1', size: 4, thumb: false,
        })) }
      : base;
    return { ok: true, result: { backend_result: result } };
  },
};

(async () => {
  const s = createShell({ unified: true, backend });
  await s.settle();
  for (let i = 0; i < 3; i++) s.pad(PAD.R2);
  await s.settle();
  await s.button('Bind melonDS JIT (7788)').props.onClick(); await s.settle();
  s.pad(PAD.R1); await s.settle();
  assert(s.button('Auto') && s.button('Native · JIT on') && s.button('GDB · JIT off'),
    'native/GDB mode selection belongs to the common Debug page');
  await s.button('Connect debugger').props.onClick(); await s.settle();
  assert(requests.some(r => r.command === 'connect' && r.params.mode === 'auto'),
    'automatic mode selection is forwarded to backend');
  assert(s.text(s.tree).includes('Locating the CPU registers… 42%'), 'a connected native debugger says the register search is still running');
  locating = false;
  assert(s.button('Registers'), 'native mode exposes live register read');
  assert(s.button('Pause').props.disabled && s.button('Step').props.disabled,
    'native mode shows the same run bar, with Pause/Step greyed (the game keeps running)');
  console.log('PASS native/JIT-on auto mode connects without a separate debugger interface');

  await s.button('Registers').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('last JIT block boundary'), 'read timing is explained');
  assert(s.button('Edit'), 'compact register editor is available in Native mode');
  s.button('Edit').props.onClick(); s.update();
  assert(s.text(s.tree).includes('Edit r0 · live ARM register'), 'selected register opens inline editor');
  assert(s.button('Apply live'), 'the editor has explicit apply action');
  await s.button('Apply live').props.onClick(); await s.settle();
  assert(requests.some(r => r.command === 'registers_set' && r.params.register === 'r0'
    && r.params.value === '0x00000494'), 'register edit targets the selected CPU register');
  assert(s.text(s.tree).includes('Applied at a block boundary'), 'successful live edit is acknowledged');
  console.log('PASS Native register viewer is paged, editable and sends real register writes');

  s.button('Code').props.onClick(); s.update();
  await s.button('Disassemble').props.onClick(); await s.settle();
  assert(!s.button('Set breakpoint'), 'Native code editor does not offer JIT-incompatible breakpoints');
  const insn = s.nodes().find(n => n.props?.className?.startsWith('rp-disasm-insn'));
  assert(insn, 'the same shared disassembly rows appear in Native mode');
  insn.props.onClick(); s.update();
  await s.button('Apply NOP').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('STAGED ONLY — not live'),
    'failed live patches are never reported as applied');
  console.log('PASS shared Code UI does not misrepresent a staged patch as live');

  s.button('Connection & setup ▾').props.onClick(); await s.settle();
  await s.button('Disconnect').props.onClick(); await s.settle();
  s.button('GDB · JIT off').props.onClick(); s.update();
  await s.button('Connect debugger').props.onClick(); await s.settle();
  assert(requests.some(r => r.command === 'connect' && r.params.mode === 'gdb'),
    'GDB remains a selectable fallback for JIT-off emulation');
  assert(!s.button('Edit') && s.button('Pause'), 'native-only register edit disappears in GDB mode');
  console.log('PASS GDB mode remains available on the same common Debug page');
})().catch(error => { console.error(error); process.exitCode = 1; });
