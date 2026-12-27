/** melonDS uses the same Find / Watch / Code UI with an ARM9/ARM7 CPU selector. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

const calls = [];
const connected = { arm9: false, arm7: false };
let trace = { state: 'idle' };
const targets = ['native', 'mgba', 'vbam', 'melonds', 'eden', 'azahar'];
const backend = {
  malory_target: async (action, args) => {
    calls.push({ action, args });
    if (action === 'catalog') return { ok: true, result: { targets: targets.map(id => ({
      id, name: id === 'melonds' ? 'melonDS' : id,
      scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'debug'],
    })) } };
    if (action === 'discover') return { ok: true, result: {
      processes: [{ pid: 1313, name: 'melonDS running', game: {
        name: 'DS Test Game', product_code: 'RRPT', source: 'melonds',
      } }],
    } };
    if (action === 'bind') return { ok: true, result: { token: 'melonds-token' } };
    if (action !== 'request') return { ok: true, result: {} };
    if (args.channel === 'scan') {
      if (args.command === 'status') return { ok: true, result: { game: {
        name: 'DS Test Game', product_code: 'RRPT', source: 'melonds',
      } } };
      if (args.command === 'first') return { ok: true, result: { count: 1, page: 1, pages: 1,
        rows: [{ address: '0x02000100', value: '123', address_space: 'guest' }] } };
      return { ok: true, result: {} };
    }
    const cpu = args.params.cpu;
    if (args.command === 'connect') connected[cpu] = true;
    if (args.command === 'disconnect') connected[cpu] = false;
    if (args.command === 'trace_start') trace = { state: 'hit', total: 1, hit: {
      mode: 'write', cpu, data_address: '0x02000100', thumb: false, pc: '0x02000014',
      access: { address: '0x02000010', text: 'str r2, [r0]', confirmed: true },
      registers: [['r0', '0x02000100 · 33554688'], ['r2', '0x0000007B · 123'],
        ['pc', '0x02000014 · 33554452'], ['cpsr', '0x0000001F · ---- ARM SYS']],
    } };
    if (args.command === 'disassemble') {
      const anchor = args.params.address === 'PC' ? 0x02000100 : Number.parseInt(args.params.address, 16);
      const before = Number(args.params.before || 0);
      const start = Math.max(0x02000000, anchor - before * 4);
      const size = Math.min(40, before + Number(args.params.count || 10));
      const fmt = value => '0x' + value.toString(16).padStart(8, '0').toUpperCase();
      return { ok: true, result: { backend_result: {
        address: fmt(anchor), start: fmt(start), thumb: false,
        rows: Array.from({ length: size }, (_, i) => ({
          address: fmt(start + i * 4), text: 'str r2, [r0]', bytes: '002080E5',
          size: 4, thumb: false,
        })),
      } } };
    }
    if (args.command === 'patch_cheat') return { ok: true, result: { backend_result: {
      format: 'Action Replay (melonDS)', code: '02000010 E1A00000', warnings: ['Test warning'],
    } } };
    return { ok: true, result: { backend_result: {
      emulator: 'melonds', cpu, connected: connected[cpu],
      state: connected[cpu] ? 'running' : 'disconnected',
      port: cpu === 'arm7' ? 3334 : 3333, trace,
      capabilities: { interrupt: true, watch_modes: ['write', 'read', 'access'],
        architecture: cpu === 'arm7' ? 'ARM7TDMI' : 'ARM946E-S' },
    } } };
  },
};

(async () => {
  const s = createShell({ unified: true, backend });
  await s.settle();
  for (let i = 0; i < 3; i++) s.pad(PAD.R2);
  await s.settle();
  assert(s.text(s.tree).includes('DS Test Game'), 'DS is available in the unified system selector');
  assert(s.button('Bind melonDS running (1313)'), 'same Bind control as other emulators');
  await s.button('Bind melonDS running (1313)').props.onClick(); await s.settle();
  s.pad(PAD.R1); await s.settle();
  assert(s.text(s.tree).includes('ARM9 · ARM946E-S'), 'ARM9 debugger is default');
  assert(s.button('Connect debugger') && s.button('ARM7'), 'CPU selector is inside shared Debug');
  await s.button('Connect debugger').props.onClick(); await s.settle();
  assert(calls.some(c => c.args?.command === 'connect' && c.args.params.cpu === 'arm9' &&
    c.args.params.port === 3333), 'ARM9 connection goes to its own GDB port');
  assert(s.button('Start watch') && s.button('Code'), 'shared watch and code panels remain present');
  s.button('Log and continue').props.onClick(); s.update();
  await s.button('Start watch').props.onClick(); await s.settle();
  assert(calls.some(c => c.args?.command === 'trace_start' && c.args.params.cpu === 'arm9' &&
    c.args.params.after_hit === 'continue'), 'Log and continue actually arms the melonDS trace');
  console.log('PASS melonDS binds and presents the same Debug interface as GBA');

  s.button('Connection & setup ▾').props.onClick(); await s.settle();
  s.button('ARM7').props.onClick(); s.update(); await s.settle();
  assert(s.text(s.tree).includes('ARM7 · ARM7TDMI'), 'CPU title switches without a separate screen');
  assert(s.button('Connect debugger'), 'ARM7 is initially disconnected');
  await s.button('Connect debugger').props.onClick(); await s.settle();
  assert(calls.some(c => c.args?.command === 'connect' && c.args.params.cpu === 'arm7' &&
    c.args.params.port === 3334), 'ARM7 connection uses its own port');
  await s.button('Start watch').props.onClick(); await s.settle();
  assert(calls.some(c => c.args?.command === 'trace_start' && c.args.params.cpu === 'arm7'),
    'hardware-watch requests carry the selected DS CPU');
  assert(s.text(s.tree).includes('Latest ARM7 snapshot'), 'watch hit register panel labels ARM7 correctly');
  assert(s.text(s.tree).includes('0x0000007B'), 'captured registers keep the same three-column view');
  console.log('PASS ARM9/ARM7 selection keeps watch hits and registers CPU-specific');

  s.button('Code').props.onClick(); s.update();
  await s.button('Disassemble').props.onClick(); await s.settle();
  assert(calls.some(c => c.args?.command === 'disassemble' && c.args.params.cpu === 'arm7'),
    'disassembler uses selected ARM7 rather than ARM9');
  await s.button('Instruction tools ▾').props.onClick(); await s.settle();
  assert(s.button('Action Replay code'), 'DS assembler exposes guarded Action Replay export');
  assert(!s.button('Export ROM IPS'), 'DS does not pretend RAM code can be exported as IPS');
  await s.button('Action Replay code').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('02000010 E1A00000'), 'AR code is visible');
  assert(s.button('Copy Action Replay code'), 'generated code is copyable in Game Mode');
  console.log('PASS DS assembly editor, disassembler and Action Replay export are in the shared Code page');

  const firstShown = () => Number.parseInt(s.text(s.nodes().find(n => n.props?.className === 'rp-disasm-address')), 16);
  const oldFirst = firstShown();
  assert(!s.button('↑ Previous 10').props.disabled, 'earlier disassembly is available before the initial loaded page');
  await s.button('↑ Previous 10').props.onClick(); await s.settle();
  const previousRequest = calls.filter(c => c.args?.command === 'disassemble').at(-1);
  assert(previousRequest.args.params.before === 10 && previousRequest.args.params.thumb === false,
    'previous 10 loads preceding ARM instructions from the emulator, not only from cache');
  assert(firstShown() < oldFirst, 'previous 10 exposes instructions before the original first row');
  s.button('Next 10 ↓').props.onClick(); s.update();
  assert(firstShown() === oldFirst, 'next 10 navigates back into the original code window');
  for (let i = 0; i < 3; i++) { await s.button('Next 10 ↓').props.onClick(); await s.settle(); }
  const nextRequest = calls.filter(c => c.args?.command === 'disassemble').at(-1);
  assert(nextRequest.args.params.before === 0 && nextRequest.args.params.count === 24,
    'next 10 can also fetch the following code window once the cache ends');
  console.log('PASS code paging navigates both directions across backend disassembly windows');
})().catch(error => { console.error(error); process.exitCode = 1; });
