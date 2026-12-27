/** Native melonDS Fastmem watch coverage remains compact in the common Debug view. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

let connected = false;
const trace = { state: 'armed', total: 0, seconds: 60, remaining: 58,
  aliases: ['host', 'arm9', 'arm7'],
  alias_omitted: [{ label: 'arm7', address: '0x800003100000' }],
  alias_details: [{ label: 'host', mapped_now: true },
    { label: 'arm9', mapped_now: true }, { label: 'arm7', mapped_now: false }] };
const backend = { malory_target: async (action, args) => {
  if (action === 'catalog') return { ok: true, result: { targets: [
    'native', 'mgba', 'vbam', 'melonds', 'eden', 'azahar'].map(id => ({
      id, name: id, scan_modes: ['exact'], unified_channels: ['scan', 'debug'],
    })) } };
  if (action === 'discover') return { ok: true, result: { processes: [{ pid: 7788,
    name: 'melonDS JIT', game: { name: 'DS Test', product_code: 'RRPT', source: 'melonds' } }] } };
  if (action === 'bind') return { ok: true, result: { token: 'ds-native-token' } };
  if (action !== 'request') return { ok: true, result: {} };
  if (args.channel === 'scan') return { ok: true, result: { game: {
    name: 'DS Test', product_code: 'RRPT', source: 'melonds' } } };
  if (args.command === 'connect') connected = true;
  if (args.command === 'disconnect') connected = false;
  return { ok: true, result: { backend_result: {
    connected, state: connected ? 'running' : 'disconnected', cpu: 'arm9',
    trace: connected ? trace : { state: 'idle' },
    capabilities: { native: true, watch_modes: ['write', 'access'] },
  } } };
} };

(async () => {
  const s = createShell({ unified: true, backend });
  await s.settle();
  for (let i = 0; i < 3; i++) s.pad(PAD.R2);
  await s.settle();
  await s.button('Bind melonDS JIT (7788)').props.onClick();
  await s.settle();
  s.pad(PAD.R1);
  await s.settle();
  await s.button('Connect debugger').props.onClick();
  await s.settle();
  const visible = s.text(s.tree);
  assert(visible.includes('HOST/ARM9/ARM7'), 'the armed CPU views should be visible in Watch status');
  assert(visible.includes('1 mirror not covered'), 'hardware slot overflow should be acknowledged');
  assert(visible.includes('JIT page pending'), 'lazy fastmem mappings should be noted');
  assert(s.button('Stop'), 'all diagnostics stay in the existing Watch page');
  console.log('PASS Fastmem watch aliases and partial coverage visible inside common Debug view');
})().catch(error => { console.error(error); process.exitCode = 1; });
