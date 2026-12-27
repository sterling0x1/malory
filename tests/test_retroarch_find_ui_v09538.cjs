/** RetroArch in Simple Find (0.9.5-alpha.40): a Running-now row binds it; 8/16/32-bit types, no Auto;
 * a result offers Apply only (Freeze, Memory and Debug for RetroArch come later). */
const assert = require('node:assert/strict');
const { createShell } = require('./bench_harness.cjs');

const calls = [];
const backend = {
  malory_target: async (action, args) => {
    if (action === 'catalog') return { ok: true, result: { targets: ['native', 'retroarch'].map(id => ({
      id, name: id, system: 'X', scan_modes: ['exact', 'unknown'], unified_channels: ['scan'] })) } };
    calls.push({ action, ...args });
    if (action === 'discover') {
      if (args.target === 'retroarch') return { ok: true, result: { processes: [{ pid: 4242, name: 'RetroArch · snes9x', game: { name: 'Super Metroid' } }] } };
      return { ok: true, result: { processes: [{ PID: 4242, Comm: 'retroarch' }] } };
    }
    if (action === 'bind') return { ok: true, result: { token: 'tok-' + args.target, pid: args.pid } };
    if (action === 'request') {
      if (args.command === 'status') return { ok: true, result: { game: { name: 'Super Metroid', system: 'SNES', core: 'snes9x' } } };
      if (args.command === 'first') return { ok: true, result: { count: 1, page: 1, pages: 1, rows: [{ address: '0x7E09C2', value: '99', bits: 16 }], backend_result: {} } };
      return { ok: true, result: {} };
    }
    return { ok: true, result: {} };
  },
};

(async () => {
  const s = createShell({ unified: true, simple: true, backend });
  await s.settle();
  const t = () => s.text(s.tree);
  assert(t().includes('Super Metroid') && t().includes('RetroArch'), 'RetroArch row with the game: ' + t().slice(0, 300));
  assert(!t().includes('retroarch '), 'RetroArch is not also offered as a PC game');
  const row = s.nodes().find(n => n.type === 'DialogButton' && n.props.className === 'rp-find-process-option' && s.text(n).includes('Super Metroid'));
  await row.props.onClick(); await s.settle();
  const bound = calls.find(c => c.action === 'bind' && c.target === 'retroarch');
  assert(bound && bound.pid === 4242, 'one tap binds RetroArch');
  await s.settle();
  assert(t().includes('RetroArch · SNES (snes9x)'), 'the note names the system and core: ' + t().slice(-600));
  assert(s.button('16-bit') && s.button('32-bit') && !s.button('Auto') && !s.button('i64'), 'whole-number types only');
  console.log('PASS RetroArch binds from Running now with whole-number value types');
})().catch(e => { console.error(e); process.exitCode = 1; });
