/** Simple Find: one Running-now list; tapping a row picks the platform and binds it. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');
const fs = require('node:fs'), path = require('node:path');
// The pure list builder is ESM; load the real source instead of keeping a copy.
const buildRunning = new Function(fs.readFileSync(path.join(__dirname, '../ui/src/running-now.js'), 'utf8')
  .replace('export function', 'function') + '\nreturn buildRunning;')();

const calls = [];
const backend = {
  malory_target: async (action, args) => {
    if (action === 'catalog') return { ok: true, result: { targets: ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'eden', 'azahar'].map(id => ({
      id, name: id, system: 'X', scan_modes: ['exact', 'unknown'], unified_channels: ['scan', 'debug'] })) } };
    calls.push({ action, ...args });
    if (action === 'discover') {
      if (args.target === 'duckstation') return { ok: true, result: { processes: [{ pid: 2112, name: 'DuckStation.AppImage', game: { name: 'Diablo' } }] } };
      if (args.target === 'native') return { ok: true, result: { processes: [
        { PID: 2112, Comm: 'DuckStation.AppImage' }, { PID: 900, Comm: 'steamwebhelper' }, { PID: 901, Comm: 'Hades.exe' },
        { PID: 902, Comm: 'wineserver' }, { PID: 903, Comm: 'Hades.exe' }, { PID: 904, Comm: 'Other.exe' }] } };
      return { ok: true, result: { processes: [] } };
    }
    if (action === 'bind') return { ok: true, result: { token: 'tok-' + args.target + args.pid, pid: args.pid } };
    if (action === 'request') return { ok: true, result: { game: null } };
    return { ok: true, result: {} };
  },
};

(async () => {
  const s = createShell({ unified: true, simple: true, backend });
  await s.settle();
  const t = () => s.text(s.tree);
  assert(t().includes('Running now') && t().includes('3 found'), 'emulators plus de-noised PC suggestions: ' + t().slice(0, 300));
  assert(t().includes('Diablo') && t().includes('PS1'), 'the emulator row shows the game and a platform badge');
  assert(t().includes('Hades.exe') && t().includes('Other.exe'));
  assert(!t().includes('steamwebhelper') && !t().includes('wineserver'), 'launcher/helper noise is hidden');
  assert(!t().includes('DuckStation.AppImage'), 'an emulator is not also offered as a PC game');
  assert(!s.nodes().some(n => n.props?.label === 'Target system'), 'no System selector in Simple view');
  assert(s.button('Choose another PC process…'), 'the original PC picker stays reachable');

  const row = name => s.nodes().find(n => n.type === 'DialogButton' && n.props.className === 'rp-find-process-option' && s.text(n).includes(name));
  // The harness keeps hook state per component key, so use the platform that is already mounted first (PC),
  // then a platform switch (PS1), which mounts a new Find and consumes the pending bind.
  await row('Hades.exe').props.onClick(); await s.settle();
  const bindPc = calls.find(c => c.action === 'bind' && c.target === 'native');
  assert(bindPc && bindPc.pid === 901 && bindPc.appid === 70, 'a PC row binds with the Steam AppID');
  assert(s.button('Change'), 'a bound game folds the chooser into a compact header with Change');
  assert(!row('Hades.exe'), 'the process list is hidden while bound');
  await s.button('Change').props.onClick(); await s.settle();
  assert(s.text(row('Hades.exe')).includes('Bound'), 'the bound row is marked');

  await row('Diablo').props.onClick(); await s.settle();
  const bindDuck = calls.find(c => c.action === 'bind' && c.target === 'duckstation');
  assert(bindDuck && bindDuck.pid === 2112, 'one tap switches to PS1 and binds the process');
  await s.button('Change').props.onClick(); await s.settle();
  assert(s.text(row('Diablo')).includes('Bound'), 'the emulator row is marked bound');

  s.pad(PAD.R2); await s.settle();   // L2/R2 platform cycling is for the Full view only
  assert(!calls.some(c => c.action === 'bind' && !['duckstation', 'native'].includes(c.target)));

  await s.button('Full').props.onClick(); await s.settle();
  assert(s.nodes().some(n => n.props?.label === 'Target system') && !t().includes('Running now'), 'Full view brings back the System selector');
  await s.button('Simple').props.onClick(); await s.settle();
  assert(t().includes('Running now'));

  // pure list building
  const labels = id => ({ duckstation: 'PS1', native: 'PC' }[id] || id);
  const list = buildRunning([
    { target: 'duckstation', processes: [{ pid: 5, name: 'ds', game: { name: 'G' } }] },
    { target: 'native', processes: [{ PID: 5, Comm: 'ds' }, { PID: 6, Comm: 'A.exe' }, { PID: 7, Comm: 'B.exe' }, { PID: 8, Comm: 'C.exe' }, { PID: 9, Comm: 'D.exe' }] }], labels, 'C.exe');
  assert.deepEqual(list.map(e => e.title), ['G', 'C.exe', 'A.exe', 'B.exe'], 'last-used PC game first, at most three suggestions');
  assert(list[1].sub.includes('last used'));
  console.log('PASS Simple Find: Running now list, one-tap platform + bind, noise filter, PC fallback, view toggle');
})().catch(e => { console.error(e); process.exitCode = 1; });
