// alpha.26: a fresh plugin start opens on Find (Scan), even when the saved session's last tab was another one; the
// rest of the saved session (Find mode) is still restored.
const assert = require('assert');
const { createShell } = require('./bench_harness.cjs');
(async () => {
  for (const last of ['library', 'debug', 'inspect', 'tools']) {
    const s = createShell({ backend: { malory_load_ui: () => ({ ok: true, state: { mainTab: last, emulatorTab: 'unknown', fuzzyMode: true } }) } });
    // The harness keeps effects from the first render only; a game change runs the restore effect again.
    s.engine.globalState.game = { appid: 71, gameid: '71', display_name: 'Saved Game', icon_hash: '', local_cache_version: 0 };
    s.update();
    await s.settle();
    assert(s.calls.some(c => c.name === 'malory_load_ui' && c.args[0] === 71), 'the saved session was loaded');
    const current = s.nodes().find(n => n.props?.className === 'rp-section-btn' && n.props['aria-current'] === true);
    assert(current, 'a section is selected');
    assert.equal(s.text(current).trim(), 'Find', `started on ${s.text(current).trim()} after last using ${last}`);
  }
  console.log('start on Find: ok');
})().catch(e => { console.error(e); process.exit(1); });
