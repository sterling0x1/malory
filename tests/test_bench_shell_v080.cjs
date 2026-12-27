/** v0.8 Bench shell: executes the BUILT dist/index.js (not source strings).
 * Covers section / page navigation (L1 R1 / L2 R2), every cross-section handoff that
 * replaced the 0.7 Content callbacks, session migration, and the build being current. */
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const { createShell, PAD } = require('./bench_harness.cjs');

(async () => {
  // dist/index.js must be exactly what ui/src builds to (when esbuild is available).
  try {
    execFileSync(process.execPath, [path.join(__dirname, '../ui/build.mjs'), '--check'], { stdio: 'pipe' });
  } catch (e) {
    const msg = String(e.stderr || e.message);
    if (!/esbuild not found/.test(msg)) assert.fail('dist/index.js is stale: ' + msg);
  }

  const s = createShell();
  const sectionNow = () => s.nodes().find(n => n.props?.role === 'tab' && n.props['aria-current'] === true);
  const pressed = cls => s.nodes().filter(n => n.props?.className?.includes?.(cls) && n.props['aria-pressed'] === true).map(s.text);

  // ---- Initial render: Find › Exact with a context strip and four sections ----
  assert.deepEqual(s.nodes().filter(n => n.props?.role === 'tab').map(s.text), ['Find', 'Debug', 'Inspect', 'Library']);
  assert.equal(s.text(sectionNow()), 'Find');
  assert.deepEqual(pressed('rp-seg-btn').filter(t => ['Exact', 'Unknown', 'mGBA', 'VBA-M', 'Switch'].includes(t)), ['Exact']);
  assert(s.text(s.tree).includes('Test Game'), 'context strip names the running game');
  assert(s.button('First scan'), 'Exact panel offers First scan');
  console.log('PASS initial Find › Exact layout');

  // ---- L2/R2 cycle Find modes; L1/R1 cycle sections; repeats and duplicates ignored ----
  s.pad(PAD.R2); assert.deepEqual(pressed('rp-seg-btn').filter(t => t === 'Unknown'), ['Unknown']);
  s.pad(PAD.L2); s.pad(PAD.L2);
  assert(pressed('rp-seg-btn').includes('3DS'), 'L2 wraps from Exact to 3DS (v0.9: six Find modes)');
  s.pad(PAD.R2); assert(pressed('rp-seg-btn').includes('Exact'));
  s.pad(PAD.R2, { is_repeat: true }); assert(pressed('rp-seg-btn').includes('Exact'), 'held trigger does not repeat');
  s.pad(PAD.R1); assert.equal(s.text(sectionNow()), 'Debug');
  s.pad(PAD.L1); s.pad(PAD.L1); assert.equal(s.text(sectionNow()), 'Library', 'L1 wraps to Library');
  s.pad(PAD.R2); assert(pressed('rp-seg-btn').includes('Pointers'), 'L2/R2 cycles Library pages');
  console.log('PASS L1/R1 sections, L2/R2 pages, repeat guard');

  // ---- Inspect: address space selector drives the memory browser ----
  s.pad(PAD.L1); // Library → Inspect
  assert.equal(s.text(sectionNow()), 'Inspect');
  assert(pressed('space-host').includes('Host'));
  s.pad(PAD.R2); assert(pressed('space-guest').includes('Guest'), 'R2 moves to the guest address space');
  console.log('PASS Inspect address-space selector');

  // ---- Memory browser → Debug handoff (0.7.19 threw ReferenceError here) ----
  const host = s.nodes().find(n => String(n.props?.className || '').split(' ').includes('rp-memory-browser'));
  assert(host, 'memory browser mounted');
  const { rpMemoryV2Cache } = s.engine;
  console.log('PASS Memory browser mounted inside Inspect');

  // ---- Find › Switch: Eden "open debugger" hands a guest target to Debug ----
  s.pad(PAD.L1); s.pad(PAD.L1); // Inspect → Debug → Find
  // move to Switch
  for (let i = 0; i < 5 && !pressed('rp-seg-btn').includes('Switch'); i++) s.pad(PAD.R2);
  assert(pressed('rp-seg-btn').includes('Switch'));
  const eden = findComponentProps(s, 'onOpenDebugger');
  assert(eden, 'Eden scanner receives a debugger callback');
  eden.onOpenDebugger('Trace', { pid: 4321, address: '0x12345000', value: '940080', width: 4, starttime: '220' });
  s.update();
  assert.equal(s.text(sectionNow()), 'Debug', 'Eden handoff opens Debug');
  // The jump is queued for the Tools panel (consumed by its restore effect).
  console.log('PASS Eden → Debug handoff');

  // ---- Find › mGBA "Browse emulator memory" opens Inspect in host space ----
    while (s.text(sectionNow()) !== 'Find') s.pad(PAD.R1);
  while (!pressed('rp-seg-btn').includes('mGBA')) s.pad(PAD.R2);
  s.button('Browse emulator memory').props.onClick();
  s.update();
  assert.equal(s.text(sectionNow()), 'Inspect');
  assert.equal(rpMemoryV2Cache.space, 'host');
  assert(pressed('space-host').includes('Host'));
  console.log('PASS mGBA → Inspect (host) shortcut');

  // ---- Memory browser "Watch / Disassemble" now routes through RX.queueAddressTool ----
  const mb = findComponentProps(s, 'controlledSpace');
  assert.doesNotThrow(() => mb.onOpenTools('host', '0x7000', 'Watch'));
  s.update();
  assert.equal(s.text(sectionNow()), 'Debug');
  console.log('PASS Memory browser → Debug (no ReferenceError)');

  // ---- Address sheet (X on a result) and its Library handoffs ----
  while (s.text(sectionNow()) !== 'Find') s.pad(PAD.R1);
  while (!pressed('rp-seg-btn').includes('Exact')) s.pad(PAD.R2);
  const results = findComponentProps(s, 'onOpenAddressActions');
  results.onOpenAddressActions({ index: 0, address: '0x7f00', value: '99', type: 3, appid: 70, pid: 15 });
  s.update();
  assert(s.text(s.tree).includes('Address') && s.button('Edit value'), 'address sheet opens');
  assert(!s.nodes().some(n => n.props?.role === 'tab'), 'sections are hidden behind the sheet');
  findComponentProps(s, 'onBrowseMemory').onClose(); s.update();
  assert(s.nodes().some(n => n.props?.role === 'tab'), 'B / Back returns to the section');
  console.log('PASS address sheet open / close');

  const t = createShell({ backend: { get_game_processes: () => [{ PID: 15, Name: 'Game.exe' }] } });
  while (!t.nodes().some(n => n.props?.onOpenAddressActions)) t.update();
  findComponentProps(t, 'onOpenAddressActions').onOpenAddressActions({ index: 0, address: '0x7f00', value: '99', type: 3, appid: 70, pid: 15 });
  t.update();
  await findComponentProps(t, 'onBrowseMemory').onOpenTools('Pointers', { index: 0, address: '0x7f00', value: '99', type: 3, appid: 70, pid: 15 });
  t.update();
  const tTab = t.nodes().find(n => n.props?.role === 'tab' && n.props['aria-current'] === true);
  assert.equal(t.text(tTab), 'Library', 'Pointer chains opens Library');
  assert(t.nodes().some(n => n.props?.className?.includes?.('rp-seg-btn') && n.props['aria-pressed'] === true && t.text(n) === 'Pointers'));
  assert.equal(t.engine.globalState.process.PID, 15);
  console.log('PASS address sheet → Library › Pointers');

  // ---- Session migration from 0.7 saved values ----
  const { migrateSaved, cycle } = s.engine;
  assert.deepEqual({ ...migrateSaved('tools') }, { section: 'debug' });
  assert.deepEqual({ ...migrateSaved('emulator', 'vbam') }, { section: 'find', findMode: 'vbam' });
  assert.deepEqual({ ...migrateSaved('search', 'mgba', true) }, { section: 'find', findMode: 'unknown' });
  assert.deepEqual({ ...migrateSaved('library', 'eden') }, { section: 'library' });
  assert.deepEqual({ ...migrateSaved('find', 'eden') }, { section: 'find', findMode: 'eden' });
  assert.equal(cycle(['a', 'b', 'c'], 'a', -1), 'c');
  console.log('PASS 0.7 → 0.8 session migration');
})().catch(e => { console.error(e); process.exitCode = 1; });

/** Props of the first rendered element (component or host) that carries `prop`. */
function findComponentProps(shell, prop) {
  return shell.nodes().map(n => n.props).find(p => p && Object.prototype.hasOwnProperty.call(p, prop) && p[prop] !== undefined);
}
