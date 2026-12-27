/** alpha.70: PC Debug on the shared Watch / Code / Patches layout (ui/src/pc.js over malory_pc_debug.py).
 * The backend is tested end to end on real x86 with bin/reglatch in tests/test_pc_debug_v0970.py. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const pc = read('ui/src/pc.js'), app = read('ui/src/app.tsx'), main = read('main.py'), backend = read('malory_pc_debug.py');
const dist = read('dist/index.js'), pkg = JSON.parse(read('package.json'));

// same screens and kit as the emulator debuggers
for (const part of ['DebugTabs', 'RunBar', 'CodePager', 'RegisterViewer', 'LibraryList', 'ActionMenu'])
  assert(pc.includes(part), `pc.js uses the shared ${part}`);
for (const page of ['WatchPage', 'CodePage', 'PatchPage', 'CavePanel']) assert(pc.includes(`function ${page}(`), page);

// every action the screen sends exists in the backend
const actions = new Set([...pc.matchAll(/run\('([a-z_]+)'/g)].map(m => m[1]));
for (const a of ['control']) actions.delete(a);
for (const a of ['pause', 'continue', 'step', 'detach']) actions.add(a);
for (const a of actions) assert(backend.includes(`async def _do_${a}(`), `backend handles ${a}`);
assert(main.includes('async def malory_pc_debug(') && pc.includes("callable('malory_pc_debug')"), 'callable wired');

// routing: PC Debug → new screen (old one still reachable), handoffs from Find / Memory / Library, L2/R2 pages
assert(/targetBackend === 'native' && !props\.edenTarget && !pcClassic\.on\)\s*return <PcDebug/.test(app), 'PC Debug routed to PcDebug');
assert(app.includes("onClassic={() => { pcClassic.on = true; bumpTools(); }}"), 'old PC debugger one tap away');
assert(app.includes("queuePc({ address: row.address, page: code ? 'code' : 'watch'"), 'Find → PC Debug handoff');
assert(app.includes("if (space === 'host') queuePc("), 'Memory → PC Debug handoff');
assert(app.includes('pcTrigger(event)') && app.includes('resetPcState()'), 'L2/R2 page flip and tester reset');

// x86 specifics: Keystone (not the old mini assembler), ARM64 idea column, cave from the hit registers
assert(backend.includes('KS_ARCH_X86') && backend.includes('KS_MODE_64'), 'full Keystone x86-64 assembler');
assert(pc.includes("'arm64: ' + shortIdea(idea.op)"), 'ARM64 hint column in the PC disassembler');
assert(pc.includes('sameAt(r.address, hit) ? cache.hitRegs : null'), 'cave prefilled from the watch hit registers');
assert(backend.includes('def _sync_live(') && backend.includes("'code_patches'"), 'live edits follow RegLatch (detach restores them)');

assert.match(pkg.version, /^0\.9\.\d+-alpha\.\d+$/);
assert(dist.includes(pkg.version) && dist.includes('Patch for one object (code cave)') && dist.includes("malory_pc_debug"), 'built');
console.log('PASS PC Debug on the shared layout: screens, actions, routing, Keystone, ARM64 hints, cave');
