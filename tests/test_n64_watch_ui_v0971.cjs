/** alpha.38: N64 Watch in the UI: Debug › N64 has Code / Watch pages (L2 / R2), Watch starts / polls / stops through
 * malory_rmg watch_*, sites list with value before → after, and Find / Memory "Watch"
 * land there. Source checks + the bundle; the backend is covered by test_n64_watch_v0971.py. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const src = f => fs.readFileSync(path.join(__dirname, '../ui/src', f), 'utf8');
const n64 = src('n64.js'), app = src('app.tsx'), mem = src('memory-browser.js'), main = fs.readFileSync(path.join(__dirname, '../main.py'), 'utf8');
const dist = fs.readFileSync(path.join(__dirname, '../dist/index.js'), 'utf8');

for (const action of ['watch_start', 'watch_hits', 'watch_stop']) assert(n64.includes(`'${action}'`), `N64 UI calls ${action}`);
assert(n64.includes("{ id: 'watch', label: 'Watch' }") && n64.includes('h(DebugTabs,'), 'Code / Watch pages on L2 / R2');
assert(!n64.includes("'Checkpoint in Code'"), 'alpha.48: no checkpoint button (a checkpoint is never a write)');
assert(n64.includes("onOKButton: () => goCode(c.pc, 'candidate')") && n64.includes("A to open one in Code"), 'alpha.48: every candidate selectable');
assert(n64.includes("target?.pc || `RMG site ${i + 1}`") && n64.includes("'Edit in Code'"), 'alpha.39: exact writers listed by N64 PC + instruction');
assert(n64.includes("title: 'Registers at this hit (hex · decimal)', scope: 'n64-hit'"), 'alpha.39: registers at the hit');
assert(n64.includes('watch.note && h(Note, null, watch.note)'), 'alpha.39: the Cached Interpreter advice is shown');
assert(n64.includes('const valid = ADDRESS.test(address.trim());'), 'alpha.40: any address (unaligned widened by the backend)');
assert(n64.includes("{ label: 'Find what writes', disabled: !canLibraryGo(), onClick: () => libraryGo('rmg', c.address, 'watch', [0, 1, 2, 4, 8, 4, 8][c.type] || 4) }"),
  'alpha.40: Library values open the Watch with their own size');
assert(app.includes("queueN64({ address: row.address, page: code ? 'code' : 'watch'"), 'Find "Watch" opens the N64 Watch');
assert(app.includes("queueN64({ address, page: action === 'Watch' ? 'watch' : 'code', length: 4 })"), 'Memory "Watch" too');
assert(!mem.includes("space==='backing'||space==='n64'"), 'Memory Watch enabled for N64 again');
assert(main.includes("action.startswith('watch_')") && main.includes('N64Watch(self._rmg, self._host_debug, self._host_debug_lock)'),
  'watch_* actions go to the N64 watch, sharing RegLatch\'s lock');
assert(dist.includes('Waiting for the game to touch this value') && dist.includes('A to open one in Code'), 'built into dist/index.js');
assert(n64.includes("possible N64 stores") && n64.includes("RAM access caught. The N64 instruction is unresolved."),
  'recompiler candidates and unresolved guest PCs are clearly labeled');
assert(n64.includes('if (target) goCode(target.pc, target.kind)') &&
  n64.includes("s.fits === 1 && s.candidates?.length === 1") &&
  n64.includes("kind: 'candidate'") && n64.includes('contextAddress(at)'),
  'confirmed PCs and single candidates open with their own labels');
assert(n64.includes('h(PatchStep,') && n64.includes('address: row.address, expected: row.bytes'),
  'live assembly applies to the selected guest instruction');
assert(n64.includes("onClick: openSiteCode },\n          site.verified ? 'Edit in Code' : 'Code View'"),
  'unresolved watch details have a Code View button');
assert(n64.includes("else goCode(site.block, 'block')") && n64.includes("const hasTarget = ADDRESS.test(at || '')") &&
  n64.includes("code.hit = target") && n64.includes("code.select = kind === 'block' ? '' : target") &&
  dist.includes('Guest writer unknown. Enter an N64 instruction address or use Go to PC.'),
  'unresolved navigation clears previous markers and never substitutes the host address');
console.log('PASS N64 Watch wired');
