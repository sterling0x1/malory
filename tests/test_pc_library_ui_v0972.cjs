/** alpha.72: PC Library > Pointers (engine v3) and > Patches (PC patches, not Eden's) on the shared layout.
 * The engine is tested on a game-like process in project/RegLatch/engine/pointer_game_test.go and end to end
 * through main.malory_pc_pointers in tests/test_pc_pointers_v0972.py. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const ptr = read('ui/src/pc-pointers.js'), pc = read('ui/src/pc.js'), app = read('ui/src/app.tsx'), main = read('main.py');
const engine = read('project/RegLatch/engine/pointerchains.go'), dist = read('dist/index.js');

// routing: PC Library Pointers/Patches go to the new pages; Eden and other targets keep theirs
assert(/targetBackend === 'native' && !props\.edenTarget &&\s*\(props\.libraryTab === 'Pointers' \|\| props\.libraryTab === 'Patches'\)/.test(app));
assert(app.includes("props.libraryTab === 'Pointers' ? <PcPointers onNav={props.onNav} /> : <PcPatchLibrary onNav={props.onNav} />"));
assert(pc.includes('export function PcPatchLibrary(') && pc.includes('h(PatchPage, { onNav, run, busy })'), 'Library Patches = PC patches');
assert(app.includes("if (tab === 'Pointers') queuePcPointer(ctx.address);") && app.includes('queuePcPointer(addr); setLibraryTab(\'Pointers\')'), 'Find hands the address over');
assert(app.includes('resetPcPointers()'), 'Reset clears it');

// every action the page sends exists in main.malory_pc_pointers
const actions = new Set([...ptr.matchAll(/run\('([a-z]+)'/g)].map(m => m[1]));
assert(actions.size >= 7, [...actions].join());
for (const a of actions) assert(main.includes(`action == '${a}'`) || main.includes(`'${a}'`) && main.includes("action in ('status', 'cancel')"), `backend handles ${a}`);
assert(ptr.includes("callable('malory_pc_pointers')") && main.includes('async def malory_pc_pointers('));

// the workflow: restart filter, saved chains, Memory handoff, live progress
for (const text of ['Restart filter', 'Keep chains that reach it', 'My chains', 'Value in Memory', 'Resolve all now', 'Find chains'])
  assert(ptr.includes(text), text);
assert(ptr.includes('cache.awaiting = true') && ptr.includes('if (!cache.awaiting) return;'), 'a started scan always reports its result');

// engine v3 essentials
for (const part of ['func imageSpan(', 'func moduleSpans(', 'func FilterPointerChains(', 'func saveCandidates(', 'startCut', 'first := make([]int32'])
  assert(engine.includes(part), part);
assert(dist.includes(JSON.parse(read('package.json')).version) && dist.includes('Keep chains that reach it'), 'built');
console.log('PASS PC Library: Pointers v3 page + PC Patches, routing, actions, workflow');
