/** alpha.69: PC (x86) code cave in the instruction menu — wired to RegLatch code_cave_apply through the bridge.
 * The cave itself is tested on real x86 code in project/RegLatch/engine/cave_test.go. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '..');
const engine = fs.readFileSync(path.join(root, 'ui/src/engine.js'), 'utf8');
const main = fs.readFileSync(path.join(root, 'main.py'), 'utf8');
const bridge = fs.readFileSync(path.join(root, 'malory_bridge.py'), 'utf8');
const dist = fs.readFileSync(path.join(root, 'dist/index.js'), 'utf8');
const go = fs.readFileSync(path.join(root, 'project/RegLatch/main.go'), 'utf8');

assert(engine.includes("run('code_cave_apply',{id:patchKey(row.address),address:row.address,register,match:caveForm.match,"),
  'the menu sends the cave request with the same id Undo live edit restores');
assert(engine.includes('hostCavePanel(row)') && engine.indexOf('const hostCavePanel') < engine.indexOf('const hostCodePane'),
  'panel defined before the code pane that renders it');
assert(/caveGuess=row=>/.test(engine) && engine.includes("return 'r9';"), 'object register guessed from the nearest store');
assert((main.match(/'code_cave_apply'/g) || []).length === 3, 'main.py routes it like the other code edits');
assert(bridge.includes("'code_cave_apply'"), 'bridge allows it');
assert(go.includes('case "code_cave_apply":') && go.includes('"code_cave"'), 'RegLatch serves it');
assert(dist.includes('Apply code cave'), 'built into dist/index.js');
console.log('PASS PC code cave wired: menu → bridge → RegLatch code_cave_apply');
