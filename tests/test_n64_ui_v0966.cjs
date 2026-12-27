/** alpha.29: N64 (RMG) is wired into the UI: a Find system, its own Memory space (big-endian, N64 byte order),
 * Keep / Save from the address sheet, Library values (+ GameShark text) and Debug (status + Probe). Source-level
 * checks of the wiring plus the built bundle; the backend is covered by test_rmg_v0966.py. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const src = f => fs.readFileSync(path.join(__dirname, '../ui/src', f), 'utf8');
const find = src('unified-find.js'), app = src('app.tsx'), mem = src('memory-browser.js'), n64 = src('n64.js'), values = src('values.js');
const dist = fs.readFileSync(path.join(__dirname, '../dist/index.js'), 'utf8');

assert(find.includes("{ id: 'rmg', label: 'N64' }"), 'N64 is a Find system');
assert(find.includes("target !== 'rmg'"), 'Memory button enabled for N64 results');
assert(/target === 'rmg' && h\(Note/.test(find), 'N64 Find note');
assert(mem.includes("const rpMemoryRmgAsk=callable('malory_rmg')") && mem.includes("space==='n64'?rpMemoryRmgAsk("),
  'Memory reads N64 RAM through the RMG service');
assert(mem.includes("setLittle(next!=='ps3'&&next!=='n64'"), 'N64 values shown big-endian');
assert(app.includes("props.targetBackend === 'rmg' ? SPACES.filter(x => x.id === 'n64')"), 'Inspect offers the N64 space');
assert(app.includes("<N64Debug key={'n64' + toolsEpoch.n}") && app.includes('<N64Library onNav={props.onNav} />'),
  'Debug and Library routes for N64');
assert(values.includes("if (target === 'rmg') return n64Keep;") && app.includes('valueKeep(t, gameKey('), 'Keep / Save from the address sheet (values.js)');
assert(app.includes("target === 'rmg' ? 'n64'"), 'Library "Go to address in Memory" lands in the N64 space');
for (const action of ['cheats', 'cheat_toggle', 'cheat_rename', 'cheat_delete', 'gameshark', 'freezes', 'unfreeze_all', 'probe', 'status'])
  assert(n64.includes(`'${action}'`), `N64 UI calls ${action}`);
assert(dist.includes('Probe RMG (what works here)') && dist.includes('Show as GameShark codes'), 'built into dist/index.js');
console.log('PASS N64 (RMG) wired into Find, Memory, Keep, Library and Debug');
