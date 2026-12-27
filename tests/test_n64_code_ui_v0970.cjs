/** alpha.37: N64 debugger step 1 in the UI: Debug › N64 has a Code view (disassemble, pages, follow branch, Go to PC)
 * and the CPU registers read from RMG's core; Find / Library / Memory "Code" land there. Source checks + the bundle. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const src = f => fs.readFileSync(path.join(__dirname, '../ui/src', f), 'utf8');
const n64 = src('n64.js'), app = src('app.tsx'), mem = src('memory-browser.js');
const dist = fs.readFileSync(path.join(__dirname, '../dist/index.js'), 'utf8');

assert(n64.includes("run('disassemble', { address: at.trim(), count: 10 }"), 'Code view disassembles through the RMG service');
assert(n64.includes("run('cpu_registers'"), 'registers from the core');
assert(n64.includes('Follow branch') && n64.includes("'Current PC'"), 'follow branch + go to PC');
assert(n64.includes("onSecondaryButton: () => setSelected('')"), 'X closes the instruction menu from inside it');
assert(app.includes("queueN64({ address: row.address, page: code ? 'code' : 'watch'"), 'Find / Library "Code" opens the N64 Code view');
assert(app.includes("queueN64({ address, page: action === 'Watch' ? 'watch' : 'code', length: 4 })"), 'Memory "Code" opens the N64 Code view');
assert(app.includes('resetN64State();'), 'Reset everything clears the N64 Code view');
assert(dist.includes('N64 CPU registers (as last saved by RMG)') && dist.includes('MIPS (VR4300)'), 'built into dist/index.js');
console.log('PASS N64 Code view and registers wired');
