/** Real compiled frontend with mock React/Decky only. No live backend. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createShell, PAD } = require('./bench_harness.cjs');
const dist = fs.readFileSync(path.join(__dirname,'../dist/index.js'),'utf8');
assert(!dist.includes('Unity · Assembly-CSharp'));
assert(!dist.includes('malory_unity'));
assert(!dist.includes('AssemblyWindow'));
const s = createShell();
const getSections = () => s.nodes().filter(n => n.props?.role === 'tab').map(s.text);
assert.deepEqual(getSections(), ['Find','Debug','Inspect','Library']);
assert(!s.nodes().some(n => /Unity · Assembly-CSharp/.test(s.text(n))));
for (let i=0;i<4;i++) {
  s.pad(PAD.R1);
  assert.deepEqual(getSections(), ['Find','Debug','Inspect','Library']);
  assert(!s.nodes().some(n => /Unity · Assembly-CSharp/.test(s.text(n))));
}
assert(!s.calls.some(c => JSON.stringify(c).includes('malory_unity')));
console.log('PASS: compiled four-section shell navigation; no removed Unity action/RPC');
