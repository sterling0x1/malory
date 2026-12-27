const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
// Game Mode can refuse navigator.clipboard; the wrapper must fall back to execCommand('copy') and
// rethrow only when both routes are refused.
const src = fs.readFileSync(path.join(__dirname, '../ui/src/clipboard.js'), 'utf8').replace('export function', 'function');
function run({ clipboard, exec }) {
  const copied = [];
  const doc = {
    body: { appendChild() {}, removeChild() {} }, activeElement: null,
    createElement: () => ({ style: {}, setAttribute() {}, focus() {}, select() {}, value: '' }),
    execCommand: () => { if (exec) copied.push('exec'); return exec; },
  };
  const navigator = { clipboard };
  const ctx = { navigator, document: doc };
  vm.runInNewContext(src + '\ninstallClipboardFallback();', ctx);
  return { navigator: ctx.navigator, copied };
}
(async () => {
  let r = run({ clipboard: { writeText: async () => { throw Error('NotAllowedError'); } }, exec: true });
  await r.navigator.clipboard.writeText('x'); assert.deepEqual(r.copied, ['exec'], 'falls back when the API rejects');
  r = run({ clipboard: undefined, exec: true });
  await r.navigator.clipboard.writeText('x'); assert.deepEqual(r.copied, ['exec'], 'falls back when there is no API');
  r = run({ clipboard: { writeText: async () => { throw Error('NotAllowedError'); } }, exec: false });
  await assert.rejects(r.navigator.clipboard.writeText('x'), /NotAllowedError/, 'rethrows when both are refused');
  let used = 0;
  r = run({ clipboard: { writeText: async () => { used++; } }, exec: true });
  await r.navigator.clipboard.writeText('x'); assert.equal(used, 1); assert.deepEqual(r.copied, [], 'normal API wins');
  console.log('PASS clipboard fallback (API, execCommand, both refused, normal path)');
})().catch(e => { console.error(e); process.exit(1); });
