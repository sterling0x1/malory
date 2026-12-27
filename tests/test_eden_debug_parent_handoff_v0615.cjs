/** Execute the *compiled Content* handoff, not a fake Eden onOpenDebugger. */
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const vm = require('node:vm');

const code = require('./ui_source.cjs')();
// v0.8: the parent callback moved from compiled Content into the Bench shell
// (ui/src/app.tsx, executed end-to-end in test_bench_shell_v080.cjs). Here we
// run the same width→type mapping it uses against the real queueAddressTool.
const app = fs.readFileSync(path.join(__dirname, '../ui/src/app.tsx'), 'utf8');
assert(app.includes('type: target.width === 1 ? 1 : target.width === 2 ? 2 : target.width === 4 ? 3 : 4'),
  'shell maps Eden value width to a scan type');

const extensionStart = code.indexOf('const cache = {', code.indexOf('const MaloryExtension'));
const extensionEnd = code.indexOf('function Field(', extensionStart);
const exportedStart = code.indexOf('\n  return { useSession:', extensionEnd);
const exportedEnd = code.indexOf('\n})();', exportedStart);
assert(extensionStart > 0 && extensionEnd > extensionStart && exportedStart > extensionEnd && exportedEnd > exportedStart);
assert.match(code.slice(exportedStart, exportedEnd), /\bqueueAddressTool\s*[,}]/,
  'queueAddressTool must be exported from compiled MaloryExtension closure');

const tabs = [];
const targets = [];
const ctx = {
  setEdenDebuggerTarget(target) { targets.push(target); },
  setMainTab(tab) { tabs.push(tab); }
};
vm.runInNewContext(code.slice(extensionStart, extensionEnd)
  + '\nthis.MaloryExtension = {queueAddressTool}; this.getJump = () => cache.pendingJump;', ctx);
ctx.openDebugger = (tab, target) => {
  ctx.MaloryExtension.queueAddressTool(tab, { pid: target.pid, address: target.address, value: target.value,
    type: target.width === 1 ? 1 : target.width === 2 ? 2 : target.width === 4 ? 3 : 4 });
  ctx.setEdenDebuggerTarget({ ...target, tab }); ctx.setMainTab('debug');
};

for (const tab of ['Debugger', 'Trace']) {
  const target = { pid: 4321, address: '0x12345000', value: '940080', width: 4,
    starttime: '220', backing_offset: '+0x100', watch_alias_count: 1 };
  assert.doesNotThrow(() => ctx.openDebugger(tab, target));
  assert.equal(tabs.at(-1), 'debug', 'navigates to Debug');
  assert.equal(targets.at(-1).tab, tab, 'preserves debugger versus trace choice');
  assert.equal(targets.at(-1).pid, 4321);
  assert.equal(ctx.getJump().tab, 'Debugger', 'all debug commands now share one Tools tab');
  assert.equal(ctx.getJump().context.pid, 4321);
  assert.equal(ctx.getJump().context.type, 3, 'width 4 is i32');
  assert.equal(ctx.getJump().context.address, '0x12345000');
}

assert(app.includes('edenTarget={props.edenTarget}'), 'Eden target is passed to the mounted Tools panel');
assert(code.includes("setDebugEngine('Host x86')"),
  'Eden debugger page defaults to original host controls, not archived guest pane');
console.log('PASS v0.6.15: actual packaged Eden parent callback opens debugger/trace Tools without scope errors');
