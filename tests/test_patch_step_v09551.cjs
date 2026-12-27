// Check the shipped button, including busy and failure states, inside the compact workspace.
const assert = require('node:assert/strict');
const { createShell } = require('./bench_harness.cjs');
const s = createShell({ components: true, contextProviders: true });
const { TaskScope, QuickActions, PatchStep, EditorTools, PatchFooter, Btn } = s.components;
const h = s.element;
const calls = [];
const show = props => s.mount(h(TaskScope, null,
  h(QuickActions, null, h(PatchStep, { ...props, preview: () => calls.push('preview'),
    apply: () => calls.push('apply'), undo: () => calls.push('undo') }), h(Btn, null, 'Apply NOP')),
  h(EditorTools, null, h(Btn, null, 'Copy address')),
  h(PatchFooter, null, h(Btn, null, 'Save as patch'))));
for (const [props, label] of [[{}, 'Preview code'], [{}, 'Preview code'],
  [{ ready: true }, 'Apply patch'], [{ live: true, ready: true, empty: true }, 'Undo patch'], [{}, 'Preview code']]) {
  show(props);
  assert.equal(['Preview code','Apply patch','Undo patch'].filter(x => s.button(x)).length, 1);
  assert(s.button('Apply NOP') && !s.button('Copy address'));
  assert(s.text(s.tree).endsWith('Save as patch'));
  assert(!s.button(label).props.disabled);
  s.button(label).props.onClick();
}
assert.deepEqual(calls, ['preview','preview','apply','undo','preview']);
show({ disabled: true, ready: true });
assert(s.button('Apply patch').props.disabled);
show({ empty: true });
assert(s.button('Preview code').props.disabled);

// Guard against adding a platform-specific editor with its own button order.
const fs = require('node:fs'), path = require('node:path');
const dir = path.join(__dirname, '../ui/src');
for (const file of fs.readdirSync(dir).filter(f => /\.(tsx|js)$/.test(f))) {
  const source = fs.readFileSync(path.join(dir, file), 'utf8');
  if (!source.includes('rp-disasm-editor')) continue;
  for (const component of ['PatchStep','EditorTools','PatchFooter']) {
    const usesFooter = component === 'PatchFooter' && source.includes('saveFooter(live)');
    assert(source.includes(component) || usesFooter, file + ' must use ' + component);
  }
}
