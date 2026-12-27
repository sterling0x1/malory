// Exercise actual compiled shared controls with provider scope and hook state.
const assert = require('node:assert/strict');
const { createShell } = require('./bench_harness.cjs');
(async () => {
  const s = createShell({ components: true, contextProviders: true });
  const { TaskScope, Grid, Btn, DebugTabs, RunBar, LibraryList } = s.components;
  const h = s.element;
  const actions = [];
  s.mount(h(TaskScope, null, h(Grid, { cols: 2 },
    ...['Preview change', 'Apply live', 'Apply NOP', 'Save as patch'].map(label => h(Btn, { key: label, onClick: () => actions.push(label) }, label)))));
  assert(s.button('Preview change') && s.button('Apply live'));
  assert(!s.button('Apply NOP'), 'secondary actions start collapsed in task scope');
  s.button('More actions ▾').props.onClick(); s.update();
  assert(s.button('Apply NOP') && s.button('Save as patch'));
  s.button('Apply NOP').props.onClick(); assert.deepEqual(actions, ['Apply NOP']);
  const menu = s.nodes().find(n => n.props?.className === 'rp-action-menu-body');
  let consumed = false; menu.props.onCancelButton({ stopPropagation() { consumed = true; } }); s.update();
  assert(consumed && !s.button('Apply NOP'), 'B closes the submenu without leaving the task');
  let destination;
  s.mount(h(TaskScope, { onLibrary: tab => destination = tab }, h(DebugTabs, { value: 'Code', externalPatches: true, onChange: id => destination = id })));
  assert(s.button('Watch') && s.button('Code') && !s.button('Patches'));
  s.button('Watch').props.onClick(); assert.equal(destination, 'watch');
  s.mount(h(RunBar, { items: [{ label: 'Regs', onClick: () => actions.push('registers') }, { label: 'Watch', onClick() {} }] }));
  for (const name of ['Pause', 'Step', 'Break', 'Watch', 'Registers']) assert(s.button(name), name);
  assert(s.button('Pause').props.disabled, 'missing backend capabilities never become fake working controls');
  s.button('Registers').props.onClick(); assert.equal(actions.at(-1), 'registers');
  s.button('Controls ▾').props.onClick(); s.update();
  assert(s.text(s.tree).includes('Not available through this emulator connection'));
  let toggled = false, renamed;
  s.mount(h(LibraryList, { items: [{ id: 'one', name: 'Coins', sub: '0x80001000', on: false }], onToggle: () => toggled = true,
    menu: () => [{ label: 'Rename', rename: true }], onRename: (_, name) => renamed = name }));
  const row = s.nodes().find(n => n.props?.className === 'rp-lib-row'); row.props.onOKButton(); assert(toggled);
  row.props.onSecondaryButton(); s.update(); s.button('Rename').props.onClick(); s.update();
  s.nodes().find(n => n.type === 'TextField').props.onChange({ target: { value: 'Infinite coins' } }); s.update();
  s.button('Save name').props.onClick(); assert.equal(renamed, 'Infinite coins');
  console.log('PASS compiled shared workspace: scoped compact actions, B close, common tabs and capability slots, library A/X/rename');
})().catch(e => { console.error(e); process.exitCode = 1; });
