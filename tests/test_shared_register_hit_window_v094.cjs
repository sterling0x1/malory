/** v0.9.3-alpha.4: common CPU register paging and watchpoint row-five placement. */
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'ui/src/register-viewer.js'), 'utf8');
let index = 0;
let states = [];
const h = (type, props, ...children) => ({ type, props: props || {}, children: children.flat().filter(x => x != null && x !== false) });
const ctx = {
  SP_REACT: { createElement: h,
    useState(initial) { const at = index++; if (!(at in states)) states[at] = typeof initial === 'function' ? initial() : initial;
      return [states[at], next => { states[at] = typeof next === 'function' ? next(states[at]) : next; }]; },
    useEffect() {} },
  DFL: { Focusable: 'Focusable', DialogButton: 'DialogButton' },
  BigInt,
};
vm.runInNewContext(source.replaceAll('export function ', 'function ') +
  '\nthis.viewer=RegisterViewer;this.visibilityHook=usePersistentRegisterVisibility;this.hitWindow=hitWindow;', ctx);
const walk = tree => tree && typeof tree === 'object' ? [tree, ...(tree.children || []).flatMap(walk)] : [];
const render = (registers, scope) => { index = 0; return ctx.viewer({ registers, scope, title: 'CPU hit' }); };
const regs = Array.from({ length: 14 }, (_, i) => ['X' + i, '0x' + (i + 1).toString(16).padStart(16, '0')]);
regs[0] = ['X0', '0xFFFFFFFFFFFFFFFF · W0 dec 4294967295'];
let tree = render(regs, 'gba:arm7');
assert.equal(walk(tree).filter(x => x.props.className === 'rp-register-line').length, 6,
  'six Game Mode rows per register page');
assert(walk(tree).some(x => x.children.includes('18446744073709551615 · W0 dec 4294967295')),
  '64-bit decimal exactness and W alias are preserved');
assert(walk(tree).some(x => x.props.className === 'rp-hit-reg-count' && x.children.includes('1–6 / 14')));
walk(tree).find(x => x.type === 'DialogButton' && x.children.includes('Next ↓')).props.onClick();
tree = render(regs, 'gba:arm7');
assert(walk(tree).some(x => x.props.className === 'rp-hit-reg-count' && x.children.includes('7–12 / 14')));
states = []; // simulate a Quick Access remount; only viewer preferences remain.
tree = render(regs, 'gba:arm7');
assert(walk(tree).some(x => x.props.className === 'rp-hit-reg-count' && x.children.includes('7–12 / 14')));
states = [];
tree = render(regs, 'eden:arm64');
assert(walk(tree).some(x => x.props.className === 'rp-hit-reg-count' && x.children.includes('1–6 / 14')),
  'page preference is isolated by CPU/platform');

const updated = regs.map(r => [...r]);
updated[1][1] = '0x22';
tree = render(updated, 'eden:arm64');
assert.equal(walk(tree).filter(x => x.props['data-changed']).length, 1);
const press = label => walk(tree).find(x => x.children.includes(label)).props.onClick();
press('Compare');
tree = render(updated, 'eden:arm64');
press('Changed only');
tree = render(updated, 'eden:arm64');
assert.equal(walk(tree).filter(x => x.props.className === 'rp-register-line').length, 1);
assert(walk(tree).some(x=>x.children.includes('X1')));
press('Y · Pin baseline');
tree = render(regs, 'eden:arm64');
assert(walk(tree).some(x=>x.children.includes('Pinned → current')));
assert.equal(walk(tree).filter(x => x.props['data-changed']).length, 1);
walk(tree).find(x => x.props['aria-expanded'] === true).props.onClick();
tree = render(updated, 'eden:arm64');
assert.equal(walk(tree).filter(x => x.props.className === 'rp-register-line').length, 0);
states = []; index = 0;
const [open, setOpen] = ctx.visibilityHook('azahar:arm11', true);
assert.equal(open, true);
setOpen(false);
states = []; index = 0;
assert.equal(ctx.visibilityHook('azahar:arm11', true)[0], false,
  'open/closed preference survives remounts');

const codeRows = Array.from({ length: 18 }, (_, i) => ({ address: '0x' + (0x8000000 + 4 * i).toString(16) }));
const confirmed = ctx.hitWindow(codeRows, codeRows[9].address);
assert.equal(codeRows.slice(confirmed.pageStart)[4].address, confirmed.hitAddress,
  'known GBA/3DS access is fifth visible instruction');
const postAccess = ctx.hitWindow(codeRows, codeRows[9].address, { postAccessStop: true });
assert.equal(postAccess.hitAddress, codeRows[8].address);
assert.equal(codeRows.slice(postAccess.pageStart)[4].address, postAccess.hitAddress,
  'ARM64 post-access stop marks preceding candidate on fifth visible row');
const edge = ctx.hitWindow(codeRows, codeRows[1].address, { postAccessStop: true });
assert.equal(edge.pageStart, 0, 'low boundaries clamp without negative paging');

for (const file of ['gba-debug.js', 'azahar.tsx', 'engine.js']) {
  const content = fs.readFileSync(path.join(root, 'ui/src', file), 'utf8');
  assert(content.includes('register-viewer.js'), `${file} imports the common viewer`);
}
const style = fs.readFileSync(path.join(root, 'ui/src/theme.ts'), 'utf8');
assert(style.includes('.rp-disasm-insn.hit'), 'one highlighted hit style across CPU architectures');
console.log('PASS persistent paged register viewer, exact 64-bit decimals and fifth-row watchpoint placement');
