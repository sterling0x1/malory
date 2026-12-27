/** GameShark code generation (30/80 types) stays tested. Since alpha.73 every target's address sheet has the same
 * Keep section (Freeze + Save to Library); PS1 and GBA save through the shared value keeper (malory_values). */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createShell, PAD } = require('./bench_harness.cjs');

const raw = vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../ui/src/gameshark.js'), 'utf8')
  .replace(/export function/g, 'function') + '\n({ gamesharkCodes, ps1RamOffset })', {});
const lib = { gamesharkCodes: (...a) => [...raw.gamesharkCodes(...a)] };
assert.deepEqual(lib.gamesharkCodes('0x800AD901', '5', 1), ['300AD901 0005']);
assert.deepEqual(lib.gamesharkCodes('0x800AD900', '300', 2), ['800AD900 012C']);
assert.deepEqual(lib.gamesharkCodes('0xA00AD900', '65539', 3), ['800AD900 0003', '800AD902 0001']);
assert.deepEqual(lib.gamesharkCodes('0x80AD900'.replace('0x80', '0x00'), '1', 2), ['800AD900 0001'], 'KUSEG alias');
assert.deepEqual(lib.gamesharkCodes('0x802AD900', '1', 2), ['800AD900 0001'], '2 MiB mirror');
assert.throws(() => lib.gamesharkCodes('0xBFC00000', '1', 2), /main-RAM/);
assert.throws(() => lib.gamesharkCodes('0x1F800000', '1', 2), /main-RAM/);
assert.throws(() => lib.gamesharkCodes('0x80001000', '256', 1), /does not fit/);
assert.throws(() => lib.gamesharkCodes('0x80001000', '1', 4), /8, 16 or 32/);
assert.throws(() => lib.gamesharkCodes('0x80001000', '-1', 2), /whole number/);

const pid = 2112;
const targets = ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'eden', 'azahar'];
const rows = [{ address: '0x800AD900', value: '3' }, { address: '0x800AD904', value: '3' }];
const sent = [];
const kept = [];
const backend = {
  malory_values: async (target, action, args) => { kept.push({ target, action, args }); return { ok: true, result: { freezes: [] } }; },
  malory_target: async (action, args) => {
    if (action === 'request' && args.channel === 'debug') { sent.push(args); return { ok: true, result: { written: true } }; }
    if (action === 'catalog') return { ok: true, result: { targets: targets.map(id => ({ id, name: id,
      system: id === 'duckstation' ? 'PS1' : 'GBA', architecture: 'x', scan_modes: ['exact', 'unknown', 'xor'],
      unified_channels: ['scan', 'debug'] })) } };
    if (action === 'discover') return { ok: true, result: { processes: [{ pid, name: 'Game' }] } };
    if (action === 'bind') return { ok: true, result: { token: 't', pid } };
    if (action === 'request' && args.channel === 'scan' && ['first', 'page'].includes(args.command))
      return { ok: true, result: { count: 2, page: 1, pages: 1, rows, backend_result: {} } };
    return { ok: true, result: {} };
  },
};
const digitRoller = s => s.nodes().filter(n => n.component && n.type?.name === 'DigitRoller').at(-1);
const hit = s => s.nodes().find(n => n.props?.className === 'rp-unified-result-row');

async function open(target, type) {
  const s = createShell({ unified: true, backend });
  const copied = [];
  s.ctx.navigator.clipboard.writeText = async v => { copied.push(v); };
  await s.settle();
  for (let i = 0; i < targets.indexOf(target); i++) s.pad(PAD.R2);
  await s.settle();
  await s.button('Bind Game (2112)').props.onClick(); await s.settle();
  if (type) { await s.button(({ i8: '8-bit', i16: '16-bit', i32: '32-bit' }[type] && target !== 'native' ? { i8: '8-bit', i16: '16-bit', i32: '32-bit' }[type] : type)).props.onClick(); await s.settle(); }
  digitRoller(s).props.onChange('3'); await s.settle();
  await s.button('First scan').props.onClick(); await s.settle();
  hit(s).props.onSecondaryButton(); await s.settle();
  return { s, copied };
}

(async () => {
  let { s } = await open('duckstation');
  assert(!s.button('Copy GameShark code') && !s.button('Add to patches') && !s.button('Disassemble'), 'old PS1 buttons gone');
  assert(s.button('Freeze') && s.button('Save to Library') && s.button('Find what writes'), 'PS1 sheet: unified Keep');
  await s.button('Save to Library').props.onClick(); await s.settle();
  const save = kept.findLast(k => k.action === 'cheat_save');
  assert.equal(save.target, 'duckstation');
  assert.deepEqual([save.args.address, save.args.value, save.args.type], ['0x800AD900', '3', 3], 'default i32 value');
  assert(s.text(s.tree).includes('Saved to Library'));
  ({ s } = await open('duckstation', 'i8'));
  await s.button('Save to Library').props.onClick(); await s.settle();
  assert.equal(kept.findLast(k => k.action === 'cheat_save').args.type, 1, '8-bit result keeps a byte');
  await s.button('Freeze').props.onClick(); await s.settle();
  assert(kept.some(k => k.action === 'freeze' && k.target === 'duckstation'), 'Freeze goes to the keeper');
  ({ s } = await open('mgba'));
  assert(s.button('Freeze') && s.button('Save to Library') && !s.button('Copy GameShark code'), 'GBA: the same Keep section');
  console.log('PASS GameShark codes (8/16/32-bit, mirrors, refusals); PS1/GBA sheets: unified Freeze + Save to Library');
})().catch(error => { console.error(error); process.exitCode = 1; });
