/** All four live debugger frontends must present the same Deck-friendly code rows. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, 'ui/src', file), 'utf8');
const theme = read('theme.ts');
const engine = require('./ui_source.cjs')();
const azahar = read('azahar.tsx');
const gba = read('gba-debug.js');

for (const cls of ['rp-disasm-rows', 'rp-disasm-insn', 'rp-disasm-cells',
  'rp-disasm-address', 'rp-disasm-mnemonic', 'rp-disasm-bytes', 'rp-disasm-editor']) {
  assert(theme.includes(`.rp8 .${cls}`), `missing shared style ${cls}`);
  assert(engine.includes(cls), `PC/Eden must use ${cls}`);
  assert(azahar.includes(cls), `Azahar must use ${cls}`);
  assert(gba.includes(cls), `mGBA/VBA-M must use ${cls}`);
}
assert(/\.rp8 \.rp-disasm-insn \{[^}]*height: auto !important/.test(theme),
  'instructions grow vertically instead of truncating at 22px');
assert(theme.includes("grid-template-areas: 'address bytes' 'mnemonic mnemonic'"),
  'assembly receives a separate full-width line below address and bytes');
assert(/\.rp8 \.rp-disasm-mnemonic \{[^}]*white-space: pre-wrap; overflow-wrap: anywhere;/.test(theme),
  'long operands wrap and remain visible');
for (const [name, source] of [['PC/Eden', engine], ['Azahar', azahar], ['GBA', gba]]) {
  assert(source.includes('Send to Watch'), `${name}: shared watch action`);
  assert(source.includes('Copy address'), `${name}: shared copy action`);
  assert(source.includes('Follow branch'), `${name}: shared branch navigation`);
  assert(source.includes('PatchStep'), `${name}: shared preview, apply and undo control`);
}
assert(gba.includes('codeRows.slice(codePage, codePage + 10)'),
  'GBA limits controller-focusable rows to ten');
assert(gba.includes('patchParams(row)'),
  'GBA patch requests use the selected instruction, not a stale address input');
console.log('PASS PC, Eden, PS1, Azahar, GBA and DS share full-width wrapping disassembler rows');
