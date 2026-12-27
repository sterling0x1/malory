/** Regression: ARM64/MIPS/ARM instruction explanations never rewrite the code. */
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const file = fs.readFileSync(path.join(__dirname, '../ui/src/instruction-hints.js'), 'utf8');
const api = vm.runInNewContext(file.replace(/export function/g, 'function') +
  '\n({ hint: instructionHint })', {});
const hint = (instruction, architecture) => api.hint(instruction, architecture);

for (const [assembly, op, text] of [
  ['ldr x8, [x9, #0x20]', 'LDR', 'Load a value'],
  ['str w8, [sp, #0x40]', 'STR', 'Store a register'],
  ['cmp w8, #0x7B', 'CMP', 'Compare'],
  ['cbz x10, 0x1000', 'CBZ', 'equals zero'],
  ['bl 0x10000900', 'BL', 'return address'],
  ['ret', 'RET', 'Return'],
  ['b.eq 0x1234', 'B.EQ', 'Conditional branch'],
]) {
  const result = hint(assembly, 'arm64');
  assert.equal(result?.mnemonic, op, `ARM64 hint for ${assembly}`);
  assert(result.description.includes(text), `ARM64 explanation for ${assembly}`);
}
for (const [assembly, op, text] of [
  ['lw a1, (s1)', 'LW', 'Load a 32-bit'],
  ['sw v0, 0xD4(s1)', 'SW', 'Store a 32-bit'],
  ['jal 0x80036720', 'JAL', 'delay-slot'],
  ['andi a0, a0, 0x84', 'ANDI', 'does not set flags'],
  ['jr ra', 'JR', 'usually returns'],
]) {
  const result = hint(assembly, 'mips');
  assert.equal(result?.mnemonic, op, `PS1 MIPS hint for ${assembly}`);
  assert(result.description.includes(text), `MIPS explanation for ${assembly}`);
}
assert.equal(hint('bl 0xABC', 'arm')?.mnemonic, 'BL', 'ARM/Thumb hints retained');
for (const [assembly, equivalent] of [
  ['ldr x8, [x9, #0x20]', 'MOV reg, [mem]'],
  ['str w8, [sp, #0x40]', 'MOV [mem], reg'],
  ['cmp w8, #0x7B', 'CMP'],
  ['cbz x10, 0x1000', 'TEST + JZ'],
  ['bl 0x10000900', 'CALL'],
  ['ret', 'RET'],
  ['b.eq 0x1234', 'JE / JZ'],
  ['add x0, x0, #1', 'ADD'],
  ['tst x0, x1', 'TEST'],
]) {
  assert.equal(hint(assembly, 'arm64')?.x86?.op, equivalent,
    `selected ARM64 ${assembly} should have an x86 concept equivalent`);
}
assert(hint('add x0, x0, #1', 'arm64').x86.note.includes('preserves flags'),
  'ARM64 ADD warning must explain flag differences');
assert.equal(hint('sw v0, 0xD4(s1)', 'mips')?.x86, undefined,
  'ARM64→x86 comparison is never misrepresented for PS1 MIPS');
for (const [assembly, equivalent] of [
  ['sw v0, 0xD4(s1)', 'STR Wt, [Xbase, #off]'],
  ['lw ra, 0x94(sp)', 'LDR Wt, [Xbase, #off]'],
  ['jal 0x80036720', 'BL'],
  ['andi a0, a0, 0x84', 'AND'],
  ['beq a0, zero, 0x80001020', 'CMP + B.EQ'],
    ['beqz v0, 0x80001020', 'CBZ'],
    ['bnez v0, 0x80001020', 'CBNZ'],
]) {
  assert.equal(hint(assembly, 'mips')?.arm64?.op, equivalent,
    `PS1/MIPS ${assembly} has an ARM64 cheat-sheet equivalent`);
}
assert(hint('jal 0x80036720', 'mips').arm64.note.includes('delay slot'),
  'MIPS-to-ARM64 equivalent warns about branch delay slots');
assert.equal(hint('madeup x0,x1', 'arm64'), null, 'unknown opcodes have no invented meaning');
assert.equal(hint('lock add [rax], ebx', 'arm64'), null, 'no false ARM64 hint for x86');

const theme = fs.readFileSync(path.join(__dirname, '../ui/src/theme.ts'), 'utf8');
assert(theme.includes('white-space: pre-wrap; overflow-wrap: anywhere'), 'full assembly text wraps');
assert(theme.includes("grid-template-areas: 'address bytes' 'mnemonic mnemonic'"),
  'assembly uses its own full-width row, leaving address and bytes above');
assert(!/\.rp8 \.rp-disasm-mnemonic[^}]*text-overflow: ellipsis/.test(theme),
  'assembly mnemonic must not be ellipsized');
console.log('PASS full-width disassembler, ARM64/MIPS/ARM hints, unknown-op safety');
