/** x86-to-ARM64 learning hints must preserve important semantic distinctions. */
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const text=require('./ui_source.cjs')();
const first=text.indexOf('const x86Arm64Idea =');
const last=text.indexOf('// Each ARM64 Wn',first);
assert(first>0&&last>first,'shipped glossary must exist');
const context={};
vm.runInNewContext(text.slice(first,last)+'\nthis.hint=x86Arm64Idea;',context);
const hint=context.hint;
const samples={
  'MOV RAX, RBX':'MOV',
  'mov eax, DWORD PTR [rbx+4]':'LDR',
  'mov DWORD PTR [rbx+4], eax':'STR',
  'movzx eax, BYTE PTR [rbx]':'LDRB',
  'movsx eax, WORD PTR [rbx]':'LDRSH',
  'lea rax, [rbp+0x10]':'ADD / ADR',
  'add eax, 0x1':'ADD/ADDS',
  'add DWORD PTR [rbx], eax':'LDR + ADD/ADDS + STR',
  'xor eax, eax':'EOR',
  'test eax, eax':'TST',
  'cmp eax, 0x100':'CMP',
  'je 0x400030':'B.EQ',
  'jne 0x400030':'B.NE',
  'ja 0x400030':'B.HI',
  'jg 0x400030':'B.GT',
  'jl 0x400030':'B.LT',
  'call 0x400500':'BL',
  'call rax':'BLR',
  'jmp rax':'BR',
  'push rbp':'STR + SP',
  'pop rbp':'LDR + SP',
  'ret':'RET',
  'nop':'NOP',
  'int3':'BRK',
  'ucomiss xmm0, xmm1':'FCMP',
};
for (const [input,expected] of Object.entries(samples))
  assert.equal(hint(input)?.op,expected,`${input} should show ARM64 ${expected}`);
for (const input of ['rep movsb','lock xadd [rax], ecx','jp 0x400000','vzeroupper'])
  assert.equal(hint(input),null,`${input} is too architecture-specific for a simple hint`);
assert.match(hint('add eax, 1').note,/flag/i);
assert.match(hint('ret').note,/LR/);
assert.match(text,/≈ ARM64 hints explain similar operations, not translated bytes/);
console.log('PASS 25 mnemonic hints, memory/branch/flags distinctions and no unsafe parity/LOCK guess');
