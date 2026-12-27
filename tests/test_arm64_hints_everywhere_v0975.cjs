/** alpha.44 (user, standing rule): every code view shows the ARM64 equivalent of the instruction ("arm64: …" column
 * in the rows and a line in the instruction menu), for every platform now and any platform added later. This test
 * fails for any UI file that draws disassembly rows (rp-disasm-insn) without the idea column, and for hint tables that
 * leave common instructions without an ARM64 idea. (The Switch view is ARM64 itself: its idea column shows x86.) */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const dir = path.join(__dirname, '../ui/src');

const views = fs.readdirSync(dir).filter(f => /\.(js|tsx|ts)$/.test(f))
  .filter(f => f !== 'theme.ts' && fs.readFileSync(path.join(dir, f), 'utf8').includes('rp-disasm-insn'));
assert(views.length >= 6, 'code views found: ' + views.join(', '));
for (const f of views) {
  const text = fs.readFileSync(path.join(dir, f), 'utf8');
  assert(text.includes('rp-disasm-idea'), `${f} draws disassembly rows without the ARM64 idea column (rp-disasm-idea)`);
  const editor = text.includes('h(ConsoleEditor,') ? fs.readFileSync(path.join(dir, 'console-editor.js'), 'utf8') : text;
  assert(/arm64|x86/.test(text) && /idea only, not patchable|x86:/.test(editor) || f === 'engine.js',
    `${f}: the instruction menu must show the full ARM64 idea ("arm64: … (idea only, not patchable)")`);
}

(async () => {
  const hints = await import(path.join(dir, 'instruction-hints.js'));
  const want = {
    mips: ['nop', 'lw', 'sw', 'lui', 'addiu', 'jal', 'jr', 'beq', 'bne', 'ld', 'sd', 'daddu', 'dsll32', 'beql', 'lwc1',
      'sdc1', 'add.s', 'mul.d', 'cvt.s.w', 'c.lt.s', 'bc1t', 'mfc0', 'mtc0', 'div', 'move'],
    arm: ['mov', 'ldr', 'str', 'add', 'sub', 'cmp', 'b', 'bl', 'bx', 'push', 'pop', 'ldrb', 'strh', 'vadd', 'beq', 'moveq'],
    nes: ['lda', 'sta', 'dec', 'inc', 'jmp', 'jsr', 'bne'],
    ppc: ['lwz', 'stw', 'addi', 'bl', 'blr', 'beq', 'fadds'],
  };
  for (const [arch, list] of Object.entries(want))
    for (const m of list) {
      const hint = hints.instructionHint(m + ' r0', arch);
      assert(hint?.arm64?.op, `${arch} "${m}" has no ARM64 idea`);
    }
  console.log(`PASS ARM64 ideas in every code view (${views.join(', ')}) and for common ${Object.keys(want).join('/')} instructions`);
})().catch(e => { console.error(e); process.exit(1); });
