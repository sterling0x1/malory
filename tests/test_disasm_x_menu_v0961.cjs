/** 0.9.4-alpha.22: on every disassembler, X on an instruction row opens / closes its instruction menu (as A does),
 * with the button hint shown. PSP's behaviour is exercised in test_psp_ui_v0955.cjs; here every Code view is checked
 * to wire X to the same toggle as A. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = f => fs.readFileSync(path.join(__dirname, '../ui/src', f), 'utf8');
const unified = ['pc.js','ps2.js','gc.js','wiiu.js','n64.js'];
const views = [
  ...unified.map(f=>[f,read(f),'onSecondaryButton: () => choose(r)']),
  ...['mesen-debug.js','retro-debug.js'].map(f=>[f,read(f),'onSecondaryButton: toggle']),
  ['PS3', read('ps3.js'), "onSecondaryButton: () => choose(r)"],
  ['PSP', read('psp.js'), "onSecondaryButton: () => choose(r)"],
  ['GBA / DS / PS1 / PS2', read('gba-debug.js'), 'onSecondaryButton: choose'],
  ['3DS', read('azahar.tsx'), 'onSecondaryButton={() => choose(row)}'],
  ['PC (x86)', read('engine.js'), 'onSecondaryButton:()=>pickInstruction(row)'],
  ['Switch (Eden)', read('engine.js'), 'onSecondaryButton:choose,'],
];
for (const [name, src, wire] of views) {
  assert(src.includes(wire), `${name}: X toggles the instruction menu`);
  const at = src.indexOf(wire);
  assert(/Close menu/.test(src.slice(at, at + 400)) && /Instruction menu/.test(src.slice(at, at + 400)),
    `${name}: X hint says Instruction menu / Close menu`);
}
// alpha.27: X also closes the menu from any button inside it: every open menu is a focus group with its own X.
const menus = [
  ...unified.map(f=>[f,read(f),"onSecondaryButton: () => setSelected('')"]),
  ['Console',read('console-editor.js'),'onSecondaryButton: () => setInstruction(null)'],
  ['PS3', read('ps3.js'), "onSecondaryButton: () => setSelected('')"],
  ['PSP', read('psp.js'), "onSecondaryButton: () => setSelected('')"],
  ['GBA / DS / PS1 / PS2', read('gba-debug.js'), "onSecondaryButton: () => setSelectedAddress('')"],
  ['3DS', read('azahar.tsx'), 'onSecondaryButton={() => { setSelected(null); props.onSelect?.(null); }}'],
  ['PC (x86)', read('engine.js'), "noFocusRing:true,\n                    onSecondaryButton:()=>pickInstruction(row)"],
  ['Switch (Eden)', read('engine.js'), "noFocusRing:true,\n                onSecondaryButton:choose"],
];
for (const [name, src, wire] of menus) {
  const at = src.indexOf(wire);
  assert(at > 0, `${name}: X inside the open menu closes it`);
  const head = src.slice(Math.max(0, at - 260), at + 320);
  assert(/rp-disasm-editor/.test(head) && /Focusable/.test(head), `${name}: the menu is a focus group`);
  assert(/onCancelButton/.test(head),name+' B closes the instruction menu');
  assert(/Close menu/.test(head), `${name}: X hint inside the menu`);
}
console.log('PASS X opens / closes the instruction menu across all disassembler views, also from inside the menu');
