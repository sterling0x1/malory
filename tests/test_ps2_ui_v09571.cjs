// alpha.71: PS2 Debug uses the same Watch / Code / Patches page as Wii U / GameCube / PS3.
const fs = require('fs'); const path = require('path'); const assert = require('assert');
const src = f => fs.readFileSync(path.join(__dirname, '..', 'ui', 'src', f), 'utf8');
const ps2 = src('ps2.js'), gc = src('gc.js').split('export function GcLibrary')[0], app = src('app.tsx');
assert(ps2.includes("callable('malory_pcsx2')") || ps2.includes('malory_pcsx2'), 'talks to the PS2 backend');
assert(!/malory_dolphin|GameCube|Wii\b/.test(ps2.split('\n').filter(l => !l.startsWith('//')).join('\n')), 'no GameCube leftovers');
assert(ps2.includes("instructionHint(r.text || r.mnemonic, 'mips')"), 'arm64 hints use MIPS');
for (const tab of ["'watch'", "'code'"]) assert(ps2.includes(tab) && gc.includes(tab), 'same tabs: ' + tab);
const shape = s => (s.match(/h\((Label|Note|Button|Row|Field|Dropdown|Toggle)\b/g) || []).length;
assert(Math.abs(shape(ps2) - shape(gc)) <= 2, `same layout (${shape(ps2)} vs ${shape(gc)})`);
assert(app.includes("props.targetBackend === 'pcsx2')") && app.includes('<Ps2Debug'), 'PS2 Debug page routed');
assert(app.includes("} else if (target === 'pcsx2') {\n      queuePs2("), 'Find / Library Debug buttons');
assert(app.includes("space === 'ps1' && props.targetBackend === 'pcsx2') { queuePs2("), 'Memory Watch / Code buttons');
console.log('ps2 ui ok');
