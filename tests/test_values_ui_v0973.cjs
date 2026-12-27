/** alpha.73: one X menu for values on every target (Edit / Freeze / Copy, Save to Library, Find what writes), the
 * shared value keeper for targets without their own (values.js + malory_values.py), Library › Values, Memory's
 * Freeze / Save, menus without dead or irrelevant entries, and Malory's icon. Behaviour of the sheet per target is
 * driven in test_unified_x_native_sheet_v094.cjs / test_gameshark_ui_v095.cjs; the keeper in test_values_v0973.py. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
const sheet = read('ui/src/unified-address-sheet.tsx'), values = read('ui/src/values.js'), app = read('ui/src/app.tsx');
const mem = read('ui/src/memory-browser.js'), main = read('main.py'), kit = read('ui/src/kit.tsx'), dist = read('dist/index.js');

for (const label of ['Edit value', 'Freeze', 'Unfreeze', 'Copy address', 'Save to Library', 'Find what writes', 'Browse memory', 'Pointer chains'])
  assert(sheet.includes(label), 'sheet: ' + label);
for (const gone of ['Disassemble', 'Cheat library', 'GameShark', 'Add to patches', 'onAddPatch', 'onLibrary'])
  assert(!sheet.includes(gone), 'sheet no longer has ' + gone);

// every target gets a keeper: its own backend (PS3 / PSP / N64 / 3DS) or the shared one
for (const t of ['rpcs3', 'ppsspp', 'rmg', 'azahar']) assert(values.includes(`if (target === '${t}')`), t + ' uses its own keeper');
assert(values.includes("export const SHARED_KEEPER = ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'eden', 'xemu', 'retroarch'];"));
assert(main.includes("VALUE_TARGETS = ('native', 'mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'eden', 'xemu', 'retroarch')"), 'backend serves the same set');
for (const a of ['freeze', 'unfreeze', 'freezes', 'cheat_save', 'cheats', 'cheat_toggle', 'cheat_rename', 'cheat_value', 'cheat_delete', 'sync'])
  assert(read('malory_values.py').includes(`async def _do_${a}(`), 'keeper: ' + a);
for (const f of ['malory_duckstation.py', 'malory_mgba.py', 'malory_melonds.py']) assert(/action ?== ?'poke'/.test(read(f)), f + ' poke');

// Library: Values page for PC / Switch / GBA / DS / PS1 / PS2; Pointers only on PC; ON values synced on bind
assert(app.includes('<ValueLibrary key={valueTarget} target={valueTarget} game={props.valueGame}') && app.includes("guestTab === 'Cheats'"));
assert(app.includes("(t.id!=='Pointers'||target==='native')"), 'Pointers only on PC');
assert(app.includes('void syncValues(t, key)'), 'saved ON values follow the bound game');
assert(app.includes("{ id: 'Cheats', label: 'Values' }") && !app.includes("label: 'PS3 values'"), 'one name: Values');

// Memory: Freeze + Save to Library; "Save" is called Bookmark
assert(mem.includes("button('Save to Library',()=>void saveValue())") && mem.includes("'Unfreeze':'Freeze'") && !mem.includes("button('Save',saveSelected)"));

// icon
assert(kit.includes('<img src={MALORY_ICON}') && read('ui/src/icon-data.js').includes("'data:image/png;base64,iVBOR"), 'Malory icon');
assert(fs.existsSync(path.join(__dirname, '../assets/malory-icon.png')));
assert(dist.includes(JSON.parse(read('package.json')).version) && dist.includes('Save to Library') && dist.includes('MALORY_ICON') === false || dist.includes('data:image/png;base64'), 'built');
console.log('PASS unified value menus, keeper on every target, Library Values, Memory Freeze/Save, icon');
