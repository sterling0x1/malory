/** 0.9.5-alpha.4: Xbox (xemu) in Find with Values / Freeze (debugger next stage), PS4 (shadPS4) on the PC tools with
 * the game's name and a Memory layout probe. Backends: tests/test_xemu_v0954.py, tests/test_ps4_v0954.py. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
const find = read('ui/src/unified-find.js'), app = read('ui/src/app.tsx'), values = read('ui/src/values.js');
const pc = read('ui/src/pc.js'), core = read('malory_target_core.py'), main = read('main.py'), dist = read('dist/index.js');

// Xbox: a target everywhere a scan target is
assert(find.includes("{ id: 'xemu', label: 'Xbox' }") && find.includes("id: 'xemu', name: 'xemu / Xbox'"), 'Find lists Xbox');
assert(find.includes("|| target === 'xemu';"), 'Xbox uses the 8/16/32-bit + Auto picker');
assert(core.includes("TargetSpec('xemu', 'xemu', 'Xbox'") && core.includes("GUEST_KEYS = ('mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'xemu')"));
assert(main.includes("self._targets.register('xemu', scan=self._xemu_backend)") && main.includes("'xemu', 'retroarch')") && main.includes("'xemu': '_xemu'"), 'backend + keeper');
assert(values.includes("'eden', 'xemu', 'retroarch']"), 'Freeze / Save to Library on Xbox');
assert(app.includes("valueTarget === 'xemu'") && app.includes("target==='xemu' ? ['Cheats','All']"), 'Library: Values');
assert(app.includes("props.section === 'debug' && props.targetBackend === 'xemu'"), 'Debug says what is coming');
assert(app.includes("props.target === 'xemu' ? 'XB'"), 'header badge');

// PS4: PC tools + layout probe
assert(pc.includes("run('layout', {}, r => setLayout(r.text))") && pc.includes("'Memory layout'"));
assert(read('malory_pc_debug.py').includes('async def _do_layout('));
assert(read('malory_process_finder.py').includes("'Console': 'PS4'"));
assert(dist.includes(JSON.parse(read('package.json')).version) && dist.includes('xemu / Xbox'), 'built');
console.log('PASS Xbox in Find / Values, PS4 on the PC tools with names and the layout probe');
