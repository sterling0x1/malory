/** alpha.41: the N64 Code page has the same features as the other platforms' code views: Assembly / Opcode hex
 * editor, Preview, Apply patch, Apply NOP, Save as patch, Undo patch (+ all), Remove saved patch, Send to Watch,
 * Go to watch hit, LIVE / PATCH marks, a Patches page (L2 / R2) with toggle / rename / delete / GameShark, and the
 * Dynamic Recompiler limit said plainly. Source checks + the bundle; backend: test_n64_code_v0972.py. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const n64 = fs.readFileSync(path.join(__dirname, '../ui/src/n64.js'), 'utf8');
const dist = fs.readFileSync(path.join(__dirname, '../dist/index.js'), 'utf8');

for (const action of ['assemble', 'decode', 'live_apply', 'live_undo', 'live_undo_all', 'live_list', 'patch_save',
  'patch_list', 'patch_toggle', 'patch_rename', 'patch_delete', 'patch_gameshark'])
  assert(n64.includes(`'${action}'`), `N64 Code / Patches call ${action}`);
for (const label of ['Apply NOP', 'Save as patch', 'Undo all live edits',
  'Send to Watch', 'Follow branch', 'Show as GameShark codes'])
  assert(n64.includes(`'${label}'`), `N64 code view has "${label}"`);
assert(n64.includes('h(PatchStep,'));
assert(n64.includes('export function N64PatchLibrary') && !n64.includes("{ id: 'patches', label: 'Patches' }"), 'no debug patches tab');
assert(n64.includes("{ id: 'assembly', label: 'Assembly' }, { id: 'hex', label: 'Opcode hex' }"), 'assembly / hex editor');
assert(n64.includes("r.live ? 'LIVE' : ''") && n64.includes("r.patch.enabled ? 'PATCH' : 'PATCH off'"), 'LIVE / PATCH marks');
assert(n64.includes('export function N64PatchLibrary') && !n64.includes('disabled: busy || recompiler') && n64.includes('at a frame boundary'),
  'live editing is enabled in Dynamic mode and explains when code changes apply');
assert(n64.includes("'Edit in Code'"), 'Watch hit → Edit in Code');
assert(dist.includes('Edit MIPS instruction') && dist.includes('No saved N64 patches for this game'), 'built into dist/index.js');
console.log('PASS N64 code view has the other platforms\' features');
