/** Emulator and scan-result shortcuts reach the memory browser in the right address space.
 * v0.8: the shortcuts live in the Bench shell (ui/src/app.tsx); test_bench_shell_v080.cjs
 * drives them end-to-end on the built bundle. This file keeps the source-level contract. */
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const root=path.join(__dirname,'..');
const engine=require('./ui_source.cjs')();
const app=fs.readFileSync(path.join(root,'ui/src/app.tsx'),'utf8');
const sheet=fs.readFileSync(path.join(root,'ui/src/address-sheet.tsx'),'utf8');
// mGBA / VBA-M → host process memory; Eden hit → physical backing.
assert(app.includes("<Btn tone=\"quiet\" onClick={() => props.goInspect('host')}"),'GBA emulators browse host memory');
assert(app.includes("onOpenMemory={(address: string) => props.goInspect('backing', address)}"),'Eden hits browse physical backing');
assert(app.includes("activeTarget === 'eden' ? 'guest'"),
  'opening Eden Inspect by itself defaults to ARM64 guest memory, not backing');
assert(app.includes('rpMemoryV2Cache.addresses[space] = address;'),'shortcut carries the address into that space');
assert(engine.includes("button('Browse physical backing at this hit'"));
// Scan result (X) → host memory at that address.
assert(sheet.includes('>Browse memory</Btn>'));
assert(app.includes('rpMemoryV2Cache.addresses.host = ctx.address;'));
console.log('PASS emulator and scan-result shortcuts open Inspect in the matching address space');
