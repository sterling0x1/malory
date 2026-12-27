/** Original guarded PC-browser contract remains in shipped v2. */
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const root=path.join(__dirname,'..');
const dist=require('./ui_source.cjs')();
const app=fs.readFileSync(path.join(root,'ui/src/app.tsx'),'utf8');
const source=fs.readFileSync(path.join(root,'src/components/MemoryBrowser.tsx'),'utf8');
assert(dist.includes("const rpMemoryBrowserRequest = callable('malory_memory_browser')"));
assert(dist.includes('function RPMemoryBrowserV2('));
// v0.8: emulator shortcuts open Inspect in the matching address space.
assert(app.includes("onOpenMemory={(address: string) => props.goInspect('backing', address)}"));
assert(app.includes("onClick={() => props.goInspect('host')}"));
assert(dist.includes("const reply=await rpc('write',{address:selectedAddress,starttime:snapshot.starttime,game:snapshot.game,expected_hex:before,new_hex:next})"));
assert(source.includes('onSecondaryButton={()=>selectAddress(item.addr,true)}'));
assert(source.includes('expected_hex:before'));
assert(source.includes('CONFIRM WRITE'));
assert(source.includes('parseHex(original)'));
console.log('PASS legacy contract retained: snapshot token, expected bytes, explicit confirm, guarded write');
