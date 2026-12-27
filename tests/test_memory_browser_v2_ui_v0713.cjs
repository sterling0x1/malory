/** Execute shipped v2 UI handlers and mode dispatch, not just source strings. */
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
// Memory browser 2.0 lives in ui/src/memory-browser.js since 0.9.4-alpha.21 (moved unchanged from engine.js).
const src=fs.readFileSync(path.join(__dirname,'../ui/src/memory-browser.js'),'utf8');
const from=src.indexOf("const rpMemoryGuestAsk=callable('malory_eden_guest');");
const to=src.indexOf('\nexport {',from);
assert(from>0&&to>from);
const original=Uint8Array.from({length:256},(_,i)=>i);
original.set([0x05,0x07,0x00,0x00],4); // 1797 max HP next to current U32
const calls=[],saves=[];
let traceState={state:'idle'};
const host=async(action,args)=>{
  calls.push(['host',action,args]);
  if(action==='read')return {ok:true,result:{pid:15,starttime:'host-start',address:args.address,length:args.length,
    bytes:Array.from(original.slice(Number(BigInt(args.address)-0x70000000n),Number(BigInt(args.address)-0x70000000n)+args.length)),permissions:'rw-p',region:'heap'}};
  assert.equal(action,'write');assert.equal(args.starttime,'host-start');
  const offset=Number(BigInt(args.address)-0x70000000n);
  assert.equal(Buffer.from(original.slice(offset,offset+4)).toString('hex'),args.expected_hex.toLowerCase());
  original.set(Buffer.from(args.new_hex,'hex'),offset);
  return {ok:true,result:{verified:true}};
};
const guest=async(action,args)=>{
  calls.push(['guest',action,args]);
  return action==='memory_read'?{ok:true,result:{pid:0,starttime:'gdb',address:args.address,length:128,
    bytes:Array(128).fill(0),permissions:'GDB paused',region:'guest',space:'guest'}}:
    {ok:true,result:{state:'stopped'}};
};
const backing=async(action,args)=>{
  calls.push(['backing',action,args]);
  const bytes=Array(128).fill(0);
  if(args.address==='+0x119AABD98')bytes.splice(0,8,0xE6,0x06,0,0,0x05,0x07,0,0);
  return {ok:true,result:{pid:15,starttime:'backing-map',address:args.address,length:128,
    bytes,permissions:'rw-s',region:'HostMemory',space:'backing'}};
};
const nativeTrace=async(action,args)=>{
  calls.push(['trace',action,args]);
  if(action==='start')traceState={state:'armed',pid:15,backing_offset:args.backing_offset};
  if(action==='stop')traceState={state:'canceled',pid:15,backing_offset:traceState.backing_offset};
  return {ok:true,result:traceState};
};
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(x=>x!=null&&x!==false)});
const states=[];let slot=0;
const hooks={createElement:el,Fragment:'Fragment',
  useState(initial){const at=slot++;if(!(at in states))states[at]=initial;
    return [states[at],v=>{states[at]=typeof v==='function'?v(states[at]):v}]},
  useRef(initial){const at=slot++;if(!(at in states))states[at]={current:initial};return states[at]},
  useEffect(){}}
const context={SP_REACT:hooks,DialogButton:'Button',TextField:'Field',Focusable:'Focusable',setInterval,clearInterval,
  callable:name=>name==='malory_eden_guest'?guest:name==='malory_eden'?backing:
    name==='malory_eden_native_trace'?nativeTrace:
    name==='malory_memory_bookmarks'?async(action,appid,items)=>{
      if(action==='save')saves.push(items);return {ok:true,bookmarks:items||[]};}:null,
  rpMemoryBrowserRequest:host};
vm.runInNewContext(src.slice(from,to)+'\nthis.V2=RPMemoryBrowserV2;this.codec={value:rpMemoryValue,encode:rpMemoryEncode,valid:rpMemoryValid}',context);
const render=()=>{slot=0;return context.V2({appid:123,pid:15,onPickProcess:()=>{},onNavigationButton:()=>{},onOpenTools:()=>{}})};
const openMore=()=>{const t=render();const m=all(t).find(n=>n.type==='Button'&&n.props.className==='rp-mem-chip'&&String(n.children.join('')).includes('▾'));if(m)m.props.onClick();};
const all=root=>root==null||typeof root!=='object'?[]:[root,...(root.children||[]).flatMap(all)];
const button=(tree,label)=>{
  const match=all(tree).find(n=>n.type==='Button'&&n.children.includes(label));
  assert(match,`Missing ${label}`);return match;
};
const field=(tree,hint)=>{
  const match=all(tree).find(n=>n.type==='Field'&&n.props.placeholder===hint);
  assert(match,`Missing field ${hint}`);return match;
};
const tick=async()=>{await new Promise(resolve=>setImmediate(resolve));await new Promise(resolve=>setImmediate(resolve));};
(async()=>{
  let tree=render();
  assert(!all(tree).some(n=>n.type==='Field'&&n.props.placeholder==='New decimal / float value'),
    'editor stays collapsed until selecting a row');
  field(tree,'0x...').props.onChange({target:{value:'0x70000000'}});
  tree=render();button(tree,'Go').props.onClick();await tick();
  tree=render();const rows=all(tree).filter(n=>n.type==='Button'&&n.props.className==='rp-memory-row');
  assert.equal(rows.length,32,'U32 Values view exposes both values from each eight-byte row');
  const maxHP=rows.find(n=>all(n).some(child=>child.children.includes('0x70000004')));
  assert(maxHP,'the neighbouring max-HP address has its own focusable row');
  assert(all(maxHP).some(child=>child.children.includes('1797')),'max HP visible without byte paging');
  maxHP.props.onClick();tree=render();
  assert(all(tree).some(n=>n.children?.some(s=>typeof s==='string'&&s.startsWith('Selected 0x70000004'))),
    'selects the exact typed value without a bottom action panel');
  assert(!all(tree).some(n=>n.children?.includes('Follow pointer')),'address submenu starts collapsed');
  maxHP.props.onSecondaryButton();tree=render();
  assert(button(tree,'Follow pointer'),'X opens the compact address submenu');
  assert.equal(button(tree,'Edit value').props.style.height,30,'address menu buttons use the 0.8 Bench 30px control height');
  assert(!all(tree).some(n=>n.props?.className==='rp-memory-row'),'X opens actions in place of scrolling rows');
  tree.props.onCancelButton();
  tree=render();
  assert(all(tree).some(n=>n.props?.className==='rp-memory-row'&&n.props.key==='0x70000004'&&n.props.autoFocus),
    'B restores the address list with the previous value ready for controller focus');
  tree=render();const first=all(tree).find(n=>n.type==='Button'&&n.props.className==='rp-memory-row');
  first.props.onSecondaryButton();
  tree=render();button(tree,'Edit value').props.onClick();
  tree=render();assert(field(tree,'New decimal / float value'));
  field(tree,'New decimal / float value').props.onChange({target:{value:'100'}});
  tree=render();button(tree,'Review write').props.onClick();
  assert.equal(calls.filter(c=>c[1]==='write').length,0,'preview never writes');
  tree=render();button(tree,'CONFIRM WRITE').props.onClick();await tick();
  assert.equal(calls.filter(c=>c[1]==='write').length,1,'explicit confirm writes once');
  assert.deepEqual(Array.from(original.slice(0,4)),[100,0,0,0]);
  tree=render();button(tree,'Hex').props.onClick();
  tree=render();assert(button(tree,'Values'),'Hex/Values are one consistent view switch');
  const byte=all(tree).find(n=>n.type==='Button'&&n.props.className==='rp-memory-byte'&&n.props.key==='0x70000001');
  assert(byte,'every byte is directly selectable from the compact hex grid');
  byte.props.onClick();
  tree=render();assert(!all(tree).some(n=>n.children?.includes('Byte 0/7 ›')),'old separate byte pager removed');
  byte.props.onSecondaryButton();
  tree=render();button(tree,'Edit value').props.onClick();
  tree=render();field(tree,'New decimal / float value').props.onChange({target:{value:'777'}});
  tree=render();button(tree,'Review write').props.onClick();
  tree=render();button(tree,'CONFIRM WRITE').props.onClick();await tick();
  assert(calls.some(c=>c[0]==='host'&&c[1]==='write'&&c[2].address==='0x70000001'),
    'write targets precise selected byte, not necessarily row start');
  assert.equal(context.codec.value([100,0,0,0],'U32',true),'100');
  assert.equal(context.codec.encode('1.5','F32',true),'00 00 C0 3F');
  assert.equal(context.codec.valid('backing','+0x10'),true);
  assert.equal(context.codec.valid('backing','0x10'),false);
  tree=render();button(tree,'Space: PC host ▸').props.onClick();
  tree=render();field(tree,'0x...').props.onChange({target:{value:'0x8000'}});
  tree=render();button(tree,'Go').props.onClick();await tick();
  assert(calls.some(c=>c[0]==='guest'&&c[1]==='memory_read'));
  tree=render();button(tree,'Space: Eden guest ARM64 ▸').props.onClick();
  tree=render();field(tree,'+0x0').props.onChange({target:{value:'+0x0'}});
  tree=render();button(tree,'Go').props.onClick();await tick();
  assert(calls.some(c=>c[0]==='backing'&&c[1]==='browser-read'));
  tree=render();
  assert(all(tree).some(n=>n.type==='Button'&&n.props.className==='rp-memory-byte'),
    'physical backing +0x offsets render as directly selectable hexadecimal bytes');
  button(tree,'128 ›').props.onClick();await tick();
  assert(calls.some(c=>c[0]==='backing'&&c[1]==='browser-read'&&c[2].address==='+0x80'),
    'backing next-page uses relative backing address, not host VA');
  tree=render();field(tree,'+0x0').props.onChange({target:{value:'+0x119AABD98'}});
  tree=render();button(tree,'Go').props.onClick();await tick();
  openMore();tree=render();button(tree,'Values').props.onClick();
  tree=render();const backingRows=all(tree).filter(n=>n.type==='Button'&&n.props.className==='rp-memory-row');
  assert(backingRows.some(n=>all(n).some(child=>child.children.includes('1766'))),'current HP is visible');
  const backingMax=backingRows.find(n=>all(n).some(child=>child.children.includes('1797')));
  assert(backingMax,'max HP appears at the neighbouring U32 backing address');
  backingMax.props.onClick();tree=render();
  assert(all(tree).some(n=>n.children?.some(s=>typeof s==='string'&&s.startsWith('Selected +0x119AABD9C'))),
    'max HP selection preserves its exact high backing offset');
  backingMax.props.onSecondaryButton();tree=render();
  assert(button(tree,'Edit value')&&button(tree,'Bookmark'),'backing X menu keeps valid actions');
  assert(!all(tree).some(n=>n.children?.includes('Set watchpoint · host x86')),
    'Eden backing never exposes a host x86 watchpoint');
  assert(!all(tree).some(n=>n.children?.includes('Disassemble')||n.children?.includes('Follow pointer')),
    'backing menu still hides guest-address-only actions');
  assert(all(tree).some(n=>n.children?.some(s=>typeof s==='string'&&
    s.includes('ARM64 GDB watchpoints need a verified guest virtual address'))),
    'the physical address menu explains why it cannot open an ARM64 watchpoint');
  assert(!calls.some(c=>c[0]==='trace'),'Inspect does not attach the host x86 debugger');
  tree=render();tree.props.onCancelButton();
  openMore();tree=render();assert(button(tree,'Hex'),'B returns from backing address actions to the compact browser');
  console.log('PASS Memory Browser 2.0: collapsed edit, typed float/U32, preview/confirm, host/guest/backing separation');
})().catch(e=>{console.error(e);process.exitCode=1});
