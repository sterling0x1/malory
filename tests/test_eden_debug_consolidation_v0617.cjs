/** Exercise the shipped Tools renderer: both debugger architectures share two compact pages. */
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const code=require('./ui_source.cjs')();
const start=code.indexOf('function MaloryTools(');
const end=code.indexOf("const action = callable('malory_address_action')",start);
assert(start>0&&end>start);
assert(code.includes("const tabs = ['Debugger', 'Cheats', 'Pointers', 'Patches'];"));
assert(!code.includes('debugView ==='),'previous nested debugger menu must be removed');
const createElement=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(x=>x!==false&&x!=null)});
const states=[];let counter=0;
const ctx={QuickActions:'QuickActions',SharedActionGrid:'SharedActionGrid',EditorTools:'EditorTools',
  PatchFooter:'PatchFooter',PatchStep:'PatchStep',EditFormat:'EditFormat',DebugTabs:function DebugTabs(){},LibraryList:function LibraryList(){},libraryGo(){},canLibraryGo:()=>true,RunBar:function RunBar(){},
  cache:{tab:'Debugger',debugPage:'Control',debugEngine:'Host x86',address:'0x400000',value:'10',kind:'i32',instructions:[],message:'',selectedPID:0,pointerDepth:3,pointerOffset:0x1000,pointerBudget:128,pointerScan:null},
  tabs:['Debugger','Cheats','Pointers','Patches'],pointerOptions:[0x100,0x400,0x1000,0x4000,0x10000],
  SP_REACT:{Fragment:'Fragment',createElement,useRef(initial){const at=counter++;
    if(!(at in states))states[at]={current:initial};return states[at];}},
  useState(initial){let i=counter++;if(!(i in states))states[i]=initial;
    return [states[i],next=>{states[i]=typeof next==='function'?next(states[i]):next}];},
  useEffect(){},
  PanelSectionRow:'PanelSectionRow',Focusable:'Focusable',RPQuickSwitch:function RPQuickSwitch(){},RunBar:function RunBar(){},
  NativeARM64Panel:function NativeARM64Panel(){},
  Act:function Act(){},Field:function Field(){},TabArrow:function TabArrow(){},ActionGrid:function ActionGrid(){},
  compactStyles:'',GamepadButton:{CANCEL:2},dispatchToolsTrigger:()=>false,
  ask:async()=>({ok:false}),guestAsk:async()=>({ok:false}),saveTools:()=>Promise.resolve({ok:true}),
  loadSaved:()=>Promise.resolve({ok:false}),loadPointerLibrary:()=>Promise.resolve({ok:true,chains:[]}),
  savePointerLibrary:()=>Promise.resolve({ok:true}),resetAll:()=>Promise.resolve({ok:true}),
  $globalState:{resetScan(){}},WeakSet,console,setInterval,clearInterval
};
vm.runInNewContext(code.slice(start,end)+'\nthis.component=MaloryTools;',ctx);
const render=(edenTarget=null)=>{counter=0;return ctx.component({process:null,edenTarget});};
const nodes=root=>root==null||typeof root!=='object'?[]:[root,...(root.children||[]).flatMap(nodes)];
let tree=render();
const switches=()=>nodes(tree).filter(x=>x.type===ctx.RPQuickSwitch);
// alpha.59: Watch / Code moved from a second switch to the shared DebugTabs (kit.tsx); alpha.68 updates this test.
const pages=()=>nodes(tree).find(x=>x.type===ctx.DebugTabs);
assert.equal(switches().length,1,'architecture selector is visible without any Eden X action');
assert(pages(),'shared Watch / Code tabs are shown');
// v0.8 Bench: PC x86 is listed first (default engine), Switch ARM64 second.
assert.deepEqual(Array.from(switches()[0].props.choices,x=>x.id),['Host x86','Guest ARM64','Azahar ARM11']);
assert.equal(switches()[0].props.selected,'Host x86');
assert.equal(pages().props.value,'Watch');
assert(nodes(tree).some(x=>x.props.text==='Start watch'),'x86 tracing is available directly from Watchpoint');
assert(!nodes(tree).some(x=>x.type===ctx.NativeARM64Panel),'legacy guest panel is no longer mounted');
pages().props.onChange('code');
tree=render();
assert(nodes(tree).some(x=>x.props.text==='Disassemble'));
assert(nodes(tree).some(x=>x.props.text==='Show all registers'));
assert(nodes(tree).some(x=>x.props.text==='Next 10 ↓')===false,'paging controls appear once code has been disassembled');
assert(!nodes(tree).some(x=>x.props.text==='Disassemble 30 ARM64'));
switches()[0].props.onSelect('Guest ARM64');
tree=render();
assert(nodes(tree).some(x=>x.props.text==='Start watch'),
  'ARM64 Watchpoint available directly before selecting any Eden memory hit');
pages().props.onChange('code');
tree=render();
assert(nodes(tree).some(x=>x.props.text==='Disassemble'),
  'ARM64 Disassembler available before X');
switches()[0].props.onSelect('Host x86');
tree=render();
const edenTarget={pid:28615,backing_offset:'+0x143612490',live_raw_hex:'AABBCCDD',tab:'Debugger'};
pages().props.onChange('watch');
tree=render(edenTarget);
assert(!nodes(tree).some(x=>x.type===ctx.NativeARM64Panel),
  'Host x86 Watch keeps its own debugger, without redundant trace panes');
assert(nodes(tree).some(x=>x.props.text==='Start watch'),
  'normal Windows-game-style host watchpoints remain intact');
let tabs=nodes(tree).filter(x=>x.type===ctx.RPQuickSwitch);
assert.equal(tabs.length,1,'Eden handoff preserves the architecture selector');
assert.deepEqual(Array.from(tabs[0].props.choices,x=>x.id),['Host x86','Guest ARM64','Azahar ARM11']);
tabs[0].props.onSelect('Guest ARM64');
tree=render(edenTarget);
assert(nodes(tree).some(x=>x.props.text==='Start watch'),'native ARM64 guest watchpoints are available');
assert(!nodes(tree).some(x=>x.type===ctx.NativeARM64Panel),'obsolete guest panel remains retired');
tabs=nodes(tree).filter(x=>x.type===ctx.RPQuickSwitch);
pages().props.onChange('code');
tree=render(edenTarget);
assert(nodes(tree).some(x=>x.props.text==='Disassemble'));
assert(nodes(tree).some(x=>x.props.text==='Send code address to Watch'));
assert(!nodes(tree).some(x=>x.props.text==='Start watch'),'one ARM64 pane displayed at a time');
console.log('PASS compiled Tools mounts unified x86 and ARM64 Watchpoint / Disassembler tabs');
