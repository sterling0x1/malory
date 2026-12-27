/** The shipped build moves a *guest PC*, not a host memory alias, both ways. */
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const source=require('./ui_source.cjs')();
const start=source.indexOf('function MaloryTools(');
const end=source.indexOf("const action = callable('malory_address_action')",start);
assert(start>0&&end>start);

const state=[];
let hook=0;
const clipboard=[];
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(x=>x!=null&&x!==false)});
const ctx={QuickActions:'QuickActions',SharedActionGrid:'SharedActionGrid',EditorTools:'EditorTools',
  PatchFooter:'PatchFooter',PatchStep:'PatchStep',EditFormat:'EditFormat',LibraryList:function LibraryList(){},libraryGo(){},canLibraryGo:()=>true,RunBar:function RunBar(){},
  cache:{tab:'Debugger',debugPage:'Watch',debugEngine:'Guest ARM64',address:'0x400000',value:'100',kind:'i32',
    instructions:[],message:'',selectedPID:0,pointerDepth:3,pointerOffset:4096,pointerBudget:128,pointerScan:null},
  tabs:['Debugger','Cheats','Pointers','Patches'],pointerOptions:[256,1024,4096,16384,65536],
  SP_REACT:{Fragment:'Fragment',createElement:el,useRef(initial){const at=hook++;
    if(!(at in state))state[at]={current:initial};return state[at];}},
  useState(initial){const at=hook++;if(!(at in state))state[at]=initial;
    return [state[at],next=>{state[at]=typeof next==='function'?next(state[at]):next}];},
  useEffect(){},
  PanelSectionRow:'PanelSectionRow',Focusable:'Focusable',DialogButton:'DialogButton',RPQuickSwitch:'Switch',DebugTabs:'DebugTabs',RunBar:'RunBar',
  Act:'Act',Field:'Field',TabArrow:'TabArrow',ActionGrid:'ActionGrid',
  compactStyles:'',GamepadButton:{CANCEL:2},dispatchToolsTrigger:()=>false,
  ask:async()=>({ok:false}),guestAsk:async()=>({ok:false}),saveTools:()=>Promise.resolve({ok:true}),
  loadSaved:()=>Promise.resolve({ok:false}),loadPointerLibrary:()=>Promise.resolve({ok:true,chains:[]}),
  savePointerLibrary:()=>Promise.resolve({ok:true}),resetAll:()=>Promise.resolve({ok:true}),
  instructionHint:()=>null,shortIdea:x=>x,
  $globalState:{resetScan(){}},WeakSet,console,setInterval,clearInterval,
  navigator:{clipboard:{writeText:async value=>{clipboard.push(value)}}}
};
vm.runInNewContext(source.slice(start,end)+'\nthis.Component=MaloryTools;',ctx);
const target={pid:765,tab:'Trace',backing_offset:'+0x143612490',
  address:'0x7F47DBE00000',watch_addresses:['0x7F47DBE00000'],live_raw_hex:'AABBCCDD',width:4};
const render=()=>{hook=0;return ctx.Component({process:null,edenTarget:target})};
const all=root=>root==null||typeof root!=='object'?[]:[root,...(root.children||[]).flatMap(all)];
const action=(tree,label)=>all(tree).find(node=>node.type==='Act'&&node.props.text===label);

let tree=render();
// The real X handoff changes the engine to ARM64 in the restore effect;
// this headless renderer intentionally does not run React effects.
state[2]='Guest ARM64';
// Guest status is the fourteenth useState hook in the component. This fake GDB
// capture models a completed one-shot watchpoint without making any socket calls.
state[13]={connected:true,state:'running',trace:{id:7,state:'hit',address:'0x143612490',
  capture:{pc:'0x7100',instructions:[{address:'0x7100',bytes:'1F2003D5',mnemonic:'nop'}],decoder:'capstone'}}};
tree=render();
assert(action(tree,'Open hit in Disassembler'));
assert(action(tree,'Copy hit PC'));
action(tree,'Open hit in Disassembler').props.click();
tree=render();
assert.equal(state[1],'Code');
assert.equal(state[18],'0x7100');
assert(action(tree,'Copy last hit PC'));
assert(action(tree,'Send code address to Watch'));
action(tree,'Copy last hit PC').props.click();
assert.deepEqual(clipboard,['0x7100']);
action(tree,'Send code address to Watch').props.click();
tree=render();
assert.equal(state[1],'Watch');
assert.equal(state[19],'0x7100');
assert(action(tree,'Start watch'));
console.log('PASS bundled ARM64 Watchpoint → Disassembler → Watchpoint routes true guest PCs');
