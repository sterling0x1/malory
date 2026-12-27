/** Check the shipped UI's controller-friendly asynchronous pointer workflow. */
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const code=require('./ui_source.cjs')();
const start=code.indexOf('function MaloryTools(');
const end=code.indexOf("const action = callable('malory_address_action')",start);
assert(start>0&&end>start);
const states=[],effects=[],calls=[];let cursor=0;
const createElement=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(x=>x!==false&&x!=null)});
let remote={state:'idle'};
const ctx={QuickActions:'QuickActions',EditFormat:'EditFormat',LibraryList:function LibraryList(){},libraryGo(){},canLibraryGo:()=>true,RunBar:function RunBar(){},
  cache:{tab:'Pointers',debugPage:'Watch',debugEngine:'Host x86',address:'0xABCDEF',watchAddress:'0x400000',
    value:'100',kind:'i32',instructions:[],message:'',selectedPID:740,pointerDepth:3,
    pointerOffset:0x1000,pointerBudget:128,pointerWidth:8,pointerScan:null},
  tabs:['Debugger','Cheats','Pointers','Patches'],pointerOptions:[0x100,0x400,0x1000,0x4000,0x10000],
  chainId:c=>`${c.module_path}:${c.module_offset}:${c.offsets.join(',')}`,
  SP_REACT:{Fragment:'Fragment',createElement,useRef(initial){const i=cursor++;if(!(i in states))states[i]={current:initial};return states[i];}},
  useState(initial){const i=cursor++;if(!(i in states))states[i]=initial;return [states[i],value=>{states[i]=typeof value==='function'?value(states[i]):value}];},
  useEffect(effect){effects.push(effect)},
  PanelSectionRow:'PanelSectionRow',Focusable:'Focusable',RPQuickSwitch:function(){},
  Act:function(){},Field:function(){},TabArrow:function(){},ActionGrid:function(){},
  compactStyles:'',GamepadButton:{CANCEL:2},dispatchToolsTrigger:()=>false,
  ask:async(action,args)=>{calls.push([action,args]);
    if(action==='pointer_chain_start'){remote={state:'scanning',phase:'indexing',bytes_scanned:0};return {ok:true,result:remote};}
    if(action==='pointer_chain_status')return {ok:true,result:remote};
    if(action==='pointer_chain_cancel'){remote={state:'cancelled'};return {ok:true,result:remote};}
    return {ok:true,result:[]};},
  guestAsk:async()=>({ok:false}),saveTools:()=>Promise.resolve({ok:true}),loadSaved:()=>Promise.resolve({ok:false}),
  loadPointerLibrary:()=>Promise.resolve({ok:true,chains:[]}),savePointerLibrary:()=>Promise.resolve({ok:true}),
  resetAll:()=>Promise.resolve({ok:true}),$globalState:{resetScan(){}},WeakSet,console,setInterval:()=>1,clearInterval:()=>{},BigInt
};
vm.runInNewContext(code.slice(start,end)+'\nthis.component=MaloryTools;',ctx);
const render=()=>{cursor=0;return ctx.component({process:null,edenTarget:null})};
const nodes=root=>root==null||typeof root!=='object'?[]:[root,...(root.children||[]).flatMap(nodes)];
const action=(tree,label)=>nodes(tree).find(n=>n.props.text===label);
const tick=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
  let tree=render();
  assert(action(tree,'Pointer: 64-bit ▸'));
  action(tree,'Pointer: 64-bit ▸').props.click();tree=render();
  assert(action(tree,'Pointer: 32-bit ▸'));
  action(tree,'Find chains').props.click();await tick();tree=render();
  assert(calls.some(([name,args])=>name==='pointer_chain_start'&&args.pointer_size===4&&args.address==='0xABCDEF'));
  assert(action(tree,'Cancel scan'),'a live pointer scan has an accessible cancel button');
  const poll=effects.findLast(e=>e.toString().includes("ask('pointer_chain_status'"));
  assert(poll,'pointer progress polling is installed');
  remote={state:'done',result:{chains:[{module:'game.exe',module_path:'/games/game.exe',module_offset:'0x100',
    offsets:['0x18'],depth:1,target:'0xABCDEF',pointer_size:4}],bytes_scanned:1048576,
    eligible_bytes:2097152,indexed_pointers:1000,depth_scanned:3,truncated:true,reason:'read budget limited coverage'}};
  const stopPoll=poll();await tick();await tick();tree=render();
  const text=nodes(tree).flatMap(n=>n.children).filter(v=>typeof v==='string').join(' ');
  assert(text.includes('anchored'),'result renders after background scan completes');
  assert(text.includes('read budget limited coverage'),'limited coverage is visible, not hidden');
  assert(!action(tree,'Cancel scan'),'scan finished');
  stopPoll?.();
  console.log('PASS pointer width switch, asynchronous scan, cancel, progress/result coverage');
})().catch(e=>{console.error(e);process.exitCode=1});
