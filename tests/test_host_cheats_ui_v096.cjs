/** Check the shipped UI's controller-friendly asynchronous pointer workflow. */
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const code=require('./ui_source.cjs')();
const start=code.indexOf('function MaloryTools(');
const end=code.indexOf("const action = callable('malory_address_action')",start);
assert(start>0&&end>start);
const states=[],effects=[],calls=[];let cursor=0;
const createElement=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(x=>x!==false&&x!=null)});
let remote={state:'idle'};
let saved=[{id:'a1',name:'Saved 0x400000',address:'0x400000',type:'i32',value:'100',freeze:false}];
let frozenRunning=false;
const ctx={QuickActions:'QuickActions',EditFormat:'EditFormat',LibraryList:function LibraryList(){},libraryGo(){},canLibraryGo:()=>true,RunBar:function RunBar(){},
  cache:{tab:'Cheats',debugPage:'Watch',debugEngine:'Host x86',address:'0xABCDEF',watchAddress:'0x400000',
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
    if(action==='cheats')return {ok:true,result:saved.map(c=>({...c}))};
    if(action==='freeze_status')return {ok:true,result:{running:frozenRunning}};
    if(action==='cheat_set'){const i=saved.findIndex(c=>c.id===args.cheat.id);if(i<0)saved.push(args.cheat);else saved[i]=args.cheat;return {ok:true,result:{}};}
    if(action==='cheat_delete'){saved=saved.filter(c=>c.id!==args.id);return {ok:true,result:{}};}
    if(action==='freeze_start'){frozenRunning=true;return {ok:true,result:{running:true}};}
    if(action==='freeze_stop'){frozenRunning=false;return {ok:true,result:{running:false}};}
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
  const load=effects.findLast(e=>e.toString().includes('reloadCheats'));
  assert(load,'the Cheats page loads saved cheats when it opens');
  load();await tick();await tick();tree=render();
  const list=t=>nodes(t).find(n=>n.type&&n.type.name==='LibraryList');
  assert(list(tree),'saved cheats use the shared Library list');
  assert.deepEqual(JSON.parse(JSON.stringify(list(tree).props.items.map(i=>[i.name,i.sub,i.on]))),[['Saved 0x400000','0x400000 · i32 = 100',false]]);
  assert(!action(tree,'List saved cheats')&&!action(tree,'Start freeze manager')&&!action(tree,'Save cheat entry'),'old form buttons are gone');
  assert(action(tree,'Advanced ▾'),'manual entry and profiles are tucked under Advanced');
  assert(!nodes(tree).some(n=>n.type==='pre'),'no raw JSON on the page');
  list(tree).props.onToggle(list(tree).props.items[0]);await tick();await tick();await tick();tree=render();
  assert(calls.some(([n,a])=>n==='cheat_set'&&a.cheat.freeze===true),'A freezes the cheat');
  assert(calls.some(([n])=>n==='freeze_start'),'and starts the freezer for the user');
  assert.equal(list(tree).props.items[0].on,true,'the row shows ON');
  assert(action(tree,'Freezer: ON · stop'));
  const menu=[...list(tree).props.menu(list(tree).props.items[0]).map(m=>m.label)];
  assert.deepEqual(menu,['Go to address in Memory','Change value','Rename','Delete'],'X menu: only what applies to a value');
  list(tree).props.onRename(list(tree).props.items[0],'Gold');await tick();await tick();await tick();tree=render();
  assert(calls.some(([n,a])=>n==='cheat_set'&&a.cheat.name==='Gold'),'Rename saves the name');
  list(tree).props.menu(list(tree).props.items[0]).find(m=>m.label==='Delete').onClick();await tick();await tick();await tick();tree=render();
  assert(calls.some(([n,a])=>n==='cheat_delete'&&a.id==='a1'));
  assert(!list(tree),'deleted cheats leave the list');
  console.log('PASS host Cheats page: shared Library list, A freeze, X menu (go to, rename, delete), advanced entry');
})().catch(e=>{console.error(e);process.exitCode=1});
