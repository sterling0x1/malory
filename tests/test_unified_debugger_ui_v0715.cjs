/** Regression: x86 and ARM64 expose the same two-page debugger and compact register UI. */
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const code=require('./ui_source.cjs')();
const start=code.indexOf('function MaloryTools(');
const end=code.indexOf("const action = callable('malory_address_action')",start);
const glossStart=code.indexOf('const x86Arm64Idea =');
const glossEnd=code.indexOf('// Each ARM64 Wn',glossStart);
assert(start>0&&end>start&&glossStart>0&&glossEnd>glossStart);
const createElement=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(x=>x!==false&&x!=null)});
const instructions=Array.from({length:26},(_,i)=>({
  address:'0x'+(0x400000+i*4).toString(16).toUpperCase(),bytes:'90909090',mnemonic:'nop',size:4
}));
const calls=[],states=[],effects=[],traceEvents=[];let cursor=0;
const ctx={QuickActions:'QuickActions',SharedActionGrid:'SharedActionGrid',EditorTools:'EditorTools',
  PatchFooter:'PatchFooter',PatchStep:'PatchStep',EditFormat:'EditFormat',LibraryList:function LibraryList(){},libraryGo(){},canLibraryGo:()=>true,DebugTabs:function DebugTabs(){},RunBar:function RunBar(){},
  cache:{tab:'Debugger',debugPage:'Watch',debugEngine:'Host x86',address:'0x400000',watchAddress:'0x1234',
    value:'100',kind:'i32',instructions,message:'',selectedPID:740,pointerDepth:3,
    pointerOffset:0x1000,pointerBudget:128,pointerScan:null},
  tabs:['Debugger','Cheats','Pointers','Patches'],pointerOptions:[0x100,0x400,0x1000,0x4000,0x10000],
  SP_REACT:{Fragment:'Fragment',createElement,useRef(initial){const i=cursor++;if(!(i in states))states[i]={current:initial};return states[i];}},
  useState(initial){const i=cursor++;if(!(i in states))states[i]=initial;
    return [states[i],next=>{states[i]=typeof next==='function'?next(states[i]):next}];},
  useEffect(effect){effects.push(effect)},
  PanelSectionRow:'PanelSectionRow',Focusable:'Focusable',DialogButton:'DialogButton',RPQuickSwitch:function RPQuickSwitch(){},DebugTabs:function DebugTabs(){},RunBar:function RunBar(){},
  Act:function Act(){},Field:function Field(){},TabArrow:function TabArrow(){},ActionGrid:function ActionGrid(){},
  compactStyles:'',GamepadButton:{CANCEL:2},dispatchToolsTrigger:()=>false,
  ask:async(action,args)=>{calls.push([action,args]);
    if(action==='debug_attach')return {ok:true,result:{pid:740}};
    if(action==='code_instruction_preview')return {ok:true,result:{address:args.address,before:'8945FC90',after:args.text.replace(/\s/g,'')}};
    if(action==='code_instruction_patch'){ctx.__patchedAt=args.address;return {ok:true,result:{address:args.address,verified:true}};}
    if(action==='disasm'&&ctx.__patchedAt&&args.address===ctx.__patchedAt)return {ok:true,result:Array.from({length:10},(_,i)=>({
      address:'0x'+(Number(BigInt(args.address))+i*4).toString(16).toUpperCase(),bytes:'90909090',mnemonic:'nop',size:4}))};
    if(action==='pc_patch_save')return {ok:true,result:{patch:{id:'p1',name:args.name,address:args.address,before:args.before,after:args.after},patches:[]}};
    if(action==='pc_patch_list')return {ok:true,result:{patches:[]}};
    if(action==='debug_state')return {ok:true,result:{pid:740,watchpoints:{0:{address:0x1234,length:4,mode:'write',hits:0}}}};
    if(action==='watch_set')return {ok:true,result:{armed:true}};
    if(action==='debug_events')return {ok:true,result:traceEvents.slice()};
    if(action==='debug_regs')return {ok:true,result:{registers:{RAX:'0x0000000010000002',RIP:'0x1234',R8:'0xFFFF'}}};
    if(action==='disasm_before'&&args.address==='0x400000')return {ok:true,result:Array.from({length:10},(_,i)=>({
      address:'0x'+(0x3fffd8+i*4).toString(16).toUpperCase(),bytes:'90909090',mnemonic:'nop',size:4}))};
    if(action==='disasm_before'&&args.address==='0x400020')return {ok:true,result:Array.from({length:5},(_,i)=>({
      address:'0x'+(0x40000C+i*4).toString(16).toUpperCase(),bytes:'90909090',mnemonic:'nop',size:4}))};
    if(action==='disasm'&&args.address==='0x400068')return {ok:true,result:Array.from({length:10},(_,i)=>({
      address:'0x'+(0x400068+i*4).toString(16).toUpperCase(),bytes:'90909090',mnemonic:'nop',size:4}))};
    return {ok:true,result:[]};
  },
  guestAsk:async()=>({ok:false}),saveTools:()=>Promise.resolve({ok:true}),
  loadSaved:()=>Promise.resolve({ok:false}),loadPointerLibrary:()=>Promise.resolve({ok:true,chains:[]}),
  savePointerLibrary:()=>Promise.resolve({ok:true}),resetAll:()=>Promise.resolve({ok:true}),
  $globalState:{resetScan(){}},WeakSet,console,setInterval,clearInterval,BigInt
};
ctx.shortIdea=x=>String(x).split(' ')[0].toLowerCase();
vm.runInNewContext(code.slice(glossStart,glossEnd)+code.slice(start,end)+'\nthis.component=MaloryTools;',ctx);
const render=()=>{cursor=0;return ctx.component({process:null,edenTarget:null,game:{appid:1245620}})};
const nodes=root=>root==null||typeof root!=='object'?[]:[root,...(root.children||[]).flatMap(nodes)];
const action=(tree,label)=>nodes(tree).find(n=>n.props.text===label);
const codeRow=(tree,address)=>nodes(tree).find(n=>n.type==='DialogButton' &&
  n.props.className?.includes('rp-disasm-insn') && nodes(n).some(x=>x.children.includes(address)));
const switchAt=(tree,index)=>nodes(tree).filter(n=>n.type===ctx.RPQuickSwitch || n.type===ctx.DebugTabs).map(n=>n.type===ctx.DebugTabs ? {...n,props:{...n.props, choices:[{id:'Watch'},{id:'Code'},{id:'Patches'}],onSelect:id=>n.props.onChange(id.toLowerCase())}} : n)[index];
const tick=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
  let tree=render();
  assert.deepEqual(Array.from(switchAt(tree,1).props.choices,c=>c.id),['Watch','Code','Patches']);
  assert(action(tree,'Start watch'),'x86 has ARM64-style one-click watchpoint');
  assert.deepEqual(Array.from(nodes(tree).find(n=>n.type==='EditFormat'&&n.props.label==='Watch kind').props.options,x=>x.id),['write','access'],'x86 offers only supported watch modes');
  assert(action(tree,'Show all registers'),'register reader is on Watchpoint');
  assert(!action(tree,'Arm write watchpoint'),'legacy four-pane UI is gone');
  action(tree,'Start watch').props.click();
  await tick();await tick();
  assert(calls.some(([name])=>name==='debug_attach'),'find writes attaches debugger when needed');
  assert(calls.some(([name,args])=>name==='watch_set'&&args.mode==='write'&&args.address==='0x1234'));
  tree=render();
  action(tree,'Advanced controls ▾').props.click();tree=render();
  action(tree,'Read current registers').props.click();
  await tick();tree=render();
  action(tree,'Show all registers').props.click();tree=render();
  const text=nodes(tree).flatMap(n=>n.children).filter(x=>typeof x==='string').join(' ');
  assert(text.includes('EAX: 268435458'),'64-bit x86 register shows the compact 32-bit alias in decimal');
  assert(text.includes('RIP'),'instruction pointer is in the same reader');
  // v0.8: register-row layout lives in the Bench theme.
  const theme=fs.readFileSync(path.join(__dirname,'../ui/src/theme.ts'),'utf8');
  assert(/\.rp-register-line \{[^}]*flex-wrap: nowrap;[^}]*white-space: nowrap;/.test(theme),
    'all register values must stay on one compact horizontal row');
  assert(action(tree,'Copy register snapshot'));
  assert(action(tree,'Set breakpoint')&&action(tree,'Step x86 instruction')&&action(tree,'Reset debugger'),
    'manual x86 controls remain available without a separate tab');
  switchAt(tree,1).props.onSelect('Code');tree=render();
  assert(action(tree,'Disassemble'));
  assert(codeRow(tree,'0x400000'));
  assert(nodes(codeRow(tree,'0x400000')).some(n=>n.props.className==='rp-disasm-bytes'&&n.children.includes('90 90 90 90')),
    'native PC shares the compact three-column instruction row');
  assert(!codeRow(tree,'0x400028'),'only 10 rows are focusable at once');
  assert(!action(tree,'↑ Previous 10').props.disabled,'can go above the initial x86 RIP on demand');
  action(tree,'↑ Previous 10').props.click();await tick();await tick();tree=render();
  assert(calls.some(([name,args])=>name==='disasm_before'&&args.address==='0x400000'));
  assert(codeRow(tree,'0x3FFFD8'),'on-demand backward x86 page is shown');
  action(tree,'Next 10 ↓').props.click();tree=render();
  assert(codeRow(tree,'0x400000'),'next page returns to the cached RIP without another read');
  action(tree,'Next 10 ↓').props.click();tree=render();
  assert(codeRow(tree,'0x400028'));
  codeRow(tree,'0x400028').props.onClick();tree=render();
  assert(nodes(tree).some(n=>n.props.className==='rp-pointer-note'&&n.children.includes('arm64: ')),
    'x86 hints are available inside the selected instruction details');
  assert(nodes(tree).some(n=>n.type==='EditFormat')&&nodes(tree).some(n=>n.type==='EditFormat' && n.props.value==='hex')&&action(tree,'Send to Watch'),
    'inline editor mirrors ARM64 instruction actions');
  codeRow(tree,'0x400028').props.onClick();tree=render();
  assert(!nodes(tree).some(n=>n.type==='EditFormat')&&!nodes(tree).some(n=>n.type==='EditFormat' && n.props.value==='hex'),
    'pressing A again on the selected x86 instruction collapses its editor');
  codeRow(tree,'0x400028').props.onClick();tree=render();
  assert(nodes(tree).some(n=>n.type==='EditFormat'),'pressing A once more reopens the editor');
  assert(!action(tree,'Load next 30 ↓'),'old 30-instruction fetch has been removed');
  action(tree,'Next 10 ↓').props.click();tree=render();
  assert(codeRow(tree,'0x400050'),'the partially populated last cached page is accessible');
  action(tree,'Next 10 ↓').props.click();await tick();await tick();tree=render();
  assert(codeRow(tree,'0x400068'),'the next block starts at the previous instruction end');
  assert(!codeRow(tree,'0x400028'),'page advances to the newly fetched block');
  assert(calls.some(([name,args])=>name==='disasm'&&args.address==='0x400068'&&args.limit===10),
    'requests only 10 subsequent x86 instructions');
  switchAt(tree,0).props.onSelect('Guest ARM64');tree=render();
  assert.deepEqual(Array.from(switchAt(tree,1).props.choices,c=>c.id),['Watch','Code','Patches']);
  assert(action(tree,'Start watch'));
  switchAt(tree,1).props.onSelect('Code');tree=render();
  assert(action(tree,'Disassemble'),'ARM64 retains the same disassembler destination');
  switchAt(tree,0).props.onSelect('Host x86');tree=render();
  switchAt(tree,1).props.onSelect('Watch');tree=render();
  action(tree,'Start watch').props.click();await tick();await tick();
  traceEvents.push({sequence:8,kind:'watchpoint',rip:'0x400020',tid:987,
    address:'0x1234',registers:{rax:'0x36B',rip:'0x400020',r8:'0x500'}});
  tree=render();
  const autoRefresh=effects.findLast(e=>e.toString().includes("ask('debug_events'"));
  assert(autoRefresh,'watchpoint history refresh was mounted');
  const unsubscribe=autoRefresh();
  await tick();await tick();
  tree=render();
  assert(action(tree,'Disassemble'),'watchpoint automatically navigates to Code');
  const foundText=nodes(tree).flatMap(n=>n.children).filter(x=>typeof x==='string').join(' ');
  assert(foundText.includes('0x36B'),'hit-time RAX snapshot is shown without manual reading');
  assert(calls.some(([name,args])=>name==='disasm'&&args.address==='0x400020'),
    'disassembler opens automatically at captured hit RIP');
  const hitRows=nodes(tree).filter(n=>n.type==='DialogButton'&&n.props.className?.includes('rp-disasm-insn'));
  assert(hitRows.length>=5&&hitRows[4].props.className.includes(' hit')&&
      nodes(hitRows[4]).some(n=>n.children.includes('0x40001C')),
    'the likely accessing x86 instruction is fifth and marked approximate (RIP points after the access)');
  assert(/setGuestSelectedCode\((prev|previous)=>\1\?\.address===row\.address\?null:row\)/.test(code),
    'the guest GDB ARM64 row also toggles closed on the second A press');
  unsubscribe?.();
  // alpha.24: a writer the backend checked against the registers wins over the reverse-decoded guess.
  traceEvents.push({sequence:9,kind:'watchpoint',rip:'0x400020',tid:987,address:'0x1234',registers:{rip:'0x400020'},
    writer:{address:'0x400018',mnemonic:'mov dword ptr [rip+0x10], 0x3',size:8,verified:true,written:'0x1234',written_size:4,
      note:'This instruction wrote 0x1234 (4 bytes): checked with the captured registers.'}});
  tree=render();switchAt(tree,1).props.onSelect('Watch');tree=render();
  const again=effects.findLast(e=>e.toString().includes("ask('debug_events'"));
  const stop2=again();await tick();await tick();tree=render();
  const card=nodes(tree).flatMap(n=>n.children).filter(x=>typeof x==='string').join(' ');
  assert(card.includes('✓ 0x400018 mov dword ptr [rip+0x10], 0x3 — This instruction wrote 0x1234'),'hit card names the checked writer');
  action(tree,'Show hit history (2)').props.click();tree=render();
  assert(action(tree,'#9 · 0x400020 · ✓ writer checked'),'hit list marks a checked writer');
  action(tree,'#9 · 0x400020 · ✓ writer checked').props.click();for(let i=0;i<4;i++)await tick();tree=render();
  const rows2=nodes(tree).filter(n=>n.type==='DialogButton'&&n.props.className?.includes('rp-disasm-insn'));
  const marked=rows2.find(r=>r.props.className.includes(' hit'));
  assert(marked&&nodes(marked).some(n=>n.children.includes('0x400018')),'the verified writer is the highlighted row');
  const text2=nodes(tree).flatMap(n=>n.children).filter(x=>typeof x==='string').join(' ');
  assert(text2.includes('Watchpoint: verified writer.'),'status says the writer was checked');
  stop2?.();
  tree=render();switchAt(tree,1).props.onSelect('Code');tree=render();
  const anyRow=nodes(tree).find(n=>n.type==='DialogButton'&&n.props.className?.includes('rp-disasm-insn'));
  anyRow.props.onClick();tree=render();
  assert(action(tree,'Apply NOP'),'one-press Apply NOP on the PC disassembler');
  assert(action(tree,'Open in Memory'),'PC code line opens in Memory');
  action(tree,'Apply NOP').props.click();for(let i=0;i<6;i++)await tick();
  const pv=calls.filter(([n])=>n==='code_instruction_preview').at(-1);
  assert(pv&&pv[1].mode==='hex'&&pv[1].text==='90 90 90 90','NOP fills every byte of the x86 instruction');
  assert(calls.some(([n,a])=>n==='code_instruction_patch'&&a.after==='90909090'),'and is written through the verified patch');
  tree=render();
  assert(action(tree,'Save as patch'),'an applied PC patch can be saved');
  action(tree,'Save as patch').props.click();for(let i=0;i<4;i++)await tick();
  const sv=calls.filter(([n])=>n==='pc_patch_save').at(-1);
  assert(sv&&sv[1].appid==='1245620'&&sv[1].after==='90909090'&&sv[1].before==='8945FC90','saves the verified before/after bytes for this game');
  console.log('PASS parity, automatic hit-to-disassembly/registers, single-line register UI and compact editing');
})().catch(err=>{console.error(err);process.exitCode=1});
