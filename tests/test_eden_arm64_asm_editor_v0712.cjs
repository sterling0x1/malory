/** The delivered Game Mode bundle exposes a guest-only ASM editor and restore. */
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const code=require('./ui_source.cjs')();
const start=code.indexOf('function MaloryTools(');
const end=code.indexOf("const action = callable('malory_address_action')",start);
assert(start>0&&end>start);

const state=[];
let hook=0;
const calls=[];
let memory='1F2003D5';
let running=true;
let patched=false;
let mismatched=false;
const savedPatches=[];
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(x=>x!=null&&x!==false)});
const ctx={QuickActions:'QuickActions',SharedActionGrid:'SharedActionGrid',EditorTools:'EditorTools',
  PatchFooter:'PatchFooter',PatchStep:'PatchStep',EditFormat:'EditFormat',DebugTabs:function DebugTabs(){},LibraryList:function LibraryList(){},libraryGo(){},canLibraryGo:()=>true,RunBar:function RunBar(){},
  cache:{tab:'Debugger',debugPage:'Code',debugEngine:'Guest ARM64',address:'0x400000',value:'100',kind:'i32',
    instructions:[],message:'',selectedPID:0,pointerDepth:3,pointerOffset:4096,pointerBudget:128,pointerScan:null},
  tabs:['Debugger','Cheats','Pointers','Patches'],pointerOptions:[256,1024,4096,16384,65536],
  SP_REACT:{Fragment:'Fragment',createElement:el,useRef(initial){const at=hook++;
    if(!(at in state))state[at]={current:initial};return state[at];}},
  useState(initial){const at=hook++;if(!(at in state))state[at]=initial;
    return [state[at],value=>{state[at]=typeof value==='function'?value(state[at]):value}];},
  useEffect(){},PanelSectionRow:'PanelSectionRow',Focusable:'Focusable',DialogButton:'DialogButton',RPQuickSwitch:'Switch',RunBar:'RunBar',
  Act:'Act',Field:'Field',TabArrow:'TabArrow',ActionGrid:'ActionGrid',
  compactStyles:'',GamepadButton:{CANCEL:2},dispatchToolsTrigger:()=>false,
  ask:async(action,args)=>{
    calls.push(['host_'+action,args]);
    if(action==='debug_state')return {ok:true,result:{pid:1234}};
    if(action==='debug_detach')return {ok:true};
    return {ok:false};
  },
  guestAsk:async(action,args)=>{
    calls.push([action,args]);
    if(action==='status'||action==='pause'||action==='continue'){
      if(action==='pause')running=false;
      if(action==='continue')running=true;
      return {ok:true,result:{connected:true,state:running?'running':'stopped',patches:patched?['0x7100']:[],trace:{state:'idle'}}};
    }
    if(action==='disassemble'){
      const at=args.address==='PC'?0x7100:Number(BigInt(args.address));
      return {ok:true,result:{address:`0x${at.toString(16).toUpperCase()}`,decoder:'Capstone',instructions:
        Array.from({length:30},(_,i)=>({address:`0x${(at+i*4).toString(16).toUpperCase()}`,
          bytes:'1F2003D5',mnemonic:'nop'}))}};
    }
    if(action==='patch_preview')return {ok:true,result:{address:'0x7100',token:'preview-token',
      before:memory,after:'C0035FD6',before_word:'0xD503201F',after_word:'0xD65F03C0',
      before_asm:'nop',after_asm:'ret'}};
    if(action==='patch_apply'){
      assert.equal(args.token,'preview-token');
      patched=true;memory='C0035FD6';
      return {ok:true,result:{after:memory,mnemonic:'ret',patched:true}};
    }
    if(action==='patch_restore'){
      patched=false;memory='1F2003D5';
      return {ok:true,result:{after:memory,mnemonic:'nop',restored:true}};
    }
    if(action==='disconnect')return {ok:true,result:{connected:false,state:'disconnected',patches:[],trace:{state:'idle'}}};
    return {ok:false,error:'Unknown test call'};
  },
  savedArm64Ask:async(action,args)=>{
    calls.push(['saved_'+action,args]);
    if(action==='list')return {ok:true,result:{patches:savedPatches,directory:'/test/arm64-patches'}};
    if(action==='profile')return {ok:true,result:{connected:true,program_id:'0x0100000000010000',
      patches:savedPatches.map(row=>({...row,state:mismatched?'mismatch':patched?'enabled':'disabled'}))}};
    if(action==='save'){
      const record={id:'test-file',name:args.name,game:args.game,address:args.address,version:2,
        program_id:'0x0100000000010000',locator:{kind:'module',name:'Bravely.nss',offset:0,index:1,size:65536}};
      savedPatches.push(record);return {ok:true,result:record};
    }
    if(action==='apply'){patched=true;memory='C0035FD6';return {ok:true,result:{}};}
    if(action==='restore'){patched=false;memory='1F2003D5';return {ok:true,result:{}};}
    if(action==='delete'){
      const index=savedPatches.findIndex(row=>row.id===args.id);
      if(index<0)return {ok:false,error:'Patch file not found'};
      const [removed]=savedPatches.splice(index,1);
      return {ok:true,result:{id:removed.id,name:removed.name,deleted:true}};
    }
    return {ok:false,error:'Unknown saved patch action'};
  },
  saveTools:()=>Promise.resolve({ok:true}),loadSaved:()=>Promise.resolve({ok:false}),
  loadPointerLibrary:()=>Promise.resolve({ok:true,chains:[]}),
  savePointerLibrary:()=>Promise.resolve({ok:true}),resetAll:()=>Promise.resolve({ok:true}),
  $globalState:{resetScan(){}},WeakSet,console,setInterval,clearInterval,
  navigator:{clipboard:{writeText:async()=>{}}}
};
const formatStart=code.indexOf('const formatArm64Register =');
const formatEnd=code.indexOf('\nconst ask =',formatStart);
assert(formatStart>0&&formatEnd>formatStart);
const hints=fs.readFileSync(path.join(__dirname,'../ui/src/instruction-hints.js'),'utf8')
  .replace(/export function/g, 'function');
vm.runInNewContext(hints+'\n'+code.slice(formatStart,formatEnd)+'\n'+code.slice(start,end)+'\nthis.Component=MaloryTools;',ctx);
const render=()=>{hook=0;return ctx.Component({process:null});};
const all=root=>root==null||typeof root!=='object'?[]:[root,...(root.children||[]).flatMap(all)];
const libItem=(tree,state)=>{const l=all(tree).find(n=>n.type==='LibraryList'||n.type?.name==='LibraryList');const i=l&&l.props.items.find(x=>x.name==='My ARM64 patch'&&x.state===state);return i&&{list:l,item:i};};

const step = require('./bench_harness.cjs').createShell({components:true}).components.PatchStep;
const action=(tree,label)=>all(tree).map(node=>{
  if(node.type!=='PatchStep') return node;
  const btn=step(node.props);
  return {type:'Act',props:{text:btn.props.children,click:btn.props.onClick}};
}).find(node=>node.type==='Act'&&node.props.text===label);
const instruction=(tree,address)=>all(tree).find(node=>node.type==='DialogButton'&&
  node.props.className?.includes('rp-eden-insn')&&all(node).some(child=>
    child?.props?.className?.includes('rp-disasm-address')&&child.children.includes(address)));
const tick=async()=>{await new Promise(resolve=>setImmediate(resolve));};

(async()=>{
  render();
  state[2]='Guest ARM64';
  state[1]='Watch';
  state[13]={connected:true,state:'running',trace:{id:5,state:'hit',capture:{
    pc:'0x00000000822DF0F4',registers:{X0:'0x0000000000000000',X1:'0x0000000000000009',
      X2:'0x0000000000000005',X19:'0x0000000080010000',X20:'0x0000000000000005',
      X21:'0x0000000000000009',SP:'0x00000000700FF000',PC:'0x00000000822DF0F4'}}},patches:[]};
  let registerTree=render();
  assert(all(registerTree).some(n=>n.children?.includes('Registers at watchpoint hit')),
    'saved registers must be visible in Watch even after the game resumes');
  assert(!all(registerTree).some(n=>n.children?.includes('0x0000000000000009 · W1 dec 9')),
    'collapsed snapshot must not render a redundant quick register grid');
  action(registerTree,'Show all registers').props.click();
  registerTree=render();
  assert(action(registerTree,'Hide all registers'));
  assert(all(registerTree).some(n=>n.children?.includes('0x0000000000000009 · W1 dec 9')),
    'expanded snapshot must show all X/W register values once');
  state[1]='Code';
  registerTree=render();
  assert(all(registerTree).some(n=>n.children?.includes('Registers at watchpoint hit')),
    'saved register snapshot must also be accessible next to disassembly');
  state[13]={connected:true,state:'running',trace:{state:'idle'},patches:[]};
  state[15]=[{address:'0x7100',bytes:'1F2003D5',mnemonic:'nop'}];
  let tree=render();
  const codeRow=all(tree).find(n=>n.type==='DialogButton'&&n.props.className?.includes('rp-eden-insn'));
  assert(codeRow, 'Eden instructions use the same compact, focusable Values rows as Memory Browser');
  assert(all(codeRow).some(n=>n.props.className?.includes('rp-disasm-cells')),
    'each instruction uses a responsive address/bytes + full-width mnemonic layout');
  assert(all(codeRow).some(n=>n.props.className?.includes('rp-disasm-bytes')&&n.children.includes('1F 20 03 D5')),
    'four ARM64 instruction bytes appear in the right-hand column');
  const theme=fs.readFileSync(path.join(__dirname,'../ui/src/theme.ts'),'utf8');
  assert(theme.includes("grid-template-areas: 'address bytes' 'mnemonic mnemonic'")&&
    /\.rp8 \.rp-disasm-insn \{[^}]*height: auto !important/.test(theme),
    'ARM64 disassembly wraps complete instructions rather than truncating to 22px');
  assert.equal(codeRow.props['aria-pressed'],false);
  codeRow.props.onClick();
  tree=render();
  assert(all(tree).some(n=>n.props.className==='rp-instruction-hint'&&all(n).some(t=>
    t.children?.some?.(c=>String(c).includes('No operation')))),
    'selecting an ARM64 instruction shows its operation hint');
  assert(all(tree).some(n=>n.props.className==='rp-pointer-note'&&n.children?.includes('x86: ')),
    'ARM64 disassembler mirrors the x86 conceptual equivalent cheat sheet');
  assert(all(tree).some(n=>n.type==='DialogButton'&&n.props.className?.includes('rp-eden-insn')&&n.props['aria-pressed']),
    'selected ARM64 instruction expands its editor');
  assert(all(tree).some(n=>n.type==='EditFormat' && n.props.value==='asm'));
  assert(all(tree).some(n=>n.type==='EditFormat' && n.props.options[1].label==='Opcode hex'));
  action(tree,'Preview code').props.click();
  await tick();
  tree=render();
  assert(action(tree,'Apply patch'));
  action(tree,'Apply patch').props.click();
  await tick();
  tree=render();
  assert(action(tree,'Undo patch'));
  assert(action(tree,'Save as patch'));
  action(tree,'Save as patch').props.click();
  await tick();
  tree=render();
  assert.equal(savedPatches.length,1);
  action(tree,'Undo patch').props.click();
  await tick();
  tree=render();
  assert(!action(tree,'My ARM64 patch · Switch game'),'the saved patch list belongs to Tools → Patches');
  assert(action(tree,'Apply NOP'),'one-press Apply NOP on the Switch disassembler');
  assert(action(tree,'Open in Memory'),'Switch code line opens in Memory (guest space)');
  const before=calls.length;
  action(tree,'Apply NOP').props.click();
  for(let i=0;i<6;i++)await tick();
  tree=render();
  const nopCalls=calls.slice(before).map(c=>c[0]);
  assert(nopCalls.includes('patch_preview')&&nopCalls.includes('patch_apply'),'Apply NOP previews and applies in one press');
  assert.equal(calls.slice(before).find(c=>c[0]==='patch_preview')[1].text,'nop');
  action(tree,'Undo patch').props.click();
  for(let i=0;i<4;i++)await tick();
  tree=render();
  state[0]='Patches';
  tree=render();
  action(tree,'Refresh cheats').props.click();
  await tick();
  tree=render();
  assert(libItem(tree,'OFF'),'Switch cheats use the shared Library list');
  {const {list,item}=libItem(tree,'OFF');list.props.onToggle(item);}
  await tick();
  assert(patched);
  tree=render();
  assert(libItem(tree,'ON'));
  {const {list,item}=libItem(tree,'ON');list.props.onToggle(item);}
  await tick();
  assert(!patched);
  assert.equal(memory,'1F2003D5');
  mismatched=true;
  tree=render();
  action(tree,'Refresh cheats').props.click();
  await tick();
  tree=render();
  assert(libItem(tree,'CHECK').item.toggleDisabled,
    'a mismatching game-code fingerprint must not offer a one-click write');
  mismatched=false;
  assert.equal(calls.filter(([name])=>name==='pause').length,5);   // +2: Apply NOP and its Disable also pause safely
  assert.equal(calls.filter(([name])=>name==='continue').length,5);
  state[0]='Debugger';state[1]='Code';state[2]='Guest ARM64';
  tree=render();
  action(tree,'Disassemble').props.click();await tick();
  tree=render();
  assert(instruction(tree,'0x7100'));
  assert(action(tree,'Next 10 ↓'));
  assert(action(tree,'↑ Previous 10'),'manual upward paging remains available');
  action(tree,'Next 10 ↓').props.click();tree=render();
  assert(instruction(tree,'0x7128'),'next 10 cached instructions are selectable');
  assert(!instruction(tree,'0x7100'),'off-page instructions cannot trap D-pad focus');
  action(tree,'Next 10 ↓').props.click();tree=render();
  action(tree,'Next 10 ↓').props.click();await tick();
  tree=render();
  assert(instruction(tree,'0x7178'),'second scroll batch is available to select');
  assert(action(tree,'← Back to Watchpoint'),'there is always an explicit focus escape');
  action(tree,'↑ Previous 10').props.click();tree=render();
  action(tree,'↑ Previous 10').props.click();tree=render();
  action(tree,'↑ Previous 10').props.click();tree=render();
  assert(instruction(tree,'0x7100'),'first scan batch remains accessible by paging back');
  assert.equal(calls.filter(([name])=>name==='disassemble').at(-1)[1].address,'0x7178');
  state[0]='Patches';
  tree=render();
  assert(action(tree,'Create ARM64 patch'));
  action(tree,'Create ARM64 patch').props.click();
  tree=render();
  action(tree,'Advanced controls ▾').props.click();
  tree=render();
  assert(action(tree,'Reset debugger'));
  action(tree,'Reset debugger').props.click();
  tree=render();
  assert.equal(calls.filter(([name])=>name==='disconnect').length,0,'first press only requests confirmation');
  assert(action(tree,'Confirm debugger reset'));
  action(tree,'Confirm debugger reset').props.click();
  await tick();
  assert.equal(calls.filter(([name])=>name==='disconnect').length,1,'reset should release guest GDB');
  assert.equal(savedPatches.length,1,'reset must not erase saved patches');
  state[2]='Host x86';
  tree=render();
  action(tree,'Advanced controls ▾').props.click();
  tree=render();
  action(tree,'Reset debugger').props.click();
  tree=render();
  action(tree,'Confirm debugger reset').props.click();
  await tick();
  assert.equal(calls.filter(([name])=>name==='host_debug_detach').length,1,'host reset should detach debugger');
  assert.equal(savedPatches.length,1,'host reset must not erase saved patches');
  patched=true;
  state[2]='Guest ARM64';
  tree=render();
  action(tree,'Reset debugger').props.click();
  tree=render();
  action(tree,'Confirm debugger reset').props.click();
  await tick();
  assert.equal(calls.filter(([name])=>name==='disconnect').length,1,
    'reset must refuse to orphan an active guest instruction patch');
  state[0]='Patches';patched=true;
  tree=render();
  action(tree,'Refresh cheats').props.click();await tick();
  tree=render();
  action(tree,'Manage saved files (1)').props.click();
  tree=render();
  assert(!action(tree,'Delete file'),'active cheat cannot be deleted before being restored');
  patched=false;
  action(tree,'Refresh cheats').props.click();await tick();
  tree=render();
  assert(action(tree,'Delete file'),'saved file deletion works from the default Patches menu');
  action(tree,'Delete file').props.click();
  tree=render();
  assert.equal(calls.filter(([name])=>name==='saved_delete').length,0,'initial delete only asks for confirmation');
  assert(action(tree,'Confirm delete file'));
  action(tree,'Cancel').props.click();
  tree=render();
  assert(action(tree,'Delete file'),'cancel restores the normal action');
  action(tree,'Delete file').props.click();
  tree=render();
  action(tree,'Confirm delete file').props.click();await tick();
  assert.equal(calls.filter(([name])=>name==='saved_delete').length,1);
  assert.equal(savedPatches.length,0,'file deleted in backend, not hidden in UI only');
  tree=render();
  assert(!action(tree,'Manage saved files (1)'),'deleted patch disappears from saved list');
  console.log('PASS ARM64 editor, persistent cheats, safe confirmed file deletion and debugger reset');
})().catch(error=>{console.error(error);process.exitCode=1;});
