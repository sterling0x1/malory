/** Controller X routes an Eden scan hit into the simplified ARM64 debugger. */
const fs=require('node:fs'),assert=require('node:assert/strict'),vm=require('node:vm'),path=require('node:path');
const code=require('./ui_source.cjs')();
// v0.8 Bench shell (ui/src/app.tsx) owns the Eden → debugger handoff.
const app=fs.readFileSync(path.join(__dirname,'../ui/src/app.tsx'),'utf8');
assert(app.includes('onOpenDebugger={props.openEdenDebugger}')&&app.includes('openEdenDebugger={(tab: string, target: any) => {'),
  'shell passes the debugger callback to Eden');
assert(app.includes('game={snap.game} process={snap.process} edenTarget={props.edenTarget}'),
  'shell passes the selected Eden process to Tools');
assert(code.includes("ask('select',{pid:edenTarget.pid,starttime:edenTarget.starttime})"),
  'Tools explicitly verifies and selects the Eden PID with the separate helper');
assert(code.includes("setDebugEngine('Guest ARM64')"),
  'Eden debugger handoff activates the guest ARM64 debugger');
const from=code.indexOf('// v0.6.6 native Reroll-style Eden result panel.');
const to=code.indexOf('\n  return { useSession: useMalorySession',from);
assert(from>0&&to>from);
let index=0,states=[],calls=[],handoffs=[];
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(v=>v!=null&&v!==false)});
const scan={scan_active:true,scan_kind:'exact',scan_width:4,scan_round:2,scan_more:false,
  scan_cursor_mib:1,scan_total_mib:8192,scan_count:1,scan_page:1,scan_pages:1,
  scan_matches:[{address:'+0x12340',value:'1250'}]};
const target={pid:321,starttime:'10005',address:'0x700000012340',backing_offset:'+0x12340',
  value:'1250',live_value:'1251',changed:true,width:4,live_raw_hex:'E3040000',guest_address:false,
  watch_addresses:['0x720000002340','0x730000002340'],watch_alias_count:2};
const ctx={
  rpEdenHitAction:async(action,address)=>{
    calls.push({action:'eden-hit-'+action,args:{address}});
    return {ok:true,frozen:action==='freeze',message:action==='freeze'?'Frozen':'Unfrozen'};
  },
  rpEdenRequest:async(action,args)=>{
    calls.push({action,args});
    if(action==='numeric-target')return args.allow_changed ?
      {ok:true,result:{...scan,target}} : {ok:false,error:'Value changed in-game; refine'};
    return {ok:true,result:scan};
  },
  rpEdenGuestRequest:async(action,args)=>{
    calls.push({action:'guest-'+action,args});
    return {ok:true,result:{trace:{state:'armed',address:'0x12340'}}};
  },
  SP_REACT:{Fragment:'Fragment',createElement:el,useState(initial){const at=index++;
    if(!(at in states))states[at]=initial;
    return [states[at],change=>{states[at]=typeof change==='function'?change(states[at]):change}];},
  useRef(initial){const at=index++;if(!(at in states))states[at]={current:initial};return states[at]},useEffect(){}},
  DFL:{PanelSectionRow:'PanelSectionRow'},Focusable:'Focusable',DialogButton:'DialogButton',TextField:'TextField',
  RPQuickSwitch:function RPQuickSwitch(){},
  DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3,Int64:4},GamepadButton:{OK:'A',SECONDARY:'X'}
};
vm.runInNewContext(code.slice(from,to)+'\nthis.Eden=RPEdenNativeView',ctx);
const render=()=>{index=0;return ctx.Eden({onNavigationButton:()=>{},onOpenDebugger:(tab,t)=>handoffs.push({tab,t})})};
const nodes=n=>n==null||typeof n!=='object'?[]:[n,...(n.children||[]).flatMap(nodes)];
const button=(tree,label)=>nodes(tree).find(n=>n.type==='DialogButton'&&n.children[0]===label);
(async()=>{
  let tree=render();
  button(tree,'Scope: Full ▸').props.onClick();
  tree=render();button(tree,'First scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  tree=render();let row=nodes(tree).find(n=>n.props.className==='rp-eden-result');
  assert(row,'existing compact row retained');
  assert.equal(row.props.actionDescriptionMap.X,'Address actions');
  assert.equal(row.props.actionDescriptionMap.A,'Edit value');
  assert(row.children.some(child=>child.props?.['aria-label']==='Address actions'));
  row.props.onSecondaryButton();
  await new Promise(resolve=>setImmediate(resolve));
  tree=render();
  assert(button(tree,'Edit value'));
  assert(button(tree,'Freeze'));
  assert(button(tree,'Watch writes · ARM64'),'the primary guest watchpoint action is immediately accessible');
  assert(button(tree,'Disassembler · ARM64'),'the guest disassembler is immediately accessible');
  assert(!nodes(tree).some(n=>n.type===ctx.RPQuickSwitch),'X actions no longer have nested menus');
  button(tree,'Freeze').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  tree=render();assert(button(tree,'Unfreeze'),'freeze action reflects active state');
  assert(calls.some(c=>c.action==='eden-hit-freeze'&&c.args.address==='+0x12340'));
  button(tree,'Unfreeze').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  tree=render();assert(button(tree,'Freeze'),'unfreeze restores original action');
  assert(button(tree,'Memory alias 1/2 ▸'));
  button(tree,'Memory alias 1/2 ▸').props.onClick();
  tree=render();assert(button(tree,'Memory alias 2/2 ▸'));
  button(tree,'Watch writes · ARM64').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  assert(calls.some(c=>c.action==='numeric-target'&&c.args.address==='+0x12340'&&c.args.allow_changed));
  assert.equal(calls.at(-1).action,'guest-trace_start',
    'X → Watch must arm guest GDB immediately, not merely open an unarmed Watch tab');
  assert.equal(calls.at(-1).args.live_raw_hex,'E3040000');
  assert.equal(calls.at(-1).args.length,4);
  assert.equal(calls.at(-1).args.mode,'write');
  assert.equal(handoffs.length,1);
  assert.equal(handoffs[0].tab,'Trace');
  assert.equal(handoffs[0].t.address,target.watch_addresses[1]);
  assert.equal(handoffs[0].t.value,target.live_value);
  assert.equal(handoffs[0].t.backing_address,target.address);
  assert.equal(handoffs[0].t.pid,target.pid);
  tree=render();assert(nodes(tree).some(n=>n.props.className==='rp-eden-result'),'scan retained after handoff');
  row=nodes(tree).find(n=>n.props.className==='rp-eden-result');
  row.props.onSecondaryButton();
  await new Promise(resolve=>setImmediate(resolve));
  tree=render();button(tree,'Disassembler · ARM64').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(handoffs.length,2);
  assert.equal(handoffs[1].tab,'Debugger');
  assert.equal(handoffs[1].t.value,'1251','live value shown for changing trace targets');
  let failOnce=true;
  ctx.rpEdenGuestRequest=async(action,args)=>{
    calls.push({action:'guest-'+action,args});
    if(failOnce){failOnce=false;return {ok:false,error:'GDB handshake pending'};}
    return {ok:true,result:{trace:{state:'armed',address:'0x12340'}}};
  };
  tree=render();row=nodes(tree).find(n=>n.props.className==='rp-eden-result');
  row.props.onSecondaryButton();await new Promise(resolve=>setImmediate(resolve));
  tree=render();button(tree,'Watch writes · ARM64').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(handoffs.length,2,'failed GDB arm must not navigate to a misleading debugger');
  tree=render();assert(button(tree,'Watch writes · ARM64'),'menu stays open to retry without pressing X again');
  assert(nodes(tree).some(n=>n.children?.some(v=>typeof v==='string'&&v.includes('GDB handshake pending'))));
  button(tree,'Watch writes · ARM64').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(handoffs.length,3,'a retry from the SAME menu arms the watchpoint');
  tree=render();row=nodes(tree).find(n=>n.props.className==='rp-eden-result');
  row.props.onOKButton();
  tree=render();assert(button(tree,'Write & verify'),'A still opens original edit path');
  console.log('PASS X action grid, resolved guest ARM64 Watchpoint/Disassembler handoffs, and A edit preserved');
})().catch(e=>{console.error(e);process.exitCode=1});
