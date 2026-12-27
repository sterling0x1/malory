/** v0.6.7 shipped JS: controller XOR first/next/refine/edit flow. */
const fs=require('node:fs'),assert=require('node:assert/strict'),vm=require('node:vm'),path=require('node:path');
const code=require('./ui_source.cjs')();
const from=code.indexOf('// v0.6.6 native Reroll-style Eden result panel.');
const to=code.indexOf('\n  return { useSession: useMalorySession',from);
assert(from>0&&to>from);
let index=0,states=[],calls=[],captured=256,refined=0;
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(v=>v!=null&&v!==false)});
const reply=(state='awaiting')=>({ok:true,result:{scan_active:true,scan_kind:'xor',scan_width:4,
  scan_round:state==='done'?2:1,scan_more:captured<8192,scan_cursor_mib:captured,scan_total_mib:8192,
  scan_xor_awaiting:state==='awaiting',scan_xor_refining:state==='refining',
  scan_xor_refine_mib:refined,scan_xor_spool_mib:90,scan_count:state==='done'?1:0,
  scan_matches:state==='done'?[{address:'+0x12340',value:'95'}]:[],scan_page:1,scan_pages:1}});
const ctx={
  rpEdenRequest:async(action,args)=>{
    calls.push({action,args});
    if(action==='numeric-first'){captured=256;return reply()}
    if(action==='numeric-more'){captured=Math.min(8192,captured+args.budget_mib);return reply()}
    if(action==='numeric-next'){refined=Math.min(8192,refined+args.budget_mib);return reply(refined<8192?'refining':'done')}
    if(action==='numeric-edit')return {ok:true,result:{...reply('done').result,
      edited:{address:args.address,value:args.value,readback:true}}};
    return reply();
  },
  SP_REACT:{Fragment:'Fragment',createElement:el,useState(initial){const at=index++;
    if(!(at in states))states[at]=initial;
    return [states[at],change=>{states[at]=typeof change==='function'?change(states[at]):change}]},
    useRef(initial){const at=index++;if(!(at in states))states[at]={current:initial};return states[at]},useEffect(){}},
  DFL:{PanelSectionRow:'PanelSectionRow'},Focusable:'Focusable',DialogButton:'DialogButton',TextField:'TextField',
  DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3,Int64:4},GamepadButton:{OK:'A',SECONDARY:'X'}
};
vm.runInNewContext(code.slice(from,to)+'\nthis.Eden=RPEdenNativeView',ctx);
const render=()=>{index=0;return ctx.Eden({onNavigationButton:()=>{}})};
const nodes=node=>node==null||typeof node!=='object'?[]:[node,...(node.children||[]).flatMap(nodes)];
const button=(tree,label)=>nodes(tree).find(n=>n.type==='DialogButton'&&n.children[0]===label);
(async()=>{
  let tree=render();
  assert(button(tree,'First: EXACT ▸'));
  button(tree,'First: EXACT ▸').props.onClick();
  tree=render();assert(button(tree,'First: UNKNOWN ▸'));
  button(tree,'First: UNKNOWN ▸').props.onClick();
  tree=render();assert(button(tree,'First: XOR ▸'));
  assert(button(tree,'Scope: Full ▸'));
  button(tree,'First scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(captured,8192);
  assert.equal(calls.find(c=>c.action==='numeric-first').args.kind,'xor');
  tree=render();
  assert(button(tree,'Refine: XOR'));
  assert.equal(button(tree,'Refine: XOR').props.disabled,true);
  assert(!nodes(tree).some(n=>n.props.className==='rp-eden-result'),'baseline must not offer unverified edit rows');
  const input=nodes(tree).find(n=>n.type==='DigitRoller'&&n.props.value==='100');
  assert(input);
  input.props.onChange('95');
  tree=render();
  button(tree,'Next scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(refined,8192);
  assert(calls.filter(c=>c.action==='numeric-next').every(c=>c.args.mode==='xor'&&c.args.value==='95'));
  tree=render();
  const row=nodes(tree).find(n=>n.type==='Focusable'&&n.props.className==='rp-eden-result');
  assert(row,'verified decoded XOR candidate uses standard result list');
  row.props.onOKButton();
  tree=render();
  assert(button(tree,'Write & verify'));
  button(tree,'Write & verify').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(calls.at(-1).action,'numeric-edit');
  assert.equal(calls.at(-1).args.expected,'95');
  console.log('PASS v0.6.7: compiled Eden XOR full capture, bounded two-pass refinement, native result row and guarded edit');
})().catch(err=>{console.error(err);process.exitCode=1});
