/** Interaction test against the exact shipped compiled Eden view. */
const fs=require('node:fs'),assert=require('node:assert/strict'),vm=require('node:vm'),path=require('node:path');
const code=require('./ui_source.cjs')();
const from=code.indexOf('// v0.6.6 native Reroll-style Eden result panel.');
const to=code.indexOf('\n  return { useSession: useMalorySession',from);
assert(from>0&&to>from);
let index=0,states=[],calls=[];
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(v=>v!=null&&v!==false)});
const data={scan_active:true,scan_kind:'exact',scan_width:4,scan_count:1,scan_round:1,
  scan_page:1,scan_pages:1,scan_cursor_mib:8192,scan_total_mib:8192,scan_more:false,
  scan_matches:[{address:'+0x1000',value:'500'}],regions:[],confirmed:false};
const ctx={
  rpEdenRequest:async(action,args)=>{calls.push({action,args});
    if(action==='numeric-edit')return {ok:true,result:{...data,edited:{address:args.address,value:args.value,readback:true}}};
    return {ok:true,result:data};},
  SP_REACT:{Fragment:'Fragment',createElement:el,useState(initial){const at=index++;if(!(at in states))states[at]=initial;
    return [states[at],update=>{states[at]=typeof update==='function'?update(states[at]):update}]},useEffect(){},useRef:v=>({current:v})},
  DFL:{PanelSectionRow:'PanelSectionRow'},Focusable:'Focusable',DialogButton:'DialogButton',TextField:'TextField',
  DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3,Int64:4},GamepadButton:{OK:'A',SECONDARY:'X'}
};
vm.runInNewContext(code.slice(from,to)+'\nthis.Eden=RPEdenNativeView',ctx);
const render=()=>{index=0;return ctx.Eden({onNavigationButton:()=>{}})};
const nodes=node=>node==null||typeof node!=='object'?[]:[node,...(node.children||[]).flatMap(nodes)];
const button=(tree,label)=>nodes(tree).find(n=>n.type==='DialogButton'&&n.children[0]===label);
(async()=>{
  let tree=render();
  button(tree,'First scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  const first=calls.find(c=>c.action==='numeric-auto-start');
  assert(first,'full Exact first scan starts a backend job');
  assert.equal(first.args.width,4);
  assert.equal(first.args.value,'100');
  assert.equal(first.args.kind,'exact');
  tree=render();
  const row=nodes(tree).find(n=>n.type==='Focusable'&&n.props.className==='rp-eden-result');
  assert(row,'Reroll-style focusable memory row');
  assert.equal(typeof row.props.onOKButton,'function');
  row.props.onOKButton();
  tree=render();
  assert(button(tree,'Write & verify'));
  assert(nodes(tree).some(n=>n.type==='DigitRoller'&&n.props.value==='500'));
  button(tree,'Write & verify').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(calls.at(-1).action,'numeric-edit');
  assert.equal(calls.at(-1).args.expected,'500');
  assert.equal(calls.at(-1).args.address,'+0x1000');
  tree=render();
  button(tree,'Next scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(calls.at(-1).action,'numeric-next');
  console.log('PASS v0.6.11: continuous Exact First/Refine/Edit RPC wiring, focusable row and guarded write');
})().catch(e=>{console.error(e);process.exitCode=1});
