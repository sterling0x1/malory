/** Shipped JS shows fresh values without overwriting Eden's saved scan baseline. */
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path'),assert=require('node:assert/strict');
const code=require('./ui_source.cjs')();
const from=code.indexOf('// v0.6.6 native Reroll-style Eden result panel.');
const to=code.indexOf('\n  return { useSession: useMalorySession',from);
assert(from>0&&to>from);
let index=0,states=[],effects=[],calls=[];
const element=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(x=>x!=null&&x!==false)});
const ctx={
  document:{hidden:false},setInterval:()=>1,clearInterval:()=>{},
  rpEdenRequest:async(action)=>{calls.push(action);return {ok:true,result:{
    scan_page:1,scan_count:1,scan_round:2,scan_live_values:[{address:'+0x10',value:'600'}]}}},
  SP_REACT:{Fragment:'Fragment',createElement:element,
    useState(initial){const at=index++;if(!(at in states))states[at]=initial;
      return [states[at],value=>{states[at]=typeof value==='function'?value(states[at]):value}]},
    useRef(initial){const at=index++;if(!(at in states))states[at]={current:initial};return states[at]},
    useEffect(fn,deps){effects.push({fn,deps})}},
  DFL:{PanelSectionRow:'PanelSectionRow'},Focusable:'Focusable',DialogButton:'DialogButton',TextField:'TextField',
  DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3,Int64:4},GamepadButton:{OK:'A',SECONDARY:'X'}
};
vm.runInNewContext(code.slice(from,to)+'\nthis.Eden=RPEdenNativeView',ctx);
const render=()=>{index=0;effects=[];return ctx.Eden({onNavigationButton:()=>{}})};
const nodes=node=>node==null||typeof node!=='object'?[]:[node,...(node.children||[]).flatMap(nodes)];
const label=node=>nodes(node).map(n=>n.children||[]).flat().filter(x=>typeof x==='string').join(' ');
const findButton=(tree,text)=>nodes(tree).find(n=>n.type==='DialogButton'&&label(n)===text);
(async()=>{
  render();
  states[10]={scan_active:true,scan_kind:'exact',scan_count:1,scan_round:2,
    scan_page:1,scan_pages:1,scan_width:4,scan_more:false,scan_hits_hidden:false,
    scan_matches:[{address:'+0x10',value:'500'}]};
  let tree=render();
  assert(findButton(tree,'Live values: ON ▸'));
  assert.equal(nodes(tree).find(n=>n.type==='span'&&label(n)==='500').props.style.color,'#8de485');
  const cleanup=effects[2].fn();
  await new Promise(resolve=>setImmediate(resolve));
  assert(calls.includes('numeric-live'),'poller uses a read-only Eden live request');
  tree=render();
  const live=nodes(tree).find(n=>n.type==='span'&&label(n)==='600');
  assert(live,'visible number changes without a new scan');
  assert.equal(live.props.style.color,'#ffd17e','changed value is highlighted');
  assert.equal(states[10].scan_matches[0].value,'500','original scan result is untouched');
  cleanup();
  findButton(tree,'Live values: ON ▸').props.onClick();
  tree=render();
  assert(findButton(tree,'Live values: OFF ▸'),'controller-accessible pause control');
  console.log('PASS v0.7.7: live values are display-only, highlight changes and can be paused');
})().catch(error=>{console.error(error);process.exitCode=1});
