/** Controller focus + Float32/64 + full Unknown RPC in the installed JS. */
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path'),assert=require('node:assert/strict');
const code=require('./ui_source.cjs')();
const source=fs.readFileSync(path.join(__dirname,'../src/components/EdenView.tsx'),'utf8');
const from=code.indexOf('// v0.6.6 native Reroll-style Eden result panel.');
const to=code.indexOf('\n  return { useSession: useMalorySession',from);
assert(from>0&&to>from);
let index=0,states=[],requests=[];
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(x=>x!=null&&x!==false)});
const ctx={rpEdenRequest:async(action,args)=>{requests.push([action,args]);return {ok:true,result:{
    scan_active:true,scan_kind:args?.kind||'unknown',scan_round:1,scan_count:0,
    scan_more:false,scan_cursor_mib:1024,scan_total_mib:1024,scan_hits_hidden:true}};},
  SP_REACT:{Fragment:'Fragment',createElement:el,useState(initial){const at=index++;
    if(!(at in states))states[at]=initial;
    return [states[at],next=>{states[at]=typeof next==='function'?next(states[at]):next}]},
    useRef(initial){const at=index++;if(!(at in states))states[at]={current:initial};return states[at]},useEffect(){}},
  DFL:{PanelSectionRow:'PanelSectionRow'},Focusable:'Focusable',DialogButton:'DialogButton',TextField:'TextField',
  DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3,Int64:4},GamepadButton:{OK:'A',SECONDARY:'X'}};
vm.runInNewContext(code.slice(from,to)+'\nthis.Eden=RPEdenNativeView',ctx);
const render=()=>{index=0;return ctx.Eden({onNavigationButton:()=>{}})};
const nodes=n=>n==null||typeof n!=='object'?[]:[n,...(n.children||[]).flatMap(nodes)];
const buttons=n=>nodes(n).filter(x=>x.type==='DialogButton');
const label=b=>b.children.filter(x=>typeof x==='string').join('');
const click=(prefix)=>{const b=buttons(render()).find(b=>label(b).startsWith(prefix));
  assert(b,`Missing button ${prefix}`);assert.equal(b.props.disabled,false);b.props.onClick();};
assert(source.includes("Float32")&&source.includes('scan_unknown_refining'));
click('Type: U32');
click('Type: U64');
assert(buttons(render()).some(b=>label(b)==='Type: Float32 ▸'));
click('First: EXACT');
assert(buttons(render()).some(b=>label(b)==='First: UNKNOWN ▸'));
assert(!nodes(render()).some(n=>n.type==='DigitRoller'&&n.props.autoFocus));
click('First scan');
setImmediate(()=>{
  const request=requests.find(([action,args])=>action==='numeric-first'&&args.kind==='unknown');
  assert(request,'Full Unknown First must enter the streaming baseline path');
  assert.equal(request[1].type,'f32');
  assert.equal(request[1].budget_mib,256);
  console.log('PASS v0.7.10: Float32/64 selector and full Unknown controller RPC');
});
