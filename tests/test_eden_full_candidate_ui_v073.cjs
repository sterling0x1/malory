/** Hide individual Eden hits at >=100; reveal only after narrowing to 99. */
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path'),assert=require('node:assert/strict');
const code=require('./ui_source.cjs')();
const from=code.indexOf('// v0.6.6 native Reroll-style Eden result panel.');
const to=code.indexOf('\n  return { useSession: useMalorySession',from);
assert(from>0&&to>from);
let index=0,states=[];
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(v=>v!=null&&v!==false)});
const ctx={
  rpEdenRequest:async()=>({ok:true,result:{}}),
  SP_REACT:{Fragment:'Fragment',createElement:el,useState(initial){const at=index++;
    if(!(at in states))states[at]=initial;
    return [states[at],update=>{states[at]=typeof update==='function'?update(states[at]):update}]},
    useRef(initial){const at=index++;if(!(at in states))states[at]={current:initial};return states[at]},useEffect(){}},
  DFL:{PanelSectionRow:'PanelSectionRow'},Focusable:'Focusable',DialogButton:'DialogButton',TextField:'TextField',
  DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3,Int64:4},GamepadButton:{OK:'A',SECONDARY:'X'}
};
vm.runInNewContext(code.slice(from,to)+'\nthis.Eden=RPEdenNativeView',ctx);
const render=()=>{index=0;return ctx.Eden({onNavigationButton:()=>{}})};
const nodes=node=>node==null||typeof node!=='object'?[]:[node,...(node.children||[]).flatMap(nodes)];
const texts=tree=>nodes(tree).flatMap(node=>node.children||[]).filter(item=>typeof item==='string').join(' ');
render();
const base={scan_active:true,scan_kind:'exact',scan_round:2,scan_width:4,
  scan_cursor_mib:8192,scan_total_mib:8192,scan_more:false,scan_page:1,scan_pages:1,
  scan_matches:[{address:'+0x123ABC',value:'500'}]};
// The result state follows the original persistent controls (including PID).
const resultState=10;
states[resultState]={...base,scan_count:100,scan_hits_hidden:true};
let tree=render();
assert(texts(tree).includes('Addresses hidden'));
assert(!texts(tree).includes('+0x123ABC'));
assert(!nodes(tree).some(node=>node.type==='Focusable'&&node.props.className==='rp-eden-result'));
states[resultState]={...base,scan_count:99,scan_hits_hidden:false};
tree=render();
assert(texts(tree).includes('+0x123ABC'));
assert(nodes(tree).some(node=>node.type==='Focusable'&&node.props.className==='rp-eden-result'));
console.log('PASS v0.7.3: no hits at 100 candidates; hits become visible at 99');
