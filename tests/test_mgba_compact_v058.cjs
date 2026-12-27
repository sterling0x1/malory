// Exercise the actual compiled mGBA view with React-ish state/focus, including stale blur.
const fs=require('fs'),vm=require('vm'),assert=require('assert'),path=require('path');
const dist=require('./ui_source.cjs')();
const begin=dist.indexOf('// mGBA emulator adapter:');
const end=dist.indexOf('// One native trigger event',begin);
assert(begin>0&&end>begin);
let state=[],cursor=0,calls=[];
const result={count:2,page:1,pages:2,rows:[{address:'0x02000120',value:100},{address:'0x02000124',value:60}],round:1,bits:16};
function createElement(type,props,...children){
  if(typeof type==='function')return type({...props,children:children.flat()});
  return {type,props:props||{},children:children.flat().filter(x=>x!==false&&x!=null)};
}
const ctx={SP_REACT:{createElement,Fragment:'Fragment',useState(initial){const i=cursor++;if(state[i]===undefined)state[i]=initial;return [state[i],v=>{state[i]=typeof v==='function'?v(state[i]):v}]},useEffect(){}},
  callable:name=>async(action,args)=>{calls.push({name,action,args});if(action==='processes')return{ok:true,result:{processes:[]}};
    if(action==='status')return{ok:true,result:{game:'Emerald Expansion',round:0}};
    if(action==='first')return{ok:true,result};
    if(action==='next')return{ok:true,result:{...result,round:2}};
    if(action==='page')return{ok:true,result:{...result,page:args.page}};
    if(action==='edit')return{ok:true,result:{address:args.address,value:Number(args.value),verified:true}};
    if(action==='diagnose')return{ok:true,result:{diagnostics:'RAM 288KiB verified'}};
    return{ok:true,result:{count:0,page:1,pages:1,rows:[],round:0}};
  },DialogButton:'DialogButton',Focusable:'Focusable',PanelSectionRow:'PanelSectionRow',DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3}};
vm.runInNewContext(dist.slice(begin,end)+'\nthis.createMGBA=RPMgbaView;',ctx);
function scanTree(node,type){if(!node||typeof node!=='object')return [];
  return [...(node.type===type?[node]:[]),...(node.children||[]).flatMap(child=>scanTree(child,type))];
}
function render(){cursor=0;return ctx.createMGBA()}
function button(text){const b=scanTree(render(),'DialogButton').find(x=>x.children.some(y=>typeof y==='string'&&y.includes(text)));
  assert(b,'missing button '+text);return b;
}
function row(addr){const el=scanTree(render(),'Focusable').find(x=>x.props.className==='rp-mgba-result'&&scanTree(x,'span').some(y=>y.children.includes(addr)));
  assert(el,'missing focusable row '+addr);return el;
}
const flush=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
  button('First scan').props.onClick();await flush();
  assert(calls.some(c=>c.action==='first'&&c.args.bits===16),'native first scanner still called');
  let elems=scanTree(render(),'DialogButton');assert(elems.every(b=>b.props.style.height===30),'compact 30px Bench controls');
  const list=scanTree(render(),'Focusable').find(x=>x.props.className==='rp-mgba-results');
  assert(list&&list.props.style.maxHeight===164,'bounded result list');
  assert(list.props['flow-children']==='column','results use native vertical focus');
  assert(!elems.some(x=>x.children.includes('0x02000120')),'addresses not rendered as giant buttons');
  assert.equal(row('0x02000120').props.style.height,26,'slim 26px Bench result row');
  row('0x02000120').props.onGamepadFocus();
  assert(row('0x02000120').props.style.background.includes('--raised-2'),'D-pad focus highlights row');
  row('0x02000124').props.onGamepadFocus();
  row('0x02000120').props.onGamepadBlur();
  assert(row('0x02000124').props.style.background.includes('--raised-2'),'late blur does not erase focus');
  row('0x02000124').props.onOKButton();
  assert(button('Write & verify'),'A opens existing value editor');
  assert(row('0x02000124').props.style.background.includes('--raised-2'),'focus and selection coexist');
  button('Write & verify').props.onClick();await flush();
  assert(calls.some(c=>c.action==='edit'&&c.args.address==='0x02000124'),'edit uses chosen GBA address');
  button('›').props.onClick();await flush();
  assert(calls.some(c=>c.action==='page'&&c.args.page===2),'page navigation intact');
  assert(!scanTree(render(),'DialogButton').some(x=>x.children.includes('Write & verify')),'page change clears stale edit');
  console.log('PASS: v0.5.8 compiled compact mGBA rows, focus, selected edit, pagination');
})().catch(e=>{console.error(e);process.exitCode=1});
