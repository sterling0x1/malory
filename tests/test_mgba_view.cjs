const fs=require('fs'),vm=require('vm'),assert=require('assert'),path=require('path');
const dist=require('./ui_source.cjs')();
const begin=dist.indexOf('// mGBA emulator adapter:');
const end=dist.indexOf('// One native trigger event',begin);
assert(begin>0&&end>begin,'compiled mGBA frontend included');
const section=dist.slice(begin,end);
let state=[],cursor=0,calls=[];
const element=(type,props,...children)=>typeof type==='function'?type({...props,children:children.flat()}):({type,props:props||{},children:children.flat().filter(x=>x!==false&&x!=null)});
const ctx={
  SP_REACT:{createElement:element,Fragment:'Fragment',useState(initial){const index=cursor++;if(state[index]===undefined)state[index]=initial;return [state[index],val=>{state[index]=typeof val==='function'?val(state[index]):val;}]},useEffect(){}},
  callable:name=>async (action,args)=>{calls.push({name,action,args});
    if(action==='diagnose')return {ok:true,result:{diagnostics:'RAM 288 KiB; bus/domain probes 6/6; native self-test passed'}};
    if(action==='status')return {ok:true,result:{connected:true,game:'Pokémon Test',round:0}};
    if(action==='first')return {ok:true,result:{count:1,page:1,pages:1,rows:[{address:'0x02000120',value:100}],round:1,bits:8}};
    if(action==='edit')return {ok:true,result:{address:args.address,value:Number(args.value),verified:true}};
    if(action==='page')return {ok:true,result:{count:1,page:1,pages:1,rows:[{address:'0x02000120',value:125}],round:1,bits:8}};
    return {ok:true,result:{count:0,rows:[],page:1,pages:1}};
  },
  DialogButton:'DialogButton',Focusable:'Focusable',TextField:'TextField',PanelSectionRow:'PanelSectionRow',
  DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3}
};
vm.runInNewContext(section+'\nthis.renderRPMgba=RPMgbaView;',ctx);
function findButtons(node){if(!node||typeof node!=='object')return [];const children=node.children||[];
return [...(node.type==='DialogButton'?[node]:[]),...children.flatMap(findButtons)];}
function render(){cursor=0;return findButtons(ctx.renderRPMgba())}
function findRows(n,addr){function all(x){return !x||typeof x!=='object'?[]:[...(x.type==='Focusable'&&x.props.className==='rp-mgba-result'?[x]:[]),...(x.children||[]).flatMap(all)];} const r=all(n).find(x=>JSON.stringify(x).includes(addr));assert(r,'result row '+addr+' missing');return r;}
function button(label){const b=render().find(x=>x.children.some(y=>typeof y==='string'&&y.includes(label)));assert(b,'button missing '+label);return b}
(async()=>{
  button('Test RAM').props.onClick();await new Promise(r=>setImmediate(r));
  assert(calls.some(c=>c.action==='diagnose'),'diagnostic action callable');
  button('First scan').props.onClick();await new Promise(r=>setImmediate(r));
  assert(calls.some(c=>c.action==='first'), 'first scan callable');
  (cursor=0,findRows(ctx.renderRPMgba(),'0x02000120')).props.onOKButton();
  assert(button('Write & verify'),'edit action after selection');
  button('Write & verify').props.onClick();await new Promise(r=>setImmediate(r));
  assert(calls.some(c=>c.action==='edit'&&c.args.address==='0x02000120'),'correct guest address edited');
  console.log('PASS: compiled mGBA React view, scan, select and edit actions');
})().catch(e=>{console.error(e);process.exit(1)});
