const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const dist=require('./ui_source.cjs')();
const begin=dist.indexOf('// mGBA emulator adapter:');const end=dist.indexOf('// One native trigger event',begin);
assert(begin>0&&end>begin);
const state=[];let cursor=0;let effects=[];let calls=[];
const el=(type,props,...children)=>typeof type==='function'?type({...props,children:children.flat()}):({type,props:props||{},children:children.flat().filter(x=>x!==false&&x!=null)});
const ctx={
 SP_REACT:{createElement:el,Fragment:'Fragment',useState(initial){const i=cursor++;if(state[i]===undefined)state[i]=initial;return [state[i],v=>{state[i]=typeof v==='function'?v(state[i]):v}]},useEffect(fn){effects.push(fn)}},
 callable:name=>async(action,args)=>{calls.push({action,args});if(action==='processes')return {ok:true,result:{processes:[{pid:111,name:'mgba-qt'},{pid:222,name:'mgba-qt'}],selected:0}};
 if(action==='select-process')return {ok:true,result:{selected:args.pid}};
 if(action==='status')return {ok:false,error:'Multiple verified emulator instances'};
 return {ok:true,result:{}}},
 DialogButton:'DialogButton',Focusable:'Focusable',PanelSectionRow:'PanelSectionRow',DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3}
};
vm.runInNewContext(dist.slice(begin,end)+'\nthis.renderRPMgba=RPMgbaView;',ctx);
function buttons(node){if(!node||typeof node!=='object')return [];return [...(node.type==='DialogButton'?[node]:[]),...(node.children||[]).flatMap(buttons)]}
function render(){cursor=0;effects=[];return buttons(ctx.renderRPMgba())}
function button(label){const n=render().find(b=>b.children.some(t=>typeof t==='string'&&t.includes(label)));assert(n,`Expected ${label}`);return n}
const flush=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
 render();for(const effect of effects)effect();await flush();await flush();
 button('mGBA: Auto').props.onClick();await flush();await flush();
 assert(calls.some(c=>c.action==='select-process'&&c.args.pid===111),'PID 111 selected');
 button('PID 111').props.onClick();await flush();await flush();
 assert(calls.some(c=>c.action==='select-process'&&c.args.pid===222),'PID 222 selected');
 button('Refresh').props.onClick();await flush();
 assert(calls.filter(c=>c.action==='processes').length>=2,'refresh fetches new list');
 console.log('PASS: compiled v0.5.5 two-process UI focus, PID cycling and Refresh');
})().catch(err=>{console.error(err);process.exitCode=1});
