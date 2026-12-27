/** v0.6.6: bounded full-backing coverage and preserved compact switcher. */
const fs=require('node:fs'),assert=require('node:assert/strict'),vm=require('node:vm'),path=require('node:path');
const code=require('./ui_source.cjs')();
const from=code.indexOf('// v0.6.6 native Reroll-style Eden result panel.');
const to=code.indexOf('\n  return { useSession: useMalorySession',from);
assert(from>0&&to>from);
let index=0,states=[],calls=[];
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(v=>v!=null&&v!==false)});
const resultAt=cursor=>({scan_active:true,scan_kind:'exact',scan_width:4,
  scan_cursor_mib:cursor,scan_total_mib:8192,scan_more:cursor<8192,
  scan_count:3,scan_page:1,scan_pages:1,scan_matches:[{address:'+0x1000',value:'100'}]});
let cursor=0;
const ctx={
  rpEdenRequest:async(action,args)=>{
    calls.push({action,args});
    if(action==='numeric-auto-start'){cursor=0;return {ok:true,result:{...resultAt(0),scan_auto_running:true}};}
    if(action==='numeric-auto-status'){cursor=8192;return {ok:true,result:{...resultAt(cursor),scan_auto_running:false}};}
    return {ok:true,result:resultAt(cursor)};
  },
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
const button=(tree,label)=>nodes(tree).find(n=>n.type==='DialogButton'&&n.children[0]===label);
(async()=>{
  let tree=render();
  assert(button(tree,'Scope: Full ▸'));
  button(tree,'First scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(cursor,8192,'all 8 GiB backing windows covered');
  assert.equal(calls.filter(c=>c.action==='numeric-more').length,0);
  assert.equal(calls.filter(c=>c.action==='numeric-auto-start').length,1);
  assert.equal(calls.find(c=>c.action==='numeric-auto-start').args.kind,'exact');
  assert.equal(calls.filter(c=>c.action==='numeric-auto-status').length,1);
  tree=render();
  assert.equal(button(tree,'Scan remaining').props.disabled,true);
  console.log('PASS v0.6.11: full Exact coverage uses one backend job, not 32 UI requests');

  // A Stop press during an in-flight request must prevent the *next* request.
  cursor=0;
  let release;
  const atBefore=calls.length;
  let stopRequested=false;
  ctx.rpEdenRequest=async(action,args)=>{
    calls.push({action,args});
    if(action==='numeric-auto-start')return {ok:true,result:{...resultAt(0),scan_auto_running:true}};
    if(action==='numeric-auto-status')return new Promise(resolve=>{
      release=()=>resolve({ok:true,result:{...resultAt(256),scan_auto_running:false,
        scan_auto_stopped:stopRequested}});
    });
    if(action==='numeric-auto-stop'){stopRequested=true;return {ok:true,result:{scan_auto_stopping:true}};}
    return {ok:true,result:resultAt(cursor)};
  };
  button(tree,'First scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  tree=render();
  assert(button(tree,'Stop scan'),'stop exposed even while busy');
  assert.equal(button(tree,'Stop scan').props.disabled,false);
  button(tree,'Stop scan').props.onClick();
  release();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(calls.slice(atBefore).filter(c=>c.action==='numeric-auto-stop').length,1,
    'Stop must notify backend immediately');
  assert.equal(calls.slice(atBefore).filter(c=>c.action==='numeric-more').length,0);
  console.log('PASS v0.6.11: Stop cancels the background Exact job');

  // Switcher is source-preserved, and compiled for reuse in Tools in the future.
  const qFrom=code.indexOf('function RPQuickSwitch(');
  const qTo=code.indexOf('// Malory v0.6.6: bounded Eden',qFrom);
  assert(qFrom>0&&qTo>qFrom);
  vm.runInNewContext(code.slice(qFrom,qTo)+'\nthis.Switch=RPQuickSwitch',ctx);
  let choice='a';
  const switchTree=ctx.Switch({choices:[{id:'a',label:'One'},{id:'b',label:'Two'}],
    selected:choice,onSelect:id=>{choice=id},onNavigationButton:()=>{}});
  // v0.8 Bench: selection is carried by aria-pressed, not ●/○ glyphs in the label.
  assert.equal(button(switchTree,'One').props['aria-pressed'],true);
  assert.equal(button(switchTree,'Two').props['aria-pressed'],false);
  button(switchTree,'Two').props.onClick();
  assert.equal(choice,'b');
  console.log('PASS v0.6.6: QuickSwitch extracted and functional for later Tools use');
})().catch(err=>{console.error(err);process.exitCode=1});
