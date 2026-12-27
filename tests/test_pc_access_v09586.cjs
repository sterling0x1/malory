const assert = require('node:assert/strict');
const {createShell}=require('./bench_harness.cjs');
(async()=>{
  const site={id:'x',count:2,pc:'0x1010',verified:false,candidates:[{address:'0x100D',mnemonic:'mov qword ptr [rbx], rax'}]};
  const watch={engine:'debugger',sites:[site],hits:2,address:'0x2000',length:4,mode:'access',running:false};
  const calls=[];
  const s=createShell({components:true,backend:{malory_pc_debug:async(action,args)=>{
    calls.push([action,args]);
    return {ok:true,result:{watch,address:args.address,rows:[{address:'0x100D',bytes:'488903',size:3,text:'mov qword ptr [rbx], rax'}]}};
  }}});
  s.mount(s.element(s.components.PcDebug,{onNav:()=>{}}));await s.settle();
  assert(s.text(s.tree).includes('Captured via Debugger'));
  s.nodes().find(n=>n.props.className?.startsWith('rp-unified-result-row')).props.onOKButton();await s.settle();
  s.button('Possible instructions ▾').props.onClick();await s.settle();
  s.nodes().find(n=>n.props.className?.includes('rp-hit-instruction')).props.onOKButton();await s.settle();
  assert.equal(calls.find(([a])=>a==='disassemble')[1].address,'0x100D');
  assert(s.text(s.tree).includes('◀ CANDIDATE')&&!s.text(s.tree).includes('◀ HIT'));
  console.log('PASS actual engine, ambiguous PC and anchored Code selection');
})().catch(e=>{console.error(e);process.exitCode=1;});
