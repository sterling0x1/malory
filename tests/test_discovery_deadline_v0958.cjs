const assert = require('node:assert/strict');
const {createShell}=require('./bench_harness.cjs');
(async()=>{
 const s=createShell({unified:true,simple:true,backend:{malory_target:async(action,args)=>{
  if(action==='catalog')return {ok:true,result:{targets:['native','xemu'].map(id=>({id,name:id,unified_channels:['scan']}))}};
  if(action==='discover' && args.target==='xemu')return new Promise(()=>{});
  if(action==='discover' && args.target==='native')return {ok:true,result:{processes:[{PID:500,Comm:'shadps4',Name:'PS4 · Bloodborne (CUSA03173)'}]}};
  return {ok:true,result:{processes:[]}};
 }}});
 await s.settle();
 assert(s.text(s.tree).includes('Bloodborne'), 'native result appears before hung target finishes');
 await new Promise(resolve=>setTimeout(resolve,6800));await s.settle();
 assert(s.text(s.tree).includes('discovery timed out'), 'timeout is visible');
 assert(s.button('Refresh')&&!s.button('Refresh').props.disabled, 'refresh unlocks after deadline');
 console.log('PASS hung discovery does not hide PS4 result or lock Refresh indefinitely');
})().catch(e=>{console.error(e);process.exitCode=1});
