const assert=require('node:assert/strict');
const {createShell}=require('./bench_harness.cjs');
(async()=>{
 const calls=[];
 const s=createShell({unified:true,simple:true,backend:{malory_target:async(action,args)=>{
  calls.push({action,...args});
  if(action==='discover')return {ok:true,result:{processes:[]}};
  if(action==='discovery-report')return {ok:true,result:{uid:0,target_uid:1000,matches:[{pid:14151,comm:'shadPS4:Main'}]}};
  if(action==='bind')return {ok:false,error:'Test: PID is no longer current'};
  return {ok:true,result:{}};
 }}});
 await s.settle();s.button('Detection & manual PID').props.onClick();await s.settle();
 await s.button('Read detection report').props.onClick();await s.settle();
 assert(s.text(s.tree).includes('shadPS4:Main'));
 const field=s.nodes().find(n=>n.type==='TextField'&&n.props.placeholder==='14151');
 assert(s.button('Bind PID').props.disabled);
 field.props.onChange({target:{value:'14151'}});await s.settle();
 await s.button('Bind PID').props.onClick();await s.settle();
 assert(calls.some(c=>c.action==='bind'&&c.target==='native'&&c.pid===14151));
 assert(s.text(s.tree).includes('PID is no longer current'),'backend rejection remains visible');
 console.log('PASS detection report and manual PID retain guarded binding and show rejection');
})().catch(e=>{console.error(e);process.exitCode=1});
