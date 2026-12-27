const {createShell,PAD}=require('./bench_harness.cjs');
const assert=require('node:assert/strict');
const calls=[], binds=[]; let dead=false, poll;
const backend={malory_target:async (action,args)=>{
 const ok=result=>({ok:true,result});
 if(action==='catalog') return ok({targets:['native','pcsx2'].map(id=>({id,name:id,unified_channels:['scan','debug'],scan_modes:['exact','unknown','xor']}))});
 if(action==='discover') return ok({processes:[{pid:dead?88:77,name:'Test',game:{product_code:'DEMO'}}]});
 if(action==='bind'){binds.push(args);dead=false;return ok({token:'t'+args.pid,pid:args.pid});}
 if(action==='request'){
   calls.push(args);
   if(dead) return {ok:false,error:'Process exited or restarted. Select the target again.'};
   if(args.command==='pair_scan')return ok({backend_result:{slots:['A','B'],counts:[1,2]}});
   if(args.command==='status') return ok({game:{name:'Demo',product_code:'DEMO'}});
   if(args.command==='history') return ok({backend_result:{slots:[]}});
   if(args.command==='checkpoint') return ok({backend_result:{slots:['A']}});
   return ok({count:1,rows:[{address:'0x00101000',value:'99.98'}],backend_result:{float:true,bits:32,round:1,mode:'exact'}});
 }
 return ok({});
}};
(async()=>{
 const s=createShell({unified:true,backend});
 s.ctx.setInterval=(f,ms)=>{if(ms===8000)poll=f;return 1;};
 const click=async label=>{const b=s.button(label);assert(b&&!b.props.disabled,label);await b.props.onClick();await s.settle();};
 await s.settle();s.pad(PAD.R2);await s.settle();
 await click('Bind Test (77)');
 await click('Scan tools & history');
 await click('Paired search');
 for(const [slot,value] of [['A','12'],['B','34']]){
   const field=s.nodes().find(n=>n.props?.placeholder==='Value for '+slot);
   field.props.onChange({target:{value}});await s.settle();
 }
 await click('Replace A + B');
 assert.equal(calls.find(c=>c.command==='pair_scan').params.B,'34');
 assert(!s.button('Load B').props.disabled);
 await click('Reconnect once after exit');
 dead=true;await poll();await s.settle();
 assert.equal(binds.length,2);
 assert.equal(binds[1].expected_code,'DEMO');
 assert.equal(binds[1].pid,88);
 dead=true;await poll();await s.settle();
 assert.equal(binds.length,2);
})().catch(e=>{console.error(e);process.exitCode=1});
