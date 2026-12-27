const { createShell }=require('./bench_harness.cjs');
const assert=require('node:assert/strict');
async function check(n, missing=false){
 const timers=new Set(), calls=[];
 let balance='1121',threshold=40;
 const backend={
   get_setting:async (k,d)=>k==='HasAcceptedDisclaimer'?true:k==='ResultsThreshold'?40:d,
   set_render_results_threshold:async value=>{threshold=value;},
   malory_target:async (action,args)=>{
     const ok=result=>({ok:true,result});
     if(action==='catalog')return ok({targets:[{id:'native',name:'PC',scan_modes:['exact','unknown'],unified_channels:['scan']}]});
     if(action==='discover')return ok({processes:[{pid:45,name:'Game'}]});
     if(action==='bind')return ok({token:'t',pid:45});
     if(action==='request'){
       calls.push(args);
       if(['first','live','next'].includes(args.command)){
         const rows=Array.from({length:n},(_,i)=>({address:'0x'+(4096+i*4).toString(16),value:i===61?balance:i===30&&balance==='988'?'1988':'1121'}));
         return ok({count:n,page:1,rows:n>=threshold||missing&&args.command==='first'?[]:rows,backend_result:{}});
       }
     }
     return ok({});
   }
 };
 const s=createShell({unified:true,backend,setInterval(f,ms){if(ms===1500)timers.add(f);return f;},clearInterval:f=>timers.delete(f)});
 const click=async label=>{const btn=s.button(label);assert(btn,label);await btn.props.onClick();await s.settle();};
 const hits=()=>s.nodes().filter(x=>x.props?.className==='rp-unified-result-row');
 const roller=()=>s.nodes().filter(x=>x.component&&x.type?.name==='DigitRoller').at(-1);
 await s.settle();assert.equal(threshold,100);
 await click('Bind Game (45)');
 roller().props.onChange('0000001121');await s.settle();await click('First scan');
 if(missing){assert.equal(hits().length,0);await click('Reload addresses');}
 assert.equal(hits().length,n<100?n:0);
 if(n!==68)return;
 const tick=async()=>{assert.equal(timers.size,1);await [...timers][0]();await s.settle();};
 balance='988';await tick();await tick();
 await click('988 · 1 match');
 assert.equal(roller().props.value,'988');
 assert.equal(hits().length,1);assert.match(s.text(hits()[0]),/0x10f4/);
 assert(!calls.some(c=>c.command==='next'||c.command==='edit'));
 hits()[0].props.onClick();await s.settle();roller().props.onChange('997');await s.settle();
 await click('Apply value');
 assert.equal(calls.find(c=>c.command==='edit').params.indexes[0],61);
 await click('Cancel');await click('Next scan');
 assert.equal(calls.find(c=>c.command==='next').params.value,'988');
}
(async()=>{for(const n of [39,40,41,68,99,100])await check(n);await check(68,true);})().catch(e=>{console.error(e);process.exitCode=1;});
