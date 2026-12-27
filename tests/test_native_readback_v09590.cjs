const {createShell}=require('./bench_harness.cjs');
const assert=require('node:assert/strict');
async function run(values,expected,cancel=false){
 const calls=[];
 const backend={malory_target:async(action,args)=>{
   const ok=result=>({ok:true,result});
   if(action==='catalog')return ok({targets:[{id:'native',name:'PC',scan_modes:['exact','unknown'],unified_channels:['scan']}]});
   if(action==='discover')return ok({processes:[{pid:45,name:'Game'}]});
   if(action==='bind')return ok({token:'t',pid:45});
   if(action==='request'){
     calls.push(args);
     const next=args.command==='live'?values.shift():args.command==='first'?'226.0':'236.0';
     return ok({count:3,page:1,rows:['0x100','0x200','0x300'].map((address,i)=>({address:i===1&&next==='bad'?'0x400':address,value:i===1?next:'226.0'})),backend_result:{}});
   }
   return ok({});
 }};
 const s=createShell({unified:true,backend});
 const click=async label=>{const btn=s.button(label);assert(btn,label);await btn.props.onClick();await s.settle();};
 const roller=()=>s.nodes().filter(n=>n.component&&n.type?.name==='DigitRoller').at(-1);
 await s.settle();await click('Bind Game (45)');await click('f32');
 roller().props.onChange('226');await s.settle();await click('First scan');
 s.nodes().filter(n=>n.props?.className==='rp-unified-result-row')[1].props.onClick();await s.settle();
 roller().props.onChange('236');await s.settle();await click('Apply value');
 assert.equal(calls.find(c=>c.command==='edit').params.indexes[0],1);
 if(cancel)await click('Cancel');
 else {roller().props.onChange('240');await s.settle();}
 await new Promise(r=>setTimeout(r,3300));await s.settle();
 assert.equal(calls.filter(c=>c.command==='live').length,cancel?0:3);
 assert.equal(calls.filter(c=>c.command==='edit').length,1);
 if(!cancel){
   assert(s.text(s.tree).includes(expected),expected+' '+s.text(s.tree).slice(-500));
   assert.equal(roller().props.value,'240');
 }
}
Promise.all([run(['236','226','226'],'Reverted · 226'),run(['236','236','236.00'],'Still matches'),
  run(['236','227','228'],'Changed · 228'),run(['bad','bad','bad'],'Could not read'),run([],null,true)])
  .catch(e=>{console.error(e);process.exitCode=1;});
