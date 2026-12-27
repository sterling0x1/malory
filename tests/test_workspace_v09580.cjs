const {createShell,PAD}=require('./bench_harness.cjs');
const assert=require('node:assert/strict');
const calls=[];
const backend={malory_target:async (action,args)=>{
 const ok=result=>({ok:true,result});
 if(action==='catalog') return ok({targets:['native','pcsx2'].map(id=>({id,name:id,unified_channels:['scan','debug'],scan_modes:['exact','unknown','xor']}))});
 if(action==='discover') return ok({processes:[{pid:77,name:'Test'}]});
 if(action==='bind') return ok({token:'test',pid:77});
 if(action==='request'){
   calls.push(args);
   if(args.command==='status') return ok({game:{name:'Demo',product_code:'DEMO'}});
   if(args.command==='history') return ok({backend_result:{slots:[]}});
   if(args.command==='checkpoint') return ok({backend_result:{slots:['A']}});
   return ok({count:1,rows:[{address:'0x00101000',value:'99.98'}],backend_result:{float:true,bits:32,round:1,mode:'exact'}});
 }
 return ok({});
}};
(async()=>{
 const s=createShell({unified:true,backend});
 const click=async label=>{const b=s.button(label);assert(b&&!b.props.disabled,label);await b.props.onClick();await s.settle();};
 await s.settle();s.pad(PAD.R2);await s.settle();
 await click('Bind Test (77)');
 await click('f32');await click('Scan tools & history');await click('Rounded');
 s.nodes().find(n=>n.component&&n.type?.name==='DigitRoller').props.onChange('100');await s.settle();
 await click('First scan');
 assert.equal(calls.find(c=>c.command==='first').params.comparison,'rounded');
 await click('Save A');await click('New scan');await click('Load A');
 assert.equal(calls.find(c=>c.command==='restore').params.slot,'A');
 s.pad(16);await s.settle();
 assert(s.button('R3 · Compact'));assert(s.text(s.tree).includes('PS2 · EE RAM'));
 s.pad(16);await s.settle();assert(s.button('R3 · Fullscreen'));
 assert(s.text(s.tree).includes('99.98'));
})().catch(e=>{console.error(e);process.exitCode=1});
