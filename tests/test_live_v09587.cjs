const {createShell,PAD}=require('./bench_harness.cjs');
const assert=require('node:assert/strict');
const timers=new Set();
let value='7', wait, calls=0, addr='0x1234';
const backend={malory_target:async (action,args)=>{
  const ok=result=>({ok:true,result});
  if(action==='catalog') return ok({targets:['native','pcsx2'].map(id=>({id,name:id,unified_channels:['scan','debug'],scan_modes:['exact','unknown']}))});
  if(action==='discover') return ok({processes:[{pid:77,name:'Test'}]});
  if(action==='bind') return ok({token:'test',pid:77});
  if(action==='request'){
    if(args.command==='status') return ok({game:{name:'Demo'}});
    if(args.command==='live'){
      assert.equal(args.token,'test');
      assert.equal(args.params.page,1);
      calls++;
      if(wait) await wait;
    }
    return ok({count:1,page:1,rows:[{address:addr,value}],backend_result:{round:1}});
  }
  return ok({});
}};
(async()=>{
 const s=createShell({unified:true,backend,setInterval(f,ms){if(ms===1500) timers.add(f);return f},clearInterval:f=>timers.delete(f)});
 const click=async label=>{const b=s.button(label);assert(b&&!b.props.disabled,label);await b.props.onClick();await s.settle();};
 const row=()=>s.nodes().find(n=>n.props?.className==='rp-unified-result-row');
 const tick=async()=>{assert.equal(timers.size,1);await [...timers][0]();await s.settle();};
 await s.settle();s.pad(PAD.R2);await s.settle();
 await click('Bind Test (77)');
 s.nodes().find(n=>n.component&&n.type?.name==='DigitRoller').props.onChange('7');await s.settle();
 await click('First scan');
 assert(s.button('Live updates · 1.5 s'));
 value='12';await tick();assert.match(s.text(row()),/12.*7/);
 await tick();assert.match(s.text(row()),/12.*7/);
 await click('Live updates · 1.5 s');assert.equal(timers.size,0);
 await click('Live updates · Off');
 let release;wait=new Promise(resolve=>{release=resolve});
 const pending=tick();await tick();assert.equal(calls,3);
 row().props.onClick();await s.settle();assert.equal(timers.size,0);
 value='35';release();await pending;
 assert.match(s.text(row()),/12.*7/);
 await click('Cancel');await tick();assert.match(s.text(row()),/35.*12/);
 addr='0x8888';await tick();assert.equal(timers.size,0);
 assert.match(s.text(row()),/0x1234/);assert(s.button('Live updates · Off'));
})().catch(e=>{console.error(e);process.exitCode=1});
