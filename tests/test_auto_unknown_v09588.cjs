const assert = require('node:assert/strict');
const {createShell, PAD} = require('./bench_harness.cjs');

async function check(target) {
  const calls = [];
  const targets = ['native',target].map(id => ({id,name:id,scan_modes:['exact','unknown','xor'],unified_channels:['scan','debug']}));
  const backend = {malory_target:async (action,args)=>{
    const ok = result=>({ok:true,result});
    if(action==='catalog') return ok({targets});
    if(action==='discover') return ok({processes:[{pid:77,name:'Game'}]});
    if(action==='bind') return ok({pid:77,token:'t'});
    if(action==='request') {
      calls.push(args);
      if(args.command==='first') return ok({count:7168,rows:[],backend_result:{round:1}});
      if(args.command==='next') return ok({count:3,rows:[8,16,32].map(bits=>({address:'0x10',bits,value:2})),backend_result:{round:2}});
    }
    return ok({});
  }};
  const s=createShell({unified:true,backend});
  async function click(label){
    const b=s.button(label);
    assert(b&&!b.props.disabled,target+' '+label);
    await b.props.onClick();await s.settle();
  }
  await s.settle();s.pad(PAD.R2);await s.settle();
  await click('Bind Game (77)');
  await click('Unknown');await click('Auto');await click('Take snapshot');
  const first=calls.find(c=>c.command==='first');
  assert.equal(first.params.mode,'unknown');
  assert.equal(first.params.value_type,'auto');
  await click('Next scan');
  const next=calls.find(c=>c.command==='next');
  assert.equal(next.params.mode,'changed');
  assert.equal(next.params.value_type,'auto');
  const rows=s.nodes().filter(n=>n.props?.className==='rp-unified-result-row');
  assert.equal(rows.length,3);
  rows[1].props.onClick();await s.settle();
  const editor=s.nodes().filter(n=>n.component && n.type?.name==='DigitRoller').at(-1);
  assert.equal(editor.props.type,2);
}
(async()=>{ for(const id of ['mgba','vbam','melonds','duckstation','pcsx2','xemu','eden','azahar','rpcs3','ppsspp','rmg','cemu','dolphin']) await check(id); })()
.catch(e=>{console.error(e);process.exitCode=1});
