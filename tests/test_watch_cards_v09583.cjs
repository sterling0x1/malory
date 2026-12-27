const assert=require('node:assert/strict');
const {createShell}=require('./bench_harness.cjs');
const routes={PcDebug:'pc_debug',Ps2Debug:'pcsx2',Ps3Debug:'rpcs3_debug',GcDebug:'dolphin',WiiuDebug:'cemu',N64Debug:'rmg',PspDebug:'ppsspp_debug'};
(async()=>{
 for(const [name,route] of Object.entries(routes)){
  const site={id:'A',count:3,thread:'PPU',rip:'0x7FF0',host:'0x7FF0',verified:true,pc:'0x80000010',
    instruction:'store',before:'01',after:'02',registers:[['r0','0x00000080']],
    ps3:{kind:'exact',address:'0x80000010',candidates:[{address:'0x80000010',mnemonic:'store',op_str:'r0'}]}};
  const watch={sites:[site],hits:3,mode:'write',length:4,address:'0x80000050',elapsed:3,start_value:'01',value:'02'};
  const s=createShell({components:true,backend:{['malory_'+route]:async()=>({ok:true,result:{watch}})}});
  s.mount(s.element(s.components[name],{onNav:()=>{}}));await s.settle();
  const row=()=>s.nodes().find(n=>n.type==='Focusable'&&n.props.className?.startsWith('rp-unified-result-row'));
  const card=()=>s.nodes().find(n=>n.props.className?.includes?.('rp-hit-card'));
  assert(row(),name);row().props.onOKButton();await s.settle();
  assert(card(),name+' A opens details');
  const text=s.text(card());
  assert(text.includes('Edit ›') && text.includes('Value 01 → 02') && text.includes('Decimal / flags') && text.includes('128'),name+' '+text);
  assert(text.indexOf('Edit ›')<text.indexOf('Value 01') && text.indexOf('Value 01')<text.indexOf('Decimal / flags'));
  const panel=()=>s.nodes().find(n=>n.props.className==='rp-hit-reg-panel');
  let stopped=false;
  panel().props.onCancelButton({stopPropagation(){stopped=true}});s.update();
  assert(stopped && card()&&!s.text(card()).includes('Decimal / flags'));
  card().props.onCancelButton();s.update();assert(!card());
  row().props.onOptionsButton();await s.settle();
  assert(card() && s.text(card()).includes('Follow latest'),name+' Y pins immediately');
  card().props.onOptionsButton();await s.settle();
  assert(s.text(card()).includes('Y · Pin hit'),name+' Y follows again');
  console.log('PASS',name);
 }
})().catch(e=>{console.error(e);process.exitCode=1});
