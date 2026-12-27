/** v0.6.10: users can distinguish native exact scanning from Python fallback. */
const fs=require('node:fs'),assert=require('node:assert/strict'),vm=require('node:vm'),path=require('node:path');
const code=require('./ui_source.cjs')();
const start=code.indexOf('// v0.6.6 native Reroll-style Eden result panel.');
const finish=code.indexOf('\n  return { useSession: useMalorySession',start);
assert(start>0&&finish>start);
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(c=>c!=null&&c!==false)});
let position=0,states=[],mode='native';
const outcome=()=>({scan_active:true,scan_kind:mode==='xorCapture'?'xor':'exact',scan_round:1,scan_width:4,
  scan_cursor_mib:8192,scan_total_mib:8192,scan_more:false,scan_count:1,
  scan_engine:mode==='native'?'native':mode==='fallback'?'python fallback':mode==='fast'?'native fast mmap AVX2 x2':mode==='xorCapture'?'native mmap x2 / Zstd snapshot':'memscan sparse',scan_last_mib:256,
  scan_last_ms:mode==='native'?500:mode==='fallback'?30000:8,
  scan_last_mib_s:mode==='native'?512:mode==='fallback'?8.5:32000,
  scan_native_capture_mib:mode==='xorCapture'?8192:0,scan_fallback_capture_mib:0,
  scan_xor_spool_mib:1127.3,
  scan_skipped_mib:mode==='memscan'?255.98:0,
  scan_fallback_reason:mode==='fallback'?'Cannot load eden-scan.so: missing symbol':'',
  scan_page:1,scan_pages:1,scan_matches:[{address:'+0x1000',value:'100'}]});
const ctx={
  rpEdenRequest:async()=>({ok:true,result:outcome()}),
  SP_REACT:{Fragment:'Fragment',createElement:el,useState(initial){const i=position++;
    if(!(i in states))states[i]=initial;
    return [states[i],value=>{states[i]=typeof value==='function'?value(states[i]):value}];},
    useRef(initial){const i=position++;if(!(i in states))states[i]={current:initial};return states[i];},useEffect(){}},
  DFL:{PanelSectionRow:'PanelSectionRow'},Focusable:'Focusable',DialogButton:'DialogButton',TextField:'TextField',
  DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3,Int64:4},GamepadButton:{OK:'A',SECONDARY:'X'}
};
vm.runInNewContext(code.slice(start,finish)+'\nthis.Eden=RPEdenNativeView',ctx);
const render=()=>{position=0;return ctx.Eden({onNavigationButton:()=>{}});};
const nodes=node=>node==null||typeof node!=='object'?[]:[node,...(node.children||[]).flatMap(nodes)];
const button=(tree,label)=>nodes(tree).find(n=>n.type==='DialogButton'&&n.children[0]===label);
const allText=tree=>nodes(tree).flatMap(n=>n.children.filter(c=>typeof c==='string')).join(' ');
(async()=>{
  button(render(),'First scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  const first=render();
  assert(allText(first).includes('Scan engine: Native C · 256 MiB in 500 ms · 512 MiB/s'));
  mode='fallback';
  button(first,'First scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  const second=render();
  assert(allText(second).includes('Scan engine: Python fallback · 256 MiB in 30000 ms'));
  assert(allText(second).includes('Cannot load eden-scan.so: missing symbol'));
  assert(button(second,'Type: U32 ▸').props.disabled,'numeric type stays locked during scan');
  mode='memscan';
  button(second,'First scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  const third=render();
  assert(allText(third).includes('Scan engine: Kayon memscan sparse · 256 MiB in 8 ms'));
  assert(allText(third).includes('255.98 MiB empty skipped'));
  mode='fast';
  button(third,'First scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  const fourth=render();
  assert(allText(fourth).includes('Scan engine: native fast mmap AVX2 x2'));
  mode='xorCapture';
  button(fourth,'First scan').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  const xor=render();
  assert(allText(xor).includes('Capture engine: native mmap x2 / Zstd snapshot'));
  assert(allText(xor).includes('Native 8192 MiB / Python 0 MiB'));
  assert(allText(xor).includes('v0.9.1a5'));
  console.log('PASS v0.6.10: Kayon sparse, native C and Python fallback diagnostics in native Eden layout');
})().catch(error=>{console.error(error);process.exitCode=1});
