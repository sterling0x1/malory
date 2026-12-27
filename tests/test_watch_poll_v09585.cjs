// Exercise the production polling hook on a manually advanced timer.
const fs=require('node:fs'), vm=require('node:vm'), assert=require('node:assert/strict');
const src=fs.readFileSync(require.resolve('../ui/src/hit-card.js'),'utf8');
const hook=src.slice(src.indexOf('export function useWatchPoll'),src.indexOf('export function useHitSelection')).replace('export ','');
let task, cleanup, requests=[], state=null, gen={current:0};
const context={setInterval(fn){task=fn; return 1;},clearInterval(){task=null;},
  SP_REACT:{useRef(){return gen;},useState(){return [state,v=>state=v];},useEffect(fn){cleanup=fn();}}};
vm.runInNewContext(hook,context);
const mount=()=>context.useWatchPoll(done=>new Promise(resolve=>requests.push(w=>{done({watch:w});resolve();})),600)[1];
(async()=>{
  let publish=mount();
  for(let i=0;i<10;i++)void task();
  assert.equal(requests.length,1,'slow reads never overlap');
  requests.shift()(null); await new Promise(setImmediate);
  for(let i=0;i<100;i++)void task();
  assert.equal(requests.length,0,'idle tab sends no further requests');
  publish({running:true,hits:0});cleanup();publish=mount();
  void task(); assert.equal(requests.length,1);
  publish({running:true,hits:2});requests.shift()({running:false,hits:1});await new Promise(setImmediate);
  assert.equal(state.hits,2,'late poll cannot overwrite a restart');
  void task();cleanup();requests.shift()({running:true,hits:99});
  assert.equal(state.hits,2,'unmounted view ignores replies');
  publish({running:false});mount();assert.equal(task,null);
  console.log('PASS idle, stopped, overlapping, restarted and unmounted watches');
})().catch(e=>{console.error(e);process.exitCode=1;});
