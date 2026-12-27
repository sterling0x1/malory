/** Runs the distributed Tools guest debugger action callback, not just UI text checks. */
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const base=path.join(__dirname,'..');
const code=require('./ui_source.cjs')();
const main=fs.readFileSync(path.join(base,'main.py'),'utf8');
assert(code.includes("const guestAsk = callable('malory_eden_guest')"));
assert(main.includes('async def malory_eden_guest('));
assert(code.includes("setDebugEngine('Guest ARM64')"),
  'the active Eden handoff now routes to ARM64 via the GDB bridge');
for(const label of ['Connect GDB','Disconnect (resume)','Pause game','Continue game',
  'Step ARM64 instruction','Read current ARM64 registers','Disassemble']){
  assert(code.includes(`text:'${label}'`)||code.includes(`text: "${label}"`),`control exists: ${label}`);
}
const from=code.indexOf('const guestRun = async (action, args = {}) => {');
const to=code.indexOf('\n    const watchHits =',from);
assert(from>0&&to>from,'the shipped component has guest action callback');
const state={busy:false,status:null,notice:'',regs:null,code:[],decoder:''};
const calls=[];
const ctx={
  useEffect(){},guestStatus:null,guestWatchAddress:'',edenTarget:null,tab:'Debugger',debugEngine:'Guest ARM64',
  guestBusy:false,guestPageStart:0,guestPageSize:10,guestCode:[],
  guestDisasmStart:{current:false},guestDisasmEnd:{current:false},
  setGuestAddressCopyNotice:()=>{},
  setGuestBusy:v=>{state.busy=v;ctx.guestBusy=v;},
  setGuestStatus:v=>state.status=v,
  setGuestNotice:v=>state.notice=v,
  setGuestRegs:v=>state.regs=v,
  setGuestCode:v=>state.code=v,
  setGuestPageStart:v=>{ctx.guestPageStart=v},
  setGuestDecoder:v=>state.decoder=v,
  setGuestSelectedCode:()=>{},
  guestAsk:async(action,args)=>{calls.push({action,args});
    if(action==='connect')return {ok:true,result:{connected:true,state:'stopped',stop:'S05'}};
    if(action==='registers')return {ok:true,result:{registers:{PC:'0x1000'}}};
    if(action==='disassemble')return {ok:true,result:{instructions:[{address:'0x1000',mnemonic:'nop'}],decoder:'basic'}};
    return {ok:false,error:'mock GDB failure'};
  }
};
vm.runInNewContext(code.slice(from,to)+'\nthis.callGuest=guestRun;',ctx);
(async()=>{
  await ctx.callGuest('connect');
  assert.equal(state.busy,false);
  assert.equal(state.status.state,'stopped');
  assert.equal(state.notice,'connect succeeded · S05');
  await ctx.callGuest('registers');
  assert.equal(state.regs.PC,'0x1000');
  await ctx.callGuest('disassemble',{address:'PC',count:30});
  assert.equal(calls.at(-1).args.count,30);
  assert.equal(state.code[0].mnemonic,'nop');
  assert.equal(state.decoder,'basic');
  await ctx.callGuest('step');
  assert(state.notice.includes('mock GDB failure'));
  await ctx.callGuest('watch_set',{address:'0x1000',length:4,mode:'write'});
  assert.equal(calls.at(-1).action,'watch_set');
  console.log('PASS active Eden GDB RPC callback remains operational with the launch bridge');
})().catch(e=>{console.error(e);process.exitCode=1});
