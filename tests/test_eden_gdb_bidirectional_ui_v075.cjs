/** Exercise distributed Eden GDB disassembly paging, not just source text. */
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const code=require('./ui_source.cjs')();
const from=code.indexOf('    const inspectGuestCode=async(');
const to=code.indexOf('    const guestPatchAction=async(',from);
assert(from>0&&to>from,'distributed guest disassembler handlers exist');
const calls=[];
const h={
  guestBusy:false,guestAddress:'0x1000',guestCode:[],
  guestDisasmLoading:{current:false},guestDisasmStart:{current:false},guestDisasmEnd:{current:false},
  guestAutoPageBlocked:{current:{previous:false,next:false}},guestPageStart:0,
  setGuestPageStart(v){h.guestPageStart=typeof v==='function'?v(h.guestPageStart):v;},
  setGuestBusy(v){h.guestBusy=v;},
  setGuestCode(v){h.guestCode=typeof v==='function'?v(h.guestCode):v;},
  setGuestAddress(v){h.guestAddress=v;},
  setGuestDecoder(v){h.decoder=v;},
  setGuestSelectedCode(){},
  setGuestNotice(v){h.notice=v;},
  async guestAsk(action,args){
    calls.push({action,args});
    if(action==='status')return {ok:true,result:{connected:true,state:'stopped'}};
    if(action!=='disassemble')throw Error('Unexpected '+action);
    const first=BigInt(args.address);
    return {ok:true,result:{address:args.address,decoder:'AArch64 test',
      instructions:Array.from({length:args.count},(_,i)=>({
        address:'0x'+(first+4n*BigInt(i)).toString(16).toUpperCase(),
        mnemonic:'nop',bytes:'1F2003D5'}))}};
  }
};
vm.runInNewContext(code.slice(from,to)+'\nthis.disassemble=inspectGuestCode;this.previous=previousGuestPage;this.next=nextGuestPage;',h);
const drain=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
  await h.disassemble('0x1000');
  assert.equal(h.guestCode.length,30);
  h.next();assert.equal(h.guestPageStart,10);
  h.next();assert.equal(h.guestPageStart,20);
  assert.equal(h.guestCode.length,30,'cached pages must not trigger another GDB read');
  h.next();await drain();
  assert.equal(h.guestCode.length,60);
  assert.equal(h.guestCode.at(-1).address,'0x10EC');
  assert.equal(h.guestPageStart,30,'next batch opens at its first new instruction');
  const first=h.guestCode[0].address;
  h.previous();assert.equal(h.guestPageStart,20);
  h.previous();assert.equal(h.guestPageStart,10);
  h.previous();assert.equal(h.guestPageStart,0);
  h.previous();await drain();
  assert.equal(h.guestCode.length,90);
  assert.equal(h.guestCode[0].address,'0xF88');
  assert.equal(h.guestCode[30].address,first,'previous paging preserves old rows and order');
  assert.equal(h.guestPageStart,20,'prepending opens the page immediately preceding existing rows');
  assert.equal(new Set(h.guestCode.map(x=>x.address)).size,90,'no duplicated instructions');
  assert(calls.some(c=>c.action==='disassemble'&&c.args.address==='0xF88'&&c.args.count===30));

  await h.disassemble('0x4');
  h.previous();await drain();
  assert.equal(h.guestCode[0].address,'0x0');
  assert.equal(h.guestDisasmStart.current,true,'start of ARM64 address space disables previous button');
  assert(calls.some(c=>c.action==='disassemble'&&c.args.address==='0x0'&&c.args.count===1));
  assert(!code.includes('guestCodeScrollRef')&&!code.includes('guestScrollAnchor'),'nested focus-trap scrolling removed from delivered build');
  console.log('PASS Eden GDB controller paging: both directions, 10-row windows, dedup, address-zero boundary');
})().catch(e=>{console.error(e);process.exitCode=1});
