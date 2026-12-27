/** Compact, controller-first host / Eden-guest / HostMemory backing inspector. */
import React, {useEffect,useRef,useState} from 'react'
import {callable} from '@decky/api'
import {DialogButton,Focusable,TextField} from '@decky/ui'

export type MemorySpace='host'|'guest'|'backing'
type Snapshot={pid:number;starttime:string;address:string;length:number;bytes:number[];region:string;permissions:string;space?:string}
type Reply={ok:boolean;error?:string;result?:any}
type Bookmark={space:MemorySpace;address:string;name:string}
type HistoryEntry={space:MemorySpace;address:string}
const host=callable<[string,Record<string,unknown>],Reply>('malory_memory_browser')
const guest=callable<[string,Record<string,unknown>],Reply>('malory_eden_guest')
const backing=callable<[string,Record<string,unknown>],Reply>('malory_eden')
const nativeTrace=callable<[string,Record<string,unknown>],Reply>('malory_eden_native_trace')
const bookmarkRpc=callable<[string,number,Bookmark[]?],{ok:boolean;error?:string;bookmarks?:Bookmark[]}>('malory_memory_bookmarks')
const modes:MemorySpace[]=['host','guest','backing']
const modeNames={host:'PC host',guest:'Eden guest ARM64',backing:'Eden physical backing'}
const numericTypes=['U8','I8','U16','I16','U32','I32','U64','I64','F32','F64'] as const
type NumericType=typeof numericTypes[number]
const widthOf=(type:NumericType)=>Number(type.slice(1))===8?1:Number(type.slice(1))===16?2:Number(type.slice(1))===32?4:8
const hexPair=(v:number)=>v.toString(16).toUpperCase().padStart(2,'0')
const hexBytes=(bytes:number[])=>bytes.map(hexPair).join(' ')
const ascii=(bytes:number[])=>bytes.map(v=>v>=32&&v<127?String.fromCharCode(v):'.').join('')
const isAddress=(space:MemorySpace,value:string)=>new RegExp(space==='backing'?'^\\+0x[0-9a-f]{1,16}$':'^0x[0-9a-f]{1,16}$','i').test(value)
const numberAddress=(space:MemorySpace,value:bigint)=>(space==='backing'?'+':'')+'0x'+value.toString(16).toUpperCase()
const parseAddress=(value:string)=>BigInt(value.startsWith('+')?value.slice(1):value)
const parseHex=(value:string)=>/^([\da-f]{2}){1,8}$/i.test(value.replace(/\s/g,''))?value.replace(/\s/g,'').toUpperCase():null
const dataValue=(bytes:number[],type:NumericType,little:boolean)=>{
  const width=widthOf(type)
  if(bytes.length<width)return '—'
  const view=new DataView(Uint8Array.from(bytes.slice(0,width)).buffer)
  try{
    if(type==='F32')return String(view.getFloat32(0,little))
    if(type==='F64')return String(view.getFloat64(0,little))
    const bits=BigInt(width*8)
    let value=0n
    for(let i=0;i<width;i++)value=(value<<8n)|BigInt(bytes[little?width-1-i:i])
    if(type.startsWith('I')&&(value&(1n<<(bits-1n))))value-=1n<<bits
    return value.toString()
  }catch{return '—'}
}
const encodeValue=(raw:string,type:NumericType,little:boolean):string|null=>{
  const width=widthOf(type)
  try{
    const bytes=new Uint8Array(width),view=new DataView(bytes.buffer)
    if(type==='F32'||type==='F64'){
      const n=Number(raw)
      if(!raw.trim()||!Number.isFinite(n))return null
      if(type==='F32')view.setFloat32(0,n,little)
      else view.setFloat64(0,n,little)
    }else{
      const n=BigInt(raw.trim()),bits=BigInt(width*8),signed=type.startsWith('I')
      if(n<(signed?-(1n<<(bits-1n)):0n)||n>(signed?(1n<<(bits-1n))-1n:(1n<<bits)-1n))return null
      let encoded=BigInt.asUintN(width*8,n)
      for(let i=0;i<width;i++){bytes[little?i:width-1-i]=Number(encoded&255n);encoded>>=8n}
    }
    return hexBytes(Array.from(bytes))
  }catch{return null}
}

// Only a viewed address/history survive Decky Quick Access remounts; never arm edits.
export const memoryBrowserCache:{appid:number;pid:number;space:MemorySpace;addresses:Record<MemorySpace,string>;
  snapshot:Snapshot|null;history:HistoryEntry[];historyIndex:number}={appid:0,pid:0,space:'host',
  addresses:{host:'',guest:'',backing:''},snapshot:null,history:[],historyIndex:-1}

export default function MemoryBrowser({appid,pid,onPickProcess,onNavigationButton,onOpenTools}:{appid:number;pid:number;
  onPickProcess:()=>void;onNavigationButton?:(event:any)=>void;
  onOpenTools?:(space:MemorySpace,address:string,action:'Watch'|'Disassemble')=>void}){
  const [space,setSpace]=useState<MemorySpace>(memoryBrowserCache.space)
  const [address,setAddress]=useState(memoryBrowserCache.addresses[memoryBrowserCache.space])
  const [snapshot,setSnapshot]=useState<Snapshot|null>(memoryBrowserCache.snapshot)
  const [selected,setSelected]=useState<string>('')
  const [format,setFormat]=useState<'Hex'|'Values'>('Values')
  const [numericType,setNumericType]=useState<NumericType>('U32')
  const [little,setLittle]=useState(true)
  const [live,setLive]=useState(false)
  const [changed,setChanged]=useState<number[]>([])
  const [actionMenuAddress,setActionMenuAddress]=useState('')
  const [watchOpen,setWatchOpen]=useState(false)
  const [watchTrace,setWatchTrace]=useState<Record<string,any>|null>(null)
  const [editOpen,setEditOpen]=useState(false)
  const [editFormat,setEditFormat]=useState<'Value'|'Hex'>('Value')
  const [original,setOriginal]=useState('')
  const [replacement,setReplacement]=useState('')
  const [numberInput,setNumberInput]=useState('')
  const [armed,setArmed]=useState(false)
  const [bookmarks,setBookmarks]=useState<Bookmark[]>([])
  const [bookmarksOpen,setBookmarksOpen]=useState(false)
  const [bookmarkName,setBookmarkName]=useState('')
  const [history,setHistory]=useState<HistoryEntry[]>(memoryBrowserCache.history)
  const [historyIndex,setHistoryIndex]=useState(memoryBrowserCache.historyIndex)
  const [guestState,setGuestState]=useState('disconnected')
  const [busy,setBusy]=useState(false)
  const [notice,setNotice]=useState('Enter an address and press Go, or open a saved bookmark.')
  const latest=useRef<Snapshot|null>(snapshot)
  const inFlight=useRef(false)
  useEffect(()=>{
    if(memoryBrowserCache.appid!==appid||memoryBrowserCache.pid!==pid){
      Object.assign(memoryBrowserCache,{appid,pid,snapshot:null,history:[],historyIndex:-1,
        addresses:{host:'',guest:'',backing:''}})
      setSnapshot(null);latest.current=null;setSelected('');setActionMenuAddress('');setEditOpen(false)
      setWatchOpen(false);setWatchTrace(null)
      setHistory([]);setHistoryIndex(-1);setAddress('')
    }
    if(appid)void bookmarkRpc('load',appid).then(reply=>{if(reply.ok)setBookmarks(reply.bookmarks||[])})
  },[appid,pid])
  const discardEdit=()=>{setEditOpen(false);setArmed(false);setOriginal('');setReplacement('');setNumberInput('')}
  const switchSpace=(next:MemorySpace)=>{
    if(next===space)return
    memoryBrowserCache.addresses[space]=address;memoryBrowserCache.space=next;memoryBrowserCache.snapshot=null
    setSpace(next);setAddress(memoryBrowserCache.addresses[next]);setSnapshot(null);latest.current=null
    setSelected('');setActionMenuAddress('');setWatchOpen(false);setChanged([]);setLive(false);discardEdit()
    setNotice(next==='guest'?'Connect and explicitly pause Eden GDB before reading guest memory.':
      next==='backing'?'Backing offsets start with +0x; not interchangeable with ARM64 guest addresses.':'Select the game process and enter a host virtual address.')
  }
  const rpc=async(action:'read'|'write',data:Record<string,unknown>):Promise<Reply>=>{
    if(space==='guest')return guest(action==='read'?'memory_read':'memory_write',data)
    if(space==='backing')return backing(action==='read'?'browser-read':'browser-write',data)
    return host(action,{appid,pid,...data})
  }
  const fetchPage=async(raw=address,silent=false,push=true)=>{
    if(inFlight.current)return
    if(space==='host'&&(!appid||!pid)){setNotice('Select a running Steam game process first.');return}
    if(!isAddress(space,raw)){setNotice(space==='backing'?'Enter a +0x backing offset.':'Enter a 0x hexadecimal address.');return}
    inFlight.current=true
    if(!silent)setBusy(true)
    try{
      const reply=await rpc('read',{address:raw,length:128})
      if(!reply.ok||!reply.result){setNotice(reply.error||'Memory read failed');if(silent)setLive(false);return}
      const page=reply.result as Snapshot
      if(latest.current?.address===page.address&&latest.current?.starttime===page.starttime){
        setChanged(page.bytes.flatMap((byte,index)=>byte!==latest.current?.bytes[index]?[index]:[]))
      }else setChanged([])
      latest.current=page;setSnapshot(page);setAddress(page.address)
      memoryBrowserCache.space=space;memoryBrowserCache.snapshot=page;memoryBrowserCache.addresses[space]=page.address
      if(!silent){setSelected('');setActionMenuAddress('');setWatchOpen(false);discardEdit();setNotice(`${page.length} bytes · ${page.permissions} · ${page.region||'mapped memory'}`)}
      if(push){
        const entries=[...memoryBrowserCache.history.slice(0,memoryBrowserCache.historyIndex+1),{space,address:page.address}].slice(-24)
        const at=entries.length-1
        Object.assign(memoryBrowserCache,{history:entries,historyIndex:at})
        setHistory(entries);setHistoryIndex(at)
      }
    }catch(error){setNotice(String(error));if(silent)setLive(false)}
    finally{inFlight.current=false;if(!silent)setBusy(false)}
  }
  useEffect(()=>{
    if(!live||!snapshot||editOpen||space==='guest')return
    const timer=setInterval(()=>{if(!inFlight.current&&typeof document!=='undefined'&&!document.hidden)
      void fetchPage(snapshot.address,true,false)},1200)
    return()=>clearInterval(timer)
  },[live,snapshot?.address,snapshot?.starttime,space,appid,pid,editOpen])
  const movePage=(offset:number)=>{
    try{const next=parseAddress(snapshot?.address||address)+BigInt(offset)
      if(next<0||next>0xFFFFFFFFFFFFFFFFn)throw Error('outside address space')
      void fetchPage(numberAddress(space,next))
    }catch{setNotice('Enter an address before paging.')}
  }
  const goHistory=(index:number)=>{
    const entry=history[index];if(!entry)return
    if(entry.space!==space)switchSpace(entry.space)
    memoryBrowserCache.historyIndex=index;setHistoryIndex(index)
    // Preserve the selected space synchronously for the following render.
    setAddress(entry.address)
    setNotice('History address selected. Press Go to refresh its bytes.')
  }
  const rows=snapshot?Array.from({length:Math.ceil(snapshot.bytes.length/8)},(_,index)=>{
    const bytes=snapshot.bytes.slice(index*8,index*8+8)
    const addr=numberAddress(space,parseAddress(snapshot.address)+BigInt(index*8))
    return {addr,bytes,index}
  }):[]
  // A typed row represents one complete value, not the first value of an
  // eight-byte hex row. In particular, U32 shows both halves of an 8B row.
  const width=widthOf(numericType)
  const valueRows=snapshot?Array.from({length:Math.floor(snapshot.bytes.length/width)},(_,index)=>{
    const at=index*width
    const bytes=snapshot.bytes.slice(at,at+width)
    return {addr:numberAddress(space,parseAddress(snapshot.address)+BigInt(at)),bytes,at}
  }):[]
  const selectedIndex=snapshot&&selected?Number(parseAddress(selected)-parseAddress(snapshot.address)):-1
  const selectedAddress=snapshot&&selectedIndex>=0&&selectedIndex<snapshot.bytes.length?selected:''
  const selectedBytes=snapshot&&selectedAddress?snapshot.bytes.slice(selectedIndex,selectedIndex+8):[]
  const selectAddress=(addr:string,openActions=false)=>{
    setSelected(addr);setActionMenuAddress(openActions?addr:'');setWatchOpen(false);discardEdit()
    setNotice(`Selected ${addr}. ${openActions?'Address actions open.':'Press X for address actions.'}`)
  }
  const beginEdit=()=>{
    if(!selectedAddress)return
    const size=widthOf(numericType),bytes=selectedBytes.slice(0,size)
    if(bytes.length!==size){setNotice('Not enough bytes at this location for this value type.');return}
    setOriginal(hexBytes(bytes));setReplacement(hexBytes(bytes));setNumberInput(dataValue(bytes,numericType,little))
    setEditOpen(true);setEditFormat('Value');setArmed(false)
  }
  const write=async()=>{
    if(!selectedAddress||!snapshot)return
    const next=editFormat==='Hex'?parseHex(replacement):parseHex(encodeValue(numberInput,numericType,little)||'')
    const before=parseHex(original)
    if(!next||!before||next.length!==before.length){setNotice('Replacement must be 1–8 bytes matching the original width.');return}
    if(next===before){setNotice('No changes to apply.');return}
    if(!armed){setArmed(true);setNotice(`Confirm ${selectedAddress}: ${before} → ${next}.`);return}
    setBusy(true)
    try{
      const reply=await rpc('write',{address:selectedAddress,starttime:snapshot.starttime,expected_hex:before,new_hex:next})
      setArmed(false)
      if(!reply.ok){setNotice(reply.error||'Memory write rejected');return}
      discardEdit();await fetchPage(snapshot.address,false,false)
      setNotice(`Verified ${next.length/2}-byte ${space} memory write at ${selectedAddress}.`)
    }catch(error){setNotice(String(error))}
    finally{setBusy(false)}
  }
  const follow=()=>{
    if(!selectedAddress||space==='backing'){setNotice('Pointers in backing RAM need guest address translation; select Guest mode first.');return}
    const bytes=selectedBytes
    if(bytes.length<8){setNotice('Need 8 bytes to follow a 64-bit pointer.');return}
    const value=BigInt.asUintN(64,BigInt('0x'+(little?[...bytes].reverse():bytes).map(hexPair).join('')))
    if(value===0n){setNotice('Null pointer.');return}
    void fetchPage(numberAddress(space,value))
  }
  const saveBookmarks=async(entries:Bookmark[])=>{
    if(!appid){setNotice('Select a Steam game to save bookmarks.');return}
    const reply=await bookmarkRpc('save',appid,entries)
    if(!reply.ok){setNotice(reply.error||'Could not save bookmarks');return}
    setBookmarks(reply.bookmarks||entries);setNotice('Bookmarks saved. Addresses may move after restarting a game.')
  }
  const saveSelected=()=>{
    if(!selectedAddress)return
    const name=bookmarkName.trim()||`${space} ${selectedAddress}`
    void saveBookmarks([...bookmarks.filter(item=>!(item.space===space&&item.address===selectedAddress)),
      {space,address:selectedAddress,name}].slice(-100))
    setBookmarksOpen(true)
  }
  const guestControl=async(action:'status'|'connect'|'pause'|'continue')=>{
    setBusy(true)
    try{const reply=await guest(action,{})
      if(!reply.ok){setNotice(reply.error||'Guest debugger unavailable');return}
      const state=reply.result?.state||'disconnected';setGuestState(state)
      setNotice(`Eden GDB: ${state}. ${state==='stopped'?'Guest execution is paused.':'Guest RAM reads require a paused game.'}`)
    }catch(error){setNotice(String(error))}finally{setBusy(false)}
  }
  useEffect(()=>{if(space==='guest')void guestControl('status')},[space])
  useEffect(()=>{
    if(space!=='backing'||!watchOpen||!actionMenuAddress)return
    let cancelled=false
    const poll=()=>void nativeTrace('status',{}).then(reply=>{
      if(!cancelled&&reply.ok)setWatchTrace(reply.result||null)
    }).catch(()=>{})
    poll()
    const timer=setInterval(poll,650)
    return()=>{cancelled=true;clearInterval(timer)}
  },[space,watchOpen,actionMenuAddress])
  const traceAction=async(action:'start'|'stop',mode:'write'|'access'='write')=>{
    if(busy||!selectedAddress||space!=='backing'||!snapshot)return
    const bytes=selectedBytes.slice(0,format==='Hex'?1:widthOf(numericType))
    if(!bytes.length||![1,2,4,8].includes(bytes.length)){
      setNotice('Select a complete 1, 2, 4 or 8-byte value to watch.');return
    }
    setBusy(true)
    try{
      const reply=await nativeTrace(action,action==='start'?{
        backing_offset:selectedAddress, browser_expected_hex:hexBytes(bytes),
        browser_starttime:snapshot.starttime,mode,timeout_seconds:20}:{})
      if(!reply.ok){setNotice(reply.error||'Watchpoint failed');return}
      setWatchTrace(reply.result||null)
      setNotice(action==='start'?'Host watchpoint armed for 20s. Change the value in-game.':
        'Watchpoint stopped and debugger detached.')
    }catch(error){setNotice(String(error))}finally{setBusy(false)}
  }
  const activeWatch=watchTrace?.pid===snapshot?.pid&&
    String(watchTrace?.backing_offset||'').toLowerCase()===selectedAddress.toLowerCase()
  const watchState=activeWatch?watchTrace?.state||'idle':'idle'
  const compact:React.CSSProperties={boxSizing:'border-box',width:'100%',minWidth:0,height:24,minHeight:24,maxHeight:24,
    padding:'0 4px',fontSize:11,lineHeight:'18px'}
  const button=(label:string,action:()=>void,disabled=false)=><DialogButton style={compact} disabled={busy||disabled}
    onButtonDown={onNavigationButton} onClick={action}>{label}</DialogButton>
  const grid=(...children:React.ReactNode[])=><Focusable noFocusRing flow-children="row"
    style={{display:'grid',gridTemplateColumns:`repeat(${children.length},minmax(0,1fr))`,gap:4,minWidth:0}}>{children}</Focusable>
  const field=(value:string,set:(value:string)=>void,hint:string)=><TextField value={value}
    onChange={event=>{set(event.target.value);setArmed(false)}} placeholder={hint}/>
  // X opens a dedicated action screen, matching the result-list submenus.
  // Edits happen here, never underneath a distant/scrolling memory page.
  if(actionMenuAddress&&selectedAddress)return <Focusable className="rp-memory-browser" autoFocus noFocusRing
    flow-children="column" navEntryPreferPosition={2} onButtonDown={onNavigationButton}
    onCancelButton={()=>editOpen?discardEdit():watchOpen?setWatchOpen(false):setActionMenuAddress('')}
    style={{width:'100%',minWidth:0,maxHeight:350,overflowY:'auto',overflowX:'hidden'}}>
    <style>{`.rp-memory-browser input{box-sizing:border-box!important;width:100%!important;min-width:0!important;min-height:29px!important;height:29px!important;font-size:11px!important}`}</style>
    <div style={{fontSize:13,fontWeight:700,marginBottom:4}}>{editOpen?'Edit memory':watchOpen?'Memory watchpoint':'Address actions · X'}</div>
    <div style={{fontFamily:'monospace',fontSize:11,overflowWrap:'anywhere'}}>{selectedAddress}</div>
    <div style={{fontSize:11,margin:'3px 0 8px'}}>{numericType}: <strong>{dataValue(selectedBytes,numericType,little)}</strong>
      <span style={{opacity:.7}}> · {hexBytes(selectedBytes.slice(0,widthOf(numericType)))}</span></div>
    {editOpen?<>
      <div style={{fontSize:10,opacity:.75}}>Original: {original}</div>
      {grid(button(`Input: ${editFormat} ▸`,()=>{setEditFormat(value=>value==='Value'?'Hex':'Value');setArmed(false)}),
        button('Back to actions',discardEdit))}
      {editFormat==='Hex'?field(replacement,setReplacement,'FF 00 00 00'):
        field(numberInput,setNumberInput,'New decimal / float value')}
      {grid(button(armed?'CONFIRM WRITE':'Review write',()=>void write()),button('Cancel edit',discardEdit))}
    </>:watchOpen?<>
      <div style={{fontSize:10,opacity:.8,marginBottom:5}}>Uses a verified host x86 alias of the selected Eden physical bytes. Hits report x86 JIT RIP, not Switch ARM64 PC.</div>
      {grid(button('Find writes · 20s',()=>void traceAction('start','write'),watchState==='armed'||watchState==='starting'),
        button('Read/write · 20s',()=>void traceAction('start','access'),watchState==='armed'||watchState==='starting'))}
      {grid(button('Refresh status',()=>void nativeTrace('status',{}).then(reply=>{if(reply.ok)setWatchTrace(reply.result||null)})),
        button('Stop watchpoint',()=>void traceAction('stop'),!['armed','starting'].includes(watchTrace?.state||'')))}
      <div role="status" style={{fontSize:11,padding:'4px 2px'}}>Status: {watchState}
        {watchState==='hit'&&watchTrace?.capture?.rip&&<div>Host x86 RIP: {watchTrace.capture.rip}</div>}
        {activeWatch&&watchTrace?.error&&<div>{watchTrace.error}</div>}
      </div>
      {button('← Address actions',()=>setWatchOpen(false))}
    </>:<>
      {grid(button('Edit value',beginEdit),button('Bookmark',saveSelected))}
      {space!=='backing'&&<>
        {button('Follow pointer',follow)}
        {onOpenTools&&grid(button('Set watchpoint',()=>onOpenTools(space,selectedAddress,'Watch')),
          button('Disassemble',()=>onOpenTools(space,selectedAddress,'Disassemble')))}
      </>}
      {space==='backing'&&<>
        {button('Set watchpoint · host x86',()=>setWatchOpen(true))}
        <div style={{fontSize:10,opacity:.7,marginTop:4}}>Host watchpoints can catch Eden's JIT memory accesses; physical offsets are not ARM64 guest PC addresses.</div>
      </>}
    </>}
    <div role="status" style={{fontSize:10,opacity:.85,marginTop:8,overflowWrap:'anywhere'}}>{busy?'Working… ':''}{notice}</div>
    {button('← Back',()=>editOpen?discardEdit():watchOpen?setWatchOpen(false):setActionMenuAddress(''))}
  </Focusable>
  return <Focusable className="rp-memory-browser" noFocusRing flow-children="column" navEntryPreferPosition={2}
    onButtonDown={onNavigationButton} style={{maxHeight:350,width:'100%',minWidth:0,overflowY:'auto',overflowX:'hidden'}}>
    <style>{`.rp-memory-browser input{box-sizing:border-box!important;width:100%!important;min-width:0!important;min-height:29px!important;height:29px!important;font-size:11px!important}
      .rp-memory-browser .rp-memory-row.gpfocus,.rp-memory-browser .rp-memory-row:focus-within{box-shadow:inset 0 0 0 1px #8ed8ff!important;background:rgba(66,155,207,.3)!important}`}</style>
    {grid(button(`Space: ${modeNames[space]} ▸`,()=>switchSpace(modes[(modes.indexOf(space)+1)%modes.length])),
      button(`View: ${format} ▸`,()=>setFormat(value=>value==='Hex'?'Values':'Hex')))}
    {space==='guest'&&grid(button(`GDB: ${guestState} · refresh`,()=>void guestControl('status')),
      button(guestState==='disconnected'?'Connect GDB':guestState==='stopped'?'Continue game':'Pause game',
        ()=>void guestControl(guestState==='disconnected'?'connect':guestState==='stopped'?'continue':'pause')))}
    <div style={{fontSize:10,opacity:.75}}>{space==='backing'?'Physical HostMemory +0x offset':
      space==='guest'?'Switch guest virtual address (requires paused GDB)':`Host virtual address · PID ${pid||'not selected'}`}</div>
    {grid(<div style={{minWidth:0}}>{field(address,setAddress,space==='backing'?'+0x0':'0x...')}</div>,
      button('Go',()=>void fetchPage(address)),button('↻',()=>void fetchPage(snapshot?.address||address,false,false)))}
    {grid(button('‹ 128',()=>movePage(-128),!snapshot),button('128 ›',()=>movePage(128),!snapshot),
      button('← History',()=>goHistory(historyIndex-1),historyIndex<1),
      button('History →',()=>goHistory(historyIndex+1),historyIndex>=history.length-1))}
    {space==='host'&&(!pid)&&button('Choose game process',onPickProcess)}
    {grid(button(`Type ${numericType} ▸`,()=>{setNumericType(value=>numericTypes[(numericTypes.indexOf(value)+1)%numericTypes.length]);setArmed(false)}),
      button(little?'Little-endian':'Big-endian',()=>{setLittle(value=>!value);setArmed(false)}),
      button(`Live: ${live?'ON':'OFF'}`,()=>setLive(value=>!value),space==='guest'||!snapshot))}
    {!!snapshot&&<div style={{fontSize:10,opacity:.76,margin:'3px 0'}}>{snapshot.address} · {snapshot.permissions} · {snapshot.region}</div>}
    {!!snapshot&&<div style={{fontSize:10,opacity:.74}}>{format==='Values'?`Every ${numericType} value · select an address`:
      'Hex bytes · A select / X actions'}</div>}
    {selectedAddress&&<div style={{fontSize:10,padding:'2px 4px',background:'rgba(48,159,136,.16)'}}>
      Selected {selectedAddress} · {numericType} {dataValue(selectedBytes,numericType,little)} · X for actions
    </div>}
    {rows.length>0&&<Focusable noFocusRing flow-children="column" style={{maxHeight:193,overflowY:'auto',minWidth:0,
      border:'1px solid rgba(255,255,255,.14)',borderRadius:4,padding:2}}>
      {format==='Values'?valueRows.map(item=><DialogButton key={item.addr} className="rp-memory-row"
        disabled={busy} autoFocus={selected===item.addr} aria-pressed={selected===item.addr} onButtonDown={onNavigationButton}
        onSecondaryButton={()=>selectAddress(item.addr,true)} onClick={()=>selectAddress(item.addr)}
        style={{...compact,height:22,minHeight:22,maxHeight:22,textAlign:'left',fontFamily:'monospace',fontSize:10,
          background:selected===item.addr?'rgba(48,159,136,.28)':undefined}}>
        <span style={{display:'grid',gridTemplateColumns:'108px minmax(0,1fr) minmax(0,100px)',gap:4,
          alignItems:'center',whiteSpace:'nowrap',overflow:'hidden'}}>
          <span style={{overflow:'hidden',textOverflow:'ellipsis'}}>{item.addr}</span>
          <span style={{color:changed.some(at=>at>=item.at&&at<item.at+width)?'#ffcb71':'#a6e5b3',
            fontWeight:selected===item.addr?700:400,overflow:'hidden',textOverflow:'ellipsis'}}>
            {dataValue(item.bytes,numericType,little)}</span>
          <span style={{opacity:.65,overflow:'hidden',textOverflow:'ellipsis',textAlign:'right'}}>{hexBytes(item.bytes)}</span>
        </span>
      </DialogButton>):rows.map(row=><Focusable key={row.addr} noFocusRing flow-children="row"
        style={{display:'grid',gridTemplateColumns:'105px repeat(8,minmax(0,1fr)) 47px',gap:1,alignItems:'center',minWidth:0}}>
        <span style={{fontFamily:'monospace',fontSize:10,overflow:'hidden',textOverflow:'ellipsis'}}>{row.addr}</span>
        {row.bytes.map((byte,index)=>{
          const addr=numberAddress(space,parseAddress(row.addr)+BigInt(index))
          return <DialogButton key={addr} className="rp-memory-byte" disabled={busy} autoFocus={selected===addr}
            aria-pressed={selected===addr} onButtonDown={onNavigationButton}
            onSecondaryButton={()=>selectAddress(addr,true)} onClick={()=>selectAddress(addr)}
            style={{boxSizing:'border-box',minWidth:0,width:'100%',height:22,minHeight:22,maxHeight:22,padding:0,
              lineHeight:'18px',fontFamily:'monospace',fontSize:10,
              background:selected===addr?'rgba(48,159,136,.55)':undefined,
              color:changed.includes(row.index*8+index)?'#ffcb71':undefined}}>{hexPair(byte)}</DialogButton>
        })}
        <span style={{fontFamily:'monospace',fontSize:9,opacity:.65,overflow:'hidden',whiteSpace:'nowrap'}}>{ascii(row.bytes)}</span>
      </Focusable>)}
    </Focusable>}
    {grid(button(`Bookmarks (${bookmarks.length}) ${bookmarksOpen?'▴':'▾'}`,()=>setBookmarksOpen(v=>!v)),
      button('Save selected',saveSelected,!selectedAddress))}
    {bookmarksOpen&&<div style={{minWidth:0}}>
      {field(bookmarkName,setBookmarkName,'Bookmark name (optional)')}
      {bookmarks.map((item,index)=><div key={`${item.space}-${item.address}`}
        style={{display:'grid',gridTemplateColumns:'minmax(0,1fr) 28px',gap:4,marginTop:3}}>
        {button(`${item.name} · ${item.space}`,()=>{
          if(space!==item.space)switchSpace(item.space)
          setAddress(item.address);setNotice('Bookmark selected. Press Go to read.')}}
          {button('×',()=>void saveBookmarks(bookmarks.filter((_,i)=>index!==i)))}
      </div>)}
    </div>}
    <div role="status" style={{fontSize:10,lineHeight:'13px',maxHeight:39,overflowY:'auto',overflowWrap:'anywhere',opacity:.85,marginTop:4}}>
      {busy?'Working… ':''}{notice}
    </div>
  </Focusable>
}
