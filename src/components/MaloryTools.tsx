/** Optional debugging tools layered onto original Kayon/Reroll. GPL-3.0-or-later.
 * Scanner and DigitRoller remain the original Reroll components; no scan UI here.
 */
import React, { useEffect, useRef, useState } from 'react'
import { callable } from '@decky/api'
import { ButtonItem, DialogButton, PanelSectionRow, TextField, Focusable } from '@decky/ui'
import { GamepadButton, GamepadEventDetail } from '@decky/ui/src/components/FooterLegend'
import Backend from '@/lib/backend'
import { $globalState, globalState } from '@/stores/global'
import type { AppGame, Process } from '@/classes'
import { NativeActionGrid } from '@/components/NativeActionGrid'
import QuickSwitch from '@/components/QuickSwitch'
import type {EdenDebuggerTarget} from '@/components/EdenView'
import {x86Arm64Idea} from '@/lib/x86Arm64Gloss'

type Reply<T=unknown> = { ok: boolean; result?: T; error?: string }
type Entry = { address: string; bytes?: string; mnemonic?: string; target?: string; size?: number }
type InstructionPreview = { address:string; before:string; after:string; mnemonic:string; size:number }
type GuestPatchPreview = {token:string;address:string;before:string;after:string;
  before_word:string;after_word:string;before_asm:string;after_asm:string}
type SavedArm64Patch = {id:string;name:string;game:string;address:string;created_at:string;version:number;
  program_id?:string;locator?:{kind:'module'|'code_mapping';name?:string;offset:number;index:number;size:number};
  state?:'enabled'|'disabled'|'mismatch'|'unavailable'|'legacy'|'other_game';
  status_error?:string;live_address?:string;
  original_bytes:string;replacement_bytes:string;context_bytes:string;context_sha256:string}
type SavedPatchProfile = {connected:boolean;program_id:string|null;patches:SavedArm64Patch[];notice?:string}
type TraceEvent = { sequence?:number; timestamp_ms?:number; kind:string; tid:number; rip?:string;
  address?:string; module?:string; module_offset?:string; watch_slot?:number; details?:string; signal?:number;
  registers?:Record<string,string> }
type DebugState = {pid?:number;threads?:Record<string,boolean>;
  watchpoints?:Record<string,{address:number;length:number;mode:string;hits:number}>;events?:number}
type Tab = 'Disassembler'|'Debugger'|'Trace'|'Cheats'|'Pointers'|'Patches'
type DebugPage = 'Control'|'Watch'|'Code'|'Hits'
type DebugEngine = 'Guest ARM64'|'Host x86'
type GuestCapture = {address:string;mode:string;stop:string;pc:string|null;
  disassembly_address:string|null;decoder:string;instructions:Entry[];warning?:string;
  registers?:Record<string,string>|null}
type GuestTrace = {id:number;state:string;address?:string;mode?:string;error?:string;
  timeout_seconds?:number;capture?:GuestCapture|null}
type GuestStatus = {connected:boolean;state:string;stop?:string;trace?:GuestTrace;bridge_notice?:string;
  watchpoints?:{address:string;mode:string;length:number}[];
  patches?:string[];
  hits?:{address:string;mode:string;stop:string}[]}
type PointerChain = { module:string; module_path:string; module_offset:string; base_address?:string;
  offsets:string[]; depth:number; target?:string; pointer_size?:number }
type PointerScan = { chains:PointerChain[]; bytes_scanned:number; budget_bytes:number;
  eligible_bytes?:number; indexed_pointers?:number;
  depth_scanned:number; partial_reads:number; truncated:boolean; reason?:string }
type PointerJobStatus = {state:'idle'|'scanning'|'done'|'cancelled'|'error';phase?:string;
  bytes_scanned?:number;eligible_bytes?:number;budget_bytes?:number;
  indexed_pointers?:number;depth_scanned?:number;candidate_paths?:number;
  result?:PointerScan;error?:string}
type PointerCheck = { chain:PointerChain; resolved?:string; ok:boolean; error?:string }
const pointerOptions = [0x100, 0x400, 0x1000, 0x4000, 0x10000]
// Short, controller-navigable pages avoid trapping focus in a nested scroller.
const guestPageSize = 10
const chainId = (c:PointerChain) => `${c.module_path}:${c.module_offset}:${c.offsets.join(',')}`
// Each ARM64 Wn is the low 32 bits of Xn. Display it as an unsigned game value.
const formatArm64Register = (name:string,value:string):string => {
  if(!/^X(?:[0-9]|[12][0-9]|30)$/i.test(name)||!/^0x[0-9a-f]+$/i.test(value))return value
  try{return `${value} · W${Number(name.slice(1))} dec ${(BigInt(value)&0xFFFFFFFFn).toString(10)}`}
  catch{return value}
}

const ask = callable<[action:string,args:Record<string,unknown>],Reply>('malory_request')
const guestAsk = callable<[action:string,args:Record<string,unknown>],Reply<any>>('malory_eden_guest')
const savedArm64Ask = callable<[action:string,args:Record<string,unknown>],Reply<any>>('malory_arm64_patches')
const nativeArmAsk = callable<[action:string,args:Record<string,unknown>],Reply<any>>('malory_eden_native_arm64')
const nativeTraceAsk = callable<[action:string,args:Record<string,unknown>],Reply<any>>('malory_eden_native_trace')
const loadSaved = callable<[appid:number],{ok:boolean;state?:Record<string,unknown>|null}>('malory_load_ui')
const resetAll = callable<[],{ok:boolean;error?:string}>('malory_reset_all')
const saveTools = callable<[appid:number,pid:number,fields:Record<string,unknown>],{ok:boolean}>('malory_save_tools_ui')
const loadPointerLibrary = callable<[appid:number],{ok:boolean;chains?:PointerChain[];error?:string}>('malory_load_pointer_chains')
const savePointerLibrary = callable<[appid:number,chains:PointerChain[]],{ok:boolean;count?:number;error?:string}>('malory_save_pointer_chains')
const tabs: Tab[] = ['Debugger','Cheats','Pointers','Patches']
// One native trigger event must never change two tabs when controls are nested.
const handledToolTriggers = new WeakSet<object>()
// TopTabs and Tools live in sibling focus branches. Steam routes native
// trigger events through the focused branch only, so the header needs a
// bridge to the currently mounted Tools tab controller.
let activeToolTriggerHandler: ((event:CustomEvent<GamepadEventDetail>)=>boolean)|null = null
export function dispatchToolsTriggerFromHeader(event:CustomEvent<GamepadEventDetail>):boolean {
  return activeToolTriggerHandler?.(event) ?? false
}
export function dispatchToolsTrigger(event:CustomEvent<GamepadEventDetail>,current:Tab,change:(move:number)=>void,disabled:boolean) {
  const key=event.detail?.button
  if (key!==GamepadButton.TRIGGER_LEFT && key!==GamepadButton.TRIGGER_RIGHT) return false
  if (event.detail?.is_repeat) return true
  if (handledToolTriggers.has(event)) return true
  handledToolTriggers.add(event)
  event.stopPropagation?.()
  if (!disabled) change(key===GamepadButton.TRIGGER_RIGHT ? 1 : -1)
  return true
}
const cache = { tab:'Debugger' as Tab, debugPage:'Watch' as DebugPage,
  debugEngine:'Host x86' as DebugEngine, address:'0x400000', watchAddress:'0x400000', value:'100', kind:'i32',
  instructions:[] as Entry[], message:'', selectedPID:0, appid:0,
  pointerScan:null as PointerScan|null, pointerDepth:3, pointerOffset:0x1000, pointerBudget:128,pointerWidth:8 as 4|8,
  pendingJump:null as null|{tab:Tab,context:{address:string,value:string,type:number,pid:number}} }
const pendingGuestMemory={address:'',page:'Code' as 'Code'|'Watch'}
export function queueGuestMemoryTool(action:'Watch'|'Disassemble',address:string){
  pendingGuestMemory.address=address;pendingGuestMemory.page=action==='Watch'?'Watch':'Code'
  cache.tab='Debugger';cache.debugEngine='Guest ARM64';cache.debugPage=pendingGuestMemory.page
}
export function queueAddressTool(tab:Tab,context:{address:string,value:string,type:number,pid:number}) {
  const route = tab==='Disassembler'?'Code':tab==='Trace'?'Watch':'Control'
  cache.pendingJump={tab:'Debugger',context}
  cache.tab='Debugger';cache.debugPage=route;cache.debugEngine='Host x86'
  cache.address=context.address; cache.watchAddress=context.address; cache.value=context.value
  cache.selectedPID=context.pid
  cache.kind=({1:'i8',2:'i16',3:'i32',4:'i64',5:'f32',6:'f64'} as Record<number,string>)[context.type]||'i32'
}
function Field({label,value,onChange,readOnly=false}:{label:string;value:string;onChange:(x:string)=>void;readOnly?:boolean}){
  return <div className="rp-field">
    <label className="rp-field-label">{label}</label>
    <TextField value={value} disabled={readOnly} onChange={(e)=>onChange(e.target.value)} />
  </div>
}
function Act({text,click,disabled,selected}:{text:string;click:()=>void;disabled?:boolean;selected?:boolean}){
  return <div className="rp-action" style={{minWidth:0,maxWidth:'100%'}}><DialogButton disabled={disabled} aria-pressed={selected} onClick={click}>{text}</DialogButton></div>
}
function ActionGrid({children}:{children:React.ReactNode}){
  return <NativeActionGrid className="rp-action-grid" label="Tools actions">{children}</NativeActionGrid>
}
const nativeCache={codeAddress:'',codeHistory:[] as string[],mainBase:'',patchText:'nop'}
function NativeARM64Panel({page,edenTarget,onHostCode,onPageChange}:{page:DebugPage;
  edenTarget?:(EdenDebuggerTarget&{tab:'Trace'|'Debugger'})|null;
  onHostCode:(rip?:string)=>void;onPageChange:(page:DebugPage)=>void}){
  const [status,setStatus]=useState<Record<string,any>|null>(null)
  const [trace,setTrace]=useState<Record<string,any>|null>(null)
  const [busy,setBusy]=useState(false)
  const [notice,setNotice]=useState('GDB-free ARM64 inspection. Games must run with Eden GDB disabled.')
  // The scan handoff contains mapping-derived *candidates*, not live-byte
  // verified addresses. Never show them as verified or enable Copy yet.
  const [aliases,setAliases]=useState<string[]>([])
  const [codeAddress,setCodeAddress]=useState(nativeCache.codeAddress||'')
  const [code,setCode]=useState<Entry[]>([])
  const [codeEnd,setCodeEnd]=useState(false)
  const [codeHistory,setCodeHistory]=useState<string[]>(nativeCache.codeHistory)
  const [decoder,setDecoder]=useState('')
  const [setupExpanded,setSetupExpanded]=useState(false)
  const [hitExpanded,setHitExpanded]=useState(false)
  const [selected,setSelected]=useState<Entry|null>(null)
  const [editMode,setEditMode]=useState<'asm'|'hex'>('asm')
  const [mainBase,setMainBase]=useState(nativeCache.mainBase)
  const [patchText,setPatchText]=useState(nativeCache.patchText)
  const [recipe,setRecipe]=useState<Record<string,any>|null>(null)
  useEffect(()=>{nativeCache.codeAddress=codeAddress},[codeAddress])
  useEffect(()=>{nativeCache.codeHistory=codeHistory},[codeHistory])
  useEffect(()=>{nativeCache.mainBase=mainBase},[mainBase])
  useEffect(()=>{nativeCache.patchText=patchText},[patchText])
  const run=async(action:'status'|'resolve'|'disassemble'|'patch_recipe',args:Record<string,unknown>={})=>{
    if(busy)return
    setBusy(true)
    try{
      const reply=await nativeArmAsk(action,args)
      if(!reply.ok)throw Error(reply.error||'Native ARM64 failed')
      const value=reply.result||{}
      if(action==='status')setStatus(value)
      if(action==='resolve'){
        const verified=value.addresses||[]
        setAliases(verified)
        if(!verified.length){setCode([]);setCodeAddress('');setSelected(null);setRecipe(null)}
      }
      if(action==='disassemble'){
        const incoming:Entry[]=value.instructions||[]
        if(args.append===true){setCode(previous=>[...previous,...incoming])}
        else {setCode(incoming);setSelected(null);setRecipe(null)}
        setCodeEnd(incoming.length<30);setDecoder(value.decoder||'')
      }
      if(action==='patch_recipe')setRecipe(value)
      setNotice(action==='status'?'Native memory map checked':action+' complete')
    }catch(e){
      if(action==='resolve'){
        setAliases([]);setCode([]);setCodeAddress('')
        setSelected(null);setRecipe(null)
      }
      if(action==='disassemble'&&args.append===true)setCodeEnd(true)
      setNotice(String(e))
    }
    finally{setBusy(false)}
  }
  useEffect(()=>{
    if(!edenTarget?.backing_offset)return
    setAliases([]);setCodeAddress('')
    setCode([]);setCodeHistory([]);setSelected(null);setRecipe(null)
  },[edenTarget?.pid,edenTarget?.backing_offset,edenTarget?.live_raw_hex])
  useEffect(()=>{
    let live=true
    void nativeArmAsk('status',{}).then(r=>{if(live){if(r.ok)setStatus(r.result);else setNotice(r.error||'Native map unavailable')}})
    return ()=>{live=false}
  },[edenTarget?.pid])
  useEffect(()=>{
    if(!edenTarget?.backing_offset||!edenTarget.live_raw_hex)return
    let live=true
    void nativeArmAsk('resolve',{backing_offset:edenTarget.backing_offset,live_raw_hex:edenTarget.live_raw_hex})
      .then(r=>{if(!live)return
        if(!r.ok){
          setAliases([]);setCodeAddress('')
          setSelected(null);setRecipe(null)
          setNotice(r.error||'Guest address verification failed');return
        }
        const verified=r.result?.addresses||[]
        setAliases(verified)
        if(!verified.length){setCode([]);setCodeAddress('');setSelected(null);setRecipe(null)}
      })
    return ()=>{live=false}
  },[edenTarget?.pid,edenTarget?.backing_offset,edenTarget?.live_raw_hex])
  useEffect(()=>{
    if(page!=='Control')return
    let live=true
    const poll=()=>void nativeTraceAsk('status',{}).then(r=>{if(live&&r.ok)setTrace(r.result)})
    poll();const interval=setInterval(poll,650)
    return ()=>{live=false;clearInterval(interval)}
  },[page])
  const traceAction=async(action:'start'|'stop',mode:'write'|'access'='write')=>{
    if(busy)return
    setBusy(true)
    try{
      const reply=await nativeTraceAsk(action,action==='start'?{
        backing_offset:edenTarget?.backing_offset||'',mode,timeout_seconds:20}:{})
      if(!reply.ok)throw Error(reply.error||'Trace failed')
      setTrace(reply.result);setNotice(action==='start'?'Watchpoint armed for up to 20s. Change the value in-game.':'Watchpoint stopped')
    }catch(e){setNotice(String(e))}
    finally{setBusy(false)}
  }
  const copy=(value:string)=>{
    try{
      const operation=navigator.clipboard?.writeText(value)
      if(!operation)throw Error('Clipboard API unavailable')
      void operation.then(()=>setNotice('Copied to clipboard'))
        .catch(()=>setNotice('Clipboard unavailable; text remains visible below'))
    }catch{setNotice('Clipboard unavailable; text remains visible below')}
  }
  const useGuestAddress=()=>{
    if(!aliases.length)return
    setCodeAddress(aliases[0])
    setSelected(null);setRecipe(null)
    setNotice('Selected data address loaded into Disasm. It is not an ARM64 PC and cannot be patched.')
  }
  const onCodeAddressChange=(value:string)=>{
    setCodeAddress(value)
    setCode([]);setCodeEnd(false);setSelected(null);setRecipe(null)
  }
  const navigateCode=(value:string,remember=true)=>{
    if(busy)return
    if(remember&&/^0x[0-9a-fA-F]{1,16}$/.test(codeAddress.trim()))
      setCodeHistory(history=>[...history.slice(-15),codeAddress.trim()])
    onCodeAddressChange(value)
    void run('disassemble',{address:value,count:30})
  }
  const backCode=()=>{
    if(!codeHistory.length||busy)return
    const address=codeHistory[codeHistory.length-1]
    setCodeHistory(history=>history.slice(0,-1))
    navigateCode(address,false)
  }
  const loadMoreCode=()=>{
    if(busy||codeEnd||!code.length)return
    const address=code[code.length-1].address
    try{
      const next=BigInt(address)+4n
      if(next>=0x8000000000n){setCodeEnd(true);return}
      void run('disassemble',{address:`0x${next.toString(16).toUpperCase()}`,count:30,append:true})
    }catch(e){setNotice(String(e));setCodeEnd(true)}
  }
  const matchingHit=trace?.pid===edenTarget?.pid&&
    trace?.backing_offset===edenTarget?.backing_offset
  const watchState=matchingHit?trace?.state||'idle':'idle'
  const watchActive=['armed','starting'].includes(watchState)
  const hitRip=matchingHit&&trace?.state==='hit'&&typeof trace?.capture?.rip==='string'&&
    /^0x[0-9a-fA-F]{1,16}$/.test(trace.capture.rip)?trace.capture.rip:''
  return <div className="rp-debug-pane">
    <div className="rp-debug-pane-head">Switch ARM64 · {page==='Control'?'Debugger':'ASM disassembler & editor'}</div>
    <div className="rp-debug-muted">{status?.pid?`Eden PID ${status.pid} · GDB-free`:'Waiting for Eden memory mapping'}</div>
    {page==='Control'&&<>
      <div className="rp-pointer-card"><strong>Memory watchpoint</strong>
        <div className="rp-pointer-code">{edenTarget?.backing_offset?`Game data: HostMemory ${edenTarget.backing_offset}`:'Select a game value with X → Debugger'}</div>
        <div className="rp-pointer-note">{aliases.length?`Verified guest data: ${aliases[0]}`:'Guest data alias not verified yet'}</div>
      </div>
      <PanelSectionRow><ActionGrid>
        <Act text="Find what writes" disabled={busy||!edenTarget?.backing_offset||watchActive} click={()=>void traceAction('start','write')}/>
        <Act text="Find reads + writes" disabled={busy||!edenTarget?.backing_offset||watchActive} click={()=>void traceAction('start','access')}/>
        {watchActive&&<Act text="Stop watchpoint" disabled={busy} click={()=>void traceAction('stop')}/>}
      </ActionGrid></PanelSectionRow>
      <div className="rp-pointer-card"><strong>Watchpoint: {watchState}</strong>
        {watchActive&&<div className="rp-pointer-note">Change the value in-game. The host watchpoint automatically detaches after a hit or 20 seconds.</div>}
        {watchState==='hit'&&<div className="rp-pointer-note">Memory access detected. The hit is x86 JIT code; the Switch ARM64 instruction PC is not available.</div>}
        {matchingHit&&!!trace?.error&&<div className="rp-pointer-note">{trace.error}</div>}
      </div>
      {!!hitRip&&<>
        <PanelSectionRow><Act text={hitExpanded?'Hide hit details':'Hit details ▸'} click={()=>setHitExpanded(!hitExpanded)}/></PanelSectionRow>
        {hitExpanded&&<div className="rp-pointer-card">
          <div className="rp-pointer-code">Host x86 RIP {hitRip} · Thread {trace?.capture?.tid||'unknown'}</div>
          <div className="rp-pointer-note">Diagnostic address only — never an ARM64 guest PC or patch target.</div>
          <ActionGrid>
            <Act text="Inspect host x86 instruction" click={()=>onHostCode(hitRip)}/>
            <Act text="Copy host RIP" click={()=>copy(hitRip)}/>
          </ActionGrid>
        </div>}
      </>}
      <PanelSectionRow><Act text={setupExpanded?'Hide memory tools':'Memory tools ▸'} click={()=>setSetupExpanded(!setupExpanded)}/></PanelSectionRow>
      {setupExpanded&&<>
        <div className="rp-debug-muted">Scanned JP/HP values identify data, not guest ARM64 instructions. A host watchpoint cannot recover ARM64 PC without Eden JIT translation metadata.</div>
        <PanelSectionRow><ActionGrid>
          <Act text="Verify scan address" disabled={busy||!edenTarget?.live_raw_hex} click={()=>void run('resolve',{backing_offset:edenTarget?.backing_offset,live_raw_hex:edenTarget?.live_raw_hex})}/>
          <Act text="Copy guest address" disabled={!aliases.length} click={()=>copy(aliases[0])}/>
          <Act text="Inspect data in ASM" disabled={!aliases.length} click={()=>{useGuestAddress();onPageChange('Code')}}/>
          <Act text="Refresh memory mapping" disabled={busy} click={()=>void run('status')}/>
        </ActionGrid></PanelSectionRow>
      </>}
    </>}
    {page==='Code'&&<>
      <PanelSectionRow><Field label="Guest ARM64 code address" value={codeAddress} onChange={onCodeAddressChange}/>
        <Act text="Disassemble" disabled={busy||!codeAddress} click={()=>void run('disassemble',{address:codeAddress,count:30})}/>
      </PanelSectionRow>
      <PanelSectionRow><ActionGrid>
        {!!codeHistory.length&&<Act text="Back" disabled={busy} click={backCode}/>}
      </ActionGrid></PanelSectionRow>
      {!!code.length&&<PanelSectionRow><div className="rp-debug-muted">{decoder} · {code.length} instructions · A: select instruction</div>
        <div className="rp-arm64-instructions" style={{maxHeight:410,overflowY:'auto'}} onScroll={event=>{
          const el=event.currentTarget
          if(el.scrollHeight-el.scrollTop-el.clientHeight<110)loadMoreCode()
        }}>{code.map(row=><div key={row.address} className="rp-arm64-row">
          <Act text={`${row.address}  ${row.mnemonic}`} selected={selected?.address===row.address} click={()=>{setSelected(prev=>prev?.address===row.address?null:row);setRecipe(null)}}/>
          {selected?.address===row.address&&<div className="rp-arm64-detail">
            <strong>Edit ARM64 instruction · {row.address}</strong>
            <div className="rp-pointer-code">Original bytes (little-endian): {row.bytes}</div>
            {!!row.target&&<Act text="Follow branch" disabled={busy} click={()=>navigateCode(row.target!)}/>} 
            <Act text={editMode==='asm'?'Mode: ARM64 ASM (switch to hex)':'Mode: Hex word (switch to ASM)'} click={()=>{
              const next=editMode==='asm'?'hex':'asm';setEditMode(next);setPatchText(next==='hex'?'D503201F':'nop');setRecipe(null)
            }}/>
            <Field label={editMode==='asm'?'Replacement ARM64 instruction (e.g. add x0, x0, #1)':'Replacement ARM64 opcode word (8 hex digits)'} value={patchText} onChange={value=>{setPatchText(value);setRecipe(null)}}/>
            {editMode==='asm'&&<Act text="Load selected instruction" click={()=>{setPatchText(row.mnemonic);setRecipe(null)}}/>}
            <Field label="Main NSO guest base (0x..., manually verified)" value={mainBase} onChange={value=>{setMainBase(value);setRecipe(null)}}/>
            <Act text="Preview ASM edit" disabled={busy||!mainBase} click={()=>void run('patch_recipe',{address:row.address,expected:row.bytes,main_base:mainBase,new_instruction:patchText})}/>
            {!!recipe&&<div className="rp-pointer-card"><div className="rp-pointer-code">{recipe.cheat}</div>
              <div className="rp-pointer-note">{recipe.warning}</div>
              <Act text="Copy patch cheat" click={()=>copy(recipe.cheat)}/>
            </div>}
            <div className="rp-debug-muted">Preview only. Live ARM64/JIT code writes are not yet supported.</div>
          </div>}
        </div>)}
          {!codeEnd&&<Act text={busy?'Loading…':'Load more instructions ↓'} disabled={busy} click={loadMoreCode}/>}
        </div>
      </PanelSectionRow>}
      {!code.length&&<div className="rp-debug-muted">Enter a guest instruction address to inspect ARM64 code. Scan results normally identify game data.</div>}
    </>}
    <div role="status" className="rp-debug-muted">{busy?'Working… ':''}{notice}</div>
  </div>
}
// Use real Decky ButtonItems for gamepad navigation but constrain their
// containing tracks. Full-width Decky buttons here used to push the QAM wider.
function TabArrow({label,click,direction,onBumper}:{label:string;click:()=>void;direction:'previous'|'next';onBumper?:(event:CustomEvent<GamepadEventDetail>)=>void}){
  return <div className="rp-tab-arrow">
    <ButtonItem layout="below" onClick={click} onButtonDown={onBumper} aria-label={label} title={label}>
      {direction==='previous'?'‹':'›'}
    </ButtonItem>
  </div>
}
const compactStyles = `
  /* Scope all overrides to the actual mounted Tools component, never the scanner. */
  .rp-tools, .rp-tools * { box-sizing:border-box; }
  .rp-tools { min-width:0; max-width:100%; width:100%; overflow-x:hidden; }
  .rp-tools > .PanelSectionRow, .rp-tools .PanelSectionRow {min-width:0!important;max-width:100%!important;margin:0 0 5px!important;padding:0!important;}
  .rp-tools .rp-tab-navigation {display:grid;grid-template-columns:30px minmax(0,1fr) 30px;align-items:center;gap:5px;width:100%;max-width:100%;margin:0 0 4px;min-width:0;}
  .rp-tools .rp-tab-arrow,.rp-tools .rp-tab-arrow > div {min-width:0!important;width:30px!important;max-width:30px!important;min-height:0!important;margin:0!important;padding:0!important;}
  .rp-tools .rp-tab-arrow * {box-sizing:border-box!important;min-width:0!important;max-width:30px!important;}
  .rp-tools .rp-tab-arrow button,.rp-tools .rp-tab-arrow [role='button'] {display:flex!important;align-items:center!important;justify-content:center!important;width:30px!important;min-width:0!important;max-width:30px!important;height:30px!important;min-height:30px!important;max-height:30px!important;margin:0!important;padding:0!important;border-radius:5px!important;font-size:21px!important;line-height:1!important;}
  .rp-tools .rp-tab-current {min-width:0;max-width:100%;overflow:hidden;text-align:center;}
  .rp-tools .rp-tab-current strong {display:block;font-size:12px;line-height:16px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
  .rp-tools .rp-tab-current span {display:block;font-size:10px;line-height:12px;opacity:.7;}
  .rp-tools .rp-debug-menu {padding:4px 0 7px;margin:0 0 5px;border-bottom:1px solid rgba(255,255,255,.12);}
  .rp-tools .rp-debug-title {font-size:10px;line-height:13px;letter-spacing:.04em;opacity:.68;margin:0 0 5px;}
  .rp-tools .rp-debug-pane {min-width:0;width:100%;max-width:100%;padding:4px 0 0;}
  .rp-tools .rp-debug-pane-head {font-size:12px;font-weight:600;line-height:17px;margin:0 0 7px;}
  .rp-tools .rp-arm64-instructions {display:flex;flex-direction:column;gap:3px;min-width:0;}
  .rp-tools .rp-arm64-row {min-width:0;padding:2px 0;border-bottom:1px solid rgba(255,255,255,.1);}
  .rp-tools .rp-arm64-row .rp-action button,.rp-tools .rp-arm64-row .rp-action [role='button'] {font-family:monospace!important;text-align:left!important;justify-content:flex-start!important;white-space:normal!important;overflow-wrap:anywhere!important;font-size:11px!important;line-height:16px!important;min-height:30px!important;padding:4px 6px!important;}
  .rp-tools .rp-arm64-detail {padding:6px;margin:2px 0 5px;background:rgba(35,118,128,.12);border:1px solid rgba(100,175,185,.3);border-radius:5px;}
  .rp-tools .rp-action [aria-pressed='true'] {background:#247e75!important;color:#fff!important;}
  .rp-tools .rp-debug-muted {font-size:10px;line-height:14px;opacity:.7;margin:7px 0 2px;overflow-wrap:anywhere;}
  .rp-tools .rp-x86-a64-hint {font:10px/13px monospace;color:#8edbcf;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin:0 2px 5px;padding-left:5px;}
  .rp-tools .rp-reset-zone {margin-top:10px;padding:8px 0 0;border-top:1px solid rgba(255,255,255,.12);}
  .rp-tools .rp-reset-zone .rp-action [role='button'],.rp-tools .rp-reset-zone .rp-action button {opacity:.85;}
  .rp-tools .rp-sync-row {display:grid;grid-template-columns:minmax(0,1fr) minmax(0,.8fr);align-items:center;gap:6px;width:100%;min-width:0;}
  .rp-tools .rp-tools-pid {min-width:0;font-size:10px;line-height:13px;opacity:.75;text-align:center;overflow-wrap:anywhere;}
  .rp-tools .rp-tools-status {font-size:10px;line-height:14px;color:#c8d8e4;overflow-wrap:anywhere;margin:1px 0 5px;}
  .rp-tools .rp-field {margin:0 0 5px!important;padding:0!important;min-width:0;max-width:100%;width:100%;}
  .rp-tools .rp-field-label {display:block;font-size:11px;line-height:14px;margin:0 0 2px;color:#ddd;overflow-wrap:anywhere;}
  .rp-tools .rp-field > div, .rp-tools .rp-field > div > div {min-width:0!important;max-width:100%!important;}
  .rp-tools .rp-field input,.rp-tools .rp-field textarea {box-sizing:border-box!important;display:block;min-width:0!important;width:100%!important;max-width:100%!important;min-height:30px!important;height:30px!important;padding:4px 7px!important;font-size:12px!important;line-height:18px!important;}
  .rp-tools .rp-field textarea {height:auto!important;}
  /* Steam focus order is column of Focusable rows; CSS only paints the same rows. */
  .rp-tools .rp-action-grid {display:flex;flex-direction:column;gap:9px;width:100%;min-width:0;max-width:100%;margin:0;}
  .rp-tools .rp-nav-row {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px;width:100%;min-width:0;max-width:100%;}
  .rp-tools .rp-nav-slot {min-width:0;min-height:0;max-width:100%;margin:0;padding:0;}
  .rp-tools .rp-nav-row > .rp-nav-slot:only-child {grid-column:1/-1;}
  .rp-tools .rp-action {width:100%;min-width:0;max-width:100%;margin:0!important;padding:0!important;}
  .rp-tools .rp-action > div {margin:0!important;padding:0!important;min-width:0!important;max-width:100%!important;}
  .rp-tools .rp-action button,.rp-tools .rp-action [role='button'] {box-sizing:border-box!important;display:flex!important;align-items:center!important;justify-content:center!important;width:100%!important;min-width:0!important;max-width:100%!important;height:auto!important;min-height:27px!important;max-height:none!important;margin:0!important;padding:4px 5px!important;font-size:11px!important;line-height:15px!important;border-radius:5px!important;white-space:normal!important;overflow-wrap:anywhere!important;text-align:center!important;}
  .rp-tools pre {min-width:0;max-width:100%;overflow-wrap:anywhere;white-space:pre-wrap;overflow-x:hidden;}
  .rp-tools .rp-pointer-card {border:1px solid rgba(255,255,255,.13);border-radius:5px;padding:6px 7px;margin:3px 0 6px;min-width:0;}
  .rp-tools .rp-pointer-header {display:flex;justify-content:space-between;gap:5px;font-size:11px;line-height:15px;opacity:.93;overflow-wrap:anywhere;}
  .rp-tools .rp-pointer-header span {font-size:10px;opacity:.7;flex-shrink:0;}
  .rp-tools .rp-pointer-code {font:10px/15px monospace;overflow-wrap:anywhere;margin:4px 0;}
  .rp-tools .rp-pointer-note {font-size:10px;line-height:14px;opacity:.82;overflow-wrap:anywhere;}
  .rp-tools .rp-pointer-advanced {margin-top:10px;padding-top:8px;border-top:1px solid rgba(255,255,255,.13);}

  .rp-tools [role='status'] {max-width:100%;overflow-wrap:anywhere;}
  @media(max-width:320px) {
    .rp-tools .rp-action button,.rp-tools .rp-action [role='button'] {font-size:10px!important;padding:4px 3px!important;}
    .rp-tools .rp-nav-row,.rp-tools .rp-action-grid {gap:8px;}
    .rp-tools .rp-tab-navigation {gap:4px;}
  }
  /* v0.3.9b: reserve a physical gutter around EVERY action, including
     lone buttons outside a grid (e.g. Patches -> List). Steam buttons may
     otherwise paint flush even where a parent row requests a CSS gap. */
  .rp-tools .rp-action-grid {gap:5px!important;}
  .rp-tools .rp-nav-row {column-gap:8px!important;row-gap:5px!important;}
  .rp-tools .rp-nav-slot {padding:0 2px!important;}
  .rp-tools .rp-action {width:calc(100% - 6px)!important;margin:3px 3px!important;}
  .rp-tools .rp-action > div {width:100%!important;min-width:0!important;}
  .rp-tools .rp-action button,.rp-tools .rp-action [role='button'] {
    box-sizing:border-box!important;
    width:100%!important;min-width:0!important;max-width:100%!important;
    height:30px!important;min-height:30px!important;max-height:30px!important;
    margin:0!important;padding:2px 4px!important;
    font-size:10px!important;line-height:12px!important;
    white-space:normal!important;overflow:hidden!important;overflow-wrap:anywhere!important;
    border-radius:4px!important;text-align:center!important;
  }
  .rp-tools .rp-debug-instruction {padding:4px 0;border-bottom:1px solid rgba(255,255,255,.10);}
  .rp-tools .rp-debug-hit {padding:3px 0;border-top:1px solid rgba(255,255,255,.10);}
  .rp-tools .rp-register-list {font:9px/15px monospace;font-variant-numeric:tabular-nums;max-height:220px;overflow-y:auto;overflow-x:hidden;min-width:0;}
  .rp-tools .rp-register-line {display:flex!important;align-items:center;flex-direction:row!important;flex-wrap:nowrap!important;gap:5px;max-width:100%;min-width:0;overflow:hidden;padding:2px 0;border-bottom:1px solid rgba(255,255,255,.06);white-space:nowrap!important;}
  .rp-tools .rp-register-line strong {flex:0 0 35px;min-width:35px;white-space:nowrap!important;}
  .rp-tools .rp-register-line span {display:block;flex:1 1 auto;min-width:0;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap!important;letter-spacing:-.15px;}

`;
export default function MaloryTools({game,process,edenTarget,onMainBumper,onOpenProcess}:{game?:AppGame;process:Process|null;
  edenTarget?:(EdenDebuggerTarget&{tab:'Trace'|'Debugger'})|null;
  onMainBumper?:(event:CustomEvent<GamepadEventDetail>)=>void;onOpenProcess?:()=>void}){
  const hostPageSize=10
  // The x86 helper can return flat RAX/RIP fields or wrap them in regs/registers.
  const hostRegisterEntries=(reply:unknown):[string,string][]=>{
    if(!reply||typeof reply!=='object')return []
    const outer=reply as Record<string,unknown>
    const data=(outer.registers&&typeof outer.registers==='object'?outer.registers:
      outer.regs&&typeof outer.regs==='object'?outer.regs:outer) as Record<string,unknown>
    return Object.entries(data).filter(([key,value])=>/^(?:r(?:ax|bx|cx|dx|si|di|bp|sp|ip|[89]|1[0-5])|e(?:ax|bx|cx|dx|si|di|bp|sp|ip)|(?:r(?:[89]|1[0-5])d)|(?:rip|eflags|rflags|cs|ss|ds|es|fs|gs))$/i.test(key)
      &&(typeof value==='string'||typeof value==='number')).map(([key,value])=>[key,String(value)])
  }
  const formatHostRegister=(name:string,value:string):string=>{
    try{
      const n=/^0x/i.test(value)?BigInt(value):/^[0-9]+$/.test(value)?BigInt(value):null
      if(n===null)return value
      const hex='0x'+n.toString(16).toUpperCase()
      const lower=name.toLowerCase()
      const alias=lower==='rax'?'EAX':lower==='rbx'?'EBX':lower==='rcx'?'ECX':lower==='rdx'?'EDX':lower==='rsi'?'ESI':lower==='rdi'?'EDI':lower==='rbp'?'EBP':lower==='rsp'?'ESP':/^r(?:[89]|1[0-5])$/.test(lower)?lower.toUpperCase()+'D':''
      return `${hex} · ${n.toString(10)}${alias?` · ${alias}: ${(n&0xFFFFFFFFn).toString(10)}`:''}`
    }catch{return value}
  }
  const [tab,setTab]=useState<Tab>(cache.tab)
  const [debugPage,setDebugPage]=useState<DebugPage>(cache.debugPage)
  // Both host and guest debugger engines must be accessible from a fresh
  // install. Eden's X action only preselects the guest Watch/Code destination.
  const [debugEngine,setDebugEngine]=useState<DebugEngine>(cache.debugEngine)
  const [toolsReady,setToolsReady]=useState(false)
  const [address,setAddress]=useState(cache.address)
  // Preserve the address being traced when a watch hit jumps to an instruction RIP.
  const [watchAddress,setWatchAddress]=useState(cache.watchAddress)
  const [value,setValue]=useState(cache.value)
  const [kind,setKind]=useState(cache.kind)
  const [items,setItems]=useState<Entry[]>(cache.instructions)
  const [status,setStatus]=useState(cache.message||'Attach to the game selected by original Reroll.')
  const [target,setTarget]=useState(edenTarget?.pid?0:cache.selectedPID)
  const [busy,setBusy]=useState(false)
  const [debug,setDebug]=useState<unknown>(null)
  const [guestStatus,setGuestStatus]=useState<GuestStatus|null>(null)
  const [guestRegs,setGuestRegs]=useState<Record<string,string>|null>(null)
  const [guestCode,setGuestCode]=useState<Entry[]>([])
  const [guestSelectedCode,setGuestSelectedCode]=useState<Entry|null>(null)
  const [guestDecoder,setGuestDecoder]=useState('')
  const [guestAddress,setGuestAddress]=useState('PC')
  const [guestWatchAddress,setGuestWatchAddress]=useState('')
  const [guestAddressCopyNotice,setGuestAddressCopyNotice]=useState('')
  const [guestAdvanced,setGuestAdvanced]=useState(false)
  const seenGuestTrace=useRef(0)
  // Guest GDB supplies actual ARM64 stop PCs; host ptrace only captures x86 RIPs.
  const guestResolveAttempt=useRef('')
  const [guestNotice,setGuestNotice]=useState('Eden guest GDB Stub is separate from the host x86 debugger.')
  const [guestBusy,setGuestBusy]=useState(false)
  // The background bridge owns initial GDB resume; this view inspects the
  // existing guest connection and starts bounded one-shot watchpoints.
  const [regs,setRegs]=useState<unknown>(null)
  const [events,setEvents]=useState<TraceEvent[]>([])
  const [cheats,setCheats]=useState<unknown[]>([])
  const [patches,setPatches]=useState<unknown[]>([])
  const [profile,setProfile]=useState('my_cheats')
  const [patchId,setPatchId]=useState('patch1')
  const [patchBytes,setPatchBytes]=useState('90')
  const [pointerOffsets,setPointerOffsets]=useState('0x0')
  const [pointerResult,setPointerResult]=useState<unknown>(null)
  const [pointerDepth,setPointerDepth]=useState(cache.pointerDepth)
  const [pointerOffset,setPointerOffset]=useState(cache.pointerOffset)
  const [pointerBudget,setPointerBudget]=useState(cache.pointerBudget)
  const [pointerScan,setPointerScan]=useState<PointerScan|null>(cache.pointerScan)
  const [pointerSaved,setPointerSaved]=useState<PointerChain[]>([])
  const [pointerChecks,setPointerChecks]=useState<PointerCheck[]>([])
  const [pointerNotice,setPointerNotice]=useState('')
  const [watched,setWatched]=useState<DebugState|null>(null)
  const [freeze,setFreeze]=useState(false)
  const [confirmReset,setConfirmReset]=useState(false)
  const [selectedInstruction,setSelectedInstruction]=useState<Entry|null>(null)
  const [editMode,setEditMode]=useState<'hex'|'asm'>('hex')
  const [editText,setEditText]=useState('90')
  const [editPreview,setEditPreview]=useState<InstructionPreview|null>(null)
  const [editNotice,setEditNotice]=useState('')
  const [guestPatchMode,setGuestPatchMode]=useState<'asm'|'hex'>('asm')
  const [guestPatchText,setGuestPatchText]=useState('nop')
  const [guestPatchPreview,setGuestPatchPreview]=useState<GuestPatchPreview|null>(null)
  const [guestPatchNotice,setGuestPatchNotice]=useState('')
  const [guestPatchName,setGuestPatchName]=useState('My ARM64 patch')
  const [guestPatchGame,setGuestPatchGame]=useState('Switch game')
  const [savedArm64,setSavedArm64]=useState<SavedArm64Patch[]>([])
  const [savedArm64Id,setSavedArm64Id]=useState('')
  const [savedArm64Address,setSavedArm64Address]=useState('')
  const [savedArm64Notice,setSavedArm64Notice]=useState('')
  const [savedArm64Directory,setSavedArm64Directory]=useState('')
  const [resetDebuggerArmed,setResetDebuggerArmed]=useState(false)
  const [resetDebuggerNotice,setResetDebuggerNotice]=useState('')
  // Append new hooks: Decky UI test harnesses retain earlier hook order.
  const [patchProfile,setPatchProfile]=useState<SavedPatchProfile|null>(null)
  const [patchProfileBusy,setPatchProfileBusy]=useState(false)
  const [patchAdvanced,setPatchAdvanced]=useState(false)
  const [patchOtherGames,setPatchOtherGames]=useState(false)
  const [showHitRegisters,setShowHitRegisters]=useState(false)
  const guestDisasmLoading=useRef(false)
  const guestDisasmEnd=useRef(false)
  const guestDisasmStart=useRef(false)
  // Append new hooks: Decky UI test harnesses retain earlier hook order.
  const [guestPageStart,setGuestPageStart]=useState(0)
  const [manageSavedPatchFiles,setManageSavedPatchFiles]=useState(false)
  const [deleteSavedPatchId,setDeleteSavedPatchId]=useState('')
  const [hostPageStart,setHostPageStart]=useState(0)
  const [hostShowRegisters,setHostShowRegisters]=useState(false)
  const [hostAdvanced,setHostAdvanced]=useState(false)
  const [hostShowHits,setHostShowHits]=useState(false)
  const autoHostHit=useRef<{armed:boolean;after:number}>({armed:false,after:0})
  const [pointerWidth,setPointerWidth]=useState<4|8>(cache.pointerWidth)
  const [pointerJob,setPointerJob]=useState<PointerJobStatus|null>(null)
  const pointerCompletion=useRef(false)
  const [hostCodeEnd,setHostCodeEnd]=useState(false)
  const [hostCodeStart,setHostCodeStart]=useState(false)
  const hostPageMarkers=useRef<number[]>([0])

  useEffect(() => {
    let cancelled = false
    setToolsReady(false)
    const restore = async () => {
      if(pendingGuestMemory.address){
        setTab('Debugger');setDebugEngine('Guest ARM64');setDebugPage(pendingGuestMemory.page)
        setGuestAddress(pendingGuestMemory.address);setGuestWatchAddress(pendingGuestMemory.address)
        setAddress(pendingGuestMemory.address);pendingGuestMemory.address=''
        setToolsReady(true);return
      }
      if(edenTarget?.pid){
        setTab('Debugger');setAddress(edenTarget.address);setWatchAddress(edenTarget.address);setValue(edenTarget.value)
        // X → Watch targets actual guest memory via Eden GDB. Never treat a
        // candidate host fastmem alias as a verified ARM64 guest address.
        setDebugPage(edenTarget.tab==='Trace'?'Watch':'Code')
        setDebugEngine('Guest ARM64')
        setGuestWatchAddress('')
        setGuestAddressCopyNotice('')
        setGuestAddress('PC')
        setKind(edenTarget.width===1?'i8':edenTarget.width===2?'i16':edenTarget.width===8?'i64':'i32')
        cache.pendingJump=null;setToolsReady(true);return
      }
      if (!game?.appid) {setToolsReady(true);return}
      try {
        const response = await loadSaved(game.appid)
        const state = response?.state
        if (!cancelled && response?.ok && state) {
          if (!cache.pendingJump && typeof state.toolsTab === 'string' && tabs.includes(state.toolsTab as Tab)) setTab(state.toolsTab as Tab)
          if (!cache.pendingJump && typeof state.toolsAddress === 'string') setAddress(state.toolsAddress)
          if (!cache.pendingJump) setWatchAddress(typeof state.toolsWatchAddress === 'string'?
            state.toolsWatchAddress:typeof state.toolsAddress === 'string'?state.toolsAddress:cache.watchAddress)
          if (!cache.pendingJump && typeof state.toolsValue === 'string') setValue(state.toolsValue)
          if (!cache.pendingJump && typeof state.toolsKind === 'string') setKind(state.toolsKind)
          if (typeof state.toolsProfile === 'string') setProfile(state.toolsProfile)
        }
      } catch (e) {console.warn('Malory tools restore',e)}
      finally {if(!cancelled){
        if(cache.pendingJump && cache.pendingJump.context.pid === (process?.PID || cache.selectedPID)){
          setTab('Debugger');setDebugPage(cache.debugPage);setAddress(cache.pendingJump.context.address);
          setWatchAddress(cache.pendingJump.context.address)
          setValue(cache.pendingJump.context.value);
          setKind(({1:'i8',2:'i16',3:'i32',4:'i64',5:'f32',6:'f64'} as Record<number,string>)[cache.pendingJump.context.type]||'i32');
          cache.pendingJump=null
        }
        setToolsReady(true)}}
    }
    void restore()
    return ()=>{cancelled=true}
  },[game?.appid,process?.PID,edenTarget?.pid,edenTarget?.address,edenTarget?.tab])
  useEffect(()=>{
    if(!edenTarget?.pid)return
    let alive=true
    setTarget(0)
    void ask('select',{pid:edenTarget.pid,starttime:edenTarget.starttime}).then(reply=>{
      if(!alive)return
      if(!reply.ok){setStatus('Eden debugger handoff: '+(reply.error||'process selection failed'));return}
      setTarget(edenTarget.pid)
      setStatus(`Eden PID ${edenTarget.pid} selected · RAM ${edenTarget.backing_offset} · watch target ${edenTarget.address}. Attach, then arm Trace.`)
    }).catch(error=>{if(alive)setStatus('Eden debugger handoff: '+String(error))})
    return ()=>{alive=false}
  },[edenTarget?.pid,edenTarget?.starttime,edenTarget?.address])
  useEffect(()=>{
    let cancelled=false
    setPointerSaved([]);setPointerChecks([])
    if(!game?.appid||edenTarget?.pid) return
    void loadPointerLibrary(game.appid).then(reply=>{
      if(cancelled)return
      if(reply.ok && Array.isArray(reply.chains))setPointerSaved(reply.chains)
      else if(!reply.ok)setPointerNotice(reply.error||'Could not load saved chains')
    }).catch(e=>{if(!cancelled)setPointerNotice(String(e))})
    return ()=>{cancelled=true}
  },[game?.appid,edenTarget?.pid])
  useEffect(()=>{
    cache.pointerScan=pointerScan;cache.pointerDepth=pointerDepth;
    cache.pointerOffset=pointerOffset;cache.pointerBudget=pointerBudget
    cache.pointerWidth=pointerWidth
  },[pointerScan,pointerDepth,pointerOffset,pointerBudget,pointerWidth])

  useEffect(()=>{
    if(tab!=='Pointers'||!target)return
    let alive=true,inFlight=false
    const update=async()=>{
      if(!alive||inFlight)return
      inFlight=true
      try{
        const reply=await ask('pointer_chain_status',{})
        if(!alive||!reply.ok)return
        const job=reply.result as PointerJobStatus
        setPointerJob(job)
        if(job.state==='done'&&job.result&&!pointerCompletion.current){
          pointerCompletion.current=true
          setPointerScan(job.result)
          setPointerChecks([])
          setPointerNotice(job.result.chains.length
            ?`Found ${job.result.chains.length} anchored chain(s). Verify after restarting the game.`
            :`No chains in sampled memory. ${job.result.reason||'Check coverage, width and module roots.'}`)
        }
        if(job.state==='error'&&!pointerCompletion.current){pointerCompletion.current=true;setPointerNotice(job.error||'Pointer search failed')}
        if(job.state==='cancelled'&&!pointerCompletion.current){pointerCompletion.current=true;setPointerNotice('Pointer search cancelled')}
      }catch(e){if(alive)console.warn('Malory pointer progress',e)}
      finally{inFlight=false}
    }
    void update()
    const timer=setInterval(()=>void update(),850)
    return()=>{alive=false;clearInterval(timer)}
  },[tab,target])
  useEffect(() => {
    if(!toolsReady || !game?.appid || edenTarget?.pid)return
    void saveTools(game.appid,process?.PID??target??0,{
      toolsTab:tab,toolsAddress:address,toolsWatchAddress:watchAddress,toolsValue:value,toolsKind:kind,toolsProfile:profile
    }).catch(e=>console.warn('Malory tools persistence',e))
  },[toolsReady,game?.appid,process?.PID,target,tab,address,watchAddress,value,kind,profile,edenTarget?.pid])

  useEffect(()=>{cache.tab=tab;cache.address=address;cache.watchAddress=watchAddress;cache.value=value;
    cache.kind=kind;cache.instructions=items;cache.message=status;
    cache.selectedPID=target;cache.debugPage=debugPage;cache.debugEngine=debugEngine},
    [tab,address,watchAddress,value,kind,items,status,target,debugPage,debugEngine])

  const run = async <T,>(action:string,args:Record<string,unknown>={},cb?:(data:T)=>void) => {
    if(busy)return
    setBusy(true)
    try{const r=await ask(action,args)
      if(!r.ok){const msg=action+': '+(r.error||'unknown error');setStatus(msg);if(action.startsWith('code_instruction_')||action==='code_patch_restore')setEditNotice(msg);return}
      setStatus(action+' succeeded')
      if(cb)cb(r.result as T)
    }catch(e){const msg=action+': '+String(e);setStatus(msg);
      if(action.startsWith('code_instruction_')||action==='code_patch_restore')setEditNotice(msg)}
    finally{setBusy(false)}
  }
  const bindOriginalProcess = async () => {
    try{
      // Never auto-select here: Reroll's AutoSelectGameProcess can reset the
      // original memscan candidates. Only sync the process Reroll selected.
      const selected = process
      if(!selected?.PID){setStatus('First select the game process in original Reroll.');return}
      const listed=await ask('processes',{})
      if(!listed.ok || !Array.isArray(listed.result)){setStatus('Cannot list processes');return}
      const found=(listed.result as Array<{pid:number;starttime:string}>).find(x=>x.pid===selected.PID)
      if(!found){setStatus('Original Reroll selected PID '+selected.PID+' but optional tools cannot access it');return}
      const r=await ask('select',{pid:found.pid,starttime:found.starttime})
      if(!r.ok){setStatus('Cannot sync target: '+r.error);return}
      setTarget(found.pid)
      setStatus('Using original Reroll game process PID '+found.pid)
    }catch(e){setStatus(String(e))}
  }
  useEffect(() => {
    if(edenTarget?.pid)return
    const nextPid = process?.PID ?? 0
    if ((cache.appid && cache.appid !== (game?.appid??0)) ||
        (cache.selectedPID && nextPid && cache.selectedPID !== nextPid)) {
      cache.instructions = []
      const isQueuedForNewProcess = cache.pendingJump?.context.pid === nextPid
      if (!isQueuedForNewProcess){cache.address = '0x400000';cache.watchAddress='0x400000'}
      cache.message = 'Process changed; previous disassembly discarded.'
      setItems([]);setHostCodeEnd(false);setHostCodeStart(false);hostPageMarkers.current=[0]; if (!isQueuedForNewProcess){setAddress('0x400000');setWatchAddress('0x400000')} setRegs(null); setEvents([]); setWatched(null)
      setPointerScan(null);setPointerChecks([]);setPointerNotice('Game changed. Re-verify saved pointer chains after syncing.')
      setTarget(0)
    }
    cache.appid = game?.appid??0
    if (process?.PID) void bindOriginalProcess()
    else if (!cache.pendingJump) setTarget(0)
  }, [process?.PID,game?.appid,edenTarget?.pid])

  // The Go helper collects events even while the side menu is CLOSED.
  // This refresh only reads the bounded event history: it must never interfere
  // with ptrace by repeatedly stopping/continuing a game from React.
  useEffect(() => {
    if (tab!=='Debugger' || !target || debugEngine!=='Host x86') return
    let alive = true, inFlight = false
    const refresh = async () => {
      if (!alive || inFlight) return
      inFlight = true
      try {
        const history = await ask('debug_events',{})
        if (alive && history.ok && Array.isArray(history.result)) {
          const incoming=history.result as TraceEvent[]
          setEvents(incoming)
          if(autoHostHit.current.armed){
            const hit=[...incoming].reverse().find(e=>e.kind==='watchpoint'&&!!e.rip&&
              (e.sequence||0)>autoHostHit.current.after)
            if(hit?.rip){
              autoHostHit.current.armed=false
              disassembleAt(hit.rip,hit)
              setStatus('Captured hit registers and opened x86 disassembler')
            }
          }
        }
        const state = await ask('debug_state',{})
        if (alive && state.ok) setWatched(state.result as DebugState)
      } catch(e) { if(alive)console.warn('Malory trace refresh',e) }
      finally {inFlight = false}
    }
    void refresh()
    const timer = setInterval(()=>void refresh(),900)
    return ()=>{alive=false;clearInterval(timer)}
  },[tab,target,debugEngine])
  const disassembleAt=(rip:string,hit?:TraceEvent)=>{setAddress(rip);setTab('Debugger');setDebugEngine('Host x86');setDebugPage('Code');
    const snapshot=hit?.registers||events.find(e=>e.kind==='watchpoint'&&e.rip===rip)?.registers
    if(snapshot){setRegs(snapshot);setHostShowRegisters(true)}
    setHostPageStart(0)
    setHostCodeEnd(false)
    setHostCodeStart(false)
    hostPageMarkers.current=[0]
    void ask('debug_state',{}).then(r=>{if(r.ok)setWatched(r.result as DebugState)})
    setSelectedInstruction(null);setEditPreview(null);setEditNotice('')
    setItems([])
    void run<Entry[]>('disasm',{address:rip,length:160,limit:10,mode:64},rows=>{
      setItems(rows)
      if(rows.length<10)setHostCodeEnd(true)
    })
  }
  const disasm=()=>disassembleAt(address)
  const loadHostPage=(direction:'previous'|'next')=>{
    if(busy||!items.length)return
    setSelectedInstruction(null);setEditPreview(null);setEditNotice('')
    const markers=hostPageMarkers.current
    const markerIndex=markers.indexOf(hostPageStart)
    if(direction==='previous'){
      if(markerIndex>0){setHostPageStart(markers[markerIndex-1]);return}
      if(hostPageStart>0){setHostPageStart(Math.max(0,hostPageStart-hostPageSize));return}
      if(hostCodeStart)return
      void run<Entry[]>('disasm_before',{address:items[0].address,limit:10,mode:64},rows=>{
        if(!Array.isArray(rows)||!rows.length){setHostCodeStart(true);return}
        const seen=new Set(items.map(row=>row.address.toUpperCase()))
        const earlier=rows.filter(row=>!seen.has(row.address.toUpperCase()))
        if(!earlier.length){setHostCodeStart(true);return}
        hostPageMarkers.current=[0,...hostPageMarkers.current.map(n=>n+earlier.length)]
        setItems(previous=>earlier.concat(previous))
        setHostPageStart(0)
        if(earlier.length<10)setHostCodeStart(true)
        setStatus('Earlier x86 instructions loaded · backward boundaries are approximate.')
      })
      return
    }
    if(markerIndex>=0&&markers[markerIndex+1]!==undefined){setHostPageStart(markers[markerIndex+1]);return}
    if(hostPageStart+hostPageSize<items.length){
      const next=hostPageStart+hostPageSize
      if(!markers.includes(next))hostPageMarkers.current.push(next)
      setHostPageStart(next);return
    }
    if(hostCodeEnd)return
    const last=items[items.length-1],hexBytes=(last.bytes||'').replace(/[^0-9a-f]/gi,'')
    const width=Number(last.size)||Math.max(1,Math.floor(hexBytes.length/2))
    if(!Number.isInteger(width)||width<1||width>15){setStatus('Invalid x86 instruction length; disassemble at a fresh address.');return}
    try{
      const next=BigInt(last.address)+BigInt(width)
      void run<Entry[]>('disasm',{address:`0x${next.toString(16).toUpperCase()}`,length:160,limit:10,mode:64},rows=>{
        if(!Array.isArray(rows)||!rows.length){setHostCodeEnd(true);setStatus('No more readable instructions at this address.');return}
        const seen=new Set(items.map(row=>row.address.toUpperCase()))
        const newer=rows.filter(row=>!seen.has(row.address.toUpperCase()))
        if(!newer.length){setHostCodeEnd(true);return}
        hostPageMarkers.current.push(items.length)
        setHostPageStart(items.length)
        setItems(previous=>previous.concat(newer))
        if(newer.length<10)setHostCodeEnd(true)
      })
    }catch(e){setStatus('Cannot continue disassembly: '+String(e))}
  }
  const armHostWatch=async(mode:'write'|'access')=>{
    if(!target||busy)return
    setBusy(true)
    try {
      if(!watched?.pid){const attached=await ask('debug_attach',{})
        if(!attached.ok)throw new Error('Attach: '+(attached.error||'failed'))}
      const width=kind==='i64'||kind==='f64'?8:kind==='i16'?2:kind==='i8'?1:4
      const armed=await ask('watch_set',{slot:0,address:watchAddress,length:width,mode})
      if(!armed.ok)throw new Error('Watchpoint: '+(armed.error||'failed'))
      autoHostHit.current={armed:true,after:events.reduce((n,e)=>Math.max(n,e.sequence||0),0)}
      setRegs(null)
      setStatus(`Host x86 ${mode==='write'?'writes':'accesses'} watchpoint armed at ${watchAddress}`)
      const state=await ask('debug_state',{})
      if(state.ok)setWatched(state.result as DebugState)
    }catch(e){setStatus(String(e))}
    finally{setBusy(false)}
  }
  const readHostRegisters=()=>void run('debug_regs',{},setRegs)
  const copyHostText=(value:string,label:string)=>{
    try{void navigator.clipboard.writeText(value).then(()=>setStatus(`Copied ${label}`)).catch(()=>setStatus('Clipboard unavailable'))}
    catch{setStatus('Clipboard unavailable')}
  }
  const pickInstruction=(ins:Entry)=>{
    const closing=selectedInstruction?.address===ins.address
    setSelectedInstruction(closing?null:ins);setEditPreview(null);setEditNotice('')
    setStatus(closing?'Instruction collapsed':'Editor opened for '+ins.address)
    if(!closing)setEditText(editMode==='hex' ? ins.bytes||'90' : 'nop')
  }
  const patchKey=(addr:string)=>'asm_'+addr.replace(/[^a-zA-Z0-9]/g,'_')
  const previewInstruction=()=>{if(!selectedInstruction)return;
    setEditPreview(null);setEditNotice('')
    void run<InstructionPreview>('code_instruction_preview',{
      address:selectedInstruction.address,mode:editMode,text:editText
    },result=>{setEditPreview(result);setEditNotice('Preview ready — confirm to write and verify executable bytes.')})
  }
  const applyInstruction=()=>{if(!editPreview||!selectedInstruction || editPreview.address!==selectedInstruction.address)return;
    const preview=editPreview
    void run('code_instruction_patch',{
      id:patchKey(preview.address),address:preview.address,before:preview.before,after:preview.after
    },()=>{setEditPreview(null);setEditNotice('Applied and verified in live memory. Temporary until debugger detach.');
      void ask('disasm',{address:preview.address,length:160,limit:10,mode:64}).then(r=>{if(r.ok&&Array.isArray(r.result)){
        setItems(r.result as Entry[]);setHostPageStart(0);setHostCodeEnd(r.result.length<10);setHostCodeStart(false);hostPageMarkers.current=[0]
      }})})
  }
  const restoreInstruction=()=>{if(!selectedInstruction)return;
    const current=selectedInstruction.address
    void run('code_patch_restore',{id:patchKey(current)},()=>{
      setEditPreview(null);setEditNotice('Original instruction restored and verified.')
      void ask('disasm',{address:current,length:160,limit:10,mode:64}).then(r=>{if(r.ok&&Array.isArray(r.result)){
        setItems(r.result as Entry[]);setHostPageStart(0);setHostCodeEnd(r.result.length<10);setHostCodeStart(false);hostPageMarkers.current=[0]
      }})
    })
  }
  const findPointerChains=async()=>{
    if(busy||pointerJob?.state==='scanning')return
    setPointerNotice('');setPointerChecks([]);setPointerScan(null)
    pointerCompletion.current=false
    setPointerJob({state:'scanning',phase:'starting'})
    try{
      const reply=await ask('pointer_chain_start',{
        address,max_depth:pointerDepth,max_offset:pointerOffset,
        budget_mb:pointerBudget,pointer_size:pointerWidth
      })
      if(!reply.ok){pointerCompletion.current=true;setPointerJob(null);setPointerNotice('Pointer scan: '+(reply.error||'failed'))}
      else setPointerJob(reply.result as PointerJobStatus)
    }catch(e){pointerCompletion.current=true;setPointerJob(null);setPointerNotice('Pointer scan: '+String(e))}
  }
  const cancelPointerChains=async()=>{
    const reply=await ask('pointer_chain_cancel',{})
    if(reply.ok)setPointerJob(reply.result as PointerJobStatus)
    else setPointerNotice('Cannot cancel pointer scan: '+(reply.error||'unknown error'))
  }
  const verifyPointerChains=(chains:PointerChain[])=>{
    if(!chains.length){setPointerNotice('No chains saved yet');return}
    void run<PointerCheck[]>('pointer_chain_verify',{chains},results=>{
      setPointerChecks(results||[])
      setPointerNotice(`${(results||[]).filter(x=>x.ok).length}/${(results||[]).length} chains resolved in this process`)
    })
  }
  const saveFoundChains=()=>{
    if(!game?.appid || !pointerScan?.chains?.length)return
    // Save only module-relative pointer descriptions, never old PIDs/addresses.
    void savePointerLibrary(game.appid,pointerScan.chains).then(reply=>{
      if(reply.ok){setPointerSaved(pointerScan.chains);setPointerNotice(`Saved ${reply.count||0} chain(s) for this game`)}
      else setPointerNotice(reply.error||'Could not save chains')
    }).catch(e=>setPointerNotice(String(e)))
  }
  const eventPoll=()=>{void run<TraceEvent[]>('debug_events',{},r=>setEvents(r||[]))}
  const guestRun=async(action:string,args:Record<string,unknown>={})=>{
    if(guestBusy)return
    setGuestBusy(true)
    try{
      const reply=await guestAsk(action,args)
      if(!reply.ok)throw Error(reply.error||'Eden guest GDB request failed')
      const result=reply.result||{}
      if(['connect','status','pause','continue','step','disconnect','watch_set','watch_remove','trace_start','trace_stop'].includes(action)){
        setGuestStatus(result)
        if(action==='continue'||action==='disconnect'){setGuestRegs(null);setGuestCode([])}
      }
      if(action==='registers')setGuestRegs(result.registers||null)
      if(action==='disassemble'){setGuestCode(result.instructions||[]);setGuestPageStart(0);setGuestDecoder(result.decoder||'');setGuestSelectedCode(null)}
      if(action==='resolve_address'&&result.verified&&result.addresses?.[0]){
        setGuestWatchAddress(result.addresses[0]);setGuestAddress(result.addresses[0])
      }
      if(action==='trace_start'){
        if(result.trace?.address)setGuestWatchAddress(result.trace.address)
        setGuestCode([]);setGuestDecoder('');setGuestRegs(null);setShowHitRegisters(false)
      }
      setGuestNotice(action+' succeeded'+(result.stop?' · '+result.stop:''))
    }catch(e){setGuestNotice(action+': '+String(e))}
    finally{setGuestBusy(false)}
  }
  // The backend trace monitor remains active while the Decky panel is closed.
  // A recovered hit is displayed once on reopening, not re-selected on every
  // 850 ms status refresh while the user browses Code or Hits.
  useEffect(()=>{
    const trace=guestStatus?.trace
    if(!trace||trace.state!=='hit'||!trace.capture||seenGuestTrace.current===trace.id)return
    seenGuestTrace.current=trace.id
    setGuestCode(trace.capture.instructions||[])
    setGuestPageStart(0)
    setGuestDecoder(trace.capture.decoder||'')
    setGuestAddress(trace.capture.disassembly_address||trace.capture.pc||'PC')
    if(trace.address)setGuestWatchAddress(trace.address)
    setGuestNotice('Captured ARM64 stop PC '+(trace.capture.pc||'unavailable')+'; guest automatically resumed')
    setDebugPage('Code')
  },[guestStatus?.trace?.id,guestStatus?.trace?.state])
  // The Decky panel is only a view. The Python GDB client maintains Eden's
  // startup connection and one-shot trace even while the panel is closed.
  useEffect(()=>{
    if(!((tab==='Debugger'&&debugEngine==='Guest ARM64')||tab==='Patches'))return
    let live=true,working=false
    const refresh=async()=>{
      if(!live||working)return
      working=true
      try{const reply=await guestAsk('status',{})
        if(live&&reply.ok)setGuestStatus(reply.result||null)
        else if(live)setGuestNotice(reply.error||'Eden GDB is not available')
      }catch(e){if(live)setGuestNotice(String(e))}
      finally{working=false}
    }
    void refresh()
    const interval=setInterval(()=>void refresh(),850)
    return()=>{live=false;clearInterval(interval)}
  },[tab,debugEngine])
  const autoGuestTrace=(mode:'write'|'access')=>{
    const address=/^0[xX][0-9a-fA-F]{1,16}$/.test(guestWatchAddress)?guestWatchAddress:''
    void guestRun('trace_start',{guest_address:address,host_aliases:edenTarget?.watch_addresses||[],
      live_raw_hex:edenTarget?.live_raw_hex||'',length:edenTarget?.width||4,mode,timeout_seconds:60})
  }
  // Use the address actually armed in guest GDB when available. Otherwise use
  // the Watch input; never copy a host x86 alias into a Switch guest field.
  const watchedGuestAddress=(guestStatus?.watchpoints?.[0]?.address||guestWatchAddress).trim()
  const canCopyGuestAddress=/^0[xX][0-9a-fA-F]{1,16}$/.test(watchedGuestAddress)
  const copyGuestWatchAddress=()=>{
    if(!canCopyGuestAddress){setGuestAddressCopyNotice('No Switch guest address to copy yet.');return}
    try{
      void navigator.clipboard.writeText(watchedGuestAddress)
        .then(()=>setGuestAddressCopyNotice(`Copied ${watchedGuestAddress} to clipboard`))
        .catch(()=>setGuestAddressCopyNotice('Clipboard unavailable. Use “Open in Code” to transfer the address.'))
    }catch{
      setGuestAddressCopyNotice('Clipboard unavailable. Use “Open in Code” to transfer the address.')
    }
  }
  const copyGuestText=(text:string,what:string)=>{
    if(!/^0[xX][0-9a-fA-F]{1,16}$/.test(text)){setGuestNotice('No verified '+what+' address yet');return}
    try{void navigator.clipboard.writeText(text).then(()=>setGuestNotice('Copied '+what+' '+text))
      .catch(()=>setGuestNotice('Clipboard unavailable; use the direct transfer button'))}
    catch{setGuestNotice('Clipboard unavailable; use the direct transfer button')}
  }
  const lastGuestPC=guestStatus?.trace?.capture?.pc||''
  const openGuestHit=()=>{
    if(!lastGuestPC)return
    setGuestAddress(lastGuestPC)
    setGuestCode(guestStatus?.trace?.capture?.instructions||[])
    setGuestPageStart(0)
    guestDisasmEnd.current=false
    guestDisasmStart.current=false
    setGuestSelectedCode(null)
    setDebugPage('Code')
  }
  const inspectGuestCode=async(at?:string,direction:'replace'|'next'|'previous'='replace',count=30)=>{
    if(guestBusy||guestDisasmLoading.current)return
    if(direction==='replace'){
      guestDisasmEnd.current=false;guestDisasmStart.current=false
    }
    guestDisasmLoading.current=true
    setGuestBusy(true)
    let resume=false
    try{
      const state=await guestAsk('status',{})
      if(!state.ok||!state.result?.connected)throw Error(state.error||'Eden GDB not connected')
      resume=state.result.state==='running'
      if(resume){const stopped=await guestAsk('pause',{})
        if(!stopped.ok)throw Error(stopped.error||'Cannot pause Eden for code read')}
      const reply=await guestAsk('disassemble',{address:at||guestAddress||'PC',count})
      if(!reply.ok)throw Error(reply.error||'ARM64 disassembly failed')
      const incoming:Entry[]=reply.result?.instructions||[]
      if(direction==='previous'){
        const known=new Set(guestCode.map(row=>row.address.toUpperCase()))
        const added=incoming.filter(row=>!known.has(row.address.toUpperCase()))
        if(added.length)setGuestPageStart(Math.max(0,added.length-guestPageSize))
        setGuestCode(previous=>{
          const known=new Set(previous.map(row=>row.address.toUpperCase()))
          return [...incoming.filter(row=>!known.has(row.address.toUpperCase())),...previous]
        })
        guestDisasmStart.current=!added.length||incoming.length<count||BigInt(at||'0')===0n
      }else if(direction==='next'){
        const known=new Set(guestCode.map(row=>row.address.toUpperCase()))
        const added=incoming.filter(row=>!known.has(row.address.toUpperCase()))
        if(added.length)setGuestPageStart(guestCode.length)
        setGuestCode(previous=>{
          const known=new Set(previous.map(row=>row.address.toUpperCase()))
          return [...previous,...incoming.filter(row=>!known.has(row.address.toUpperCase()))]
        })
        guestDisasmEnd.current=!added.length||incoming.length<count
      }else{
        setGuestCode(incoming);setGuestPageStart(0);guestDisasmEnd.current=incoming.length<count
      }
      setGuestDecoder(reply.result?.decoder||'')
      if(direction==='replace'){setGuestAddress(reply.result?.address||at||guestAddress);setGuestSelectedCode(null)}
      setGuestNotice(`${direction==='replace'?'Loaded':'Added'} ${incoming.length} ARM64 instructions from Eden GDB`)
    }catch(e){
      // A transient GDB read failure never disables manual retry.
      setGuestNotice('Disassembler: '+String(e))
    }
    finally{
      if(resume){const resumed=await guestAsk('continue',{})
        if(!resumed.ok)setGuestNotice('WARNING: Eden may still be paused: '+resumed.error)
        else setGuestStatus(resumed.result||null)}
      setGuestBusy(false)
      guestDisasmLoading.current=false
    }
  }
  const loadMoreGuestCode=()=>{
    if(guestBusy||guestDisasmLoading.current||guestDisasmEnd.current||!guestCode.length)return
    try{
      const address=BigInt(guestCode[guestCode.length-1].address)+4n
      if(address>0xFFFFFFFFFFFFFFFFn){guestDisasmEnd.current=true;return}
      void inspectGuestCode(`0x${address.toString(16).toUpperCase()}`,'next')
    }catch(e){setGuestNotice('Disassembler: '+String(e))}
  }
  const loadPreviousGuestCode=()=>{
    if(guestBusy||guestDisasmLoading.current||guestDisasmStart.current||!guestCode.length)return
    try{
      const first=BigInt(guestCode[0].address)
      if(first<4n){guestDisasmStart.current=true;return}
      const count=Number(first/4n<30n?first/4n:30n)
      const address=first-BigInt(count)*4n
      void inspectGuestCode(`0x${address.toString(16).toUpperCase()}`,'previous',count)
    }catch(e){setGuestNotice('Disassembler: '+String(e))}
  }
  // These buttons stay outside the instruction rows. D-pad focus can always
  // escape upward or downward; we load more only when crossing a page edge.
  const previousGuestPage=()=>{
    if(guestBusy||guestDisasmLoading.current)return
    if(guestPageStart>0){setGuestPageStart(Math.max(0,guestPageStart-guestPageSize));return}
    loadPreviousGuestCode()
  }
  const nextGuestPage=()=>{
    if(guestBusy||guestDisasmLoading.current)return
    if(guestPageStart+guestPageSize<guestCode.length){setGuestPageStart(guestPageStart+guestPageSize);return}
    loadMoreGuestCode()
  }
  const canPreviousGuestPage=guestPageStart>0||!guestDisasmStart.current
  const canNextGuestPage=guestPageStart+guestPageSize<guestCode.length||!guestDisasmEnd.current
  const visibleGuestCode=guestCode.slice(guestPageStart,guestPageStart+guestPageSize)
  // Only Eden's real guest GDB writes a selected ARM64 instruction; each
  // operation pauses the guest briefly, checks bytes, then resumes it.
  const guestPatchAction=async(action:'patch_preview'|'patch_apply'|'patch_restore')=>{
    const selected=guestSelectedCode
    if(guestBusy||!selected?.address||!selected.bytes)return
    setGuestBusy(true)
    let resume=false
    try{
      const state=await guestAsk('status',{})
      if(!state.ok||!state.result?.connected)throw Error(state.error||'Eden GDB is not connected')
      resume=state.result.state==='running'
      if(resume){const stopped=await guestAsk('pause',{})
        if(!stopped.ok)throw Error(stopped.error||'Cannot safely pause Eden')}
      const args:Record<string,unknown>={address:selected.address}
      if(action==='patch_preview')Object.assign(args,{mode:guestPatchMode,text:guestPatchText,expected:selected.bytes})
      if(action==='patch_apply'){
        if(!guestPatchPreview||guestPatchPreview.address!==selected.address)throw Error('Preview this instruction first')
        args.token=guestPatchPreview.token
      }
      const reply=await guestAsk(action,args)
      if(!reply.ok)throw Error(reply.error||'ARM64 patch operation failed')
      const result=reply.result||{}
      if(action==='patch_preview'){
        setGuestPatchPreview(result as GuestPatchPreview)
        setGuestPatchNotice('Review the original and replacement before applying.')
      }else{
        setGuestPatchPreview(null)
        const updated={...selected,bytes:result.after||selected.bytes,mnemonic:result.mnemonic||selected.mnemonic}
        setGuestSelectedCode(updated)
        setGuestCode(previous=>previous.map(row=>row.address===selected.address?updated:row))
        setGuestPatchNotice(action==='patch_apply'
          ?'Guest bytes verified. Eden may retain old JIT code; test gameplay.'
          :'Original instruction restored and verified.')
      }
      const latest=await guestAsk('status',{})
      if(latest.ok)setGuestStatus(latest.result||null)
    }catch(e){
      setGuestPatchPreview(null)
      setGuestPatchNotice(String(e))
    }finally{
      if(resume){const continued=await guestAsk('continue',{})
        if(!continued.ok)setGuestPatchNotice('WARNING: Eden may still be paused: '+continued.error)
        else setGuestStatus(continued.result||null)}
      setGuestBusy(false)
    }
  }
  const refreshSavedArm64=async()=>{
    try{
      const reply=await savedArm64Ask('list',{})
      if(!reply.ok)throw Error(reply.error||'Could not open saved ARM64 patches')
      setSavedArm64(reply.result?.patches||[])
      setSavedArm64Directory(reply.result?.directory||'')
    }catch(e){setSavedArm64Notice(String(e))}
  }
  const refreshPatchProfile=async()=>{
    if(patchProfileBusy)return
    setPatchProfileBusy(true)
    try{
      const reply=await savedArm64Ask('profile',{})
      if(!reply.ok)throw Error(reply.error||'Could not inspect saved cheats')
      const result=reply.result as SavedPatchProfile
      setSavedArm64(result?.patches||[])
      setPatchProfile(result||null)
      setSavedArm64Notice(old=>result?.notice||(/^(Connect Eden|Detach the host)/.test(old)?'':old))
    }catch(e){setSavedArm64Notice(String(e));setPatchProfile(null)}
    finally{setPatchProfileBusy(false)}
  }
  useEffect(()=>{
    if(tab==='Patches')void refreshPatchProfile()
  },[tab])
  const saveCurrentArm64=async()=>{
    if(guestBusy||!guestSelectedCode?.address)return
    setGuestBusy(true)
    try{
      const reply=await savedArm64Ask('save',{address:guestSelectedCode.address,
        name:guestPatchName,game:guestPatchGame})
      if(!reply.ok)throw Error(reply.error||'ARM64 patch save failed')
      setSavedArm64Id(reply.result.id)
      setSavedArm64Address('')
      setSavedArm64Notice('Saved '+reply.result.name+' with a relocatable Switch code offset')
      setGuestPatchNotice('Saved portable .rpatch file. Open Tools → Patches to apply it after restarting the game.')
      await refreshSavedArm64()
    }catch(e){setSavedArm64Notice(String(e))}
    finally{setGuestBusy(false)}
  }
  const applySavedArm64=async(mode:'apply'|'restore',id=savedArm64Id,manualAddress=savedArm64Address)=>{
    if(guestBusy||patchProfileBusy||!id)return
    setGuestBusy(true)
    try{
      const reply=await savedArm64Ask(mode,{id,address:manualAddress})
      if(!reply.ok)throw Error(reply.error||'Saved ARM64 patch '+mode+' failed')
      const write=reply.result?.write||{}
      const at=write.address||manualAddress
      const bytes=write.after?` · bytes ${write.after}`:''
      setSavedArm64Notice(mode==='apply'
        ?`${write.already_set?'Already present':'Verified memory write'} at ${at}${bytes}. If gameplay is unchanged, Eden may still be running cached JIT code.`
        :`${write.already_set?'Already restored':'Original code verified and restored'} at ${at}${bytes}.`)
      const state=await guestAsk('status',{})
      if(state.ok)setGuestStatus(state.result||null)
      setGuestCode([]);setGuestSelectedCode(null);setGuestPatchPreview(null)
      setGuestNotice('Reload the disassembler to inspect the updated instructions')
      await refreshPatchProfile()
    }catch(e){setSavedArm64Notice(String(e))}
    finally{setGuestBusy(false)}
  }
  const deleteSavedArm64File=async(id:string)=>{
    if(guestBusy||patchProfileBusy||deleteSavedPatchId!==id)return
    const item=savedArm64.find(patch=>patch.id===id)
    if(!item)return
    if(item.state==='enabled'){
      setSavedArm64Notice('Turn this cheat OFF first. Deleting a file does not restore already patched game code.')
      return
    }
    setPatchProfileBusy(true)
    try{
      const reply=await savedArm64Ask('delete',{id})
      if(!reply.ok)throw Error(reply.error||'Could not delete saved ARM64 patch file')
      setSavedArm64(previous=>previous.filter(patch=>patch.id!==id))
      setPatchProfile(previous=>previous?{...previous,patches:previous.patches.filter(patch=>patch.id!==id)}:null)
      if(savedArm64Id===id){setSavedArm64Id('');setSavedArm64Address('')}
      setDeleteSavedPatchId('')
      setSavedArm64Notice(`Deleted saved patch "${item.name}" from disk. Running game memory was not changed.`)
    }catch(e){setSavedArm64Notice('Delete failed: '+String(e))}
    finally{setPatchProfileBusy(false)}
  }
  const resetDebugger=async()=>{
    if(busy||guestBusy)return
    if(!resetDebuggerArmed){setResetDebuggerArmed(true);setResetDebuggerNotice('Press again to reset this debugger. Scans, cheats and saved patch files will be kept.');return}
    setResetDebuggerArmed(false)
    setResetDebuggerNotice('Resetting debugger…')
    if(debugEngine==='Guest ARM64'){
      setGuestBusy(true)
      try{
        const state=await guestAsk('status',{})
        if(!state.ok)throw Error(state.error||'Could not inspect Eden GDB')
        if(state.result?.patches?.length){
          throw Error('Restore active ARM64 edits before resetting; disconnect would lose their undo records.')
        }
        const reply=await guestAsk('disconnect',{})
        if(!reply.ok)throw Error(reply.error||'Guest debugger did not disconnect')
        setGuestStatus(reply.result||null);setGuestRegs(null);setGuestCode([]);setGuestSelectedCode(null)
        setGuestDecoder('');setGuestPatchPreview(null);setGuestPatchNotice('')
        setGuestWatchAddress('');setGuestAddress('PC');setDebugPage('Watch')
        setResetDebuggerNotice('ARM64 debugger reset. Saved patches and scans untouched.')
      }catch(e){setResetDebuggerNotice('Reset failed: '+String(e))}
      finally{setGuestBusy(false)}
    }else{
      setBusy(true)
      try{
        const state=await ask('debug_state',{})
        if(!state.ok)throw Error(state.error||'Cannot inspect host debugger')
        if(state.result?.pid){
          const reply=await ask('debug_detach',{})
          if(!reply.ok)throw Error(reply.error||'Host debugger did not detach')
        }
        setWatched(null);setEvents([]);setRegs(null);setItems([])
        setSelectedInstruction(null);setEditPreview(null);setEditNotice('');setDebugPage('Watch')
        setResetDebuggerNotice('Host debugger reset. Memory scans and saved files untouched.')
      }catch(e){setResetDebuggerNotice('Reset failed: '+String(e))}
      finally{setBusy(false)}
    }
  }
  useEffect(()=>{setResetDebuggerArmed(false)},[tab,debugEngine])
  // The scan supplies host mmap aliases. Once GDB is connected and stopped,
  // ask Eden for the current guest fastmem base and verify the raw bytes via
  // guest memory reads; only then populate the ARM64 text fields.
  useEffect(()=>{
    if(guestStatus?.state==='disconnected'){guestResolveAttempt.current='';return}
    if(guestStatus?.state!=='stopped'||!edenTarget?.pid||
       !edenTarget.watch_addresses?.length||!edenTarget.live_raw_hex)return
    const key=`${edenTarget.pid}:${edenTarget.address}:${edenTarget.live_raw_hex}`
    if(guestResolveAttempt.current===key)return
    guestResolveAttempt.current=key
    let live=true
    void guestAsk('resolve_address',{host_aliases:edenTarget.watch_addresses,
      live_raw_hex:edenTarget.live_raw_hex}).then(reply=>{
      if(!live)return
      if(!reply.ok){setGuestNotice('Guest address lookup: '+(reply.error||'unavailable'));return}
      const candidate=reply.result?.addresses?.[0]
      if(candidate){setGuestWatchAddress(candidate);setGuestAddress(candidate);
        setGuestNotice('Verified guest address '+candidate+' from Eden fastmem + live bytes')}
    }).catch(e=>{if(live)setGuestNotice('Guest address lookup: '+String(e))})
    return ()=>{live=false}
  },[guestStatus?.state,edenTarget?.pid,edenTarget?.address,edenTarget?.live_raw_hex])
  const watchHits=events.filter(e=>e.kind==='watchpoint')
  const selectedSavedArm64=savedArm64.find(row=>row.id===savedArm64Id)
  const activeGamePatches=savedArm64.filter(row=>row.version===2&&row.program_id===patchProfile?.program_id)
  const otherGamePatches=savedArm64.filter(row=>row.version===2&&row.program_id!==patchProfile?.program_id)
  const legacyGamePatches=savedArm64.filter(row=>row.version===1)
  const traceErrors=events.filter(e=>e.kind==='resume_error'||e.kind==='emergency_detach'||e.kind==='trace_auto_stop'||e.kind==='unclassified_trap')
  const armed=watched?.watchpoints||{}
  const watchCount=Object.keys(armed).length
  const formatAddress=(n:number)=>'0x'+n.toString(16).toUpperCase()
  const capturedGuestRegisters=guestStatus?.trace?.state==='hit'?guestStatus.trace.capture?.registers:null
  const capturedRegisterPanel=capturedGuestRegisters?<div className="rp-pointer-card">
    <div className="rp-pointer-header"><strong>Registers at watchpoint hit</strong></div>
    <ActionGrid>
      <Act text={showHitRegisters?'Hide all registers':'Show all registers'} click={()=>setShowHitRegisters(!showHitRegisters)}/>
      <Act text="Copy register snapshot" click={()=>{
        const dump=Object.entries(capturedGuestRegisters).map(([key,value])=>`${key} ${formatArm64Register(key,value)}`).join('\n')
        try{void navigator.clipboard.writeText(dump).then(()=>setGuestNotice('Copied ARM64 registers from the hit'))
          .catch(()=>setGuestNotice('Clipboard unavailable; photograph the register panel'))}
        catch{setGuestNotice('Clipboard unavailable; photograph the register panel')}
      }}/>
    </ActionGrid>
    {showHitRegisters&&<>
      <div className="rp-pointer-note">Captured at the hit, not live. X registers include the unsigned W decimal value.</div>
      <div style={{fontFamily:'monospace',fontSize:10,maxHeight:220,overflowY:'auto',minWidth:0}}>
        {Object.entries(capturedGuestRegisters).map(([key,value)=><div key={key} style={{display:'grid',gridTemplateColumns:'28px minmax(0,1fr)',gap:5,padding:'2px 0',borderBottom:'1px solid rgba(255,255,255,.06)'}}>
          <strong>{key}</strong><span style={{overflowWrap:'anywhere'}}>{formatArm64Register(key,value)}</span>
        </div>)}
      </div>
    </>}
  </div>:null
  const lastHostHit=watchHits[watchHits.length-1]
  const visibleHostCode=items.slice(hostPageStart,hostPageStart+hostPageSize)
  const canNextHostPage=hostPageMarkers.current.some(n=>n>hostPageStart)||
    hostPageStart+hostPageSize<items.length||!hostCodeEnd
  const hostRegisters=hostRegisterEntries(regs)
  const hostRegisterPanel=<div className="rp-pointer-card">
    <div className="rp-pointer-header"><strong>x86-64 registers</strong><span>{hostRegisters.length?'Captured':'No snapshot'}</span></div>
    <ActionGrid>
      <Act text={hostShowRegisters?'Hide all registers':'Show all registers'} click={()=>setHostShowRegisters(v=>!v)}/>
      <Act text="Copy register snapshot" disabled={!hostRegisters.length} click={()=>copyHostText(hostRegisters.map(([key,value])=>`${key.toUpperCase()} ${formatHostRegister(key,value)}`).join('\n'),'x86 registers')}/>
    </ActionGrid>
    {hostShowRegisters&&<>
      <div className="rp-pointer-note">Hex · decimal · 32-bit alias. Hit snapshots remain available after detaching.</div>
      {hostRegisters.length?<div className="rp-register-list">
        {hostRegisters.map(([key,value])=><div key={key} className="rp-register-line"><strong>{key.toUpperCase()}</strong><span title={formatHostRegister(key,value)}>{formatHostRegister(key,value)}</span></div>)}
      </div>:<div className="rp-debug-muted">Start a watchpoint to capture registers automatically. Manual reading is in Advanced.</div>}
    </>}
  </div>
  const changeTab=(move:number)=>setTab(old => tabs[(tabs.indexOf(old)+move+tabs.length)%tabs.length])
  useEffect(()=>{
    const handler=(event:CustomEvent<GamepadEventDetail>) => dispatchToolsTrigger(event,tab,changeTab,busy)
    activeToolTriggerHandler=handler
    return ()=>{ if(activeToolTriggerHandler===handler) activeToolTriggerHandler=null }
  },[tab,busy])
  // Tools sub-tabs belong to L2/R2 (native Steam triggers 7 and 8).
  // L1/R1 remain reserved for primary Tools / Exact / Fuzzy navigation.
  const handleBumper = (event: CustomEvent<GamepadEventDetail>) => {
    if(event.detail?.button===GamepadButton.CANCEL && tab==='Debugger' && debugPage!=='Control' && !busy){
      event.stopPropagation?.();setDebugPage('Watch');setConfirmReset(false);return
    }
    if(dispatchToolsTrigger(event,tab,changeTab,busy)) return
    onMainBumper?.(event)
  }
  return <Focusable noFocusRing className="rp-tools" flow-children="column" navEntryPreferPosition={2}
    onButtonDown={handleBumper}
    /* Keep L2/R2 native listeners, but do not advertise them in the huge Steam footer. */
    style={{width:'100%',maxWidth:'100%',minWidth:0,boxSizing:'border-box',maxHeight:'min(500px, 72dvh)',overflowX:'hidden',overflowY:'auto',overflowWrap:'anywhere',overscrollBehavior:'contain',paddingBottom:12,scrollbarWidth:'thin'}}>
    <style>{compactStyles}</style>

    <PanelSectionRow><Focusable className="rp-tab-navigation" role="group" aria-label="Debugging tools tabs" flow-children="row" navEntryPreferPosition={2} noFocusRing>
      <TabArrow direction="previous" label="Previous tools tab" click={()=>changeTab(-1)} onBumper={handleBumper}/>
      <div className="rp-tab-current" aria-live="polite"><strong>{tab}</strong><span>L2 / R2 · {tabs.indexOf(tab)+1}/{tabs.length}</span></div>
      <TabArrow direction="next" label="Next tools tab" click={()=>changeTab(1)} onBumper={handleBumper}/>
    </Focusable></PanelSectionRow>
    {<><PanelSectionRow><Focusable className="rp-sync-row" flow-children="row" navEntryPreferPosition={2} noFocusRing><Act text="Find process" click={()=>onOpenProcess?.()} disabled={busy||!game?.appid}/><Act text="Sync PID" click={()=>void bindOriginalProcess()} disabled={busy}/></Focusable><div className="rp-tools-pid">PID {target||'not selected'}</div></PanelSectionRow>
    <PanelSectionRow><div role="status" className="rp-tools-status">{busy?'Working… ':''}{status}</div></PanelSectionRow></>}
    {tab==='Debugger'&&<PanelSectionRow><div className="rp-debug-menu">
      <div className="rp-debug-title">{debugEngine==='Guest ARM64'?'EDEN · ARM64 GDB':'HOST · x86-64'}</div>
      <QuickSwitch choices={[{id:'Guest ARM64',label:'Switch ARM64'},{id:'Host x86',label:'Host x86'}] as const}
        selected={debugEngine} onSelect={engine=>{setResetDebuggerArmed(false);setDebugEngine(engine);setDebugPage('Watch')}} onNavigationButton={handleBumper}/>
      <QuickSwitch choices={[{id:'Watch',label:'Watchpoint'},{id:'Code',label:'Disassembler'}] as const}
        selected={debugPage==='Code'?'Code':'Watch'} onSelect={setDebugPage} onNavigationButton={handleBumper}/>
    </div></PanelSectionRow>}
    {tab==='Debugger'&&debugEngine==='Host x86'&&<div className="rp-debug-pane">
      <div className="rp-debug-muted">Host debugger · {watched?.pid?'Attached':'Detached'} · PID {target||'not selected'} · x86-64 process addresses</div>
      {debugPage!=='Code'?<>
        <div className="rp-debug-pane-head">x86-64 · Watchpoint</div>
        <PanelSectionRow><div className="rp-pointer-card">
          <div className="rp-pointer-header"><strong>Selected memory value</strong></div>
          <div className="rp-pointer-code">{watchAddress}</div>
          <div className="rp-pointer-note">{edenTarget?.pid?'Eden HostMemory alias: host watchpoints track x86 accesses, not guest ARM64 instructions.':'Tracks reads and writes to the selected process address. Captures the first hit or times out after 30 seconds.'}</div>
        </div></PanelSectionRow>
        <PanelSectionRow><Field label="Memory address (hex)" value={watchAddress} onChange={setWatchAddress}/></PanelSectionRow>
        <PanelSectionRow><ActionGrid>
          <Act text="Find writes · 30s" disabled={!target||busy||watchCount>0} click={()=>void armHostWatch('write')}/>
          <Act text="Find accesses · 30s" disabled={!target||busy||watchCount>0} click={()=>void armHostWatch('access')}/>
          <Act text="Stop watchpoint" disabled={busy||!watchCount} click={()=>void run('watch_remove',{slot:0},()=>{void ask('debug_state',{}).then(r=>{if(r.ok)setWatched(r.result as DebugState)})})}/>
          <Act text="Continue game" disabled={busy||!watched?.pid} click={()=>void run('debug_continue',{})}/>
        </ActionGrid></PanelSectionRow>
        {!!watchCount&&<div role="status" className="rp-debug-muted">{watchCount} watchpoint{watchCount===1?'':'s'} active. Access the value in-game; captured hits appear here automatically.</div>}
        {!!lastHostHit&&<PanelSectionRow><div className="rp-pointer-card">
          <div className="rp-pointer-header"><strong>x86 watchpoint hit</strong><span>#{lastHostHit.sequence||watchHits.length}</span></div>
          <div className="rp-pointer-code">RIP {lastHostHit.rip||'unavailable'}</div>
          <div className="rp-pointer-note">{lastHostHit.module&&lastHostHit.module_offset?`${lastHostHit.module} + ${lastHostHit.module_offset}`:lastHostHit.details||'Captured host instruction'} · TID {lastHostHit.tid}</div>
          <div className="rp-pointer-note">RIP normally points after the triggering instruction.</div>
          <ActionGrid>
            <Act text="Open hit in Disassembler" disabled={!lastHostHit.rip} click={()=>disassembleAt(lastHostHit.rip!,lastHostHit)}/>
            <Act text="Copy hit RIP" disabled={!lastHostHit.rip} click={()=>copyHostText(lastHostHit.rip!,'hit RIP')}/>
            <Act text={hostShowHits?'Hide history':'Show hit history ('+watchHits.length+')'} click={()=>setHostShowHits(v=>!v)}/>
          </ActionGrid>
          {hostShowHits&&[...watchHits].reverse().slice(0,20).map((hit,i)=><div key={hit.sequence||i} className="rp-debug-hit">
            <Act text={`#${hit.sequence||watchHits.length-i} · ${hit.rip||'Unknown RIP'}`} disabled={!hit.rip} click={()=>disassembleAt(hit.rip!,hit)}/>
            <div className="rp-pointer-note">{hit.address||watchAddress} · TID {hit.tid}</div>
          </div>)}
        </div></PanelSectionRow>}
        {hostRegisterPanel}
        {traceErrors.length>0&&<div role="status" className="rp-debug-muted">{traceErrors.slice(-2).map(e=>e.kind+': '+(e.details||'unknown')).join(' · ')}</div>}
      </>:<>
        <div className="rp-debug-pane-head">x86-64 · Disassembler</div>
        <PanelSectionRow><Field label="Host instruction address" value={address} onChange={setAddress}/></PanelSectionRow>
        <PanelSectionRow><ActionGrid>
          <Act text="Disassemble" disabled={busy||!target} click={disasm}/>
          <Act text="Use last hit RIP" disabled={!lastHostHit?.rip} click={()=>disassembleAt(lastHostHit.rip!,lastHostHit)}/>
          <Act text="Copy code address" click={()=>copyHostText(selectedInstruction?.address||address,'code address')}/>
          <Act text="Send address to Watch" click={()=>{setWatchAddress(selectedInstruction?.address||address);setDebugPage('Watch')}}/>
        </ActionGrid></PanelSectionRow>
        {hostRegisterPanel}
        <div className="rp-debug-muted">{items.length} decoded instructions buffered · fetch 10 at a time above or below. Backward x86 boundaries are best-effort. ≈ ARM64 hints explain similar operations, not translated bytes. A watchpoint RIP usually follows the triggering instruction.</div>
        {!!items.length&&<PanelSectionRow><ActionGrid>
          <Act text="↑ Previous 10" disabled={busy||(hostPageStart===0&&hostCodeStart)} click={()=>loadHostPage('previous')}/>
          <Act text="Next 10 ↓" disabled={busy||!canNextHostPage} click={()=>loadHostPage('next')}/>
        </ActionGrid></PanelSectionRow>}
        {!!items.length&&<div className="rp-debug-muted">Showing {hostPageStart+1}–{Math.min(hostPageStart+hostPageSize,items.length)} of {items.length} buffered</div>}
        <div className="rp-pointer-card">{visibleHostCode.map(row=><div key={row.address} className="rp-debug-instruction">
          <Act text={`${row.address} · ${row.mnemonic||'unknown'}`} selected={selectedInstruction?.address===row.address} click={()=>pickInstruction(row)}/>
          {!!x86Arm64Idea(row.mnemonic)&&<div className="rp-x86-a64-hint">≈ ARM64: {x86Arm64Idea(row.mnemonic)!.op}</div>}
          {selectedInstruction?.address===row.address&&<div className="rp-debug-muted">
            Bytes {row.bytes||'unavailable'}
            {!!x86Arm64Idea(row.mnemonic)&&<div className="rp-pointer-note">ARM64 idea: {x86Arm64Idea(row.mnemonic)!.op} — {x86Arm64Idea(row.mnemonic)!.note}. Not a patchable translation.</div>}
            <ActionGrid>
              <Act text="Send to Watch" click={()=>{setWatchAddress(row.address);setDebugPage('Watch')}}/>
              <Act text="Copy address" click={()=>copyHostText(row.address,'instruction address')}/>
              {!!row.target&&<Act text="Follow branch" disabled={busy} click={()=>disassembleAt(row.target!)}/>}
            </ActionGrid>
            <div className="rp-debug-pane-head">Edit x86 instruction</div>
            <ActionGrid>
              <Act text={editMode==='asm'?'Assembly ●':'Assembly ○'} selected={editMode==='asm'} click={()=>{setEditMode('asm');setEditText('nop');setEditPreview(null);setEditNotice('')}}/>
              <Act text={editMode==='hex'?'Opcode hex ●':'Opcode hex ○'} selected={editMode==='hex'} click={()=>{setEditMode('hex');setEditText(row.bytes||'90');setEditPreview(null);setEditNotice('')}}/>
            </ActionGrid>
            <Field label={editMode==='hex'?'Replacement bytes (hex pairs)':'Intel assembly (supported subset)'} value={editText} onChange={t=>{setEditText(t);setEditPreview(null);setEditNotice('')}}/>
            <PanelSectionRow><ActionGrid>
              <Act text="Preview instruction change" disabled={busy||!watched?.pid} click={previewInstruction}/>
              <Act text="Restore original instruction" disabled={busy||!watched?.pid} click={restoreInstruction}/>
            </ActionGrid></PanelSectionRow>
            {!!editPreview&&editPreview.address===row.address&&<div role="status" className="rp-pointer-card">
              <div className="rp-pointer-note">Original: {editPreview.before}</div>
              <div className="rp-pointer-note">New: {editPreview.after} · {editPreview.size} bytes</div>
              <Act text="Apply verified patch" disabled={busy||!watched?.pid} click={applyInstruction}/>
            </div>}
            {!watched?.pid&&<Act text="Attach debugger for editing" disabled={!target||busy} click={()=>void run('debug_attach',{},()=>{void ask('debug_state',{}).then(r=>{if(r.ok)setWatched(r.result as DebugState)})})}/>}
            {!!editNotice&&<div role="status" className="rp-debug-muted">{editNotice}</div>}
          </div>}
        </div>)}
          {!!items.length&&<ActionGrid>
            <Act text="↑ Previous 10" disabled={busy||(hostPageStart===0&&hostCodeStart)} click={()=>loadHostPage('previous')}/>
            <Act text="Next 10 ↓" disabled={busy||!canNextHostPage} click={()=>loadHostPage('next')}/>
            <Act text="← Back to Watchpoint" click={()=>setDebugPage('Watch')}/>
          </ActionGrid>}
        </div>
      </>}
      <PanelSectionRow><Act text={hostAdvanced?'Advanced controls ▴':'Advanced controls ▾'} click={()=>setHostAdvanced(v=>!v)}/></PanelSectionRow>
      {hostAdvanced&&<div className="rp-pointer-card">
        <div className="rp-debug-pane-head">Manual x86 debugger controls</div>
        <ActionGrid>
          <Act text="Read current registers" disabled={!watched?.pid||busy} click={readHostRegisters}/>
          <Act text="Attach debugger" disabled={!target||busy||!!watched?.pid} click={()=>void run('debug_attach',{},()=>{void ask('debug_state',{}).then(r=>{if(r.ok)setWatched(r.result as DebugState)})})}/>
          <Act text="Detach debugger" disabled={busy||!watched?.pid} click={()=>void run('debug_detach',{},()=>setWatched(null))}/>
          <Act text="Pause game" disabled={busy||!watched?.pid} click={()=>void run('debug_pause',{})}/>
          <Act text="Continue game" disabled={busy||!watched?.pid} click={()=>void run('debug_continue',{})}/>
          <Act text="Step x86 instruction" disabled={busy||!watched?.pid} click={()=>void run('debug_step',{})}/>
          <Act text="Refresh hits" disabled={busy} click={eventPoll}/>
        </ActionGrid>
        <Field label="Code breakpoint address (hex)" value={address} onChange={setAddress}/>
        <ActionGrid>
          <Act text="Set breakpoint" disabled={busy||!watched?.pid} click={()=>void run('break_set',{address})}/>
          <Act text="Remove breakpoint" disabled={busy||!watched?.pid} click={()=>void run('break_remove',{address})}/>
          <Act text={resetDebuggerArmed?'Confirm debugger reset':'Reset debugger'} disabled={busy||guestBusy} click={()=>void resetDebugger()}/>
        </ActionGrid>
        {!!resetDebuggerNotice&&<div role="status" className="rp-debug-muted">{resetDebuggerNotice}</div>}
        <div className="rp-pointer-note">Reset debugger preserves scans and saved patches. Instruction edits are temporary until detached.</div>
      </div>}
    </div>}
    {tab==='Debugger'&&debugEngine==='Guest ARM64'&&<div className="rp-debug-pane">
      <div className="rp-debug-muted">Eden GDB: {guestStatus?.state||'connecting…'} · {guestStatus?.bridge_notice||'Bridge monitors localhost:6543'}</div>
      {debugPage!=='Code'?<>
        <div className="rp-debug-pane-head">ARM64 · Watchpoint</div>
        <PanelSectionRow><div className="rp-pointer-card">
          <div className="rp-pointer-header"><strong>Selected game value</strong></div>
          <div className="rp-pointer-code">{edenTarget?.backing_offset?`HostMemory ${edenTarget.backing_offset}`:'Manual guest address'}</div>
          <div className="rp-pointer-note">Eden GDB resolves a selected scan result to guest memory before arming. A host address is never used as an ARM64 PC.</div>
        </div></PanelSectionRow>
        <PanelSectionRow><Field label="Guest memory address (optional)" value={guestWatchAddress} onChange={setGuestWatchAddress}/></PanelSectionRow>
        <PanelSectionRow><ActionGrid>
          <Act text="Find writes · 60s" click={()=>autoGuestTrace('write')} disabled={guestBusy||guestStatus?.trace?.state==='armed'||(!guestWatchAddress&&!edenTarget?.watch_addresses?.length)}/>
          <Act text="Find accesses · 60s" click={()=>autoGuestTrace('access')} disabled={guestBusy||guestStatus?.trace?.state==='armed'||(!guestWatchAddress&&!edenTarget?.watch_addresses?.length)}/>
          <Act text="Stop watchpoint" click={()=>void guestRun('trace_stop')} disabled={guestBusy||guestStatus?.trace?.state!=='armed'}/>
          <Act text="Continue game" click={()=>void guestRun('continue')} disabled={guestBusy||guestStatus?.state!=='stopped'}/>
        </ActionGrid></PanelSectionRow>
        {guestStatus?.trace?.state==='armed'&&<div role="status" className="rp-debug-muted">Watching {guestStatus.trace.address} · waiting for game access. Eden is running.</div>}
        {!!lastGuestPC&&<PanelSectionRow><div className="rp-pointer-card">
          <div className="rp-pointer-header"><strong>ARM64 watchpoint hit</strong></div>
          <div className="rp-pointer-code">PC {lastGuestPC}</div>
          <div className="rp-pointer-note">This is Eden's actual guest stop PC. It may point to the instruction after the memory access.</div>
          <ActionGrid>
            <Act text="Open hit in Disassembler" click={openGuestHit}/>
            <Act text="Copy hit PC" click={()=>copyGuestText(lastGuestPC,'hit PC')}/>
          </ActionGrid>
        </div></PanelSectionRow>}
        {!!capturedRegisterPanel&&<PanelSectionRow>{capturedRegisterPanel}</PanelSectionRow>}
        {!!guestStatus?.trace?.capture?.warning&&<div role="status" className="rp-debug-muted">{guestStatus.trace.capture.warning}</div>}
        {guestStatus?.state==='stopped'&&<PanelSectionRow><Act text="Read current ARM64 registers" disabled={guestBusy} click={()=>void guestRun('registers')}/></PanelSectionRow>}
        {!!guestRegs&&guestStatus?.state==='stopped'&&<PanelSectionRow><div className="rp-pointer-card">
          <div className="rp-pointer-header"><strong>Live ARM64 registers · guest paused</strong></div>
          <ActionGrid>
            <Act text={showHitRegisters?'Hide all registers':'Show all registers'} click={()=>setShowHitRegisters(v=>!v)}/>
            <Act text="Copy register snapshot" click={()=>copyGuestText(Object.entries(guestRegs).map(([k,v])=>k+' '+formatArm64Register(k,v)).join('\n'),'registers')}/>
          </ActionGrid>
          {showHitRegisters&&<div className="rp-register-list">{Object.entries(guestRegs).map(([k,v])=><div key={k} className="rp-register-line"><strong>{k}</strong><span>{formatArm64Register(k,v)}</span></div>)}</div>}
        </div></PanelSectionRow>}
        {!!guestWatchAddress&&<PanelSectionRow><Act text="Copy watched address" click={()=>copyGuestText(guestWatchAddress,'watched memory')}/></PanelSectionRow>}
        {['timed_out','error','interrupted'].includes(guestStatus?.trace?.state||'')&&<div role="status" className="rp-debug-muted">Trace {guestStatus?.trace?.state}: {guestStatus?.trace?.error||'No access captured.'}</div>}
      </>:<>
        <div className="rp-debug-pane-head">ARM64 · Disassembler</div>
        <PanelSectionRow><Field label="Guest instruction address" value={guestAddress} onChange={setGuestAddress}/></PanelSectionRow>
        <PanelSectionRow><ActionGrid>
          <Act text="Disassemble" disabled={guestBusy||!guestStatus?.connected} click={()=>void inspectGuestCode()}/>
          <Act text="Use last hit PC" disabled={!lastGuestPC} click={openGuestHit}/>
          <Act text="Copy last hit PC" disabled={!lastGuestPC} click={()=>copyGuestText(lastGuestPC,'hit PC')}/>
          <Act text="Copy code address" click={()=>copyGuestText(guestSelectedCode?.address||guestAddress,'code')}/>
          <Act text="Send code address to Watch" disabled={!/^0[xX][0-9a-fA-F]{1,16}$/.test(guestSelectedCode?.address||guestAddress)} click={()=>{setGuestWatchAddress(guestSelectedCode?.address||guestAddress);setDebugPage('Watch')}}/>
        </ActionGrid></PanelSectionRow>
        {!!capturedRegisterPanel&&<PanelSectionRow>{capturedRegisterPanel}</PanelSectionRow>}
        {!!guestStatus?.trace?.capture?.warning&&<div role="status" className="rp-debug-muted">{guestStatus.trace.capture.warning}</div>}
        <div className="rp-debug-muted">{guestDecoder||'Select a watchpoint hit or inspect the current guest PC.'} · {guestCode.length} instructions buffered · D-pad safe pages.</div>
        {!!guestCode.length&&<PanelSectionRow><ActionGrid>
          <Act text="↑ Previous 10" disabled={guestBusy||!canPreviousGuestPage} click={previousGuestPage}/>
          <Act text="Next 10 ↓" disabled={guestBusy||!canNextGuestPage} click={nextGuestPage}/>
        </ActionGrid></PanelSectionRow>}
        {!!guestCode.length&&<div className="rp-debug-muted">Showing {guestPageStart+1}–{Math.min(guestPageStart+guestPageSize,guestCode.length)} of {guestCode.length} buffered</div>}
        <div className="rp-pointer-card">{visibleGuestCode.map(row=><div key={row.address} style={{padding:'4px 0',borderBottom:'1px solid rgba(255,255,255,.10)'}}>
          <Act text={`${row.address} · ${row.mnemonic}`} click={()=>{setGuestSelectedCode(prev=>prev?.address===row.address?null:row);setGuestAddress(row.address);setGuestPatchPreview(null);setGuestPatchNotice('')}} selected={guestSelectedCode?.address===row.address}/>
          {guestSelectedCode?.address===row.address&&<div className="rp-debug-muted">Bytes {row.bytes}
            <ActionGrid>
              <Act text="Send to Watch" click={()=>{setGuestWatchAddress(row.address);setDebugPage('Watch')}}/>
              <Act text="Copy address" click={()=>copyGuestText(row.address,'code')}/>
              {!!row.target&&<Act text="Follow branch" disabled={guestBusy} click={()=>void inspectGuestCode(row.target)}/>}
            </ActionGrid>
            <div className="rp-debug-pane-head">Edit ARM64 instruction</div>
            <ActionGrid>
              <Act text={guestPatchMode==='asm'?'Assembly ●':'Assembly ○'} selected={guestPatchMode==='asm'} click={()=>{setGuestPatchMode('asm');setGuestPatchText('nop');setGuestPatchPreview(null)}}/>
              <Act text={guestPatchMode==='hex'?'Opcode hex ●':'Opcode hex ○'} selected={guestPatchMode==='hex'} click={()=>{setGuestPatchMode('hex');setGuestPatchText((row.bytes||'').match(/../g)?.reverse().join('')||'');setGuestPatchPreview(null)}}/>
            </ActionGrid>
            <Field label={guestPatchMode==='asm'?'Replacement ARM64 instruction (e.g. add x0, x0, #1)':'ARM64 instruction word (8 hex digits)'} value={guestPatchText} onChange={text=>{setGuestPatchText(text);setGuestPatchPreview(null)}}/>
            {guestPatchMode==='asm'&&<Act text="Load selected instruction" click={()=>{setGuestPatchText(row.mnemonic);setGuestPatchPreview(null)}}/>}
            <Act text="Preview instruction change" disabled={guestBusy||!guestStatus?.connected||guestStatus?.trace?.state==='armed'||!!guestStatus?.patches?.includes(row.address)} click={()=>void guestPatchAction('patch_preview')}/>
            {!!guestPatchPreview&&guestPatchPreview.address===row.address&&<div role="status" className="rp-pointer-card">
              <div className="rp-pointer-note">Original {guestPatchPreview.before_word}: {guestPatchPreview.before_asm}</div>
              <div className="rp-pointer-note">New {guestPatchPreview.after_word}: {guestPatchPreview.after_asm}</div>
              <Act text="Apply verified patch" disabled={guestBusy} click={()=>void guestPatchAction('patch_apply')}/>
            </div>}
            {!!guestStatus?.patches?.includes(row.address)&&<Act text="Restore original instruction" disabled={guestBusy} click={()=>void guestPatchAction('patch_restore')}/>}
            {!!guestStatus?.patches?.includes(row.address)&&<div className="rp-pointer-card">
              <div className="rp-debug-pane-head">Save this edit</div>
              <Field label="Patch name" value={guestPatchName} onChange={setGuestPatchName}/>
              <Field label="Game name" value={guestPatchGame} onChange={setGuestPatchGame}/>
              <Act text="Save .rpatch file" disabled={guestBusy||!guestPatchName.trim()||!guestPatchGame.trim()} click={()=>void saveCurrentArm64()}/>
            </div>}
            {!!guestPatchNotice&&<div role="status" className="rp-debug-muted">{guestPatchNotice}</div>}
          </div>}
        </div>)}
          {!!guestCode.length&&<ActionGrid>
            <Act text="↑ Previous 10" disabled={guestBusy||!canPreviousGuestPage} click={previousGuestPage}/>
            <Act text="Next 10 ↓" disabled={guestBusy||!canNextGuestPage} click={nextGuestPage}/>
            <Act text="← Back to Watchpoint" click={()=>setDebugPage('Watch')}/>
          </ActionGrid>}
        </div>
      </>}
      <PanelSectionRow><Act text={guestAdvanced?'Advanced controls ▴':'Advanced controls ▾'} click={()=>setGuestAdvanced(v=>!v)}/></PanelSectionRow>
      {guestAdvanced&&<div className="rp-pointer-card">
        <div className="rp-debug-pane-head">Manual ARM64 debugger controls</div>
        <ActionGrid>
          <Act text="Connect GDB" disabled={guestBusy||!!guestStatus?.connected} click={()=>void guestRun('connect')}/>
          <Act text="Disconnect (resume)" disabled={guestBusy||!guestStatus?.connected} click={()=>void guestRun('disconnect')}/>
          <Act text="Pause game" disabled={guestBusy||!guestStatus?.connected||guestStatus?.state!=='running'} click={()=>void guestRun('pause')}/>
          <Act text="Continue game" disabled={guestBusy||guestStatus?.state!=='stopped'} click={()=>void guestRun('continue')}/>
          <Act text="Step ARM64 instruction" disabled={guestBusy||guestStatus?.state!=='stopped'} click={()=>void guestRun('step')}/>
          <Act text="Refresh debugger status" disabled={guestBusy} click={()=>void guestRun('status')}/>
          <Act text={resetDebuggerArmed?'Confirm debugger reset':'Reset debugger'} disabled={busy||guestBusy} click={()=>void resetDebugger()}/>
        </ActionGrid>
        {!!resetDebuggerNotice&&<div role="status" className="rp-debug-muted">{resetDebuggerNotice}</div>}
      </div>}
      <PanelSectionRow><div role="status" className="rp-debug-muted">{guestBusy?'Working… ':''}{guestNotice}</div></PanelSectionRow>
    </div>}
    {tab==='Cheats'&&<>
      <PanelSectionRow><Field label="Address" value={address} onChange={setAddress}/><Field label="Value" value={value} onChange={setValue}/><Field label="Value type (i32, f32...)" value={kind} onChange={setKind}/></PanelSectionRow>
      <PanelSectionRow><ActionGrid><Act text="Save cheat entry" click={()=>void run('cheat_set',{cheat:{id:'saved_'+address.replace(/\W/g,''),name:'Saved '+address,address,type:kind,value,freeze}})}/><Act text="List saved cheats" click={()=>void run<unknown[]>('cheats',{},setCheats)}/></ActionGrid></PanelSectionRow>
      <PanelSectionRow><Act text={freeze?'Freeze new entry: ON':'Freeze new entry: OFF'} click={()=>setFreeze(v=>!v)}/>
        <ActionGrid><Act text="Start freeze manager" disabled={!target||busy} click={()=>void run('freeze_start',{})}/>
        <Act text="Stop freeze manager" click={()=>void run('freeze_stop',{})}/></ActionGrid></PanelSectionRow>
      <PanelSectionRow><Field label="Profile name" value={profile} onChange={setProfile}/><ActionGrid><Act text="Save profile" click={()=>void run('profile_save',{name:profile})}/><Act text="Load profile" click={()=>void run('profile_load',{name:profile})}/></ActionGrid></PanelSectionRow>
      <PanelSectionRow><pre style={{fontSize:11,whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{JSON.stringify(cheats,null,2)}</pre></PanelSectionRow>
    </>}
    {tab==='Pointers'&&<>
      <PanelSectionRow><Field label="Target address" value={address} onChange={setAddress}/></PanelSectionRow>
      <PanelSectionRow><ActionGrid>
        <Act text={`Depth: ${pointerDepth} ▸`} click={()=>setPointerDepth(n=>n===6?2:n+1)} disabled={busy||pointerJob?.state==='scanning'}/>
        <Act text={`Offset: 0x${pointerOffset.toString(16).toUpperCase()} ▸`}
          click={()=>setPointerOffset(n=>pointerOptions[(pointerOptions.indexOf(n)+1)%pointerOptions.length])} disabled={busy||pointerJob?.state==='scanning'}/>
        <Act text={`Coverage: ${pointerBudget} MiB ▸`}
          click={()=>setPointerBudget(n=>n===64?128:n===128?256:n===256?512:n===512?1024:64)} disabled={busy||pointerJob?.state==='scanning'}/>
        <Act text={`Pointer: ${pointerWidth*8}-bit ▸`} click={()=>setPointerWidth(n=>n===8?4:8)} disabled={busy||pointerJob?.state==='scanning'}/>
        <Act text={pointerJob?.state==='scanning'?'Scanning…':'Find chains'} click={()=>void findPointerChains()} disabled={!target||busy||pointerJob?.state==='scanning'}/>
        {pointerJob?.state==='scanning'&&<Act text="Cancel scan" click={()=>void cancelPointerChains()}/>}
      </ActionGrid></PanelSectionRow>
      {pointerJob?.state==='scanning'&&<PanelSectionRow><div className="rp-pointer-note" role="status">
        {pointerJob.phase||'Indexing'} · {((pointerJob.bytes_scanned||0)/(1024*1024)).toFixed(0)} MiB read
        / {((pointerJob.eligible_bytes||0)/(1024*1024)).toFixed(0)} MiB eligible
        · {(pointerJob.indexed_pointers||0).toLocaleString()} pointer slots
        {pointerJob.depth_scanned?` · depth ${pointerJob.depth_scanned}/${pointerDepth}`:''}
      </div></PanelSectionRow>}
      {pointerNotice&&<PanelSectionRow><div className="rp-pointer-note" role="status">{pointerNotice}</div></PanelSectionRow>}
      {pointerScan&&<>
        <PanelSectionRow><div className="rp-pointer-note">
          {pointerScan.chains.length} anchored · depth {pointerScan.depth_scanned} · {(pointerScan.bytes_scanned/(1024*1024)).toFixed(1)} MiB read
          {pointerScan.eligible_bytes?` / ${(pointerScan.eligible_bytes/(1024*1024)).toFixed(1)} MiB eligible`:''}
          · {(pointerScan.indexed_pointers||0).toLocaleString()} pointers indexed
          {pointerScan.truncated&&<div style={{color:'#ffcea2'}}>Limited results/coverage: {pointerScan.reason||'scan limits reached'}</div>}
        </div></PanelSectionRow>
        {pointerScan.chains.length>0&&<PanelSectionRow><ActionGrid>
          <Act text="Save results" click={saveFoundChains} disabled={!game?.appid||busy}/>
          <Act text="Verify results" click={()=>verifyPointerChains(pointerScan.chains)} disabled={!target||busy}/>
        </ActionGrid></PanelSectionRow>}
      </>}
      {pointerSaved.length>0&&<PanelSectionRow><ActionGrid>
        <Act text={`Verify saved (${pointerSaved.length})`} click={()=>verifyPointerChains(pointerSaved)} disabled={!target||busy}/>
        <Act text="Clear saved" click={()=>{if(!game?.appid)return;
          void savePointerLibrary(game.appid,[]).then(reply=>{
            if(reply.ok){setPointerSaved([]);setPointerNotice('Saved chains cleared')}
            else setPointerNotice(reply.error||'Cannot clear saved chains')})}} disabled={busy}/>
      </ActionGrid></PanelSectionRow>}
      {(pointerScan?.chains?.length ? pointerScan.chains : pointerSaved).slice(0,80).map((chain,i)=>{
        const check=pointerChecks.find(c=>chainId(c.chain)===chainId(chain))
        return <PanelSectionRow key={chainId(chain)}><div className="rp-pointer-card">
          <div className="rp-pointer-header"><strong>{chain.module}</strong><span>{chain.depth} level{chain.depth===1?'':'s'}</span></div>
          <div className="rp-pointer-code">+{chain.module_offset} → {chain.offsets.join(' → ')}</div>
          {check&&<div className="rp-pointer-note" style={{color:check.ok?'#a4f3ca':'#ffcea2'}}>
            {check.ok?`Resolved: ${check.resolved}`:check.error||'Not resolved'}
          </div>}
          {!check&&chain.target&&<div className="rp-pointer-note">Found at {chain.target}</div>}
          <Act text="Verify chain" click={()=>verifyPointerChains([chain])} disabled={!target||busy}/>
        </div></PanelSectionRow>
      })}
      {!pointerScan?.chains?.length&&pointerSaved.length===0&&<PanelSectionRow>
        <div className="rp-pointer-note">Reverse-scans 32/64-bit host pointers, favoring game-module roots. Save and verify chains after a restart. Eden physical backing (+0x) needs a separate guest-pointer search.</div>
      </PanelSectionRow>}
      <PanelSectionRow><div className="rp-pointer-advanced">
        <div className="rp-pointer-header">Manual pointer tools</div>
        <Field label="Offsets (comma-separated)" value={pointerOffsets} onChange={setPointerOffsets}/>
        <ActionGrid>
          <Act text="Resolve manually" disabled={!target||busy} click={()=>void run('pointer_resolve',{
            address,offsets:pointerOffsets.split(',').map(s=>s.trim()).filter(Boolean)
          },setPointerResult)}/>
          <Act text="Scan 1-level" disabled={!target||busy} click={()=>void run('pointer_scan',{
            address,max_offset:4096,limit:100
          },setPointerResult)}/>
        </ActionGrid>
        {pointerResult!=null&&<pre style={{fontSize:10,whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{JSON.stringify(pointerResult,null,2)}</pre>}
      </div></PanelSectionRow>
    </>}
    {tab==='Patches'&&<>
      <div className="rp-debug-pane-head">Switch cheat manager</div>
      <PanelSectionRow><ActionGrid>
        <Act text={patchProfileBusy?'Checking…':'Refresh cheats'} disabled={guestBusy||patchProfileBusy} click={()=>void refreshPatchProfile()}/>
        <Act text="Create ARM64 patch" click={()=>{setTab('Debugger');setDebugEngine('Guest ARM64');setDebugPage('Code')}}/>
      </ActionGrid></PanelSectionRow>
      <div className="rp-debug-muted">{patchProfile?.connected
        ?`Connected · ${activeGamePatches[0]?.game||'Current Switch game'} · ${patchProfile.program_id}`
        :'Connect Eden ARM64 GDB to manage cheats for the running game.'}</div>
      {savedArm64.length===0&&!patchProfileBusy&&<div className="rp-debug-muted">No saved cheats. Create one in the ARM64 disassembler, then save it as a .rpatch file.</div>}
      {!!patchProfile?.connected&&activeGamePatches.length===0&&!patchProfileBusy&&<div className="rp-debug-muted">No saved cheats for this game yet.</div>}
      {activeGamePatches.length>0&&<>
        <div className="rp-debug-muted">Press A on a cheat to turn it on or off.</div>
        <div className="rp-pointer-card" style={{maxHeight:315,overflowY:'auto'}}>{activeGamePatches.slice(0,50).map(patch=><div key={patch.id}>
          <Act text={`${patch.state==='enabled'?'● ON':patch.state==='disabled'?'○ OFF':'! CHECK'} · ${patch.name}`}
            selected={patch.state==='enabled'}
            disabled={guestBusy||patchProfileBusy||(patch.state!=='enabled'&&patch.state!=='disabled')}
            click={()=>void applySavedArm64(patch.state==='enabled'?'restore':'apply',patch.id,'')}/>
          {!!patch.status_error&&<div className="rp-pointer-note">{patch.status_error}</div>}
        </div>)}</div>
      </>}
      {otherGamePatches.length>0&&<>
        <Act text={`${patchOtherGames?'Hide':'Show'} other games (${otherGamePatches.length})`} click={()=>setPatchOtherGames(!patchOtherGames)}/>
        {patchOtherGames&&<div className="rp-pointer-note">{otherGamePatches.map(patch=><div key={patch.id}>{patch.game}: {patch.name}</div>)}</div>}
      </>}
      {savedArm64.length>0&&<>
        <Act text={manageSavedPatchFiles?'Hide saved patch files':`Manage saved files (${savedArm64.length})`}
          click={()=>{setManageSavedPatchFiles(!manageSavedPatchFiles);setDeleteSavedPatchId('')}}/>
        {manageSavedPatchFiles&&<div className="rp-pointer-card">
          <div className="rp-pointer-note">Delete removes the actual .rpatch file from Decky settings, including offline or other-game patches. It cannot be undone here. Turn an active cheat OFF first.</div>
          {savedArm64.slice(0,50).map(patch=><div key={patch.id} style={{padding:'5px 0',borderBottom:'1px solid rgba(255,255,255,.12)'}}>
            <div className="rp-pointer-header"><strong>{patch.name}</strong><span>{patch.game}</span></div>
            {patch.state==='enabled'?<div className="rp-pointer-note">● ON — switch this cheat OFF before deleting its file.</div>:
              deleteSavedPatchId===patch.id?<ActionGrid>
                <Act text="Confirm delete file" disabled={guestBusy||patchProfileBusy} click={()=>void deleteSavedArm64File(patch.id)}/>
                <Act text="Cancel" click={()=>setDeleteSavedPatchId('')}/>
              </ActionGrid>:<Act text="Delete file" disabled={guestBusy||patchProfileBusy} click={()=>setDeleteSavedPatchId(patch.id)}/>}
          </div>)}
          {savedArm64.length>50&&<div className="rp-pointer-note">Showing the first 50 files. Refresh and clean up the list to reach older patches.</div>}
        </div>}
      </>}
      {!!savedArm64Notice&&<div role="status" className="rp-debug-muted">{savedArm64Notice}</div>}
      <Act text={patchAdvanced?'Hide advanced options':'Advanced options'} click={()=>setPatchAdvanced(!patchAdvanced)}/>
      {patchAdvanced&&<>
        <div className="rp-debug-pane-head">Manual patch controls</div>
        {legacyGamePatches.length>0&&<div className="rp-debug-muted">{legacyGamePatches.length} older patch(es) need a manually identified current address.</div>}
        <div className="rp-pointer-card" style={{maxHeight:160,overflowY:'auto'}}>{savedArm64.slice(0,50).map(patch=><div key={patch.id}>
          <Act text={`Edit target: ${patch.name}`} selected={savedArm64Id===patch.id} click={()=>{setSavedArm64Id(patch.id);setSavedArm64Address('');setSavedArm64Notice('')}}/>
        </div>)}</div>
        {!!selectedSavedArm64&&<div className="rp-pointer-card">
          <div className="rp-pointer-code">{selectedSavedArm64.name}</div>
          <div className="rp-pointer-note">Saved PC {selectedSavedArm64.address} · {selectedSavedArm64.version===2?'Leave blank for automatic relocation':'Legacy v1: current address required'}</div>
          <Field label="Current guest ARM64 address (optional for v2)" value={savedArm64Address} onChange={setSavedArm64Address}/>
          <ActionGrid>
            <Act text="Apply" disabled={guestBusy||patchProfileBusy||!guestStatus?.connected} click={()=>void applySavedArm64('apply')}/>
            <Act text="Restore" disabled={guestBusy||patchProfileBusy||!guestStatus?.connected} click={()=>void applySavedArm64('restore')}/>
          </ActionGrid>
        </div>}
        {!!savedArm64Directory&&<div className="rp-debug-muted">Patch files: {savedArm64Directory}</div>}
        <div className="rp-debug-pane-head">Host x86 patches</div>
        <PanelSectionRow><Field label="Patch ID" value={patchId} onChange={setPatchId}/><Field label="Code address" value={address} onChange={setAddress}/><Field label="New hex bytes" value={patchBytes} onChange={setPatchBytes}/></PanelSectionRow>
        <PanelSectionRow><ActionGrid><Act text="Apply x86 patch" click={()=>void run('code_patch_apply',{id:patchId,address,hex:patchBytes})}/><Act text="Restore x86 patch" click={()=>void run('code_patch_restore',{id:patchId})}/></ActionGrid></PanelSectionRow>
        <PanelSectionRow><Act text="List x86 patches" click={()=>void run<unknown[]>('patches',{},setPatches)}/><pre style={{fontSize:11,whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{JSON.stringify(patches,null,2)}</pre></PanelSectionRow>
      </>}
    </>}
  </Focusable>
}
