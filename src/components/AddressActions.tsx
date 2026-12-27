/** Controller-first X actions for an ORIGINAL Reroll scan result.
 * Uses Reroll's DigitRoller and scanner backend; does not replace memscan.
 */
import React, { useState, useEffect } from 'react'
import { callable } from '@decky/api'
import { ButtonItem, PanelSectionRow, Focusable } from '@decky/ui'
import DigitRoller from '@/components/DigitRoller'
import { IsValueValid } from '@/lib/utils'
import { ValueTypes } from '@/classes'

export interface AddressContext {
  index: number
  address: string
  value: string
  type: ValueTypes
  appid: number
  pid: number
}
type Result = {ok:boolean;result?:unknown;error?:string;message?:string;frozen?:boolean;saved?:boolean}
const action = callable<[request:{action:string; context:AddressContext; value?:string}], Result>('malory_address_action')
type Candidate = {pid:number;name:string}
type Resolution = {ok:boolean;pid?:number;candidates?:Candidate[];message?:string;error?:string}
const resolve = callable<[context:AddressContext],Resolution>('malory_resolve_address')
const typeKind: Record<number,string> = {1:'i8',2:'i16',3:'i32',4:'i64',5:'f32',6:'f64'}
const typeWidth: Record<number,number> = {1:1,2:2,3:4,4:8,5:4,6:8}

export default function AddressActions({context,onClose,onEdit,onOpenTools,onBrowseMemory}:{
  context:AddressContext; onClose:()=>void; onEdit:(value:string,index:number)=>Promise<void>|void;
  onOpenTools:(tab:string,context:AddressContext)=>Promise<void>|void;
  onBrowseMemory?:(context:AddressContext)=>Promise<void>|void;
}) {
  const [editing,setEditing]=useState(false)
  const [nextValue,setNextValue]=useState(context.value)
  const [status,setStatus]=useState('Choose an action. A selects · B returns to scan.')
  const [busy,setBusy]=useState(false)
  const [frozen,setFrozen]=useState(false)
  const [saved,setSaved]=useState(false)
  const [resolved,setResolved]=useState(false)
  const [pid,setPid]=useState(context.pid||0)
  const [candidates,setCandidates]=useState<Candidate[]>([])
  const activeContext={...context,pid}
  const canEdit=Boolean(context.appid>0 && /^0x[0-9a-f]+$/i.test(context.address))
  const ready=Boolean(resolved && pid>0 && canEdit)
  useEffect(()=>{
    let alive=true
    void resolve(context).then(r=>{
      if(!alive)return
      if(!r?.ok){setStatus(r?.error||'Cannot resolve selected scan result');return}
      setCandidates(r.candidates||[])
      setPid(r.pid||0)
      setStatus(r.message||'Choose an action. A selects · B returns to scan.')
      setResolved(true)
    }).catch(e=>{if(alive)setStatus('Process detection failed: '+String(e))})
    return ()=>{alive=false}
  },[context.address,context.index,context.appid,context.pid])
  useEffect(()=>{let alive=true
    if(ready) void action({action:'status',context:activeContext}).then(r=>{
      if(alive&&r?.ok){setFrozen(Boolean(r.frozen));setSaved(Boolean(r.saved))}
    }).catch(()=>{})
    return ()=>{alive=false}
  },[resolved,pid,context.appid,context.address,context.type])
  const ask = async (requested:string,value?:string) => {
    if(!ready || busy)return
    setBusy(true)
    try {
      const r=await action({action:requested,context:activeContext,value})
      if (!r?.ok) {setStatus(r?.error||'Action failed');return}
      setStatus(r.message||`${requested} completed`)
      if(requested==='freeze' || requested==='unfreeze')setFrozen(Boolean(r.frozen))
      if(requested==='save')setSaved(true)
      if(requested==='watch') {
        // Watchpoint is armed; jump straight to the readable captured-hits
        // screen so the user isn't left staring at a successful toast.
        try { await onOpenTools('Trace',activeContext) }
        catch(e){setStatus('Watchpoint armed, but Trace could not open: '+String(e))}
      }
    } catch(e) {setStatus(String(e))}
    finally {setBusy(false)}
  }
  const tool=(tab:string)=>{if(!ready || busy)return;
    setBusy(true)
    Promise.resolve().then(()=>onOpenTools(tab,activeContext))
      .catch(e=>setStatus('Cannot open '+tab+': '+String(e)))
      .finally(()=>setBusy(false))
  }
  const button=(label:string,run:()=>void,disabled=false)=><PanelSectionRow key={label}>
    <ButtonItem layout="below" disabled={busy||disabled} onClick={run}>{label}</ButtonItem>
  </PanelSectionRow>
  return <Focusable autoFocus noFocusRing onCancelButton={onClose}>
    <div style={{maxHeight:'min(520px, 80vh)',overflowY:'auto',overscrollBehavior:'contain',paddingBottom:50}}>
      {button('← Back to scan results',onClose)}
      <PanelSectionRow><div style={{fontSize:15,fontWeight:'bold'}}>Address Actions <span style={{fontSize:11,opacity:.8}}>X</span></div></PanelSectionRow>
      <PanelSectionRow><div style={{fontFamily:'monospace',fontSize:12,overflowWrap:'anywhere'}}>
        {context.address} · {typeKind[context.type]||'?'} · PID {pid||'not yet resolved'}<br />
        Scanned value: {context.value}
      </div></PanelSectionRow>
      <PanelSectionRow><div role="status" style={{fontSize:12,color:'#d8e2ea',overflowWrap:'anywhere'}}>{status}</div></PanelSectionRow>
      {!resolved && <PanelSectionRow><div style={{fontSize:12}}>Checking which running game process owns this memory address…</div></PanelSectionRow>}
      {resolved && !pid && candidates.length>1 && <>
        <PanelSectionRow><div style={{fontSize:12,color:'#ffe29c'}}>Several processes map this address. Choose the actual game executable to enable debugger actions (without restarting the scan):</div></PanelSectionRow>
        {candidates.map(p=>button(`${p.name} · PID ${p.pid}`,()=>{setPid(p.pid);setStatus(`Selected ${p.name}, PID ${p.pid}`)}))}
      </>}
      {resolved && !pid && !candidates.length && <PanelSectionRow><div style={{fontSize:12,color:'#ffbaba'}}>No matching game process found. You can still edit using original Reroll; for debugger actions check that Steam recognises the game.</div></PanelSectionRow>}
      {editing ? <>
        <PanelSectionRow><div style={{fontSize:12}}>Edit using original Reroll digit roller:</div></PanelSectionRow>
        <PanelSectionRow><DigitRoller value={nextValue} type={context.type} onChange={setNextValue}
          onEnter={()=>{}} onLeave={()=>{}} isError={!nextValue || !IsValueValid(nextValue,context.type)} showType={true}/></PanelSectionRow>
        {button('Apply to this address only',()=>{
          if(!nextValue || !IsValueValid(nextValue,context.type)){setStatus('Enter a valid number for this type');return}
          if(busy)return
          setBusy(true)
          Promise.resolve(onEdit(nextValue,context.index)).then(()=>{setBusy(false);onClose()})
            .catch((e)=>{setStatus('Edit failed: '+String(e));setBusy(false)})
        },!canEdit)}
        {button('Back to address actions',()=>setEditing(false))}
      </> : <>
        {button('Edit value (DigitRoller)',()=>setEditing(true),!canEdit)}
        {button(saved?'Save as cheat ✓':'Save as cheat',()=>void ask('save'),!ready)}
        {button(frozen?'Unfreeze this address':'Freeze this value',()=>void ask(frozen?'unfreeze':'freeze'),!ready)}
        {button('Set write watchpoint',()=>void ask('watch'),!ready)}
        {button('Find what writes here / Trace',()=>tool('Trace'),!ready)}
        {button('Open in disassembler',()=>tool('Disassembler'),!ready)}
        {button('Browse memory at this address',()=>{
          if(!ready||busy||!onBrowseMemory)return
          setBusy(true)
          Promise.resolve(onBrowseMemory(activeContext)).catch(error=>setStatus(String(error)))
            .finally(()=>setBusy(false))
        },!ready||!onBrowseMemory)}
        {button('Pointer tools',()=>tool('Pointers'),!ready)}
        {button('Cheat manager',()=>tool('Cheats'),!ready)}
        {button('Copy address',()=>{try{navigator.clipboard.writeText(context.address).then(()=>setStatus('Address copied')).catch(()=>setStatus('Clipboard unavailable; address shown above'))}catch{setStatus('Clipboard unavailable; address shown above')}},!ready)}
      </>}
      {button('B · Back to scan results',onClose)}
      <PanelSectionRow><div style={{fontSize:11,opacity:.7}}>Write tracing captures a maximum of four hits, then automatically detaches the debugger. Trace shows the post-write RIP and module offset. Freeze requires debugger detached. Offline games only.</div></PanelSectionRow>
    </div>
  </Focusable>
}
