/** Eden numeric adapter: preserve Reroll/mGBA's native controller-first result UI.
 * Text/header anchors remain internal backend diagnostics, not user-facing tabs.
 */
import React,{useEffect,useRef,useState} from 'react'
import {callable} from '@decky/api'
import {DialogButton,Focusable,PanelSectionRow,TextField} from '@decky/ui'
import {GamepadButton} from '@decky/ui/src/components/FooterLegend'
import DigitRoller from '@/components/DigitRoller'
import QuickSwitch from '@/components/QuickSwitch'
import {ValueTypes} from '@/classes'
import type {GamepadEventDetail} from '@decky/ui/src/components/FooterLegend'

type Process={pid:number;name:string}
type NumericMatch={address:string;value:string}
type HitPage='Value'|'Debugger'
const hitPages=[{id:'Value',label:'Value'},{id:'Debugger',label:'Debugger'}] as const
export type EdenDebuggerTarget={pid:number;starttime:string;address:string;
  backing_offset:string;value:string;width:number;guest_address:false;
  live_raw_hex?:string;
  guest_watch_addresses?:string[];guest_address_confirmed?:boolean;
  watch_addresses?:string[];watch_alias_count?:number;watch_address?:string;
  backing_address?:string;live_value?:string;changed?:boolean}
type Result={pid?:number;confirmed?:boolean;coverage_mib?:number;region_count?:number;
  processes?:Process[];selected?:number;hint?:string;readable_samples?:number;samples?:{ok:boolean}[];
  scan_active?:boolean;scan_kind?:string;scan_width?:number;scan_count?:number;
  scan_type?:string;scan_unknown_refining?:boolean;scan_unknown_refine_mib?:number;
  scan_baseline_storage_limit?:boolean;scan_baseline_spool_mib?:number;
  scan_cursor_mib?:number;scan_total_mib?:number;scan_more?:boolean;scan_limit_hit?:boolean;
  scan_hits_hidden?:boolean;scan_visible_below?:number;
  scan_matches?:NumericMatch[];scan_page?:number;scan_pages?:number;scan_failures?:number;
  scan_live_values?:{address:string;value:string|null}[];
  scan_engine?:string;scan_last_ms?:number;scan_last_mib?:number;
  scan_last_mib_s?:number;scan_fallback_reason?:string;scan_skipped_mib?:number;
  scan_native_capture_mib?:number;scan_fallback_capture_mib?:number;
  scan_auto_running?:boolean;scan_auto_stopped?:boolean;scan_auto_error?:string;
  scan_auto_elapsed_ms?:number;scan_native_total_ms?:number;
  scan_native_read_mib?:number;scan_native_skip_mib?:number;
  scan_round?:number;scan_xor_awaiting?:boolean;scan_xor_refining?:boolean;
  scan_xor_refine_mib?:number;scan_xor_spool_mib?:number;scan_xor_storage_limit?:boolean;
  edited?:{address:string;value:string;readback:boolean};target?:EdenDebuggerTarget}
type Reply={ok:boolean;error?:string;result?:Result}
type HitActionReply={ok:boolean;error?:string;frozen?:boolean;message?:string}
const edenRequest=callable<[string,Record<string,unknown>],Reply>('malory_eden')
const edenHitAction=callable<[string,string],HitActionReply>('malory_eden_hit_action')
const edenGuestRequest=callable<[string,Record<string,unknown>],{ok:boolean;error?:string;result?:{trace?:{state?:string;address?:string}}}>('malory_eden_guest')
const compareModes=['exact','changed','unchanged','increased','decreased'] as const
const firstModes=['exact','unknown','xor'] as const
const bitWidths=[8,16,32,64] as const
const typeOptions=['U8','U16','U32','U64','Float32','Float64'] as const
const buttonStyle:React.CSSProperties={boxSizing:'border-box',width:'100%',minWidth:0,height:24,
  minHeight:24,maxHeight:24,lineHeight:'18px',padding:'0 5px',fontSize:11}
const gridStyle:React.CSSProperties={display:'grid',gridTemplateColumns:'repeat(2,minmax(0,1fr))',gap:5,margin:'3px 0'}
// Identical column sizes, row height and affordances as the existing mGBA results.
const rowStyle:React.CSSProperties={display:'grid',gridTemplateColumns:'14px minmax(0,1fr) minmax(36px,auto) 14px',
  alignItems:'center',height:20,minHeight:20,padding:'0 4px',gap:4,
  borderBottom:'1px solid rgba(255,255,255,.08)',fontFamily:'monospace',fontSize:11,
  lineHeight:'19px',boxSizing:'border-box',borderRadius:2,cursor:'pointer'}
const edenCache={bits:32 as typeof bitWidths[number],firstKind:'exact' as typeof firstModes[number],
  floatMode:false,
  compare:'exact' as typeof compareModes[number],numericValue:'100',newValue:'999',
  numericBudget:256,startMiB:'0',pid:0,scanScope:'full' as 'full'|'window',hitPage:'Value' as HitPage}

export default function EdenView({onNavigationButton,onOpenDebugger,onOpenMemory}:{
  onNavigationButton?:(event:CustomEvent<GamepadEventDetail>)=>void;
  onOpenDebugger?:(tab:'Trace'|'Debugger',target:EdenDebuggerTarget)=>void;
  onOpenMemory?:(address:string)=>void}){
  const [bits,setBits]=useState(edenCache.bits),[firstKind,setFirstKind]=useState(edenCache.firstKind)
  const [compare,setCompare]=useState(edenCache.compare)
  const [numericValue,setNumericValue]=useState(edenCache.numericValue),[newValue,setNewValue]=useState(edenCache.newValue)
  const [numericBudget,setNumericBudget]=useState(edenCache.numericBudget),[startMiB,setStartMiB]=useState(edenCache.startMiB)
  const [scanScope,setScanScope]=useState(edenCache.scanScope)
  const [pid,setPid]=useState(edenCache.pid),[processes,setProcesses]=useState<Process[]>([])
  const [result,setResult]=useState<Result|null>(null),[selected,setSelected]=useState<NumericMatch|null>(null)
  const [liveEnabled,setLiveEnabled]=useState(true)
  const [liveValues,setLiveValues]=useState<Record<string,string|null>>({})
  const [liveError,setLiveError]=useState('')
  const [menuHit,setMenuHit]=useState<NumericMatch|null>(null)
  const [hitPage,setHitPage]=useState<HitPage>(edenCache.hitPage)
  const [hitFrozen,setHitFrozen]=useState(false)
  const [hitResolved,setHitResolved]=useState<EdenDebuggerTarget|null>(null)
  const [traceAliasIndex,setTraceAliasIndex]=useState(0)
  const menuAddressRef=useRef('')
  const [focusedAddress,setFocusedAddress]=useState('')
  const [notice,setNotice]=useState('Start Eden + Pokémon, then Connect')
  const [busy,setBusy]=useState(false),[autoRunning,setAutoRunning]=useState(false)
  const continueRef=useRef(false)
  const mountedRef=useRef(true),autoExactRef=useRef(false)
  const [floatMode,setFloatMode]=useState(edenCache.floatMode)

  useEffect(()=>{Object.assign(edenCache,{bits,floatMode,firstKind,compare,numericValue,newValue,numericBudget,startMiB,pid,scanScope,hitPage})},
    [bits,floatMode,firstKind,compare,numericValue,newValue,numericBudget,startMiB,pid,scanScope,hitPage])
  useEffect(()=>{mountedRef.current=true;return()=>{continueRef.current=false;mountedRef.current=false}},[])
  const livePage=result?.scan_page,liveRound=result?.scan_round,liveCount=result?.scan_count
  useEffect(()=>{
    setLiveValues({});setLiveError('')
    if(!liveEnabled||busy||autoRunning||menuHit||!result?.scan_active||result.scan_hits_hidden||!result.scan_matches?.length)return
    let cancelled=false,inFlight=false
    const poll=async()=>{
      if(inFlight||(typeof document!=='undefined'&&document.hidden))return
      inFlight=true
      try{
        const reply=await edenRequest('numeric-live',{})
        if(cancelled)return
        const latest=reply.result
        if(!reply.ok){setLiveError(reply.error||'Live values unavailable');return}
        if(latest&&latest.scan_page===livePage&&latest.scan_round===liveRound&&latest.scan_count===liveCount){
          setLiveValues(Object.fromEntries((latest.scan_live_values||[]).map(row=>[row.address,row.value])))
          setLiveError('')
        }
      }catch(error){if(!cancelled)setLiveError(String(error))}
      finally{inFlight=false}
    }
    void poll()
    const timer=setInterval(()=>void poll(),1200)
    return()=>{cancelled=true;clearInterval(timer)}
  },[liveEnabled,busy,autoRunning,menuHit,pid,livePage,liveRound,liveCount,result?.scan_active,result?.scan_hits_hidden])

  const refresh=async()=>{
    try{const reply=await edenRequest('processes',{})
      if(reply.ok){setProcesses(reply.result?.processes||[]);setPid(reply.result?.selected||0)}}
    catch(error){setNotice(String(error))}
  }
  const selectNext=async()=>{
    if(busy)return
    const options=[0,...processes.map(p=>p.pid)]
    const next=options[(options.indexOf(pid)+1)%options.length]||0
    try{const reply=await edenRequest('select-process',{pid:next})
      if(reply.ok){setPid(next);setResult(null);setSelected(null);setMenuHit(null);setFocusedAddress('')
        setNotice(next?`Selected PID ${next}`:'Automatic Eden process selection')}
      else setNotice(reply.error||'Cannot select Eden process')}
    catch(error){setNotice(String(error))}
  }
  const applyResult=(data:Result,action:string)=>{
    setResult(data)
    if(['numeric-first','numeric-more','numeric-next','numeric-page','numeric-reset'].includes(action)){
      setSelected(null);setMenuHit(null);setFocusedAddress('')}
    if(action==='numeric-edit'&&data.edited){
      setSelected({address:data.edited.address,value:data.edited.value});setNewValue(data.edited.value)}
    if(action==='diagnose')setNotice(`${data.readable_samples||0}/${data.samples?.length||0} RAM samples readable · ${data.hint||''}`)
    else if(action==='numeric-edit')setNotice(`Verified ${data.edited?.address} = ${data.edited?.value}`)
    else if(action==='numeric-page')setNotice(`Page ${data.scan_page||1}/${data.scan_pages||1}`)
    else if(action==='numeric-reset')setNotice('Eden numeric scan cleared')
    else if(action.startsWith('numeric')&&data.scan_kind==='exact'&&!data.scan_count&&data.scan_more)
      setNotice(`No hits yet · only ${data.scan_cursor_mib||0}/${data.scan_total_mib||0} MiB covered. Continue scanning.`)
    else if(action.startsWith('numeric'))setNotice(data.scan_kind==='xor'&&(data.scan_round||1)===1?
      `XOR ${data.scan_xor_refining?'refining':'captured'} · ${data.scan_xor_refining?data.scan_xor_refine_mib:data.scan_cursor_mib||0}/${data.scan_total_mib||0} MiB${data.scan_xor_storage_limit?' · compressed storage cap reached':''}`:
      `${data.scan_count||0} candidates · ${data.scan_cursor_mib||0}/${data.scan_total_mib||0} MiB covered${data.scan_hits_hidden?' · refine below 100 to show addresses':''}${data.scan_baseline_storage_limit?' · disk space limit reached':''}`)
    else setNotice(`${data.region_count||0} mappings · ${data.hint||''}`)
  }
  const run=async(action:'status'|'diagnose'|'numeric-first'|'numeric-more'|'numeric-next'|'numeric-page'|'numeric-edit'|'numeric-reset',page=1)=>{
    if(busy)return
    setBusy(true)
    try{const args=action==='numeric-first'?{kind:firstKind,width:bits/8,type:(floatMode?'f':'u')+bits,value:numericValue,
      budget_mib:numericBudget,start_mib:startMiB}
      :action==='numeric-more'?{budget_mib:numericBudget}
      :action==='numeric-next'?{mode:result?.scan_kind==='xor'?'xor':compare,value:numericValue}
      :action==='numeric-page'?{page}
      :action==='numeric-edit'?{address:selected?.address,expected:selected?.value,value:newValue}:{}
      const reply=await edenRequest(action,args)
      if(!reply.ok){setNotice(reply.error||'Eden request failed');return}
      applyResult(reply.result||{},action)
    }catch(error){setNotice(String(error))}finally{setBusy(false)}
  }
  const stopScan=()=>{
    continueRef.current=false
    if(autoExactRef.current)void edenRequest('numeric-auto-stop',{}).catch(error=>setNotice(String(error)))
  }
  // Exact now performs one backend job; polling updates the familiar progress
  // and Stop controls without a Decky RPC for every scan window.
  const monitorExact=async()=>{
    continueRef.current=true;autoExactRef.current=true;setAutoRunning(true);setBusy(true)
    try{
      while(mountedRef.current){
        const reply=await edenRequest('numeric-auto-status',{})
        if(!reply.ok){setNotice(reply.error||'Eden progress unavailable');break}
        const current=reply.result||{}
        setResult(current)
        if(!current.scan_auto_running){
          if(current.scan_auto_error)setNotice(current.scan_auto_error)
          else if(current.scan_auto_stopped)setNotice(`Stopped at ${current.scan_cursor_mib||0}/${current.scan_total_mib||0} MiB · resume with Scan remaining`)
          else if(!current.scan_count)setNotice('Full backing covered · no exact matches for this value/type.')
          else setNotice(`${current.scan_count} candidates · full Eden backing covered${current.scan_hits_hidden?' · refine below 100 to reveal addresses':''}`)
          break
        }
        setNotice(`${current.scan_count||0} candidates · ${current.scan_cursor_mib||0}/${current.scan_total_mib||8192} MiB covered`)
        await new Promise(resolve=>setTimeout(resolve,250))
      }
    }catch(error){if(mountedRef.current)setNotice(String(error))}
    finally{continueRef.current=false;autoExactRef.current=false;
      if(mountedRef.current){setAutoRunning(false);setBusy(false)}}
  }
  const scanExactContinuous=async(restart=false)=>{
    if(busy||(!restart&&!result?.scan_more))return
    continueRef.current=true;setAutoRunning(true);setBusy(true)
    try{
      const reply=await edenRequest(restart?'numeric-auto-start':'numeric-auto-resume',restart?
        {kind:'exact',width:bits/8,type:(floatMode?'f':'u')+bits,value:numericValue}:{})
      if(!reply.ok){setNotice(reply.error||'Could not start continuous Eden scan');return}
      if(!continueRef.current)await edenRequest('numeric-auto-stop',{})
      if(!mountedRef.current)return
      setSelected(null);setFocusedAddress('');setResult(reply.result||{})
      await monitorExact()
    }catch(error){setNotice(String(error))}
    finally{if(!autoExactRef.current){continueRef.current=false;setAutoRunning(false);setBusy(false)}}
  }
  // Unknown and XOR use the same full-range, disk-backed capture workflow.
  const scanRemaining=async(restart=false)=>{
    if(busy||(!restart&&!result?.scan_more))return
    if(firstKind==='exact'&&(restart||result?.scan_kind==='exact')){
      await scanExactContinuous(restart);return
    }
    continueRef.current=true;setAutoRunning(true);setBusy(true)
    let current:Result=result||{}
    try{
      if(restart){
        const first=await edenRequest('numeric-first',{
          kind:firstKind,width:bits/8,type:(floatMode?'f':'u')+bits,value:numericValue,budget_mib:256,start_mib:0})
        if(!first.ok){setNotice(first.error||'Cannot start full scan');return}
        current=first.result||{}
        setSelected(null);setFocusedAddress('')
        setResult(current)
      }
      while(continueRef.current&&current.scan_more){
        const reply=await edenRequest('numeric-more',{budget_mib:256})
        if(!reply.ok){setNotice(reply.error||'Eden range scan failed');break}
        current=reply.result||{}
        setResult(current)
        setNotice(current.scan_kind==='xor'?
          `XOR baseline ${current.scan_cursor_mib||0}/${current.scan_total_mib||0} MiB · temporary ${current.scan_xor_spool_mib||0} MiB`:
          `${current.scan_count||0} results · ${current.scan_cursor_mib||0}/${current.scan_total_mib||0} MiB covered`)
        if(current.scan_xor_storage_limit||current.scan_baseline_storage_limit){setNotice('Temporary baseline storage limit reached · partial coverage. Free disk space to scan more.');break}
      }
      if(current.scan_xor_storage_limit||current.scan_baseline_storage_limit)
        setNotice('Baseline storage limit reached · partial coverage.')
      else if(current.scan_kind==='xor'&&!current.scan_more&&continueRef.current)
        setNotice('XOR baseline ready. Change money in-game, enter the new amount, then Next scan.')
      else if(current.scan_kind==='exact'&&!current.scan_more&&!current.scan_count&&continueRef.current)
        setNotice('Full backing covered · no exact matches for this value/type. Try another width or scan mode.')
    }catch(error){setNotice(String(error))}
    finally{continueRef.current=false;setAutoRunning(false);setBusy(false)}
  }
  const refineBaseline=async()=>{
    if(busy||!result?.scan_active)return
    continueRef.current=true;setAutoRunning(true);setBusy(true)
    try{
      let more=true
      while(continueRef.current&&more){
        const xor=result?.scan_kind==='xor'
        const reply=await edenRequest('numeric-next',{mode:xor?'xor':compare,value:numericValue,budget_mib:256})
        if(!reply.ok){setNotice(reply.error||'Baseline refinement failed');break}
        const data=reply.result||{}
        setResult(data);setSelected(null);setFocusedAddress('')
        more=!!(xor?data.scan_xor_refining:data.scan_unknown_refining)
        setNotice(more?`Refining ${xor?data.scan_xor_refine_mib:data.scan_unknown_refine_mib||0}/${data.scan_total_mib||0} MiB`:
          `${data.scan_count||0} candidates · refine again after changing the value`)
      }
    }catch(error){setNotice(String(error))}
    finally{continueRef.current=false;setAutoRunning(false);setBusy(false)}
  }
  useEffect(()=>{void refresh();void edenRequest('numeric-auto-status',{}).then(reply=>{
    if(reply.ok&&reply.result?.scan_auto_running){setFirstKind('exact');void monitorExact();return}
    if(reply.ok&&reply.result?.scan_active){setResult(reply.result);
      if(reply.result.scan_kind==='xor'||reply.result.scan_kind==='unknown')setFirstKind(reply.result.scan_kind as typeof firstModes[number])
      if(reply.result.scan_width)setBits((reply.result.scan_width*8) as typeof bitWidths[number])
      setFloatMode(!!reply.result.scan_type?.startsWith('f'))
      setNotice(`${reply.result.scan_count||0} saved Eden results`)}}
    ).catch(()=>{})},[])

  const rollType=bits===8?ValueTypes.Int8:bits===16?ValueTypes.Int16:bits===32?ValueTypes.Int32:ValueTypes.Int64
  const button=(label:string,click:()=>void,disabled=busy)=><DialogButton style={buttonStyle} disabled={disabled}
    onButtonDown={onNavigationButton} onClick={click}>{label}</DialogButton>
  const grid=(...items:React.ReactNode[])=><Focusable noFocusRing flow-children="row" navEntryPreferPosition={2}
    onButtonDown={onNavigationButton} style={gridStyle}>{items}</Focusable>
  const roller=(label:string,v:string,set:(n:string)=>void)=><div className="rp-eden-roller" style={{minWidth:0,margin:'3px 0 2px'}}>
    <div style={{fontSize:10,opacity:.7,lineHeight:'13px'}}>{label}</div>
    {floatMode?<TextField value={v} onChange={event=>set(event.target.value)} placeholder="e.g. 12.5"/>:
      <DigitRoller value={v} type={rollType} onChange={set} showType={false}
        autoFocus={label==='Value'} onNavigationButton={onNavigationButton}/>}
  </div>
  const changeType=()=>{
    const current=(floatMode?'Float':'U')+bits
    const allowed:string[]=[...(firstKind==='xor'?typeOptions.slice(0,4):typeOptions)]
    const next=allowed[(allowed.indexOf(current)+1)%allowed.length]
    setBits(Number(next.replace(/\D/g,'')) as typeof bitWidths[number]);setFloatMode(next.startsWith('Float'))
  }
  const chooseRow=(row:NumericMatch)=>{setSelected(row);setNewValue(row.value)}
  const closeHitMenu=()=>{menuAddressRef.current='';setMenuHit(null)}
  const openHitMenu=(row:NumericMatch)=>{
    menuAddressRef.current=row.address
    setSelected(row);setNewValue(row.value);setMenuHit(row)
    setHitFrozen(false);setHitResolved(null);setTraceAliasIndex(0)
    setNotice('Checking freeze state and debugger aliases…')
    void edenHitAction('status',row.address).then(reply=>{
      if(menuAddressRef.current!==row.address)return
      if(reply.ok)setHitFrozen(!!reply.frozen)
      else setNotice(reply.error||'Could not check frozen value')
    }).catch(error=>{if(menuAddressRef.current===row.address)setNotice(String(error))})
    void edenRequest('numeric-target',{address:row.address,allow_changed:true}).then(reply=>{
      if(menuAddressRef.current!==row.address)return
      if(reply.ok&&reply.result?.target){setHitResolved(reply.result.target)
        setNotice(reply.result.target.changed?
          'Value changed in-game · tracing is allowed; refine before freezing or editing':
          `Address ready · ${reply.result.target.watch_alias_count||0} writable trace aliases`)}
      else setNotice(reply.error||'Could not verify the current Eden mapping')
    }).catch(error=>{if(menuAddressRef.current===row.address)setNotice(String(error))})
  }
  const toggleFreeze=async()=>{
    if(busy||!menuHit)return
    setBusy(true)
    try{const reply=await edenHitAction(hitFrozen?'unfreeze':'freeze',menuHit.address)
      if(!reply.ok){setNotice(reply.error||'Freeze action failed');return}
      setHitFrozen(!!reply.frozen);setNotice(reply.message||'Freeze updated')
    }catch(error){setNotice(String(error))}finally{setBusy(false)}
  }
  const sendToDebugger=async(tab:'Trace'|'Debugger')=>{
    if(busy||!menuHit||!onOpenDebugger)return
    setBusy(true)
    try{
      if(tab==='Trace')setNotice('Connecting to Eden GDB and arming the watchpoint…')
      const reply=await edenRequest('numeric-target',{address:menuHit.address,allow_changed:true})
      if(!reply.ok||!reply.result?.target){setNotice(reply.error||'Could not resolve live Eden address');return}
      const resolved=reply.result.target
      const choices=resolved.watch_addresses||[]
      const alias=choices[Math.min(traceAliasIndex,choices.length-1)]||resolved.address
      // "Watch writes" must arm a real watchpoint on the FIRST press, not
      // merely navigate into an initially unconnected debugger window.
      // Eden GDB resolves the guest VA itself using the current host aliases
      // and live bytes, then reports failure here without losing the hit menu.
      if(tab==='Trace'){
        const armed=await edenGuestRequest('trace_start',{
          host_aliases:choices,live_raw_hex:resolved.live_raw_hex||'',
          length:resolved.width,mode:'write',timeout_seconds:60})
        if(!armed.ok||armed.result?.trace?.state!=='armed'){
          setNotice('Watchpoint not armed: '+(armed.error||'Eden GDB did not confirm an active watchpoint. Try again.'))
          return
        }
      }
      onOpenDebugger(tab,{...resolved,value:resolved.live_value||resolved.value,
        address:alias,backing_address:resolved.address})
      closeHitMenu()
    }catch(error){setNotice(String(error))}finally{setBusy(false)}
  }
  const count=result?.scan_count||0,coverage=result?.scan_cursor_mib||0,total=result?.scan_total_mib||8192
  const percent=total?Math.min(100,Math.round(1000*coverage/total)/10):0
  const fullScope=scanScope==='full'
  const xorSession=result?.scan_kind==='xor'
  if(menuHit)return <Focusable className="rp-eden-panel" autoFocus noFocusRing flow-children="column"
    onCancelButton={closeHitMenu} onButtonDown={onNavigationButton}
    style={{width:'100%',minWidth:0,fontSize:11}}>
    <PanelSectionRow><strong style={{fontSize:14}}>Value actions <span style={{opacity:.6}}>X</span></strong></PanelSectionRow>
    <PanelSectionRow><div style={{fontFamily:'monospace',overflowWrap:'anywhere'}}>
      {menuHit.address} · {menuHit.value} · U{result?.scan_width?result.scan_width*8:bits}
    </div></PanelSectionRow>
    <PanelSectionRow>{grid(
      button('Edit value',()=>{chooseRow(menuHit);closeHitMenu()}),
      button(hitFrozen?'Unfreeze':'Freeze',()=>void toggleFreeze()))}</PanelSectionRow>
    <PanelSectionRow>{grid(
      button('Watch writes · ARM64',()=>void sendToDebugger('Trace'),busy||!onOpenDebugger),
      button('Disassembler · ARM64',()=>void sendToDebugger('Debugger'),busy||!onOpenDebugger))}</PanelSectionRow>
    <PanelSectionRow>{button('Browse physical backing at this hit',()=>{
      onOpenMemory?.(menuHit.address);closeHitMenu()
    },busy||!onOpenMemory)}</PanelSectionRow>
    {(hitResolved?.watch_addresses?.length||0)>1&&<PanelSectionRow>
      {button(`Memory alias ${traceAliasIndex+1}/${hitResolved!.watch_addresses!.length} ▸`,
        ()=>setTraceAliasIndex(index=>(index+1)%hitResolved!.watch_addresses!.length))}
    </PanelSectionRow>}
    <PanelSectionRow>{button('← Back',closeHitMenu)}</PanelSectionRow>
    <PanelSectionRow><div role="status" style={{fontSize:11,overflowWrap:'anywhere'}}>{notice}</div></PanelSectionRow>
  </Focusable>
  return <Focusable className="rp-eden-panel" noFocusRing flow-children="column"
    onButtonDown={onNavigationButton} navEntryPreferPosition={2}
    style={{width:'100%',minWidth:0,maxWidth:'100%',overflowX:'hidden',overflowWrap:'anywhere',fontSize:11}}>
    <style>{`.rp-eden-panel input{box-sizing:border-box!important;min-width:0!important;width:100%!important;max-width:100%!important;min-height:30px!important;height:30px!important;font-size:12px!important}
      .rp-eden-panel .rp-eden-result.gpfocus,.rp-eden-panel .rp-eden-result:focus-within{background:rgba(66,155,207,.30)!important;box-shadow:inset 0 0 0 1px rgba(110,206,255,.90)!important}
      .rp-eden-panel .rp-eden-result{scroll-margin-block:4px}
      .rp-eden-panel .rp-eden-address{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
      .rp-eden-panel .rp-eden-results{scrollbar-width:thin;overscroll-behavior:contain}
      .rp-eden-panel .rp-eden-roller{max-width:100%}`}</style>
    <PanelSectionRow>
      <Focusable noFocusRing flow-children="row" navEntryPreferPosition={2}
        style={{display:'grid',gridTemplateColumns:'minmax(0,1fr) 68px 66px',alignItems:'center',gap:5,marginBottom:3}}>
        <div style={{minWidth:0,overflow:'hidden',whiteSpace:'nowrap',textOverflow:'ellipsis',fontSize:12,fontWeight:600}}>
          Eden · Switch RAM</div>
        {button(busy?'Working…':'Connect',()=>void run('status'),busy)}
        {button('Test RAM',()=>void run('diagnose'),busy)}
      </Focusable>
      {(processes.length>1||pid>0)&&grid(button(pid?`PID ${pid} ▸`:'Auto PID ▸',()=>void selectNext()),
        button('Refresh PID',()=>void refresh()))}
    </PanelSectionRow>
    <PanelSectionRow>
      {grid(button(`Type: ${floatMode?'Float':'U'}${bits} ▸`,changeType,busy||!!result?.scan_active),
        button(`First: ${firstKind.toUpperCase()} ▸`,()=>setFirstKind(v=>{const next=firstModes[(firstModes.indexOf(v)+1)%firstModes.length];if(next==='xor')setFloatMode(false);return next}),busy||!!result?.scan_active))}
      {(firstKind!=='unknown'||(result?.scan_active&&compare==='exact'))&&roller('Value',numericValue,setNumericValue)}
      {grid(button(`Scope: ${scanScope==='full'?'Full':'Window'} ▸`,
        ()=>setScanScope(v=>v==='full'?'window':'full'),busy),
        button(autoRunning?'Stop scan':'First scan',()=>autoRunning?stopScan():
          fullScope?void scanRemaining(true):void run('numeric-first'),autoRunning?false:busy))}
      {!result?.scan_active&&!fullScope&&<div style={{margin:'3px 0'}}>
        {button(`Window: ${numericBudget} MiB ▸`,()=>setNumericBudget(v=>v===16?64:v===64?128:v===128?256:16))}
        <div style={{fontSize:10,opacity:.7}}>Starting backing offset (MiB)</div>
        <TextField value={startMiB} onChange={event=>setStartMiB(event.target.value)} placeholder="0"/>
      </div>}
      {!!result?.scan_active&&<>
        {grid(button(xorSession?'Refine: XOR':`Refine: ${compare} ▸`,
          ()=>setCompare(v=>compareModes[(compareModes.indexOf(v)+1)%compareModes.length]),busy||xorSession),
          button(autoRunning?'Stop scan':'Next scan',()=>autoRunning?stopScan():
            (xorSession||result.scan_kind==='unknown')&&(result.scan_round||1)===1?void refineBaseline():void run('numeric-next'),autoRunning?false:busy))}
        {grid(button('More range',()=>void run('numeric-more'),busy||!result.scan_more),
          button(autoRunning?'Stop scan':'Scan remaining',()=>autoRunning?stopScan():void scanRemaining(),
            autoRunning?false:busy||!result.scan_more))}
        {button('Reset',()=>void run('numeric-reset'))}
        <div style={{fontSize:10,opacity:.85}}>Backing coverage: {coverage}/{total} MiB ({percent}%)</div>
                {(result.scan_round||1)===1&&
                  <div style={{fontSize:10,opacity:.78,overflowWrap:'anywhere'}}>
                    {result.scan_kind==='exact'?'Scan engine: ':'Capture engine: '}{result.scan_kind!=='exact'?result.scan_engine:
                      result.scan_engine?.startsWith('memscan')?`Kayon ${result.scan_engine}`:
                      result.scan_engine?.startsWith('native fast')?result.scan_engine:
                      result.scan_engine==='native'||result.scan_engine==='native C'?'Native C':
                      result.scan_engine==='python fallback'?'Python fallback':'Python'}
                    {' · '}{result.scan_last_mib||0} MiB in {Math.round(result.scan_last_ms||0)} ms
                    {' · '}{result.scan_last_mib_s||0} MiB/s
                    {result.scan_kind!=='exact'&&
                      ` · Native ${result.scan_native_capture_mib||0} MiB / Python ${result.scan_fallback_capture_mib||0} MiB · v0.7.19a1`}
                    {(result.scan_skipped_mib||0)>0&&` · ${result.scan_skipped_mib} MiB empty skipped`}
                    {result.scan_engine?.startsWith('native fast')&&
                      ` · Core ${((result.scan_native_total_ms||0)/1000).toFixed(1)}s`}
                    {(result.scan_auto_elapsed_ms||0)>0&&` · Total ${(result.scan_auto_elapsed_ms!/1000).toFixed(1)}s`}
                    {result.scan_fallback_reason&&<div>Reason: {result.scan_fallback_reason}</div>}
                  </div>}
        {xorSession&&<div style={{fontSize:10,opacity:.72}}>{result.scan_xor_refining?
          `XOR comparison: ${result.scan_xor_refine_mib||0}/${total} MiB`:
          (result.scan_round||1)===1?`XOR baseline: ${result.scan_xor_spool_mib||0} MiB temporarily stored. Change money before Next scan.`:
          'XOR keys inferred; further Next scans verify the same key.'}</div>}
      </>}
      <div role="status" title={notice} style={{fontSize:10,lineHeight:'13px',opacity:.88,margin:'3px 0',
        maxHeight:39,overflowY:'auto',overflowWrap:'anywhere'}}>{busy?(autoRunning?'Continuing through Eden RAM…':'Scanning Eden RAM…'):notice}</div>
      {(result?.scan_failures||0)>0&&<div style={{fontSize:10}}>Unreadable chunks: {result?.scan_failures}</div>}
    </PanelSectionRow>
    {!!result?.scan_active&&!(xorSession&&(result.scan_round||1)===1)&&<PanelSectionRow>
      <Focusable noFocusRing flow-children="row" navEntryPreferPosition={2}
        style={{display:'grid',gridTemplateColumns:'minmax(0,1fr) 27px 42px 27px',alignItems:'center',gap:4,marginBottom:3}}>
        <strong style={{fontSize:11,whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}}>{count} candidates</strong>
        {!result.scan_hits_hidden&&button('‹',()=>void run('numeric-page',(result.scan_page||1)-1),busy||(result.scan_page||1)<=1)}
        {!result.scan_hits_hidden&&<span style={{fontSize:10,textAlign:'center',whiteSpace:'nowrap'}}>{result.scan_page||1}/{result.scan_pages||1}</span>}
        {!result.scan_hits_hidden&&button('›',()=>void run('numeric-page',(result.scan_page||1)+1),busy||(result.scan_page||1)>=(result.scan_pages||1))}
      </Focusable>
      {!result.scan_hits_hidden&&!!result.scan_matches?.length&&<>
        {button(`Live values: ${liveEnabled?'ON':'OFF'} ▸`,()=>setLiveEnabled(enabled=>!enabled))}
        {liveEnabled&&<div style={{fontSize:10,opacity:.75,marginBottom:2}}>
          {liveError?`Live preview: ${liveError}`:'Live preview updates every ~1.2s · amber means changed since last scan.'}
        </div>}
      </>}
      {result.scan_hits_hidden?<div style={{fontSize:11,padding:'8px 3px',opacity:.8}}>
        Addresses hidden. Keep refining until fewer than 100 matches remain.
        {result.scan_kind==='exact'&&(result.scan_round||1)===1&&result.scan_more&&
          ' Complete the full scan before refining to avoid missing memory.'}
      </div>:<Focusable className="rp-eden-results" noFocusRing flow-children="column"
        style={{maxHeight:164,overflowY:'auto',overflowX:'hidden',borderTop:'1px solid rgba(255,255,255,.1)',
          borderBottom:'1px solid rgba(255,255,255,.1)'}}>
        {(result.scan_matches||[]).map(row=>{
          const active=focusedAddress===row.address,chosen=selected?.address===row.address
          return <Focusable key={row.address} className="rp-eden-result"
            onGamepadFocus={()=>setFocusedAddress(row.address)}
            onGamepadBlur={()=>setFocusedAddress(prev=>prev===row.address?'':prev)}
            onSecondaryButton={()=>openHitMenu(row)}
            actionDescriptionMap={{[GamepadButton.OK]:'Edit value',[GamepadButton.SECONDARY]:'Address actions'}}
            onOKButton={()=>chooseRow(row)} onClick={()=>chooseRow(row)}
            style={{...rowStyle,background:active?'rgba(66,155,207,.30)':chosen?'rgba(107,204,98,.12)':undefined,
              boxShadow:active?'inset 0 0 0 1px rgba(110,206,255,.9)':chosen?'inset 0 0 0 1px rgba(107,204,98,.40)':undefined}}>
            <span style={{color:active?'#9ddcff':chosen?'#95df93':'#808b92',textAlign:'center'}}>{active?'›':chosen?'✓':'·'}</span>
            <span className="rp-eden-address" style={{color:active?'#fff':'#e0e4e7'}}>{row.address}</span>
          <span title={liveValues[row.address]!==undefined&&liveValues[row.address]!==row.value?'Changed since scan; refine before editing':''}
            style={{textAlign:'right',color:liveValues[row.address]!==undefined&&liveValues[row.address]!==row.value?'#ffd17e':'#8de485',whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}}>
            {liveValues[row.address]===undefined?row.value:(liveValues[row.address]??'—')}
          </span>
            <span role="button" title="X · Address actions" aria-label="Address actions"
              style={{textAlign:'center',opacity:.75,cursor:'pointer'}}
              onClick={event=>{event.stopPropagation();openHitMenu(row)}}>⋯</span>
          </Focusable>
        })}
        {!(result.scan_matches||[]).length&&<div style={{padding:'4px 2px',fontSize:10,opacity:.7}}>
          No matches in covered RAM. More range scans the next physical window.
        </div>}
      </Focusable>}
      {selected&&<div style={{paddingTop:4,borderTop:'1px solid rgba(255,255,255,.09)'}}>
        {roller(`Edit ${selected.address}`,newValue,setNewValue)}
        {button('Write & verify',()=>void run('numeric-edit'))}
      </div>}
    </PanelSectionRow>}
  </Focusable>
}
