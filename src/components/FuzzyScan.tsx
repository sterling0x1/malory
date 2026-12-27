/** Malory unknown-value scan controls. Uses the upstream memscan native
 * process selection and results without introducing a second scanner.
 */
import React, { useState, useEffect } from 'react'
import { callable } from '@decky/api'
import { globalState } from '@/stores/global'
import { ButtonItem, DialogButton, PanelSectionRow, TextField } from '@decky/ui'
import { NativeActionGrid } from '@/components/NativeActionGrid'

type FuzzyState = {Active:boolean;Initial:boolean;Count:number;Round:number;Bytes:number;Limited:boolean;Truncated:boolean;MaxBytes:number;MaxCandidates:number;EligibleBytes?:number;FaultBytes?:number;Segments?:number}
type FuzzyResult = {Count:number;List:string[][];Round:number;Time?:string;Error?:string;Fuzzy?:FuzzyState}
const fuzzyFirst = callable<[appid:number,type:number],FuzzyResult>('fuzzy_first_scan')
const fuzzyNext = callable<[mode:string],FuzzyResult>('fuzzy_next_scan')
const fuzzyStatus = callable<[],FuzzyState>('fuzzy_status')
const fuzzyApplyRange = callable<[range:string],FuzzyResult>('fuzzy_apply_range')
const fuzzySetBudget = callable<[mebibytes:number],{Ok?:boolean;Error?:string}>('fuzzy_set_budget')
const saveFuzzyBudget = callable<[appid:number,budget:number],{ok:boolean}>('malory_save_fuzzy_budget')
const fuzzyCoverage = callable<[address:string],{Ok?:boolean;Error?:string;Coverage?:{Address:string;Covered:boolean;Eligible:boolean;Reason:string}}> ('fuzzy_coverage')
export const uiFuzzyCache:{selected:boolean;state:FuzzyState|null;message:string;range:string;budget:number}={selected:false,state:null,message:'',range:'0-9999',budget:2048}
const isFuzzySelected=()=>uiFuzzyCache.selected
// Compact toolbar shared with Tools: no extra full-height Decky button rows.
const fuzzyStyles = `
      .rp-scan-toolbar {display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.55fr);gap:5px;min-width:0;width:100%;align-items:center}
      .rp-fuzzy-mode {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:3px;min-width:0}
      .rp-scan-toolbar button {box-sizing:border-box;min-width:0!important;width:100%!important;max-width:100%;min-height:28px!important;padding:5px 3px!important;font-size:11px!important;line-height:17px!important;overflow:hidden;text-overflow:ellipsis}
      .rp-fuzzy-mode button[aria-pressed="true"] {background:#238f83!important;color:white!important}
      /* Keep the scanner independently scrollable above Steam's footer and allow more room on Deck. */
      .rp-fuzzy-scroll {max-height:clamp(220px,calc(100dvh - 310px),450px);overflow-y:auto;overflow-x:hidden;overscroll-behavior:contain;scrollbar-width:thin;min-width:0;width:100%;padding-bottom:8px}
      .rp-fuzzy .rp-fuzzy-head {font-size:11px;opacity:.83;margin:0 0 3px;line-height:15px}
      .rp-fuzzy .rp-fuzzy-note {font-size:10px;opacity:.72;line-height:14px;margin:5px 0 0;overflow-wrap:normal}
      .rp-fuzzy .rp-fuzzy-init {grid-template-columns:minmax(0,1fr) 100px!important;gap:5px!important;align-items:stretch}
      .rp-fuzzy .rp-fuzzy-init > button, .rp-fuzzy .rp-fuzzy-init > [role='button'],
      .rp-fuzzy .rp-fuzzy-init button, .rp-fuzzy .rp-fuzzy-init [role='button'],
      .rp-fuzzy .rp-fuzzy-reset button, .rp-fuzzy .rp-fuzzy-reset [role='button'] {
        box-sizing:border-box!important;display:flex!important;align-items:center!important;justify-content:center!important;
        height:32px!important;min-height:32px!important;max-height:32px!important;
        min-width:0!important;width:100%!important;max-width:100%!important;
        margin:0!important;padding:2px 5px!important;font-size:12px!important;
        line-height:15px!important;white-space:nowrap!important;overflow:hidden!important;text-overflow:ellipsis!important;
      }
      .rp-fuzzy .rp-fuzzy-init > div {min-width:0!important;max-width:100%!important;margin:0!important;padding:0!important}
      .rp-fuzzy .rp-fuzzy-init > div > div {min-width:0!important;max-width:100%!important}
      .rp-fuzzy .rp-fuzzy-init {margin:0!important}
      .rp-fuzzy .rp-fuzzy-note strong {font-weight:600}

      .rp-fuzzy-actions {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;min-width:0;width:100%}
      .rp-fuzzy-actions button {box-sizing:border-box;min-width:0!important;width:100%!important;max-width:100%;height:auto!important;min-height:29px!important;padding:4px 4px!important;font-size:11px!important;line-height:15px!important;white-space:normal;border-radius:5px!important}
      .rp-fuzzy .rp-nav-slot {min-width:0;border-radius:5px;overflow:hidden}
      .rp-fuzzy .rp-nav-slot[data-rp-selected='true'] {outline:1px solid rgba(104,194,221,.7);outline-offset:-1px}
      .rp-fuzzy .rp-fuzzy-actions button {margin:0!important;}
      .rp-fuzzy .rp-fuzzy-init, .rp-fuzzy .rp-fuzzy-coverage {min-width:0;max-width:100%;width:100%;}
      .rp-fuzzy .rp-fuzzy-init button, .rp-fuzzy .rp-fuzzy-coverage button {box-sizing:border-box;min-width:0!important;width:100%!important;max-width:100%!important;min-height:29px!important;padding:4px 3px!important;font-size:11px!important;line-height:15px!important;white-space:normal!important;overflow-wrap:anywhere!important;border-radius:5px!important;}
      .rp-fuzzy .rp-fuzzy-reset button {width:100%!important;min-width:0!important;min-height:30px!important;padding:4px 6px!important;font-size:11px!important;}
      .rp-fuzzy .PanelSectionRow {min-width:0;margin-bottom:3px!important}
      .rp-fuzzy {overflow-wrap:anywhere}
    `

export function SelectFuzzyMode({selected,onChange,disabled}:{selected:boolean;onChange:(b:boolean)=>void;disabled:boolean}) {
  return <Focusable className="rp-fuzzy-mode" role="group" aria-label="Search mode" noFocusRing flow-children="row" navEntryPreferPosition={2}>
    <style>{fuzzyStyles}</style>
    <DialogButton disabled={disabled} aria-pressed={!selected} onClick={()=>{if(selected)onChange(false)}}>Exact</DialogButton>
    <DialogButton disabled={disabled} aria-pressed={selected} onClick={()=>{if(!selected)onChange(true)}}>Unknown</DialogButton>
  </Focusable>
}
export default function FuzzyScan({appid,valueType,loading,setLoading,onResult,onReset,renderResults,range,onRangeChange}: {
 appid:number;valueType:number;loading:boolean;setLoading:(b:boolean)=>void;
 onResult:(r:FuzzyResult)=>void;onReset:()=>Promise<void>|void;renderResults:()=>React.ReactNode;range:string;onRangeChange:(next:string)=>void
}) {
 const [info,setInfo]=useState<FuzzyState|null>(uiFuzzyCache.state)
 const [message,setMessage]=useState(uiFuzzyCache.message||'Scan without knowing the starting value.')
 const [busy,setBusy]=useState(false)
 const [coverageInput,setCoverageInput]=useState('')
 const [coverageMessage,setCoverageMessage]=useState('')
 const [snapshotBudget,setSnapshotBudget]=useState(uiFuzzyCache.budget)
 const integerType=valueType>=1&&valueType<=4
 const rangeTitle=range==='0-9999'?'0–9,999':range==='0-999999'?'0–999,999':'Any'
 const cycleRange=async()=>{
   if(busy||loading)return
   const items=['0-9999','0-999999','any'];const next=items[(items.indexOf(range)+1)%items.length]
   uiFuzzyCache.range=next;onRangeChange(next)
   // Immediately remove out-of-range candidates from the existing list.
   // This does not count as a new scan or read process memory.
   if(info?.Active&&!info.Initial&&integerType&&next!=='any'){
     setBusy(true);setLoading(true)
     try {const result=await fuzzyApplyRange(next)
       if(!result||result.Error){setMessage(result?.Error||'Range filter failed');return}
       const status=result.Fuzzy||await fuzzyStatus()
       setInfo(status);uiFuzzyCache.state=status
       onResult(result)
       setMessage('Filtered stored candidates to '+(next==='0-9999'?'0–9,999':'0–999,999')+'. Reset scan to recover discarded addresses.')
     }catch(e){setMessage('Range filter failed: '+String(e))}
     finally{setBusy(false);setLoading(false)}
   }else if(next==='any'){
     setMessage('Any values selected. Removed candidates are not restored; start a new scan to widen search.')
   }
 }
 useEffect(()=>{let active=true;void fuzzyStatus().then(r=>{
   if(!active)return
   setInfo(r?.Active?r:null);uiFuzzyCache.state=r?.Active?r:null
   // Do not clear exact-mode results just because the user viewed Fuzzy.
 }).catch(()=>{});return()=>{active=false}},[appid])
 const run=async (mode?:string)=>{
   if(busy||loading||!appid)return
   setBusy(true);setLoading(true);setMessage(mode?`Refining: ${mode}…`:'Saving initial memory snapshot…')
   try {
    if(!mode){
      const setup=await fuzzySetBudget(snapshotBudget)
      if(!setup?.Ok) throw Error(setup?.Error||'Could not set snapshot limit')
    }
    const r=mode?await fuzzyNext(mode+(integerType&&range!=='any'?'@'+range:'')):await fuzzyFirst(appid,valueType)
    if(!r || r.Error){setMessage(r?.Error||'Scan failed');return}
    const state=r.Fuzzy||await fuzzyStatus();setInfo(state);uiFuzzyCache.state=state
    uiFuzzyCache.message=state.Truncated?'Candidate limit reached: only part of the matches were saved. Reset with a narrower initial strategy.':state.Limited?'Partial coverage: not all game memory was sampled. A zero-match result does NOT rule out the target.':'Snapshot completed. Candidates still require verification.'
    if(state.Count===0 && state.Round>1 && (state.Limited||state.Truncated))uiFuzzyCache.message='No candidates remain, but the baseline was incomplete. Check a known Exact address below, then reset with a larger budget.'
    setMessage(uiFuzzyCache.message);onResult(r)
   }catch(e){setMessage('Scan failed: '+String(e))}
   finally{setBusy(false);setLoading(false)}
 }
 const fmt=(v:number)=> (v/1048576).toFixed(0)+' MiB'
 const cycleBudget=()=>{const sizes=[512,2048,4096];const next=sizes[(sizes.indexOf(snapshotBudget)+1)%sizes.length];setSnapshotBudget(next);uiFuzzyCache.budget=next;if(appid)void saveFuzzyBudget(appid,next).catch(e=>console.warn('Cannot save fuzzy budget',e))}
 const checkCoverage=async()=>{setCoverageMessage('Checking original baseline…');try{const res=await fuzzyCoverage(coverageInput);setCoverageMessage(res?.Error||res?.Coverage?.Reason||'No coverage information')}catch(e){setCoverageMessage('Coverage check failed: '+String(e))}}
 const step=(name:string,kind:string)=><DialogButton key={kind} disabled={busy||loading} onClick={()=>void run(kind)}>{name}</DialogButton>
 return <Focusable className="rp-fuzzy" noFocusRing flow-children="column" navEntryPreferPosition={2} style={{minWidth:0,maxWidth:'100%',overflowX:'hidden'}}>
   {/* Mount the compact styles in the ACTIVE scanner, not only in the legacy unused selector. */}
   <style>{fuzzyStyles}</style>
   <PanelSectionRow><div className="rp-fuzzy-head">Unknown value · {({1:'8-bit',2:'16-bit',3:'32-bit',4:'64-bit',5:'Float',6:'Double'} as Record<number,string>)[valueType]||'32-bit'}</div></PanelSectionRow>
   {!info?.Active ? <PanelSectionRow><div style={{minWidth:0}}>
      <Focusable className="rp-fuzzy-init" noFocusRing flow-children="row" navEntryPreferPosition={2} style={{display:'grid',gridTemplateColumns:'minmax(0,1fr) 100px',gap:5}}>
        <DialogButton disabled={!appid||busy||loading} style={{minWidth:0,width:'100%',height:32,minHeight:32,padding:'2px 5px',fontSize:12}} onClick={()=>void run()}>Start snapshot</DialogButton>
        <DialogButton disabled={busy||loading} style={{minWidth:0,width:'100%',height:32,minHeight:32,padding:'2px 4px',fontSize:11}} onClick={cycleBudget}>{snapshotBudget===512?'512 MiB':(snapshotBudget/1024)+' GiB'} ▾</DialogButton>
      </Focusable>
      <div className="rp-fuzzy-note">Scans up to {snapshotBudget===512?'512 MiB':(snapshotBudget/1024)+' GiB'} of memory. Some addresses may be missed. Use <strong>Any</strong> for negative or large values.</div>
   </div></PanelSectionRow> : <>
      <PanelSectionRow><div style={{fontSize:12}}>
        {info.Initial?'Baseline captured':'Refined candidates'} · {info.Count.toLocaleString()} · Round {info.Round}
        <div style={{fontSize:11,opacity:.75}}>{fmt(info.Bytes)} of {fmt(info.EligibleBytes||info.Bytes)} eligible ({Math.round(info.Bytes/Math.max(info.EligibleBytes||1,1)*100)}%) {info.FaultBytes?` · ${fmt(info.FaultBytes)} unreadable`:''}{info.Limited?' · Partial':''}{info.Truncated?' · Candidate limit':''}</div>
      </div></PanelSectionRow>
      <PanelSectionRow>
        <div style={{display:'flex',alignItems:'center',justifyContent:'space-between',gap:4,minWidth:0,marginBottom:5}}>
          <span style={{fontSize:11,opacity:.85}}>Refine after changing value:</span>
          {integerType&&<DialogButton aria-label="Integer candidate range" disabled={busy||loading} onClick={()=>void cycleRange()} style={{width:'auto',minWidth:95,maxWidth:'48%',padding:'3px 5px',fontSize:11,flexShrink:0}}>Range: {rangeTitle}</DialogButton>}
        </div>
        <NativeActionGrid className="rp-fuzzy-actions" label="Refine unknown value">
          {step('↑ Increased','increased')}{step('↓ Decreased','decreased')}
          {step('≠ Changed','changed')}{step('= Unchanged','unchanged')}
        </NativeActionGrid>
      </PanelSectionRow>
   </>}
   <PanelSectionRow><div role="status" style={{fontSize:11,opacity:.85,overflowWrap:'anywhere'}}>{message}</div></PanelSectionRow>
   {info?.Active && !info.Initial && renderResults()}
   {info?.Active && <PanelSectionRow><div style={{width:'100%',minWidth:0}}>
     <div style={{fontSize:11,marginBottom:5,opacity:.8}}>Coverage check — enter an address found with Exact search</div>
     <Focusable className="rp-fuzzy-coverage" noFocusRing flow-children="row" navEntryPreferPosition={2} style={{display:'grid',gridTemplateColumns:'minmax(0,1fr) 68px',gap:6,minWidth:0,alignItems:'center'}}>
       <div style={{minWidth:0,maxWidth:'100%',overflow:'hidden'}}><TextField value={coverageInput} onChange={e=>setCoverageInput(e.target.value)} placeholder="0xADDRESS" /></div>
       <DialogButton disabled={busy||loading||!coverageInput.trim()} onClick={()=>void checkCoverage()}>Check</DialogButton>
     </Focusable>
     {coverageMessage&&<div role="status" style={{fontSize:11,marginTop:4,overflowWrap:'anywhere'}}>{coverageMessage}</div>}
   </div></PanelSectionRow>}
   {info?.Active && <PanelSectionRow><div className="rp-fuzzy-reset"><DialogButton disabled={busy||loading} onClick={()=>{void (async()=>{setBusy(true);setLoading(true);try{await onReset();setInfo(null);uiFuzzyCache.state=null;setMessage('Unknown scan reset.')}catch(e){setMessage('Reset failed: '+String(e))}finally{setBusy(false);setLoading(false)}})()}}>Reset unknown scan</DialogButton></div></PanelSectionRow>}
 </Focusable>
}
