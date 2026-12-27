/** Standalone mGBA scanning, using the existing native Go scanner and original DigitRoller. */
import React, {useEffect, useState} from 'react'
import {callable} from '@decky/api'
import {DialogButton, Focusable, PanelSectionRow} from '@decky/ui'
import DigitRoller from '@/components/DigitRoller'
import {ValueTypes} from '@/classes'
import type {GamepadEventDetail} from '@decky/ui/src/components/FooterLegend'

type Row = {address:string; value:number}
type EmulatorProcess = {pid:number;name:string}
type Result = {count:number;page:number;pages:number;rows:Row[];round:number;bits:number;game:string;mode?:string;awaiting?:boolean;hint?:string;diagnostics?:string}
type Reply = {ok:boolean;error?:string;result?:Result & {processes?:EmulatorProcess[];selected?:number;connected?:boolean;transport?:string;address?:string;value?:number}}
const rpMgbaRequest = callable<[action:string,args:Record<string,unknown>], Reply>('malory_mgba')
const rpVbamRequest = callable<[action:string,args:Record<string,unknown>], Reply>('malory_vbam')
const rpMgbaRefinements = ['exact','changed','unchanged','increased','decreased'] as const
const rpMgbaTypes = [8,16,32]
const rpMgbaButtonStyle:React.CSSProperties = {boxSizing:'border-box',width:'100%',minWidth:0,height:24,minHeight:24,maxHeight:24,lineHeight:'18px',padding:'0 5px',fontSize:11}
const rpMgbaGridStyle:React.CSSProperties = {display:'grid',gridTemplateColumns:'repeat(2,minmax(0,1fr))',gap:5,margin:'3px 0'}
const rpMgbaRowStyle:React.CSSProperties = {display:'grid',gridTemplateColumns:'14px minmax(0,1fr) minmax(36px,auto) 14px',alignItems:'center',height:20,minHeight:20,padding:'0 4px',gap:4,borderBottom:'1px solid rgba(255,255,255,.08)',fontFamily:'monospace',fontSize:11,lineHeight:'19px',boxSizing:'border-box',borderRadius:2,cursor:'pointer'}
function RpMgbaButton({text,click,disabled=false}:{text:string;click:()=>void;disabled?:boolean}){
  return <DialogButton style={rpMgbaButtonStyle} disabled={disabled} onClick={click}>{text}</DialogButton>
}
type UIFields = {bits:number;value:string;firstMode:'exact'|'unknown'|'xor';mode:typeof rpMgbaRefinements[number];selected:string;newValue:string}
const uiCache:Record<'mgba'|'vbam',UIFields>={
  mgba:{bits:16,value:'100',firstMode:'exact',mode:'exact',selected:'',newValue:'100'},
  vbam:{bits:16,value:'100',firstMode:'exact',mode:'exact',selected:'',newValue:'100'}
}
export default function MGBAView({emulator="mgba",onNavigationButton}:{emulator?:"mgba"|"vbam";onNavigationButton?:(event:CustomEvent<GamepadEventDetail>)=>void}={}){
  const request=emulator==="vbam"?rpVbamRequest:rpMgbaRequest
  const emulatorTitle=emulator==="vbam"?"VBA-M":"mGBA"
  const [bits,setBits]=useState(uiCache[emulator].bits),[value,setValue]=useState(uiCache[emulator].value)
  const [firstMode,setFirstMode]=useState<'exact'|'unknown'|'xor'>(uiCache[emulator].firstMode)
  const [mode,setMode]=useState<typeof rpMgbaRefinements[number]>(uiCache[emulator].mode)
  const [found,setFound]=useState<Result|null>(null),[selected,setSelected]=useState(uiCache[emulator].selected)
  const [liveEnabled,setLiveEnabled]=useState(true),[liveError,setLiveError]=useState('')
  const [focusedAddress,setFocusedAddress]=useState('')
  const [newValue,setNewValue]=useState(uiCache[emulator].newValue)
  const [notice,setNotice]=useState(emulator==='vbam'?'Press Connect · native VBA-M RAM':'Press Connect · native RAM first, Lua fallback')
  const [busy,setBusy]=useState(false),[game,setGame]=useState('')
  const [processes,setProcesses]=useState<EmulatorProcess[]>([]),[emulatorPid,setEmulatorPid]=useState(0)

  useEffect(()=>{uiCache[emulator]={bits,value,firstMode,mode,selected,newValue}},[emulator,bits,value,firstMode,mode,selected,newValue])
  const refreshProcesses=async()=>{
    try {const reply=await request('processes',{})
      if(reply.ok){setProcesses(reply.result?.processes||[]);setEmulatorPid(reply.result?.selected||0)}
    } catch(e){setNotice(String(e))}
  }
  const cycleProcess=async()=>{
    if(busy)return
    const choices=[0,...processes.map(p=>p.pid)]
    const pid=choices[(choices.indexOf(emulatorPid)+1)%choices.length]||0
    try {const reply=await request('select-process',{pid})
      if(reply.ok){setEmulatorPid(pid);setFound(null);setSelected('');setFocusedAddress('');setGame('');setNotice(pid?`PID ${pid} selected · Connect to scan`:'Auto detection · Connect to scan')}
      else setNotice(reply.error||'Unable to select process')
    }catch(e){setNotice(String(e))}
  }
  const run=async(action:string,args:Record<string,unknown>={})=>{
    if(busy)return
    setBusy(true)
    try {const reply=await request(action,args)
      if(!reply.ok){setNotice(reply.error||`${emulatorTitle} request failed`);if(reply.error?.includes('game changed')){setFound(null);setSelected('');setFocusedAddress('')}return}
      const res=reply.result
      if(action==='status'){
        void refreshProcesses();setGame(res?.game||'GBA game');setNotice(`Connected · ${res?.game||'GBA game'}`)
        if((res?.round||0)>0){setFirstMode((res?.mode==='xor'||res?.mode==='xor-money')?'xor':res?.mode==='unknown'?'unknown':'exact');setBits(res?.bits||16)}
        if((res?.round||0)>0){const page=await request('page',{page:1});if(page.ok&&page.result)setFound(page.result)}
      }else if(action==='reset'){setFound(null);setSelected('');setFocusedAddress('');setNotice('Scan reset')}
      else if(action==='diagnose'){setNotice(res?.diagnostics||'RAM diagnostics unavailable')}
      else if(action==='edit'){setNotice(`Verified ${res?.address} = ${res?.value}`);const page=await request('page',{page:found?.page||1});if(page.ok&&page.result)setFound(page.result)}
      else if(res){if(action==='first'||action==='next'||action==='page'){setSelected('');setFocusedAddress('')}
        setFound(res);setNotice(res.awaiting?(res.hint||'Change money, then Next scan'):`${res.count} matches · scan ${res.round}${res.diagnostics?' · '+res.diagnostics:''}${res.hint?' · '+res.hint:''}`)
      }
    }catch(e){setNotice(String(e))}finally{setBusy(false)}
  }
  useEffect(()=>{
    void refreshProcesses()
    void request('status',{}).then(async r=>{
      if(!r.ok)return
      setGame(r.result?.game||'GBA game');setNotice('Connected: '+(r.result?.transport||'mGBA'))
      if((r.result?.round||0)>0){setFirstMode((r.result?.mode==='xor'||r.result?.mode==='xor-money')?'xor':r.result?.mode==='unknown'?'unknown':'exact');setBits(r.result?.bits||16)
        const p=await request('page',{page:1});if(p.ok&&p.result)setFound(p.result)
      }
    }).catch(()=>{})
  },[])
  useEffect(()=>{
    setLiveError('')
    if(!liveEnabled||busy||!found?.rows.length)return
    let cancelled=false,inFlight=false
    const page=found.page,round=found.round,count=found.count
    const poll=async()=>{
      if(inFlight||(typeof document!=='undefined'&&document.hidden))return
      inFlight=true
      try{
        const reply=await request('page',{page})
        if(cancelled)return
        const latest=reply.result
        if(!reply.ok){setLiveError(reply.error||'Memory unavailable');return}
        if(latest&&latest.page===page&&latest.round===round&&latest.count===count){
          setFound(previous=>previous?.page===page&&previous.round===round&&previous.count===count
            ?{...previous,rows:latest.rows}:previous)
          setLiveError('')
        }
      }catch(error){if(!cancelled)setLiveError(String(error))}
      finally{inFlight=false}
    }
    void poll()
    const timer=setInterval(()=>void poll(),1200)
    return()=>{cancelled=true;clearInterval(timer)}
  },[emulator,liveEnabled,busy,found?.page,found?.round,found?.count,found?.rows.length])
  const rollType=bits===8?ValueTypes.Int8:bits===16?ValueTypes.Int16:ValueTypes.Int32
  const button=(text:string,click:()=>void,disabled=false)=><RpMgbaButton text={text} click={click} disabled={disabled}/>
  const grouped=(...children:React.ReactNode[])=><Focusable noFocusRing flow-children="row" navEntryPreferPosition={2} style={rpMgbaGridStyle}>{children}</Focusable>
  const roller=(label:string,v:string,set:(n:string)=>void)=><div className="rp-mgba-roller" style={{minWidth:0,margin:'3px 0 2px'}}>
    <div style={{fontSize:10,opacity:.7,lineHeight:'13px'}}>{label}</div>
    <DigitRoller value={v} type={rollType} onChange={set} showType={false}
      autoFocus={label==='Value'} onNavigationButton={onNavigationButton}/>
  </div>
  const chooseRow=(row:Row)=>{setSelected(row.address);setNewValue(String(row.value))}
  const firstLabel={exact:'Exact',unknown:'Unknown',xor:'XOR'}[firstMode]
  return <Focusable className="rp-mgba-panel" noFocusRing flow-children="column" navEntryPreferPosition={2} style={{width:'100%',minWidth:0,maxWidth:'100%',fontSize:11,overflowX:'hidden',overflowWrap:'anywhere'}}>
    <style>{`.rp-mgba-panel .rp-mgba-result.gpfocus,
    .rp-mgba-panel .rp-mgba-result:focus-within {background:rgba(66,155,207,.30)!important;box-shadow:inset 0 0 0 1px rgba(110,206,255,.90)!important}
    .rp-mgba-panel .rp-mgba-result {scroll-margin-block:4px}
    .rp-mgba-panel .rp-mgba-result .rp-mgba-address {white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    .rp-mgba-panel .rp-mgba-results {scrollbar-width:thin;overscroll-behavior:contain}
    .rp-mgba-panel .rp-mgba-roller {max-width:100%}`}</style>
    <PanelSectionRow>
      <Focusable noFocusRing flow-children="row" navEntryPreferPosition={2} style={{display:'grid',gridTemplateColumns:'minmax(0,1fr) 68px 66px',alignItems:'center',gap:5,marginBottom:3}}>
        <div style={{minWidth:0,overflow:'hidden',whiteSpace:'nowrap',textOverflow:'ellipsis',fontSize:12,fontWeight:600}} title={game||'GBA RAM'}>{emulatorTitle}{game?' · '+game:''}</div>
        {button(busy?'Working…':'Connect',()=>void run('status'),busy)}
        {button('Test RAM',()=>void run('diagnose'),busy)}
      </Focusable>
      {(processes.length>1||emulatorPid!==0)&&<Focusable noFocusRing flow-children="row" navEntryPreferPosition={2} style={{display:'grid',gridTemplateColumns:'minmax(0,1fr) 66px',gap:5,margin:'3px 0'}}>
        {button(emulatorPid?`PID ${emulatorPid} ▸`:`${emulatorTitle}: Auto ▸`,()=>void cycleProcess(),busy)}
        {button('Refresh',()=>void refreshProcesses(),busy)}
      </Focusable>}
    </PanelSectionRow>
    <PanelSectionRow>
      {grouped(
        button(`${bits}-bit ▸`,()=>setBits(rpMgbaTypes[(rpMgbaTypes.indexOf(bits)+1)%rpMgbaTypes.length]),busy||!!found),
        button(`First: ${firstLabel} ▸`,()=>{setFirstMode(v=>v==='exact'?'unknown':v==='unknown'?'xor':'exact');setFound(null);setSelected('');setFocusedAddress('')},busy))}
      {roller('Value',value,setValue)}
      {grouped(button('First scan',()=>void run('first',{bits:bits,mode:firstMode,value}),busy),
        button('Reset',()=>void run('reset'),busy))}
      {found&&grouped(
        firstMode==='xor'?<span style={{fontSize:10,opacity:.8,alignSelf:'center',lineHeight:'13px'}}>XOR · new value above</span>:
          button(`Refine: ${mode} ▸`,()=>setMode(rpMgbaRefinements[(rpMgbaRefinements.indexOf(mode)+1)%rpMgbaRefinements.length]),busy),
        button('Next scan',()=>void run('next',{bits:bits,mode:firstMode==='xor'?'xor':mode,value}),busy))}
      <div role="status" title={notice} style={{fontSize:10,lineHeight:'13px',opacity:.88,margin:'3px 0',maxHeight:39,overflowY:'auto',overflowWrap:'anywhere'}}>{busy?'Scanning GBA RAM…':notice}</div>
    </PanelSectionRow>
    {found&&<PanelSectionRow>
      <Focusable noFocusRing flow-children="row" navEntryPreferPosition={2} style={{display:'grid',gridTemplateColumns:'minmax(0,1fr) 27px 42px 27px',alignItems:'center',gap:4,marginBottom:3}}>
        <strong style={{fontSize:11,whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}}>{found.count} results</strong>
        {button('‹',()=>void run('page',{page:found.page-1}),busy||found.page<=1)}
        <span style={{fontSize:10,textAlign:'center',whiteSpace:'nowrap'}}>{found.page}/{found.pages}</span>
        {button('›',()=>void run('page',{page:found.page+1}),busy||found.page>=found.pages)}
      </Focusable>
      {button(`Live values: ${liveEnabled?'ON':'OFF'} ▸`,()=>setLiveEnabled(enabled=>!enabled))}
      {liveEnabled&&<div style={{fontSize:10,opacity:.75,marginBottom:2}}>
        {liveError?`Live preview: ${liveError}`:'Visible values refresh about every 1.2 seconds without refining the scan.'}
      </div>}
      <Focusable className="rp-mgba-results" noFocusRing flow-children="column" style={{maxHeight:164,overflowY:'auto',overflowX:'hidden',borderTop:'1px solid rgba(255,255,255,.1)',borderBottom:'1px solid rgba(255,255,255,.1)'}}>
        {found.rows.map((row)=>{
          const active=focusedAddress===row.address,chosen=selected===row.address
          return <Focusable key={row.address} className="rp-mgba-result" onGamepadFocus={()=>setFocusedAddress(row.address)}
            onGamepadBlur={()=>setFocusedAddress(prev=>prev===row.address?'':prev)}
            onOKButton={()=>chooseRow(row)} onClick={()=>chooseRow(row)}
            style={{...rpMgbaRowStyle,background:active?'rgba(66,155,207,.30)':chosen?'rgba(107,204,98,.12)':undefined,
              boxShadow:active?'inset 0 0 0 1px rgba(110,206,255,.9)':chosen?'inset 0 0 0 1px rgba(107,204,98,.40)':undefined}}>
            <span style={{color:active?'#9ddcff':chosen?'#95df93':'#808b92',textAlign:'center'}}>{active?'›':chosen?'✓':'·'}</span>
            <span className="rp-mgba-address" style={{color:active?'#fff':'#e0e4e7'}}>{row.address}</span>
            <span style={{textAlign:'right',color:'#8de485',whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}}>{row.value}</span>
            <span style={{textAlign:'center',opacity:.55}}>›</span>
          </Focusable>
        })}
        {!found.rows.length&&<div style={{padding:'4px 2px',fontSize:10,opacity:.7}}>{found.awaiting?'Change value, then Next scan':'No results on this page'}</div>}
      </Focusable>
      {selected&&<div style={{paddingTop:4,borderTop:'1px solid rgba(255,255,255,.09)'}}>
        {roller(`Edit ${selected}`,newValue,setNewValue)}
        {button('Write & verify',()=>void run('edit',{address:selected,bits:bits,value:newValue}),busy)}
      </div>}
    </PanelSectionRow>}
  </Focusable>
}
