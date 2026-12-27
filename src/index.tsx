import { ButtonItem, DialogButton, PanelSection, PanelSectionRow, quickAccessMenuClasses } from '@decky/ui'
import { definePlugin } from '@decky/api'
import React, { useEffect, useMemo } from 'react'
import { RiDiceFill } from 'react-icons/ri'
import DigitRoller from './components/DigitRoller'
import { InternalRouting, ValueTypes } from './classes'
import {
  ActionSoundEffects,
  IsValueValid,
  PlaySound,
  ValueTypeMap,
  ValueTypeOptions,
} from '@/lib/utils'
import Logger from '@/lib/Logger'
import { AppLifetimeNotification } from '@decky/ui/src/globals/steam-client/GameSessions'
import { Unregisterable } from '@decky/ui/src/globals/steam-client/shared'
import { $globalState, globalState } from '@/stores/global'
import GameSession from '@/components/GameSession'
import MainActions from '@/components/MainActions'
import Backend from '@/lib/backend'
import Loading from '@/components/Loading'
import ScanResults from '@/components/ScanResults'
import SwitchButtons from '@/components/SwitchButtons'
import PanelContainer from '@/components/PanelContainer'
import GameProcess from '@/components/GameProcess'
import Settings from '@/components/Settings'
import MaloryTools, {queueAddressTool,queueGuestMemoryTool,dispatchToolsTriggerFromHeader} from '@/components/MaloryTools'
import MGBAView from '@/components/MGBAView'
import EdenView, {type EdenDebuggerTarget} from '@/components/EdenView'
import AddressActions, {type AddressContext} from '@/components/AddressActions'
import { useMalorySession } from '@/hooks/useMalorySession'
import { useSnapshot } from 'valtio'
import FuzzyScan, {uiFuzzyCache} from '@/components/FuzzyScan'
import MemoryBrowser, {memoryBrowserCache,type MemorySpace} from '@/components/MemoryBrowser'
import {TopTabs,SubTabs,dispatchSubTabTrigger,dispatchMainTabBumper,type MainTab} from '@/components/TopTabs'
import { $settings, settings } from '@/stores/settings'
import Disclaimer from '@/components/Disclaimer'

let searchMemoryModeCache=false

function Content() {
  const [mainTab,setMainTab] = React.useState<MainTab>('search')
  const [emulatorTab,setEmulatorTab] = React.useState<'mgba'|'vbam'|'eden'>('mgba')
  const showPlusTools=mainTab==='tools'
  const setShowPlusTools=(open:boolean)=>setMainTab(open?'tools':'search')
  const [fuzzyMode,setFuzzyMode] = React.useState(uiFuzzyCache.selected)
  const [memoryMode,setMemoryMode] = React.useState(searchMemoryModeCache)
  const [fuzzyRange,setFuzzyRange] = React.useState(uiFuzzyCache.range)
  const [addressContext, setAddressContext] = React.useState<AddressContext|null>(null)
  const [edenDebuggerTarget,setEdenDebuggerTarget] = React.useState<
    (EdenDebuggerTarget&{tab:'Trace'|'Debugger'})|null>(null)
  const openNativeAddressActions=(context:AddressContext)=>{setEdenDebuggerTarget(null);setAddressContext(context)}
  const globalStateSnap = useSnapshot(globalState)
  const settingsSnap = useSnapshot(settings)
  const selectedMainTab:MainTab = mainTab
  const selectMainTab=(tab:MainTab)=>{if(!globalState.loading)setMainTab(tab)}
  const selectSearchSubTab=(index:number)=>{
    searchMemoryModeCache=index===2;setMemoryMode(index===2)
    if(index!==2){uiFuzzyCache.selected=index===1;setFuzzyMode(index===1)}
  }
  const switchSearch=(move:number)=>selectSearchSubTab(((memoryMode?2:fuzzyMode?1:0)+move+3)%3)
  const switchEmulator=(move:number)=>setEmulatorTab(old=>{
    const tabs=['mgba','vbam','eden'] as const
    return tabs[(tabs.indexOf(old)+move+tabs.length)%tabs.length]
  })
  const onSubTrigger=(event:any)=>{
    if(mainTab==='tools') return dispatchToolsTriggerFromHeader(event)
    return dispatchSubTabTrigger(event,mainTab==='search'?switchSearch:switchEmulator,globalStateSnap.loading)
  }
  const onMainBumper=(event:any)=>dispatchMainTabBumper(event,selectedMainTab,selectMainTab,globalStateSnap.loading)
  const onNavigationButton=(event:any)=>{onSubTrigger(event);onMainBumper(event)}
  useMalorySession(showPlusTools,setShowPlusTools,fuzzyMode,setFuzzyMode,fuzzyRange,setFuzzyRange,
    mainTab,setMainTab,emulatorTab,setEmulatorTab)

  useEffect(() => {
    $globalState.setGame(window.SteamUIStore.MainRunningApp)
  }, [])

  const FirstScannable = useMemo<boolean>(() => {
    if (!globalStateSnap.game) {
      return false
    }
    if (globalStateSnap.scanValueError) {
      return false
    }
    // 在NextScan阶段, 但结果数不是0
    if (globalStateSnap.results && globalStateSnap.results.Count !== 0) {
      return false
    }
    const num = Number(globalStateSnap.scanValue)
    // 首次扫描不能为0
    return !(isNaN(num) || num === 0)
  }, [
    globalStateSnap.game,
    globalStateSnap.scanValueError,
    globalStateSnap.scanValue,
    globalStateSnap.results,
  ])

  const NextScannable = useMemo<boolean>(() => {
    if (globalStateSnap.scanValueError) {
      return false
    }
    return !!(globalStateSnap.results && globalStateSnap.results.Count > 0)
  }, [globalStateSnap.results, globalStateSnap.scanValueError])

  const UndoScannable = useMemo<boolean>(() => {
    return !!globalStateSnap.results && globalStateSnap.results.CanUndo
  }, [globalStateSnap.results])

  const Resettable = useMemo<boolean>(() => {
    // 有任意结果后可重置
    return !!globalStateSnap.results
  }, [globalStateSnap.results])

  const handleChangeScanType = (type: ValueTypes) => {
    $globalState.setScanType(type)
    PlaySound(ActionSoundEffects.ScanTypeChanged)
  }

  const handleCheckScanValue = () => {
    if (!globalState.scanValue) {
      PlaySound(ActionSoundEffects.DigitRollerOut)
      return
    }
    const invalid = !IsValueValid(globalState.scanValue, globalState.scanType)
    globalState.scanValueError = invalid
    if (invalid) {
      PlaySound(ActionSoundEffects.DigitRollerError)
    } else {
      PlaySound(ActionSoundEffects.DigitRollerOut)
    }
  }

  const handleFirstScan = async () => {
    if (!globalState.game) {
      return
    }
    globalState.loading = true
    const results = await Backend.FirstScan(
      globalState.game.appid,
      globalState.scanValue,
      globalState.scanType,
      settings.ScanOption
    )
    globalState.loading = false
    $globalState.setResults(results)
    PlaySound(ActionSoundEffects.FirstScan)
    Logger.debug(
      'FirstScan',
      `AppID:${globalState.game.appid}`,
      globalState.scanValue,
      ValueTypeMap.get(globalState.scanType),
      'Results:',
      results
    )
  }

  const handleNextScan = async () => {
    if (!globalState.game || !globalState.results) {
      return
    }
    globalState.loading = true
    const results = await Backend.NextScan(globalState.scanValue)
    globalState.loading = false
    $globalState.setResults(results)
    PlaySound(ActionSoundEffects.NextScan)
    Logger.debug('NextScan', globalState.scanValue, 'Results:', results)
  }

  const handleUndoScan = async () => {
    globalState.loading = true
    const results = await Backend.UndoScan()
    globalState.loading = false
    if (results !== null) {
      $globalState.setResults(results)
    }
    PlaySound(ActionSoundEffects.NextScan)
    Logger.debug('UndoScan', 'Results:', results)
  }

  const handleResetScan = async () => {
    $globalState.resetScan()
  }

  const handleChangeValues = async (value: string, ...indexes: number[]) => {
    const results = await Backend.ChangeValues(value, indexes)
    $globalState.setResults(results)
    PlaySound(ActionSoundEffects.ChangeValues)
    Logger.debug('ChangeValues', 'Results:', results)
  }

  const handleRefreshValues = async () => {
    if (globalState.loading) {
      return
    }
    const session=globalState.results
    const results = await Backend.RefreshValues()
    // Never let an older background read replace a new scan's candidates.
    if (!globalState.loading && globalState.results === session && results?.List) {
      $globalState.updateResultsValues(results.List)
    }
  }

  const renderMainPanel = () => {
    return (
      <>
        {!NextScannable && (
          <PanelSectionRow>
            <SwitchButtons
              options={ValueTypeOptions}
              selected={globalStateSnap.scanType}
              onSelect={handleChangeScanType}
              disabled={globalStateSnap.loading}
              focusable
            />
          </PanelSectionRow>
        )}
        <PanelSectionRow>
          <DigitRoller
            onNavigationButton={onNavigationButton}
            value={globalStateSnap.scanValue}
            type={globalStateSnap.scanType}
            onChange={$globalState.setScanValue}
            onEnter={() => {
              globalState.scanValueError = false
              PlaySound(ActionSoundEffects.DigitRollerIn)
            }}
            onLeave={handleCheckScanValue}
            isError={globalStateSnap.scanValueError}
            disabled={globalStateSnap.loading}
            showType={NextScannable}
            autoFocus
            isFullscreen={globalStateSnap.footerLegendVisible}
          />
        </PanelSectionRow>

        <PanelSectionRow>
          <MainActions
            firstScannable={FirstScannable}
            nextScannable={NextScannable}
            undoScannable={UndoScannable}
            resettable={Resettable}
            disabled={globalStateSnap.loading}
            onFirstScan={handleFirstScan}
            onNextScan={handleNextScan}
            onUndoScan={handleUndoScan}
            onResetScan={handleResetScan}
          />
        </PanelSectionRow>

        <ScanResults onChangeValues={handleChangeValues} onRefreshValues={handleRefreshValues}
          onOpenAddressActions={openNativeAddressActions} onNavigationButton={onNavigationButton} />
      </>
    )
  }

  const renderExactSafely=()=> uiFuzzyCache.state?.Active ? <PanelSectionRow>
    <div style={{fontSize:12,minWidth:0,maxWidth:'100%',overflowWrap:'anywhere'}}>
      An Unknown scan is active. Switching tabs does not reset its candidates.
      Return to Fuzzy to continue, or start a new Exact scan below.
      <div style={{marginTop:6}}><DialogButton disabled={globalStateSnap.loading} onClick={async()=>{
        globalState.loading=true
        try {await Backend.ResetScan();$globalState.resetScan(true);uiFuzzyCache.state=null;uiFuzzyCache.message=''}
        finally {globalState.loading=false}
      }}>Start new Exact scan (reset Unknown)</DialogButton></div>
    </div>
  </PanelSectionRow> : renderMainPanel()

  if (!settingsSnap.HasAcceptedDisclaimer) {
    return <Disclaimer onAgree={$settings.acceptDisclaimer} />
  }

  if (globalStateSnap.route === InternalRouting.Settings) {
    return <Settings />
  }

  // Full-panel address menu stays above the original scan view. A null PID
  // is acceptable here: the menu resolves the native scan target on mount.
  if (addressContext) {
    return <PanelContainer><PanelSection>
      <AddressActions context={addressContext} onClose={()=>setAddressContext(null)}
        onEdit={async (value,index)=>{await handleChangeValues(value,index)}}
        onBrowseMemory={async context=>{
          const candidates=await Backend.GetGameProcesses(context.appid)
          const selected=candidates?.find(p=>p.PID===context.pid) || (await Backend.GetRunningExecutables(context.appid))?.find(p=>p.PID===context.pid)
          if(!selected)throw new Error('The game process exited; reopen the address menu.')
          globalState.process=selected
          Object.assign(memoryBrowserCache,{appid:context.appid,pid:context.pid,space:'host',snapshot:null})
          memoryBrowserCache.addresses.host=context.address
          setAddressContext(null);selectSearchSubTab(2);setMainTab('search')
        }}
        onOpenTools={(tab,context)=>{
          void (async()=>{
            const candidates=await Backend.GetGameProcesses(context.appid)
            const selected=candidates?.find(p=>p.PID===context.pid) || (await Backend.GetRunningExecutables(context.appid))?.find(p=>p.PID===context.pid)
            if (!selected) throw new Error('The game process exited; reopen the address menu.')
            // Frontend metadata only. Never call SelectGameProcess: it resets
            // the original memscan candidate set.
            globalState.process=selected
            queueAddressTool(tab as 'Disassembler'|'Debugger'|'Trace'|'Cheats'|'Pointers'|'Patches',context)
            setAddressContext(null)
            setShowPlusTools(true)
          })().catch(e=>console.warn('Malory debugger handoff failed',e))
        }}/>
    </PanelSection></PanelContainer>
  }

  if (mainTab==='tools') {
    return (
      <PanelContainer><TopTabs selected={selectedMainTab} onSelect={selectMainTab} disabled={globalStateSnap.loading} onToolsTrigger={onSubTrigger}>
        <PanelSection>
          <MaloryTools game={globalStateSnap.game} process={globalStateSnap.process}
            edenTarget={edenDebuggerTarget} onMainBumper={onMainBumper} onOpenProcess={()=>{setEdenDebuggerTarget(null);setShowPlusTools(false);$globalState.navigation(InternalRouting.ProcessDetails)}} />
        </PanelSection>
      </TopTabs></PanelContainer>
    )
  }

  if(mainTab==='emulator') {
    return <PanelContainer><TopTabs selected={selectedMainTab} onSelect={selectMainTab}
      disabled={globalStateSnap.loading} onToolsTrigger={onSubTrigger}>
      <PanelSection><PanelSectionRow><SubTabs choices={['mGBA','VBA-M','Eden']} onNavigationButton={onNavigationButton}
        selected={emulatorTab==='mgba'?0:emulatorTab==='vbam'?1:2} disabled={globalStateSnap.loading}
        onSelect={index=>setEmulatorTab(index===0?'mgba':index===1?'vbam':'eden')}/></PanelSectionRow>
        <PanelSectionRow><div style={{display:'grid',gridTemplateColumns:'minmax(0,1fr) 112px',gap:6,alignItems:'center',minWidth:0}}>
          <div style={{minWidth:0}}><strong style={{fontSize:11}}>Memory browser</strong>
            <div style={{fontSize:10,opacity:.7}}>{emulatorTab==='eden'?'Guest ARM64 memory':'Host process memory'}</div></div>
          <DialogButton disabled={globalStateSnap.loading} onButtonDown={onNavigationButton}
            onClick={()=>{
              Object.assign(memoryBrowserCache,{appid:globalStateSnap.game?.appid??0,pid:globalStateSnap.process?.PID??0,
                space:emulatorTab==='eden'?'guest':'host',snapshot:null})
              selectSearchSubTab(2);setMainTab('search')
            }}
            style={{minWidth:0,width:'100%',minHeight:28,padding:'3px 4px',fontSize:11}}>Open ↗</DialogButton>
        </div></PanelSectionRow>
        {emulatorTab==='eden' ? <EdenView key="eden" onNavigationButton={onNavigationButton}
          onOpenMemory={address=>{
            Object.assign(memoryBrowserCache,{appid:globalStateSnap.game?.appid??0,pid:globalStateSnap.process?.PID??0,
              space:'backing',snapshot:null})
            memoryBrowserCache.addresses.backing=address
            selectSearchSubTab(2);setMainTab('search')
          }}
          onOpenDebugger={(tab,target)=>{
            queueAddressTool(tab,{pid:target.pid,address:target.address,value:target.value,
              type:target.width===1?1:target.width===2?2:target.width===4?3:4})
            setEdenDebuggerTarget({...target,tab})
            setMainTab('tools')
          }}/>
          : <MGBAView key={emulatorTab} emulator={emulatorTab} onNavigationButton={onNavigationButton}/>}
      </PanelSection></TopTabs></PanelContainer>
  }

  return (
    <PanelContainer>
      <TopTabs selected={selectedMainTab} onSelect={selectMainTab} disabled={globalStateSnap.loading} onToolsTrigger={onSubTrigger}>
      <PanelSection>
        <PanelSectionRow><SubTabs choices={['Exact','Fuzzy','Memory']} onNavigationButton={onNavigationButton} selected={memoryMode?2:fuzzyMode?1:0}
            disabled={globalStateSnap.loading} onSelect={selectSearchSubTab}/></PanelSectionRow>
        <PanelSectionRow><GameSession game={globalStateSnap.game} disabled={globalStateSnap.loading} /></PanelSectionRow>

        {globalStateSnap.route === InternalRouting.Main && (memoryMode
          ? <MemoryBrowser key={memoryBrowserCache.space} appid={globalStateSnap.game?.appid??0} pid={globalStateSnap.process?.PID??0}
              onNavigationButton={onNavigationButton}
              onPickProcess={()=>{$globalState.navigation(InternalRouting.ProcessDetails)}}
              onOpenTools={(space:MemorySpace,address,action)=>{
                if(space==='host'){
                  queueAddressTool(action==='Watch'?'Trace':'Disassembler',{
                    pid:globalStateSnap.process?.PID??0,address,value:'0',type:3})
                }else{
                  queueGuestMemoryTool(action,address)
                }
                setMainTab('tools')
              }}/>
          : fuzzyMode
          ? <div className="rp-fuzzy-scroll">
              {!uiFuzzyCache.state?.Active && <PanelSectionRow><SwitchButtons
                options={ValueTypeOptions} selected={globalStateSnap.scanType}
                onSelect={handleChangeScanType} disabled={globalStateSnap.loading} focusable
              /></PanelSectionRow>}
              <FuzzyScan range={fuzzyRange} onRangeChange={next=>{uiFuzzyCache.range=next;setFuzzyRange(next)}} appid={globalStateSnap.game?.appid??0} valueType={globalStateSnap.scanType}
                loading={globalStateSnap.loading} setLoading={state=>{globalState.loading=state}}
                onResult={res=>{
                  $globalState.setResults(res as any)
                  if(res.List?.length && !globalState.changeValue){
                    globalState.changeValue=String(res.List[0][1])
                    globalState.changeValueError=false
                  }
                }}
                onReset={async()=>{await Backend.ResetScan();$globalState.resetScan(true)}}
                renderResults={()=> <ScanResults onChangeValues={handleChangeValues}
                  onRefreshValues={handleRefreshValues} onOpenAddressActions={openNativeAddressActions}
                  onNavigationButton={onNavigationButton}/>}
              />
            </div>
          :renderExactSafely())}
        {globalStateSnap.route === InternalRouting.ProcessDetails && (
          <GameProcess
            game={globalStateSnap.game}
            process={globalStateSnap.process}
            isFullscreen={!globalStateSnap.footerLegendVisible}
          />
        )}
      </PanelSection>
      </TopTabs>
    </PanelContainer>
  )
}

function TitleContent() {
  const globalStateSnap = useSnapshot(globalState)

  useEffect(() => {
    Backend.Version().then(v => {
      globalState.version = v
      Logger.log('Core', `v${v}`)
    })
  }, [])

  const pluginTitleStyles: React.CSSProperties = {
    display: 'flex',
    flex: 1,
    alignItems: 'center',
    gap: 4,
  }

  return (
    <div style={pluginTitleStyles}>
      <style>{`
      .${quickAccessMenuClasses.TabGroupPanel} > .Panel.Focusable > div:last-child > div {
        padding-bottom: 0 !important;
      }
      `}</style>
      {globalStateSnap.loading ? <Loading /> : <RiDiceFill style={{ fontSize: '26px' }} />}
      <span>Reroll</span>
    </div>
  )
}

export default definePlugin(() => {
  Logger.debug('Loaded')

  $settings.init().then(() => {
    Logger.log('Settings', settings)
  })

  const registry: Unregisterable[] = []

  registry.push(
    window.SteamClient.GameSessions.RegisterForAppLifetimeNotifications(
      (notification: AppLifetimeNotification) => {
        Logger.debug('AppLifetimeNotification', notification)
        if (!notification.bRunning) {
          $globalState.setGame(undefined)
        }
      }
    )
  )

  registry.push(
    window.SteamClient.Apps.RegisterForGameActionUserRequest(
      (_gameActionId: number, _appId: string, action: string, requestedAction: string) => {
        Logger.debug('GameActionUserRequest', action, requestedAction)
        // 在 AppLifetimeNotifications 中不设置
        // 防止过早打开 GameProcess 选择了错误的进程
        if (requestedAction === 'CreatingProcess') {
          $globalState.setGame(window.SteamUIStore.MainRunningApp)
        }
      }
    )
  )

  return {
    name: 'Malory',
    alwaysRender: true,
    titleView: <TitleContent />,
    content: <Content />,
    icon: <RiDiceFill style={{ fontSize: '20px' }} />,
    onDismount() {
      Logger.debug('Dismount')
      for (const reg of registry) {
        reg.unregister()
      }
    },
  }
})
