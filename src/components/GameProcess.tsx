import { DialogButton, Focusable, Marquee, TextField } from '@decky/ui'
import { JSX, memo, useEffect, useMemo, useState } from 'react'
import Backend from '@/lib/backend'
import Trans from '@/lib/i18n'
import showQRCodeModal from '@/lib/ShowQRCodeModal'
import { AppGame, InternalRouting } from '@/classes'
import { Process } from '@/classes'
import { RiArrowDropLeftLine, RiArrowDropRightLine } from 'react-icons/ri'
import { $globalState } from '@/stores/global'
import { Snapshot } from 'valtio'

const ProcessItem = memo(
  ({
     item,
     index,
     isActive,
     isSelected,
     onFocus,
     onBlur,
     onSelect,
     onCancel,
   }: {
    item: Process
    index: number
    isActive: boolean
    isSelected: boolean
    onFocus: () => void
    onBlur: () => void
    onSelect: () => void
    onCancel: () => void
  }) => {
    return (
      <Focusable
        key={index}
        className={`process-item ${isActive ? 'active' : ''} ${isSelected ? 'selected' : ''}`}
        style={isActive ? {backgroundColor: 'rgba(74, 149, 214, .32)', borderColor: 'rgba(148, 201, 247, .82)'} : isSelected ? {backgroundColor: 'rgba(107, 204, 98, .10)'} : undefined}
        onGamepadFocus={onFocus}
        onGamepadBlur={onBlur}
        onOKButton={onSelect}
        onCancelButton={onCancel}
      >
        <div className="cursor left">
          <RiArrowDropRightLine />
        </div>
        <div className="cursor right">
          <RiArrowDropLeftLine />
        </div>
        <div className="process-item-pid">{item.PID}</div>
        <div className="process-item-name"><Marquee>{item.Comm}</Marquee></div>
      </Focusable>
    )
  },
  (prev, next) => {
    return (
      prev.item.PID === next.item.PID &&
      prev.isActive === next.isActive &&
      prev.isSelected === next.isSelected
    )
  }
)

ProcessItem.displayName = 'ProcessItem'

interface GameProcessProps {
  game?: AppGame
  process?: Snapshot<Process> | null
  // 当在游戏中显示 QuickAccess 时视为全屏
  // 通过 !footerLegendVisible 判断
  isFullscreen: boolean
}

const GameProcess = (props: GameProcessProps): JSX.Element => {
  const [processes, setProcesses] = useState<Process[]>([])
  const [activePid, setActivePid] = useState<number | null>(null)
  const [finderMode, setFinderMode] = useState<'steam' | 'all'>('steam')
  const [filter, setFilter] = useState('')
  const [refresh, setRefresh] = useState(0)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const visible = useMemo(() => processes.filter(p => {
    const term = filter.trim().toLowerCase()
    return !term || String(p.PID).includes(term) || p.Comm?.toLowerCase().includes(term) || p.Command?.toLowerCase().includes(term)
  }), [processes, filter])

  const ActiveProcess = useMemo<Process|null>(() => {
    return visible.find(p => p.PID === activePid) ?? null
  }, [visible, activePid])

  useEffect(() => {
    let isMounted = true
    const load = async () => {
      if (props.game) {
        setLoading(true)
        setError('')
        try {
          const procs = finderMode === 'steam'
            ? await Backend.GetGameProcesses(props.game.appid)
            : await Backend.GetRunningExecutables(props.game.appid)
          if (isMounted) { setProcesses(procs ?? []); setActivePid(null) }
        } catch (e) {
          if (isMounted) {setError(String(e)); setProcesses([])}
        } finally {if (isMounted) setLoading(false)}
      }
    }
    load()
    return () => {
      isMounted = false
    }
  }, [props.game?.appid, finderMode, refresh])

  useEffect(() => {
    let timer: number | null = null
    let isMounted = true

    const checkProcess = async () => {
      const hasProcess = await $globalState.autoSelectGameProcess()
      if (!hasProcess && isMounted) {
        timer = window.setTimeout(checkProcess, 2e3)
      }
    }

    checkProcess().then()

    return () => {
      isMounted = false
      if (timer) {
        clearTimeout(timer)
      }
    }
  }, [])

  const renderProcessDetail = () => {
    const proc = ActiveProcess ?? props.process
    return (
      <div className="process-detail">
        <div className="process-detail-row">
          <label>AppID</label>
          <div>{props.game?.appid ?? '-'}</div>
        </div>
        <div className="process-detail-row">
          <label>PID</label>
          <div
            style={{
              ...(props.process?.PID === proc?.PID ? { color: '#6bcc62' } : {}),
            }}
          >
            {proc?.PID ?? '-'}
          </div>
        </div>
        <div className="process-detail-command">{proc?.Command}</div>
      </div>
    )
  }

  return (
    <div
      style={{
        height: `${(!props.isFullscreen ? 440 : 480) - 47 - 34 - 10}px`,
        display: 'flex',
        flexDirection: 'column',
      }}
    >
      <style>{`
        .process-detail {
          padding-top: 4px 0;
          flex-shrink: 0;
          border-top: 1px solid rgba(255, 255, 255, 0.1);
          > .process-detail-row {
            display: flex;
            align-items: center;
            height: 24px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
            font-size: 12px;
            > div {
              margin-left: auto;
              color: white;
            }
          }
          > .process-detail-command {
            display: -webkit-box;
            -webkit-box-orient: vertical;
            -webkit-line-clamp: 4;
            word-break: break-all;
            line-height: 15px;
            height: 61px;
            font-size: 12px;
            color: #b8bcbf;
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
            padding: 4px 0;
            overflow: hidden;
          }
        }
        .processes {
          width: 100%;
          flex: 1;
          padding: 4px 0;
          display: flex;
          flex-direction: column;
          gap: 2px;
        }
        /* Flat selectors for Steam's Chromium/Decky webview compatibility. */
        .processes .process-item {
          display: flex;
          box-sizing: border-box;
          width: 100%;
          min-height: 24px;
          flex-shrink: 0;
          gap: 6px;
          font-size: 12px;
          align-items: center;
          margin: 0;
          padding: 0 19px;
          position: relative;
          border-radius: 4px;
          border: 1px solid transparent;
          background-color: transparent;
          transition: background-color .12s ease, border-color .12s ease;
        }
        .processes .process-item.active,
        .processes .process-item:focus,
        .processes .process-item:focus-within {
          background-color: rgba(74, 149, 214, .32) !important;
          border-color: rgba(148, 201, 247, .82) !important;
        }
        .processes .process-item.selected:not(.active) {
          background-color: rgba(107, 204, 98, .10);
          border-left-color: #6bcc62;
        }
        .processes .process-item .cursor {
          display: flex;
          height: 20px;
          width: 17px;
          font-size: 16px;
          align-items: center;
          justify-content: center;
          position: absolute;
          color: white;
          z-index: 1;
          opacity: 0;
          transition: opacity .12s ease;
        }
        .processes .process-item .cursor.left { left: 1px; }
        .processes .process-item .cursor.right { right: 1px; }
        .processes .process-item.active .cursor,
        .processes .process-item:focus-within .cursor,
        .processes .process-item:focus .cursor { opacity: 1; }
        .processes .process-item .process-item-pid { flex-shrink: 0; }
        .processes .process-item .process-item-name { flex: 1; min-width: 0; overflow: hidden; }
        .processes .process-item.selected .process-item-pid,
        .processes .process-item.selected .process-item-name { color: #80d77b; }
      `}</style>
      <Focusable className="rp-process-finder-options" flow-children="row" navEntryPreferPosition={2} noFocusRing style={{display:'grid',gridTemplateColumns:'1fr 1fr 64px',gap:5,marginBottom:4}}>
        <DialogButton onClick={()=>setFinderMode('steam')} aria-pressed={finderMode==='steam'}
          style={{fontSize:11,minWidth:0,padding:'3px 1px',height:30}}>Steam game</DialogButton>
        <DialogButton onClick={()=>setFinderMode('all')} aria-pressed={finderMode==='all'}
          style={{fontSize:11,minWidth:0,padding:'3px 1px',height:30}}>Executables</DialogButton>
        <DialogButton onClick={()=>setRefresh(n=>n+1)}
          style={{fontSize:11,minWidth:0,padding:'3px 1px',height:30}}>Refresh</DialogButton>
      </Focusable>
      {finderMode==='all' && <div style={{marginBottom:3}}>
        <TextField value={filter} onChange={e=>setFilter(e.target.value)} placeholder="Filter name or PID"
          style={{fontSize:12,minHeight:28}} />
      </div>}
      <div style={{fontSize:10,opacity:.7,marginBottom:2}}>
        {error || (loading ? 'Finding executables…' : `${visible.length} process${visible.length===1?'':'es'} · A to select`)}
      </div>
      <Focusable className="processes" flow-children="column" noFocusRing style={{minHeight:0,overflowY:'auto',overscrollBehavior:'contain'}}>
        {visible.map((proc, index) => (
          <ProcessItem
            key={proc.PID}
            item={proc}
            index={index}
            isActive={proc.PID === activePid}
            isSelected={proc.PID === props.process?.PID}
            onFocus={() => setActivePid(proc.PID)}
            onBlur={() => setActivePid(current => current === proc.PID ? null : current)}
            onSelect={() => $globalState.selectGameProcess(proc.PID)}
            onCancel={() => $globalState.navigation(InternalRouting.Main)}
          />
        ))}
      </Focusable>
      {renderProcessDetail()}

      <div>
        <div style={{fontSize:10,opacity:.68,lineHeight:'14px'}}>
          {finderMode==='steam' ? 'Original Reroll process finder' : 'Running Deck executables · choosing a new PID resets its scan'}
        </div>
        <DialogButton
          onClick={() => showQRCodeModal('https://github.com/kayon/decky-reroll/issues')}
          onCancelButton={() => $globalState.navigation(InternalRouting.Main)}
          style={{
            paddingBlock: 0,
            height: '30px',
            fontSize: '12px',
          }}
        >
          {Trans('REPORT_ISSUE', 'Report an issue')}
        </DialogButton>
      </div>
    </div>
  )
}
export default GameProcess
