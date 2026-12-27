/** Persist original Reroll UI metadata; memscan remains the only results source.
 * A restored result list is ALWAYS reread from Kayon's current native engine.
 */
import { useEffect, useState } from 'react'
import { callable } from '@decky/api'
import { useSnapshot } from 'valtio'
import { $globalState, globalState } from '@/stores/global'
import Backend from '@/lib/backend'
import {uiFuzzyCache} from '@/components/FuzzyScan'

type Saved = {
  appid: number
  pid: number
  scanValue?: string
  scanType?: number
  scanValueError?: boolean
  changeValue?: string
  changeValueError?: boolean
  results_page?: number
  plusToolsOpen?: boolean
  mainTab?: string
  emulatorTab?: string
  fuzzyMode?: boolean
  fuzzyRange?: string
  fuzzyBudget?: number
  route?: number
}
type Loaded = { ok: boolean; state?: Saved | null; live_results?: {
  Count: number; List: string[][]; Round: number; Time: string; CanUndo: boolean
} | null }
const load = callable<[appid: number], Loaded>('malory_load_ui')
const save = callable<[state: Saved], {ok:boolean}>('malory_save_ui')

export function useMalorySession(
  showPlusTools: boolean,
  setShowPlusTools: (open: boolean) => void,
  fuzzyMode: boolean,
  setFuzzyMode: (selected: boolean) => void,
  fuzzyRange: string,
  setFuzzyRange: (value: string) => void,
  mainTab: 'tools'|'search'|'emulator',
  setMainTab: (tab:'tools'|'search'|'emulator')=>void,
  emulatorTab: 'mgba'|'vbam'|'eden',
  setEmulatorTab: (tab:'mgba'|'vbam'|'eden')=>void
): void {
  const snap = useSnapshot(globalState)
  const [loadedFor, setLoadedFor] = useState(0)
  const appid = snap.game?.appid ?? 0
  // Load once per mounted frontend; a different game is handled by the
  // original Reroll setGame() reset path and a new saved session.
  useEffect(() => {
    let cancelled = false
    const restore = async () => {
      if (!appid) return
      try {
        const response = await load(appid)
        if (cancelled || !response.ok) return
        if (!response.state) {
          // No snapshot does not mean the original scanner should be cleared.
          // Keep the native engine authoritative until the user switches process.
          return
        }
        const saved = response.state
        if (saved.pid) {
          // IMPORTANT: SelectGameProcess can reset memscan's native candidates.
          // If the running backend has an active scan, only READ the process
          // metadata; never re-select (and reset) it on a panel remount.
          const hasScan = Boolean(response.live_results && response.live_results.Round > 0)
          const active = hasScan
            ? ((await Backend.GetGameProcesses(appid))?.find(p => p.PID === saved.pid) || (await Backend.GetRunningExecutables(appid))?.find(p => p.PID === saved.pid))
            : await Backend.SelectGameProcess(appid, saved.pid)
          if (cancelled || !active || active.PID !== saved.pid) return
          globalState.process = active
        }
        if (typeof saved.scanType === 'number') globalState.scanType = saved.scanType
        if (typeof saved.scanValue === 'string') globalState.scanValue = saved.scanValue
        if (typeof saved.changeValue === 'string') globalState.changeValue = saved.changeValue
        globalState.scanValueError = Boolean(saved.scanValueError)
        globalState.changeValueError = Boolean(saved.changeValueError)
        // Never show cached scan candidates when native scan state is gone.
        if (response.live_results && response.live_results.Round > 0) {
          $globalState.setResults(response.live_results)
          if (typeof saved.results_page === 'number') {
            $globalState.setResultsCurrentPage(saved.results_page)
          }
        }
        if (typeof saved.route === 'number' && [0, 1].includes(saved.route)) globalState.route = saved.route
        if (typeof saved.fuzzyMode === 'boolean') {
          const mode = Boolean(saved.fuzzyMode)
          setFuzzyMode(mode)
          uiFuzzyCache.selected = mode
        }
        if (typeof saved.fuzzyRange === 'string' && ['any','0-9999','0-999999'].includes(saved.fuzzyRange)) {
          setFuzzyRange(saved.fuzzyRange)
          uiFuzzyCache.range = saved.fuzzyRange
        }
        if ([512,2048,4096].includes(Number(saved.fuzzyBudget))) uiFuzzyCache.budget=Number(saved.fuzzyBudget)
        const restored = saved.mainTab
        if (restored==='tools'||restored==='search'||restored==='emulator') setMainTab(restored)
        else if(saved.toolsTab==='mGBA'||saved.toolsTab==='VBA-M') {
          setMainTab('emulator');setEmulatorTab(saved.toolsTab==='VBA-M'?'vbam':'mgba')
        } else setShowPlusTools(Boolean(saved.plusToolsOpen))
        if(saved.emulatorTab==='mgba'||saved.emulatorTab==='vbam'||saved.emulatorTab==='eden') setEmulatorTab(saved.emulatorTab)
      } catch (err) {
        // Original Reroll must remain functional if the extension fails.
        console.warn('Malory session restore unavailable', err)
      } finally {
        if (!cancelled) setLoadedFor(appid)
      }
    }
    void restore()
    return () => {cancelled = true}
  }, [appid])

  useEffect(() => {
    if (!appid || loadedFor !== appid) return
    const state: Saved = {
      appid,
      pid: snap.process?.PID ?? 0,
      scanValue: snap.scanValue,
      scanType: snap.scanType,
      scanValueError: snap.scanValueError,
      changeValue: snap.changeValue,
      changeValueError: snap.changeValueError,
      results_page: snap.results_page,
      plusToolsOpen: showPlusTools,
      mainTab,
      emulatorTab,
      fuzzyMode,
      fuzzyRange,
      fuzzyBudget:uiFuzzyCache.budget,
      route: snap.route,
    }
    // Save immediately when a tab/mode changes. The former 450 ms debounce
    // dropped the final tab choice when Decky unmounted the panel quickly.
    void save(state).catch(e => console.warn('Malory save', e))
  }, [loadedFor, appid, snap.process?.PID, snap.scanValue, snap.scanType,
      snap.scanValueError, snap.changeValue, snap.changeValueError,
      snap.results_page, snap.results?.Round, snap.route, showPlusTools, fuzzyMode, fuzzyRange, mainTab, emulatorTab])
}
