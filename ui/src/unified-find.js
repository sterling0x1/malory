// Shared Find panel: system selection changes the backend, not the workflow.
// Uses the v1 target registry exclusively; no per-emulator UI implementations.
// The same controller components are used on PC, GBA, Switch and 3DS.
import { $globalState, callable, DigitRoller, IsValueValid, GamepadButton } from './engine.js';
import { Btn, Grid, Label, Note, Seg, Status, TypePicker } from './kit';
import { buildRunning } from './running-now.js';

const h = SP_REACT.createElement;
const { useState, useEffect, useRef } = SP_REACT;
const callTarget = callable('malory_target');
const nativeScanProgress = callable('native_scan_progress');
const cancelNative = callable('native_scan_cancel');
const nativeProbe = callable('native_probe');

// The scan and bound process survive Decky QAM remounts. Every request still
// validates the opaque binding server-side; stale sessions cannot write.
const cache = Object.create(null);
/** Tester reset: forget every bound token, scan and result the Find page remembers. */
export function resetUnifiedFindState() { for (const key of Object.keys(cache)) delete cache[key]; }
const FALLBACK_TARGETS = [
  { id: 'native', name: 'PC / Proton', scan_modes: ['exact', 'unknown'], unified_channels: ['scan'] },
  { id: 'mgba', name: 'mGBA', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan'] },
  { id: 'vbam', name: 'VBA-M', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan'] },
  { id: 'melonds', name: 'melonDS', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'debug'] },
  { id: 'duckstation', name: 'DuckStation', system: 'PS1', architecture: 'MIPS R3000A',
    scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'debug'] },
  { id: 'pcsx2', name: 'PCSX2', system: 'PS2', architecture: 'MIPS R5900 (Emotion Engine)',
    scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'debug'] },
  { id: 'mesen-nes', name: 'Mesen / NES preview', system: 'NES', scan_modes: ['exact', 'unknown'], unified_channels: ['scan'] },
  { id: 'retroarch', name: 'RetroArch', system: 'Multi', scan_modes: ['exact', 'unknown'], unified_channels: ['scan'] },
  { id: 'xemu', name: 'xemu / Xbox', system: 'Xbox', architecture: 'Pentium III (x86)',
    scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan'] },
  { id: 'eden', name: 'Eden / Switch', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan'] },
  { id: 'azahar', name: 'Azahar / 3DS', scan_modes: ['exact', 'unknown'], unified_channels: ['scan'] },
  { id: 'rpcs3', name: 'RPCS3 / PS3', system: 'PS3', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'debug'] },
  { id: 'ppsspp', name: 'PPSSPP / PSP', system: 'PSP', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'debug'] },
  { id: 'rmg', name: 'RMG / N64', system: 'N64', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'memory'] },
  { id: 'cemu', name: 'Cemu / Wii U', system: 'Wii U', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'memory'] },
  { id: 'dolphin', name: 'Dolphin / GameCube · Wii', system: 'GameCube / Wii', scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'memory'] },
];
export const UNIFIED_TARGETS = [
  { id: 'native', label: 'PC' }, { id: 'mgba', label: 'mGBA' },
  { id: 'vbam', label: 'VBA-M' }, { id: 'melonds', label: 'DS' },
  { id: 'duckstation', label: 'PS1' }, { id: 'pcsx2', label: 'PS2' }, { id: 'xemu', label: 'Xbox' }, { id: 'eden', label: 'Switch' },
  { id: 'azahar', label: '3DS' }, { id: 'rpcs3', label: 'PS3' }, { id: 'ppsspp', label: 'PSP' },
  { id: 'rmg', label: 'N64' }, { id: 'cemu', label: 'Wii U' }, { id: 'dolphin', label: 'GC / Wii' }, { id: 'mesen-nes', label: 'NES preview' }, { id: 'retroarch', label: 'RetroArch' },
];
// Simple view (default): one Running-now list, the platform follows the chosen process. Full view: the old
// System selector. The choice is remembered in the browser; storage can be unavailable, so every access is guarded.
const VIEW_KEY = 'malory.findView', LAST_PC_KEY = 'malory.lastPc';
const store = {
  get(key) { try { return localStorage.getItem(key) || ''; } catch { return ''; } },
  set(key, value) { try { localStorage.setItem(key, value); } catch { /* optional convenience */ } },
};
let simpleView = store.get(VIEW_KEY) !== 'full';
export const isSimpleFind = () => simpleView;
const setSimpleView = on => { simpleView = on; store.set(VIEW_KEY, on ? 'simple' : 'full'); };
let pendingBind = null;          // set when a Running-now row on another platform is tapped; consumed after the remount
let pickerOpenFlag = false;      // the original PC process picker, opened from Simple view
let discoveredTargets = UNIFIED_TARGETS;
export function getUnifiedTargets() { return discoveredTargets; }

const TYPES = ['u8', 'u8', 'u16', 'u32', 'u64', 'f32', 'f64'];
const TYPE_CHIP = ['', 'i8', 'i16', 'i32', 'i64', 'f32', 'f64'];
const TYPE_WIDTH = [0, 1, 2, 4, 8, 4, 8];
const RULES = [
  { id: 'exact', label: 'Exact' }, { id: 'increased', label: '↑' },
  { id: 'decreased', label: '↓' }, { id: 'changed', label: 'Changed' },
  { id: 'unchanged', label: 'Same' },
];
// Work with decimal strings so padded digits and 64-bit amounts compare exactly.
const amount = input => {
  const str = String(input ?? '').trim();
  return /^\d+$/.test(str) ? str.replace(/^0+(?=\d)/, '') : null;
};
const errorOf = r => String(r?.error || 'The target backend did not respond');
const readState = target => cache[target] || {
  token: '', pid: 0, boundAppid: 0, scanActive: false, type: 3, mode: 'exact', rule: 'exact',
  value: '', result: null, selected: null, editValue: '',
};
export function getUnifiedBinding(target) {
  const state = cache[target];
  return state?.token ? { token: state.token, pid: state.pid } : null;
}

export function clearUnifiedScan(target, token) {
  const state = cache[target];
  if (state?.token === token) Object.assign(state, {
    scanActive: false, result: null, selected: null, editValue: '', undoDepth: 0,
  });
}

// An address sheet temporarily replaces Find at the shell level. Update the
// saved scan before returning so edits are reflected without resetting the
// candidate set or forcing the user to scan again.
export function updateUnifiedResultAfterEdit(target, address, index, value, fresh) {
  const state = cache[target];
  if (!state) return;
  if (Array.isArray(fresh?.rows)) state.result = fresh;
  else if (Array.isArray(state.result?.rows)) {
    const wanted = String(address || '').toLowerCase();
    state.result = { ...state.result, rows: state.result.rows.map((row, i) =>
      (target === 'native' ? i === index : String(row.address || '').toLowerCase() === wanted)
        ? { ...row, previous: row.value, value } : row) };
  }
  state.recent = [{address, value, before: state.selected?.value ?? '—'}, ...(state.recent || [])].slice(0,8);
  state.selected = null;
  state.editValue = '';
}

/** One identical search workflow irrespective of the selected guest system. */
function sameReading(a,b,type) {
  if (a == null || b == null) return false;
  if (type === 5 || type === 6) {
    const convert = type === 5 ? Math.fround : Number;
    return Number.isFinite(convert(a)) && convert(a) === convert(b);
  }
  try { return BigInt(a) === BigInt(b); } catch { return false; }
}

export function UnifiedFind({ target, onTargetChange, onNav, onBusyChange, onSessionChange, onGameChange, rpc = callTarget, appid, onInspect, onDebug, onOpenActions }) {
  const initial = readState(target);
  const [pairOpen,setPairOpen] = useState(false);
  const [pairValues,setPairValues] = useState({A:'',B:''});
  const [pairKind,setPairKind] = useState('u32');
  const [recovery,setRecovery] = useState(null);
  const recoveryRef = useRef(null);
  const remember = value => { recoveryRef.current=value; setRecovery(value); };
  const [preset, setPreset] = useState(null);
  const [advanced, setAdvanced] = useState(false);
  useEffect(() => {
    const toggle = () => setAdvanced(v => !v);
    window.addEventListener?.('malory-history', toggle);
    return () => window.removeEventListener?.('malory-history', toggle);
  }, []);
  const [comparison, setComparison] = useState('');
  const [low, setLow] = useState('');
  const [high, setHigh] = useState('');
  const [percent, setPercent] = useState('-10');
  const [filter, setFilter] = useState('');
  const [live, setLive] = useState(store.get('malory.liveResults') !== 'off');
  const refreshing = useRef(false);
  const [budget, setBudget] = useState(store.get('malory.budget') || '256');
  const [recent, setRecent] = useState(initial.token ? initial.recent || [] : []);
  const [slots, setSlots] = useState([]);
  const [onlyChanged, setOnlyChanged] = useState(false);
  const [catalog, setCatalog] = useState(FALLBACK_TARGETS);
  const [processes, setProcesses] = useState([]);
  const [processIndex, setProcessIndex] = useState(0);
  const [processOpen, setProcessOpen] = useState(false);
  const [simple, setSimple] = useState(simpleView);
  const [running, setRunning] = useState([]);
  const [manualOpen, setManualOpen] = useState(false);
  const [manualPid, setManualPid] = useState('');
  const [detectionReport, setDetectionReport] = useState(null);
  const [pickerOpen, setPickerOpenState] = useState(pickerOpenFlag);
  const [changeOpen, setChangeOpen] = useState(false);
  const setPickerOpen = v => { pickerOpenFlag = v; setPickerOpenState(v); };
  const [token, setToken] = useState(initial.token);
  const [boundPid, setBoundPid] = useState(initial.pid);
  const [boundAppid, setBoundAppid] = useState(initial.boundAppid || 0);
  const [game, setGame] = useState(initial.game || null);
  const gameId = g => String(g?.product_code || g?.title_id || g?.serial || g?.code || '').trim();
  const recoverable = ['pcsx2','xemu','mgba','vbam','melonds','duckstation'].includes(target) && gameId(game);
  useEffect(()=>{remember(null);},[target,appid]);
  const [scanActive, setScanActive] = useState(initial.scanActive);
  const [type, setType] = useState(initial.type);
  const [undoDepth, setUndoDepth] = useState(initial.undoDepth || 0);
  const [mode, setMode] = useState(initial.mode);
  const [rule, setRule] = useState(initial.rule);
  const [value, setValue] = useState(initial.value);
  const [result, setResult] = useState(initial.result);
  const [selected, setSelected] = useState(initial.selected);
  const [editValue, setEditValue] = useState(initial.editValue);
  const [busy, setBusy] = useState(false);
  const [scanning, setScanning] = useState(false);
  const stopRef = useRef(false);
  useEffect(() => () => { stopRef.current = true; }, []);
  const [notice, setNotice] = useState('');
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const candidate = processes[processIndex];
  const [engineProgress, setEngineProgress] = useState('');
  const [refiningDisk, setRefiningDisk] = useState(false);
  const [probe, setProbe] = useState(null);
  // Backend scan progress is read without the scan lock, so it keeps updating while a first scan is running.
  useEffect(() => {
    if (!busy || target !== 'native') { setEngineProgress(''); setRefiningDisk(false); return undefined; }
    let alive = true;
    const tick = async () => {
      try {
        const p = await nativeScanProgress();
        if (!alive || !p || p.state !== 'running') return;
        const gib = n => ((n || 0) / 1073741824).toFixed(1);
        setRefiningDisk(p.stage === 'refine');
        const action = p.stage === 'reserve' ? 'Reserving disk space' : p.stage === 'refine' ? 'Refining snapshot' : p.storage === 'disk' ? 'Taking snapshot' : 'Scanning';
        setEngineProgress(`${action} ${p.done_pieces || 0}/${p.pieces || '?'} regions · ${gib(p.done_bytes)}/${gib(p.total_bytes)} GiB · ${Math.round(p.elapsed || 0)}s`
          + ((p.idle_for || 0) > 5 ? ` · region at ${p.current_base} (${p.current_mib} MiB) busy ${Math.round(p.idle_for)}s` : ''));
      } catch (e) { /* progress is best-effort */ }
    };
    const timer = setInterval(tick, 700);
    return () => { alive = false; clearInterval(timer); };
  }, [busy, target]);
  useEffect(() => { onBusyChange?.(busy); return () => onBusyChange?.(false); }, [busy, onBusyChange]);
  useEffect(() => { onSessionChange?.(target, token ? boundPid : 0); }, [target, token, boundPid, onSessionChange]);
  useEffect(() => { onGameChange?.(target, token ? game : candidate?.game || null); },
    [target, token, game, candidate?.game, onGameChange]);

  useEffect(() => {
    Object.assign(cache[target] || (cache[target] = {}),
      { token, pid: boundPid, boundAppid, game, scanActive, type, mode, rule, value, result, selected, editValue, undoDepth });
  }, [target, token, boundPid, boundAppid, game, scanActive, type, mode, rule, value, result, selected, editValue, undoDepth]);

  useEffect(() => {
    if (!token) {
      setRecent([]); setSlots([]); setFilter(''); setOnlyChanged(false);
      if (cache[target]) cache[target].recent = [];
      return;
    }
    if (target === 'native') return;
    let cancelled = false;
    const code = x => x?.product_code || x?.title_id || x?.serial || x?.code;
    let lastCode = code(game);
    const readTitle = async () => {
      try {
        const r = await rpc('request', { target, token, channel: 'scan', command: 'status', params: {} });
        if (cancelled) return;
        if (r?.ok) {
          const current = r.result?.game;
          if (lastCode && code(current) && lastCode !== code(current)) {
              remember(null);
              setScanActive(false); setResult(null); setSelected(null); setUndoDepth(0);
              setRecent([]); setSlots([]); setNotice('Game changed. Start a new scan.');
              if (cache[target]) cache[target].recent = [];
          }
          lastCode = code(current) || lastCode;
          setGame(current || null);
        }
        else if (/session is no longer|process exited|process.*restarted|Mesen game changed|Load a NES game/i.test(String(r?.error || ''))) {
          if (!/process exited|process.*restarted/i.test(r.error)) remember(null);
          setToken(''); setBoundPid(0); setGame(null); setScanActive(false); setResult(null);
          setSelected(null); setEditValue(''); setUndoDepth(0); setNotice(errorOf(r));
        }
      } catch { /* Temporary discovery failures must not drop a valid scan. */ }
    };
    void readTitle();
    const timer = setInterval(() => { void readTitle(); }, 8000);
    return () => { cancelled = true; clearInterval(timer); };
  }, [target, token, rpc]);

  useEffect(() => {
    // appid 0 means Steam no longer reports a game (launcher ended, menu, other apps); the bound process is checked
    // by the backend on every request, so only a different, real Steam game drops the binding.
    if (target !== 'native' || !token || !appid || boundAppid === appid) return;
    // The launcher switched Steam AppID while the previous game process kept
    // running. Never show its old hits under the new game's header.
    void rpc('release', { target, token }).catch(() => {});
    setToken(''); setBoundPid(0); setBoundAppid(0);
    setGame(null); setScanActive(false); setResult(null); setSelected(null); setUndoDepth(0);
    setNotice('Steam game changed. Choose and bind the new process.');
  }, [target, token, boundAppid, appid, rpc]);

  const ask = async (action, args) => {
    const r = await rpc(action, args);
    if (!r?.ok) throw Error(errorOf(r));
    return r.result || {};
  };
  const run = async (task) => {
    if (busy) return;
    setBusy(true); setNotice('');
    try { await task(); }
    catch (e) {
      const message = String(e?.message || e);
      if (/session is no longer|process exited|process.*restarted|Bind the game again|different process/i.test(message)) {
        if (!/process exited|process.*restarted/i.test(message)) remember(null);
        setToken(''); setBoundPid(0); setGame(null); setScanActive(false); setResult(null); setSelected(null); setUndoDepth(0);
      }
      setNotice(message);
    } finally { setBusy(false); }
  };

  const refresh = async () => run(async () => {
    const labelOf = id => getUnifiedTargets().find(x => x.id === id)?.label || id;
    const pick = state => (state?.processes || []).filter(p => p && p.kind !== 'helper' && Number(p.pid ?? p.PID) > 1);
    let choices;
    if (simpleView) {
      // Read-only look at every platform at once; nothing is bound until a row is chosen.
      const ids = catalog.map(t => t.id).filter(Boolean);
      const results = [];
      const failures = [];
      await Promise.all(ids.map(async id => {
        let timer;
        try {
          const r = await Promise.race([
            rpc('discover', { target: id, appid }),
            new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('discovery timed out')), 6500); }),
          ]);
          if (!r?.ok) failures.push(labelOf(id) + ': ' + (r?.error || 'discovery failed'));
          results.push({ target: id, processes: r?.ok ? pick(r.result) : [] });
        } catch (error) {
          failures.push(labelOf(id) + ': ' + String(error?.message || error));
          results.push({ target: id, processes: [] });
        } finally {
          clearTimeout(timer);
          if (alive.current) setRunning(buildRunning(results, labelOf, store.get(LAST_PC_KEY)));
        }
      }));
      if (!alive.current) return;
      if (failures.length) setNotice('Discovery: ' + failures.join(' · ') + '. Refresh to retry.');
      choices = (results.find(r => r.target === target) || { processes: [] }).processes;
    } else {
      const state = await ask('discover', { target, appid });
      choices = pick(state);
    }
    setProcesses(choices);
    const old = choices.findIndex(p => Number(p.pid ?? p.PID) === boundPid);
    setProcessIndex(old >= 0 ? old : 0);
    const want = pendingBind && pendingBind.target === target ? pendingBind : null;
    if (want) {
      pendingBind = null;
      const at = choices.findIndex(p => Number(p.pid ?? p.PID) === want.pid);
      if (at >= 0) { setProcessIndex(at); await bindCore(want.pid, choices[at]); return; }
      setNotice('That process has just closed. Refresh and choose again.');
      return;
    }
    if (!token && recovery && recovery === recoveryRef.current && recovery.target === target &&
        recovery.appid === appid && alive.current && !manualOpen && !pickerOpen) {
      const matches = choices.filter(p => gameId(p.game) === recovery.code);
      if (matches.length === 1) {
        const p = matches[0];
        await bindCore(Number(p.pid ?? p.PID),p,recovery.code);
        return;
      }
      setNotice(matches.length ? 'Multiple matches. Choose a process manually.' : 'Waiting for '+recovery.code);
      return;
    }
    if (!choices.length && !simpleView) setNotice('No running process for ' + target + '. Launch a game and Refresh.');
  });
  useEffect(() => {
    let cancelled = false;
    rpc('catalog', {}).then(r => {
      if (!cancelled && r?.ok && Array.isArray(r.result?.targets)) {
        const supported = r.result.targets.filter(t => t.unified_channels?.includes('scan'));
        if (supported.length) {
          discoveredTargets = supported.map(t => ({ id: t.id,
            label: UNIFIED_TARGETS.find(x => x.id === t.id)?.label || t.name || t.id }));
          setCatalog(supported);
        }
      }
    }).catch(() => {});
    return () => { cancelled = true; };
  }, [rpc]);
  useEffect(() => { void refresh(); }, [target, appid]);
  useEffect(() => {
    if (token || busy || (!simple && !recovery) || manualOpen || pickerOpen) return;
    const timer = setInterval(() => {
      if (typeof document !== 'undefined' && !document.hidden && document.hasFocus?.()) void refresh();
    }, 12000);
    return () => clearInterval(timer);
  }, [target, appid, token, busy, simple, manualOpen, pickerOpen,recovery]);
  useEffect(()=>{ if (!token && recovery) void refresh(); },[token,recovery]);

  const spec = catalog.find(t => t.id === target) || FALLBACK_TARGETS.find(t => t.id === target);
  const modes = (spec?.scan_modes || ['exact', 'unknown']).map(id => ({
    id, label: id === 'exact' ? 'Known' : id === 'unknown' ? 'Unknown' : 'XOR',
  }));
  const candidatePid = Number(candidate?.pid ?? candidate?.PID ?? 0);
  const processName = candidate?.name || candidate?.Name || candidate?.exe || 'Executable';
  const selectedMode = modes.some(x => x.id === mode) ? mode : 'exact';
  // PC Auto/XOR run on Malory's own engine (pageable, address-based, every refine rule); plain PC scans on memscan.
  const pcEngine = target === 'native' && Boolean(result?.backend_result?.pc_engine);
  const rules = target === 'native' && !pcEngine
    ? RULES.filter(x => selectedMode === 'unknown' ? x.id !== 'exact' : x.id === 'exact') : RULES;
  const selectedRule = rules.some(x => x.id === rule) ? rule : (rules.find(x => x.id === 'changed') || rules[0]).id;
  const count = result?.count ?? null;
  const rows = Array.isArray(result?.rows) ? result.rows : [];
  const pages = Number(result?.pages) || 1;
  const page = Number(result?.page) || 1;
  const canPage = target !== 'native' || pcEngine;
  const normalInput = !scanActive ? selectedMode !== 'unknown' : selectedRule === 'exact' || mode === 'xor';
  const widthUnsupported = false;
  // Every engine keeps undo levels now (Switch and 3DS since alpha.43); the backend reports the depth.
  const canUndo = true;
  const depthFrom = (data, fallback) => { const d = data?.backend_result?.undo_depth; return typeof d === 'number' ? d : fallback; };
  // GBA/DS/PS1 only hold unsigned 8/16/32-bit values, so they get an Auto type that
  // searches all three widths at once instead of the full numeric picker.
  const intOnly = target === 'mgba' || target === 'vbam' || target === 'melonds' || target === 'duckstation' || target === 'pcsx2' || target === 'xemu';
  // alpha.72: PS2 and Xbox games keep many values (health, stamina, timers) as 32-bit floats.
  const floatOk = target === 'pcsx2' || target === 'xemu';
  const nes = target === 'mesen-nes';
  // RetroArch (alpha.40): whole numbers of 8, 16 or 32 bits, in the console's own byte order; Find and edits only.
  const ra = target === 'retroarch';
  const autoOk = !nes && !ra;     // every engine: guests, Switch, 3DS and PC (Malory's own engine for PC Auto)
  const preferredType = nes ? 1 : ra ? ([1, 2, 3].includes(type) ? type : 1) : intOnly ? ([1, 2, 3, 7].includes(type) || (floatOk && type === 5) ? type : 7) : type === 7 && !autoOk ? 3 : type;
  // Keep the preferred type when returning to Known, but only offer valid choices.
  const allowedType = id => !(id === '7' && selectedMode === 'xor') &&
    !(floatOk && id === '5' && selectedMode === 'xor');
  const effType = allowedType(String(preferredType)) ? preferredType : 3;
  const valType = effType === 7 ? 3 : effType;
  const extra = floatOk && effType !== 7 && selectedMode !== 'xor' &&
    (scanActive ? selectedRule === 'exact' : selectedMode === 'exact');
  const compare = extra && (comparison !== 'rounded' || effType === 5) &&
    (comparison !== 'percent' || scanActive) ? comparison : '';
  const needsValue = normalInput && (!compare || compare === 'rounded');
  const BITS_TYPE = { 8: 1, 16: 2, 32: 3 };
  // Only Auto has mixed-width integer results. A 32-bit float stays a float.
  const rowType = row => effType === 7 ? (BITS_TYPE[row?.bits] || valType) : valType;
  const selType = rowType(selected);

  const bindCore = async (pid, info0, expectedCode) => {
    remember(null);
    setPairOpen(false); setPairValues({A:'',B:''});
    if (!pid) throw Error('Choose an emulator/game process first');
    const info = await ask('bind', { target, pid, ...(expectedCode ? {expected_code:expectedCode} : {}), ...(target === 'native' ? { appid } : {}) });
    setToken(info.token); setBoundPid(pid);
    setRecent([]); setFilter(''); setOnlyChanged(false); setComparison(''); setSlots([]);
    if (cache[target]) cache[target].recent = [];
    setProcessOpen(false);
    setBoundAppid(target === 'native' ? appid : 0);
    setGame(null); setScanActive(false); setResult(null); setSelected(null); setUndoDepth(0);
    if (target === 'native') {
      const proc = info0 || processes.find(p => Number(p.pid ?? p.PID) === pid);
      const name = proc ? (proc.name || proc.Name || proc.Comm || proc.exe || '') : '';
      if (name) store.set(LAST_PC_KEY, String(name));
      $globalState.adoptUnifiedProcess({ ...(proc || {}), PID: pid, AppID: appid }, appid);
    }
    setNotice('Bound to PID ' + pid + '. Ready to scan.');
    return info.token;
  };
  const bind = () => run(() => bindCore(candidatePid));
  // Simple view: one tap on a Running-now row selects the platform and binds it.
  const chooseRunning = entry => {
    if (busy) return;
    if (entry.target === target) {
      const at = processes.findIndex(p => Number(p.pid ?? p.PID) === entry.pid);
      if (at >= 0) setProcessIndex(at);
      void run(() => bindCore(entry.pid, processes[at]));
    } else { pendingBind = { target: entry.target, pid: entry.pid }; pickerOpenFlag = false; onTargetChange?.(entry.target); }
  };
  const request = (channel, command, params = {}) => ask('request',
    { target, token, channel, command, params });
  // This check never repeats a write. Keep it separate from the editor
  // digits and the scan baseline. A new selection or operation cancels it.
  const [check, setCheck] = useState(null);
  const [reading, setReading] = useState('');
  const currentValue = target === 'native' && selected && rows[selected.index]?.address === selected.address
    ? rows[selected.index].value : selected?.value;
  const checking = check && check.row === selected && check.token === token && !busy;
  useEffect(() => {
    if (!checking) return;
    let stopped = false, timer;
    const delays = [250, 1000, 3000];
    const start = Date.now();
    const sample = async i => {
      if (stopped) return;
      if (typeof document !== 'undefined' && document.hidden) {
        setReading('Check interrupted while hidden');
        return;
      }
      let message;
      try {
        const data = await request('scan','live',{page:check.page});
        if (stopped) return;
        const fresh = data.rows?.[check.row.index];
        if (!fresh || fresh.address !== check.row.address || fresh.bits !== check.row.bits ||
            Number(data.page || 1) !== check.page || fresh.value == null || String(fresh.value).trim()==='')
          throw Error('Result unavailable');
        message = sameReading(fresh.value,check.expected,check.type) ? 'Still matches' :
          sameReading(fresh.value,check.before,check.type) ? 'Reverted' : 'Changed';
        message += ' · '+fresh.value;
        setResult(old => {
          if (stopped || old?.rows?.[check.row.index]?.address !== fresh.address) return old;
          return {...old,rows:old.rows.map((row,n)=>n!==check.row.index ? row :
            {...row,value:fresh.value,changed:!sameReading(fresh.value,check.expected,check.type)})};
        });
      } catch {
        if (stopped) return;
        message = 'Could not read this result';
      }
      setReading(message+' · '+((Date.now()-start)/1000).toFixed(2)+' s');
      if (i+1<delays.length) timer=setTimeout(()=>sample(i+1), Math.max(0,delays[i+1]-(Date.now()-start)));
    };
    timer=setTimeout(()=>sample(0), delays[0]);
    return ()=>{ stopped=true; clearTimeout(timer); };
  }, [checking,check]);
  const hasResults = Boolean(scanActive && token && count > 0 && count < 100 && rows.length);
  const paused = Boolean(busy || scanning || selected);
  const missingNative = scanActive && token && target === 'native' && !pcEngine &&
    count > 0 && count < 100 && !rows.length;
  const matchesFilter = row => (!onlyChanged || row.changed) &&
    (!filter || (filter.startsWith('=') ? amount(row.value) === amount(filter.slice(1)) && amount(row.value) != null
       : (String(row.address)+' '+row.value).toLowerCase().includes(filter.toLowerCase())));
  // Summarise distinct new amounts without sorting the index-based result list.
  const amounts = new Map();
  if (hasResults && !paused && result?.scanAmount != null && !filter && !onlyChanged) {
    for (const row of rows) {
      const now = amount(row.value);
      if (now != null && now !== result.scanAmount && IsValueValid(now, valType))
        amounts.set(now, (amounts.get(now) || 0) + 1);
    }
  }
  const choices = [...amounts].sort((a,b) => b[1] - a[1]).slice(0,3);
  const retryRows = () => run(async () => {
    const fresh = await request('scan', 'live', {page: 1});
    if (!fresh.rows?.length || Number(fresh.count) !== Number(count))
      throw Error('No address list returned. Enter the new balance and choose Next scan.');
    setResult(old => ({...old, rows:fresh.rows}));
  });
  useEffect(() => {
    if (!live || !hasResults || paused) return;
    let stopped = false;
    const hidden = () => typeof document !== 'undefined' && document.hidden;
    const key = r => (r.address ?? r.offset) + '/' + (r.bits ?? '');
    const timer = setInterval(async () => {
      if (refreshing.current || stopped || hidden()) return;
      refreshing.current = true;
      try {
        const data = await request('scan', 'live', { page });
        if (stopped || hidden()) return;
        if (!Array.isArray(data.rows) || Number(data.page || 1) !== page ||
            Number(data.count) !== Number(count) || data.rows.length !== rows.length ||
            data.rows.some((r, i) => key(r) !== key(rows[i]) || r.value == null))
          throw Error('Results changed or unreadable. Refresh the scan.');
        // Keep the original row order, native edit indices and scan metadata.
        // Preserve the last distinct value in Was between consecutive ticks.
        setResult(old => {
          if (stopped || !old?.rows || old.rows.length !== data.rows.length) return old;
          let dirty = false;
          const updated = old.rows.map((r, i) => {
            const fresh = data.rows[i];
            if (key(r) !== key(fresh)) return r;
            const changed = String(r.value) !== String(fresh.value);
            if (!changed && !r.changed) return r;
            dirty = true;
            return { ...r, ...(target === 'eden' ? { scanValue: r.scanValue ?? r.value } : {}),
              value: fresh.value, previous: changed ? r.value : r.previous, changed };
          });
          return dirty ? { ...old, rows: updated } : old;
        });
      } catch (e) {
        if (!stopped) {
          setLive(false); setOnlyChanged(false);
          setNotice('Live refresh stopped · ' + errorOf({ error: e.message }));
        }
      } finally { refreshing.current = false; }
    }, 1500);
    return () => { stopped = true; clearInterval(timer); };
  }, [live, paused, hasResults, token, count, page, target, rows.length]);
  useEffect(() => {
    if (!advanced || !floatOk || !token) return;
    let done = false;
    request('scan', 'history').then(data=>{
      if (!done && data.backend_result?.slots) setSlots(data.backend_result.slots);
    }).catch(()=>{});
    return () => { done = true; };
  }, [advanced, token, target]);
  const snapshot = (action, slot) => run(async () => {
    const data = await request('scan', action, { slot, budget: Number(budget) });
    if (data.backend_result?.slots) setSlots(data.backend_result.slots);
    if (action === 'restore') {
      const raw = data.backend_result;
      setMode(raw.mode); setType(raw.auto ? 7 : raw.float ? 5 : BITS_TYPE[raw.bits]);
      setRule('changed'); setResult(data); setScanActive(true); setSelected(null); setUndoDepth(0);
      setComparison(''); setFilter(''); setOnlyChanged(false);
    }
    setNotice((action === 'restore' ? 'Restored ' : 'Saved ') + 'slot ' + slot);
  });
  const history = steps => run(async () => {
    for (let n = 0; n < steps; n++) {
      const data = await request('scan', 'undo');
    setFilter(''); setOnlyChanged(false);
      setSelected(null); setResult(data); setUndoDepth(depthFrom(data, undoDepth - n - 1));
    }
    setNotice('Restored the earlier scan. Later steps were discarded.');
  });
  // Eden scans its multi-GB backing memory in windows. Keep going until everything is covered (or Stop),
  // exactly like the old Switch screen; a single window usually contains none of the hits.
  const edenSummary = b => {
    const covered = `${b.scan_cursor_mib || 0}/${b.scan_total_mib || 0} MiB covered`;
    if (b.scan_xor_storage_limit || b.scan_baseline_storage_limit)
      return 'Temporary baseline storage limit reached · partial coverage. Free disk space to scan more.';
    if (b.scan_more) return `${(b.scan_count || 0).toLocaleString()} candidates · ${covered}`;
    if (b.scan_kind === 'exact' && !b.scan_count)
      return 'Whole Switch memory covered · no matches for this value and type. Try another width or Unknown scan.';
    if (b.scan_kind === 'xor' && b.scan_round === 1) return 'XOR baseline ready. Change the value in-game, enter the new amount, then Next scan.';
    if (b.scan_kind === 'unknown' && b.scan_round === 1) return 'Baseline captured. Change the value in-game, then refine.';
    return `${(b.scan_count || 0).toLocaleString()} candidates · ${covered}` +
      (b.scan_hits_hidden ? ' · refine below 100 to show addresses' : '');
  };
  const monitorEden = async first => {
    let data = first, stopSent = false;
    stopRef.current = false; setScanning(true);
    try {
      for (;;) {
        const b = data.backend_result || {};
        if (!b.scan_auto_running) {
          if (b.scan_auto_error) throw Error(b.scan_auto_error);
          break;
        }
        if (stopRef.current && !stopSent) { stopSent = true; await request('scan', 'auto_stop', {}); }
        setNotice(edenSummary({ ...b, scan_more: true }) + (stopSent ? ' · stopping…' : ' · fast scan'));
        await new Promise(resolve => setTimeout(resolve, 250));
        data = await request('scan', 'auto_status', {});
        setResult(data);
      }
    } finally { setScanning(false); }
    return data;
  };
  const continueEden = async (first, params) => {
    let data = first;
    stopRef.current = false; setScanning(true);
    try {
      while (!stopRef.current) {
        const b = data.backend_result || {};
        if (b.scan_xor_storage_limit || b.scan_baseline_storage_limit) break;
        let command = null, args = null;
        if (b.scan_more) { command = 'more'; args = { budget_mib: 256 }; }
        else if (b.scan_xor_refining || b.scan_unknown_refining) { command = 'next'; args = { ...params, budget_mib: 256 }; }
        else break;
        setNotice(edenSummary(b) + ' · working…');
        data = await request('scan', command, args);
        setResult(data); setSelected(null);
      }
    } finally { setScanning(false); }
    return data;
  };
  const scan = () => run(async () => {
    if (!token) throw Error('Select a process first');
    if (target === 'native' && appid && boundAppid !== appid)
      throw Error('Steam game changed. Bind its process again.');
    if (widthUnsupported) throw Error('GBA/DS/PS1 scans support 8, 16 and 32-bit unsigned values');
    if (compare === 'range' && (!low.trim() || !high.trim() || !Number.isFinite(Number(low)) || !Number.isFinite(Number(high)) || Number(low)>Number(high)))
      throw Error('Enter minimum and maximum in ascending order');
    if (compare === 'percent' && (!Number.isFinite(Number(percent)) || !Number(percent)))
      throw Error('Enter a nonzero percentage');
    if (needsValue && (!value || !IsValueValid(value, valType)))
      throw Error('Enter a valid number for this value type');
    const command = scanActive ? 'next' : 'first';
    const refinement = mode === 'xor' ? 'xor' : selectedRule;
    const params = {
      value_type: effType === 7 ? 'auto' : (TYPES[effType] || 'u32'),
      mode: scanActive ? refinement : selectedMode,
      value: needsValue ? value : '',
      ...(compare ? { comparison: compare, low, high, percent } : {}),
    };
    const fastExact = target === 'eden' && command === 'first' && selectedMode === 'exact';
    let data = await request('scan', command, target === 'eden' && command === 'first'
      ? { ...params, ...(fastExact ? { auto: true } : { budget_mib: 256 }) } : params);
    if (target === 'native' && !data.backend_result?.pc_engine && selectedMode === 'exact' && valType <= 4)
      data = { ...data, scanAmount: amount(value) };
    setResult(data); setScanActive(true); setSelected(null);
    setComparison(''); setFilter(''); setOnlyChanged(false);
    setUndoDepth(depth => command === 'next' ? depthFrom(data, Math.min(depth + 1, target === 'native' ? 1 : 6)) : 0);
    if (fastExact) {
      // Exact first scans run on the backend's fast mmap/AVX2 worker; this only polls progress.
      data = await monitorEden(data);
      setResult(data);
      setNotice(edenSummary(data.backend_result || {}) + (stopRef.current ? ' · stopped' : ''));
    } else if (target === 'eden') {
      data = await continueEden(data, params);
      setResult(data);
      if (command === 'next') setUndoDepth(depth => depthFrom(data, depth));
      setNotice(edenSummary(data.backend_result || {}) + (stopRef.current ? ' · stopped' : ''));
    } else setNotice([data.backend_result?.coverage, data.backend_result?.hint].filter(Boolean).join(' · '));
  });
  const reset = () => run(async () => {
    if (!token) return;
    await request('scan', floatOk ? 'new_scan' : 'reset');
    setFilter(''); setOnlyChanged(false); setComparison('');
    setScanActive(false); setResult(null); setSelected(null); setUndoDepth(0);
  });
  // Go back to the scan before the last refinement (every engine).
  const undo = () => run(async () => {
    const data = await request('scan', 'undo');
    setFilter(''); setOnlyChanged(false);
    setResult(data); setSelected(null);
    const left = data.backend_result?.undo_depth;
    setUndoDepth(depth => typeof left === 'number' ? left : Math.max(0, depth - 1));
    setNotice('Went back one scan step.');
  });
  const showPage = n => run(async () => {
    const data = await request('scan', 'page', { page: n });
    setResult(data); setSelected(null);
  });
  const applyEdit = () => run(async () => {
    if (!selected || !editValue || !IsValueValid(editValue, selType))
      throw Error('Enter a valid replacement number');
    if (target === 'native' && appid && boundAppid !== appid)
      throw Error('Steam game changed. Bind its process again.');
    const params = { value: editValue, value_type: TYPES[selType] };
    if (target === 'native' && !pcEngine) {
      if (rows[selected.index]?.address !== selected.address) throw Error('Results changed. Select the address again.');
      params.indexes = [selected.index];
    }
    else params.address = selected.address;
    if (target === 'eden') {
      params.expected = String(selected.value);
      if (selected.scanValue != null) params.scan_value = String(selected.scanValue);
    }
    setCheck(null);
    const data = await request('scan', 'edit', params);
    const edits = [{ address: selected.address, value: editValue, before: currentValue }, ...recent].slice(0, 8);
    setRecent(edits);
    if (cache[target]) cache[target].recent = edits;
    if (pcEngine && page !== Number(data.page || 1)) setResult(await request('scan','page',{page}));
    else if (Array.isArray(data.rows)) setResult(data);
    else if (canPage) setResult(await request('scan', 'page', { page }));
    else setResult(current => current && Array.isArray(current.rows)
      ? { ...current, rows: current.rows.map((row, i) => i === selected.index
        ? { ...row, previous: row.value, value: editValue } : row) } : current);
    // A may be used repeatedly on the same address. A successful write must
    // not dismiss the editor or discard the replacement digits.
    const edited = {...selected,previous:selected.value,scanValue:editValue,value:editValue};
    setSelected(current => current === selected ? edited : current);
    if (target === 'native') {
      setReading('Checking memory…');
      setCheck({row:edited,token,page,type:selType,expected:editValue,before:currentValue});
      setNotice('Edit sent. Check the reading below.');
      return;
    }
    setNotice(data.backend_result?.note
      ? `Edit verified · ${data.backend_result.note}`
      : 'Edit sent and verified by the selected backend.');
  });
  const openDebug = () => run(async () => {
    if (!selected || !onDebug) return;
    let hit = { ...selected, value:currentValue, pid: boundPid, length: TYPE_WIDTH[selType], type: selType };
    if (target === 'eden') {
      const resolved = await request('scan', 'resolve', { address: selected.address });
      hit = resolved.backend_result?.target;
      if (!hit?.address || !hit.pid) throw Error('Cannot verify Eden host watchpoint address');
    }
    await onDebug(target, hit);
  });

  const targetOptions = catalog.map(t => ({ id: t.id,
    label: getUnifiedTargets().find(x => x.id === t.id)?.label || t.name || t.id }));
  const switchView = id => {
    const on = id === 'simple';
    setSimpleView(on); setSimple(on);
    if (on) void refresh();
  };
  const runningBox = () => h('div', { className: 'rp-find-process-box' },
    h('div', { className: 'rp-find-process-head' },
      h(Label, null, 'Running now'),
      h('span', { className: 'rp-find-process-total' }, `${running.length} found`)),
    running.length
      ? h(DFL.Focusable, { className: 'rp-find-process-list', 'flow-children': 'column', noFocusRing: true,
        role: 'listbox', 'aria-label': 'Running games and emulators' },
      ...running.map(entry => {
        const bound = getUnifiedBinding(entry.target);
        const isBound = Boolean(bound && bound.pid === entry.pid);
        return h(DFL.DialogButton, { key: entry.key, className: 'rp-find-process-option', 'aria-selected': isBound,
          disabled: busy, onButtonDown: onNav, onClick: () => chooseRunning(entry) },
        h('span', { className: 'rp-find-process-option-name' }, entry.title),
        h('span', { className: 'rp-find-process-option-pid' }, entry.label + ' · ' + entry.sub),
        isBound && h('span', { className: 'rp-find-process-bound' }, 'Bound'));
      }))
      : h(Note, null, busy ? 'Looking for running games…' : 'No emulator or game found. Launch one, then Refresh.'),
    h(DFL.Focusable, { className: 'rp-find-process-actions rp-picker-actions', 'flow-children': 'row', noFocusRing: true },
      h(Btn, { disabled: busy, tone: 'quiet', onClick: refresh, onButtonDown: onNav }, 'Refresh'),
      h(Btn, { disabled: busy, tone: 'quiet', onButtonDown: onNav,
        onClick: () => { const next = !pickerOpen; setPickerOpen(next); if (next && target !== 'native') onTargetChange?.('native'); } },
      pickerOpen ? 'Hide PC process list' : 'Choose another PC process…')),
    !running.length && h(Btn, { onButtonDown: onNav, onClick: () => setManualOpen(v => !v) },
      manualOpen ? 'Hide detection tools' : 'Detection & manual PID'),
    manualOpen && h('div', { className: 'rp-card' },
      h(Btn, { disabled: busy, onButtonDown: onNav, onClick: () => void run(async () => {
        const reply = await rpc('discovery-report', { target: 'native', appid });
        if (!reply?.ok) throw Error(reply?.error || 'Detection report failed');
        setDetectionReport(reply.result);
      }) }, 'Read detection report'),
      detectionReport && h('pre', { style: { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', fontSize: 10 } }, JSON.stringify(detectionReport, null, 2)),
      target === 'native' && h('div', null,
        h(Label, null, 'Game PID (from ps)'),
        h(DFL.TextField, { value: manualPid, placeholder: '14151', onChange: e => setManualPid(e.target.value) }),
        h(Btn, { disabled: busy || !/^\d+$/.test(manualPid) || Number(manualPid) <= 1,
          onButtonDown: onNav, onClick: () => void run(() => bindCore(Number(manualPid))) }, 'Bind PID'))));
  const platformLabel = getUnifiedTargets().find(x => x.id === target)?.label || target;
  const processBox = () => h('div', { className: 'rp-find-process-box' },
      h('div', { className: 'rp-find-process-head' },
        h(Label, null, 'Game process'),
        h('span', { className: 'rp-find-process-total' },
          `${processes.length} available`)),
      h(DFL.DialogButton, { className: 'rp-find-process-selector',
        disabled: busy || !candidatePid, 'aria-expanded': processOpen,
        'aria-label': 'Choose running game process', onButtonDown: onNav,
        onClick: () => setProcessOpen(v => !v) },
        h('span', { className: 'rp-find-process-icon', 'aria-hidden': true }, '▦'),
        h('span', { className: 'rp-find-process-detail' },
          h('span', { className: 'rp-find-process-name' }, candidatePid ? processName : 'No running process'),
          h('span', { className: 'rp-find-process-sub' }, candidatePid
            ? `PID ${candidatePid}` + (candidate?.game?.name ? ` · ${candidate.game.name}` : '')
            : 'Launch a game and refresh')),
        candidatePid === boundPid && token && h('span', { className: 'rp-find-process-bound' }, 'Bound'),
        h('span', { className: 'rp-find-process-caret', 'aria-hidden': true }, processOpen ? '▴' : '▾')),
      processOpen && h(DFL.Focusable, { className: 'rp-find-process-list',
        'flow-children': 'column', noFocusRing: true, role: 'listbox',
        'aria-label': 'Available game processes' },
        ...processes.map((item, index) => {
          const pid = Number(item.pid ?? item.PID);
          const name = item.name || item.Name || item.exe || 'Executable';
          return h(DFL.DialogButton, { key: pid, className: 'rp-find-process-option',
            'aria-selected': index === processIndex, onButtonDown: onNav,
            onClick: () => { setProcessIndex(index); setProcessOpen(false); } },
            h('span', { className: 'rp-find-process-option-name' }, name),
            h('span', { className: 'rp-find-process-option-pid' }, `PID ${pid}`),
            pid === boundPid && token && h('span', { className: 'rp-find-process-bound' }, 'Bound'));
        })),
      token && candidatePid && candidatePid !== boundPid &&
        h('div', { className: 'rp-find-process-warning' },
          `Current scan remains on PID ${boundPid}. Bind the selected process to switch.`),
      h(DFL.Focusable, { className: 'rp-find-process-actions',
        'flow-children': 'row', noFocusRing: true },
        h(Btn, { disabled: busy || !candidatePid, onClick: bind, onButtonDown: onNav,
          tone: candidatePid === boundPid && token ? 'quiet' : 'primary' },
          candidatePid ? `${candidatePid === boundPid && token ? 'Bound' : 'Bind'} ${processName} (${candidatePid})` : 'No process'),
        h(Btn, { disabled: busy, tone: 'quiet', onClick: refresh, onButtonDown: onNav }, 'Refresh')));
  // Bound: one compact header (platform chip, game, PID) and the chooser folds away behind Change.
  const collapsed = Boolean(token) && !changeOpen;
  const chooser = () => [
    h(Seg, { options: [{ id: 'simple', label: 'Simple' }, { id: 'full', label: 'Full' }],
      value: simple ? 'simple' : 'full', disabled: busy, onChange: switchView, onButtonDown: onNav, label: 'Find view' }),
    simple && runningBox(),
    !simple && h(Label, null, 'System'),
    !simple && h(Seg, { options: targetOptions, value: target, disabled: busy,
      hint: ['L2', 'R2'], onButtonDown: onNav, label: 'Target system', onChange: onTargetChange }),
    !simple && h('div', { className: 'rp-find-platform' },
      (spec?.system || 'System') + (spec?.architecture ? ' · ' + spec.architecture : '')),
    (!simple || pickerOpen) && processBox()];
  const presetKey = 'malory.search.' + target + '.' + (target === 'native' ? appid : game?.product_code || game?.title_id || game?.serial || game?.code || game?.name || '');
  useEffect(() => {
    try { const item = JSON.parse(store.get(presetKey));
      setPreset(item && [1,2,3,4,5,6,7].includes(item.type) && ['exact','unknown','xor'].includes(item.mode) &&
        typeof item.value === 'string' ? item : null);
    } catch { setPreset(null); }
  }, [presetKey]);
  const gameName = game?.name || game?.title || (token ? processName : '');
  const round = Number(result?.backend_result?.round || result?.backend_result?.scan_round || 0);
  return h('div', { className: 'rp-unified-find rp-compact' },
    !token && recovery && h(Btn,{onButtonDown:onNav,onClick:()=>{remember(null);setNotice('');}},'Cancel reconnect · '+recovery.code),
    token && h(DFL.Focusable, { className: 'rp-find-head', 'flow-children': 'row', noFocusRing: true },
      // The shell card above already names the game and PID; this line only offers switching.
      scanActive ? h('div', { className: 'rp-find-summary', role: 'status' },
      h('span', null, (round ? 'Round ' + round + ' · ' : '') +
        (modes.find(m => m.id === selectedMode)?.label || selectedMode) + ' · ' +
        (effType === 7 ? 'Auto' : TYPE_CHIP[effType])),
      h('strong', null, result?.backend_result?.awaiting ? 'Snapshot saved' :
        count == null ? (busy ? 'Scanning…' : 'Ready') : count.toLocaleString() + (count === 1 ? ' result' : ' results'))) :
      h('div', { className: 'rp-find-head-text' },
        h('div', { className: 'rp-find-head-sub' }, 'Scanning ' + (gameName || platformLabel) + ' · PID ' + boundPid)),
      h(Btn, { tone: 'quiet', disabled: busy, onButtonDown: onNav, label: 'Change game process',
        onClick: () => { const next = !changeOpen; setChangeOpen(next); if (next) void refresh(); } },
      changeOpen ? 'Done' : 'Change')),
    !collapsed && chooser(),
    !scanActive && h(Seg, { options: modes, value: selectedMode, disabled: busy,
      onChange: next => { setMode(next); setRule(next === 'unknown' ? 'changed' : 'exact'); setComparison(''); }, onButtonDown: onNav, label: 'Known / Unknown / XOR' }),
    !scanActive && h(Seg, { label: 'Value type', disabled: busy, onButtonDown: onNav,
      options: (nes ? [{ id: '1', label: '8-bit' }] : ra
        ? [{ id: '1', label: '8-bit' }, { id: '2', label: '16-bit' }, { id: '3', label: '32-bit' }] : intOnly
        ? [{ id: '7', label: 'Auto' }, { id: '1', label: '8-bit' }, { id: '2', label: '16-bit' }, { id: '3', label: '32-bit' },
          ...(floatOk ? [{ id: '5', label: TYPE_CHIP[5] }] : [])]
        : [...(autoOk ? [{ id: '7', label: 'Auto' }] : []),
          ...[1, 2, 3, 4, 5, 6].map(t => ({ id: String(t), label: TYPE_CHIP[t] }))]).filter(option => allowedType(option.id)),
      value: String(effType), onChange: v => { setType(Number(v));setComparison(''); } }),
    !scanActive && floatOk && effType === 5 && h(Note, null,
      selectedMode === 'unknown' ? 'Take a snapshot, then change the value in-game and choose ↑ or ↓.' :
      'Exact matches include decimals. If the game rounds the number, try Unknown.'),
    !scanActive && autoOk && effType === 7 && h(Note, null, selectedMode === 'unknown' ? (target === 'native'
        ? 'Snapshot 8, 16 and 32 bits. Above 4 GiB, PC scans combine available RAM and temporary disk storage. Undo is off.'
        : 'Snapshot 8, 16 and 32 bits together. Change the value in-game, then refine.') : 'Auto checks 8, 16 and 32-bit at once.'),
    scanActive && mode !== 'xor' && h(Seg, { options: rules, value: selectedRule, disabled: busy, onChange: next => { setRule(next);setComparison(''); },
      onButtonDown: onNav, label: 'Refinement rule' }),
    !advanced && compare && h(Note,null, compare === 'range' ? 'Range · ' + low + ' to ' + high :
      compare === 'percent' ? 'Change of at least ' + percent + '%' : 'Rounded to a whole number'),
    token && h(Btn, { tone: 'quiet', onButtonDown: onNav, onClick: () => setAdvanced(!advanced) },
      advanced ? 'Close scan tools' : compare ? 'Scan tools · ' + compare : 'Scan tools & history'),
    advanced && token && h(DFL.Focusable, { className: 'rp-card rp-extra', 'flow-children': 'column',
      noFocusRing: true, onCancelButton: () => setAdvanced(false) },
      !!recoverable && h('div',null,
        h(Btn,{onButtonDown:onNav,pressed:!!recovery,disabled:busy,
          onClick:()=>remember(recovery ? null : {target,appid,code:recoverable})},
          recovery ? 'Reconnect armed · '+recovery.code : 'Reconnect once after exit'),
        h(Note,null,'While Find stays open, reconnect to one matching game code. Saved ON values may resume. Scans and debugger stops are cleared.')),
      !scanActive && !presetKey.endsWith('.') && !presetKey.endsWith('.0') && h(Grid,{cols:2},
        h(Btn,{onButtonDown:onNav,disabled:busy,onClick:()=>{
          const item={type:effType,mode:selectedMode,value};
          store.set(presetKey,JSON.stringify(item)); setPreset(item);
          setNotice('Search preset saved · mode, type and digits only');
        }},'Save preset'),
        h(Btn,{onButtonDown:onNav,disabled:busy || !preset,onClick:()=>{
          setType(preset.type);setMode(preset.mode);setValue(preset.value);
          setRule(preset.mode==='unknown'?'changed':'exact');setComparison('');
        }},'Load preset')),
      extra && h(Seg, { label: 'Compare', value: compare || 'exact', disabled: busy, onButtonDown: onNav,
        options: [{id:'exact',label:'Exact'}, ...(effType === 5 ? [{id:'rounded',label:'Rounded'}] : []),
          {id:'range',label:'Range'}, ...(scanActive ? [{id:'percent', label:'% shift'}] : [])],
        onChange: id => setComparison(id === 'exact' ? '' : id) }),
      compare === 'range' && h('div', null, h(Label,null,'Minimum and maximum · inclusive'),
        h(DFL.TextField,{ value:low, placeholder:'Minimum', onChange:e=>setLow(e.target.value) }),
        h(DFL.TextField,{ value:high, placeholder:'Maximum', onChange:e=>setHigh(e.target.value) })),
      compare === 'percent' && h('div', null, h(Label,null,'At least ±% from previous · skips zero'),
        h(DFL.TextField,{value:percent,placeholder:'-10 for a drop of 10% or more',onChange:e=>setPercent(e.target.value)})),
      compare === 'rounded' && h(Note,null,'100 finds 99.5 up to, but excluding, 100.5.'),
      !scanActive && effType === 7 && h(Note,null,'Auto tests 8, 16 and 32 bits. Use f32 for decimals on supported platforms.'),
      floatOk && !extra && h(Note,null,'Use Known or Exact with a fixed width for ranges. Choose f32 for rounding.'),
      floatOk && h('div',null, h(Label,null,'Session slots · budget in MiB'),
        h(Seg,{label:'Snapshot budget',value:budget,onButtonDown:onNav,
          options:['128','256','512'].map(id=>({id,label:id})),onChange:id=>{setBudget(id);store.set('malory.budget',id);}}),
        h(Btn,{onButtonDown:onNav,expanded:pairOpen,onClick:()=>setPairOpen(!pairOpen)},pairOpen?'Close paired search':'Paired search'),
        pairOpen && h('div',null,
          h(Note,null,'Two exact searches share one snapshot. Your current scan stays open.'),
          h(Seg,{label:'Pair type',value:pairKind,onButtonDown:onNav,
            options:['u32','f32'].map(id=>({id,label:id})),onChange:setPairKind}),
          ...['A','B'].map(k=>h(DFL.TextField,{key:k,value:pairValues[k],placeholder:'Value for '+k,
            onChange:e=>setPairValues({...pairValues,[k]:e.target.value})})),
          h(Btn,{onButtonDown:onNav,disabled:busy || !pairValues.A.trim() || !pairValues.B.trim(),onClick:()=>run(async()=>{
            const data=await request('scan','pair_scan',{kind:pairKind,A:pairValues.A.trim(),B:pairValues.B.trim(),budget:Number(budget)});
            const raw=data.backend_result;
            setSlots(raw.slots);setNotice('A · '+raw.counts[0]+' hits   B · '+raw.counts[1]+' hits');
          })},'Replace A + B')),
        ...['A','B'].map(slot=>h(Grid,{key:slot,cols:2},
          h(Btn,{disabled:busy || !scanActive || mode==='xor',onButtonDown:onNav,onClick:()=>snapshot('checkpoint',slot)},'Save '+slot),
          h(Btn,{disabled:busy || !slots.includes(slot),onButtonDown:onNav,onClick:()=>snapshot('restore',slot)},'Load '+slot))),
        h(Note,null,'Save replaces the slot. Load replaces this scan and its undo history. New scan keeps slots. Reset clears them.')),
      scanActive && count > 0 && count < 100 && h('div',null,
        h(Label,null,'Filter results · address or value'),
        h(DFL.TextField,{value:filter, placeholder:'Filter this page by address or value',onChange:e=>setFilter(e.target.value)}),
        h(Btn,{onButtonDown:onNav,disabled:!live,onClick:()=>setOnlyChanged(!onlyChanged)},onlyChanged?'Show all':'Changed only')),
    undoDepth > 0 && h('div',null,h(Label,null,'Rewind · discards later steps'),
        ...Array.from({length:Math.min(undoDepth,6)},(_,i)=>h(Btn,{key:i,disabled:busy,onButtonDown:onNav,onClick:()=>history(i+1)},
          'Back '+(i+1)+(i?' steps':' step')))),
      recent.length > 0 && h('div',null,h(Label,null,'Recent edits'),
        ...recent.map((r,i)=>h('div',{className:'rp-mono',key:i},r.address+' · '+r.before+' → '+r.value)))),
    scanActive && count > 0 && count < 100 && (filter || onlyChanged) &&
      !rows.some(matchesFilter) &&
      h(Note,null,'No visible matches on this page. Clear the filter to see all results.'),
    (onlyChanged || filter) && !advanced && h(Btn,{tone:'quiet',onButtonDown:onNav,onClick:()=>{setFilter('');setOnlyChanged(false);}},
      'Clear filters'),
    needsValue && h('div', null,
      h(Label, null, scanActive ? 'Compare value' : 'Value to find'),
      h(DigitRoller, { value, type: valType, onChange: setValue, onEnter: () => {}, onLeave: () => {},
        onNavigationButton: onNav, showType: false, isError: !!value && !IsValueValid(value, valType), autoFocus: true })),
    h(Grid, { cols: canUndo ? 3 : 2, label: 'Scan actions' },
      h(Btn, { tone: 'primary', disabled: busy || !token || widthUnsupported,
        onClick: scan, onButtonDown: onNav }, scanActive ? 'Next scan' : selectedMode === 'unknown' ? 'Take snapshot' : 'First scan'),
      canUndo && h(Btn, { disabled: busy || scanning || !token || !scanActive || undoDepth < 1,
        onClick: undo, onButtonDown: onNav }, 'Undo'),
      busy && engineProgress && !refiningDisk && target === 'native'
        ? h(Btn,{tone:'quiet',onButtonDown:onNav,onClick:async()=>{
            try { await cancelNative(); setEngineProgress('Stopping after this region…'); }
            catch { setEngineProgress('Could not request cancellation'); }
          }}, 'Stop scan')
        : scanning
        ? h(Btn, { tone: 'quiet', onClick: () => { stopRef.current = true; }, onButtonDown: onNav }, 'Stop scan')
        : h(Btn, { tone: 'quiet', disabled: busy || !scanActive,
          onClick: reset, onButtonDown: onNav }, 'New scan')),
    (busy || notice) && h(Status, { tone: busy ? 'busy' : notice && !result && !/^Bound to PID \d+\. Ready/.test(notice) ? 'bad' : undefined },
      busy && !scanning ? (engineProgress || 'Working with ' + target + '…') : notice),
    target === 'native' && token && h(Btn, { tone: 'quiet', disabled: busy, onButtonDown: onNav,
      onClick: () => void run(async () => {
        setProbe(null);
        const r = await nativeProbe(value);
        if (!r?.ok) throw Error(r?.error || 'Probe failed');
        setProbe(r);
      }) }, 'Probe memory (where is this value?)'),
    probe && h('div', { className: 'rp-card' },
      ...(probe.steps || []).map((x, i) => h('div', { key: i, className: 'rp-probe-row' },
        h('strong', null, (x.ok ? '✓ ' : '✗ ') + x.step), h('div', { className: 'rp-probe-detail' }, x.detail))),
      probe.report && h(Note, null, 'Full report: ' + probe.report)),
    count >= 100 && h(Note, null, 'Refine until fewer than 100 hits to reveal addresses. Full candidate set is retained.'),
    missingNative && h('div', {className:'rp-card'},
      h(Note,null,count+' matches found. The scanner returned no addresses.'),
      h(Btn,{disabled:busy,onButtonDown:onNav,onClick:retryRows},'Reload addresses')),
    hasResults && h('div', { className: 'rp-card flush' },
      choices.length > 0 && h('div',null,
        h(Label,null,'Changed from '+result.scanAmount+' · pick your new balance'),
        ...choices.map(([now,n])=>h(Btn,{key:now,onButtonDown:onNav,onClick:()=>{
          setValue(now); setFilter('='+now); setOnlyChanged(false);
        }},now+' · '+n+(n===1?' match':' matches'))),
        h(Note,null,'Pick a value to filter. Next scan confirms it.')),
      filter.startsWith('=') && h(Note,null,'Showing '+rows.filter(matchesFilter).length+' of '+count+' at '+filter.slice(1)+'.'),

      h(Btn, { tone: 'quiet', onButtonDown: onNav, onClick: () => {
        store.set('malory.liveResults', live ? 'off' : 'on');
        setLive(!live); setOnlyChanged(false);
      } }, !live ? 'Live updates · Off' : paused ? 'Live updates · Paused' : 'Live updates · 1.5 s'),
      canPage && pages > 1 && h(Grid, { cols: 3 },
        h(Btn, { disabled: busy || page <= 1, onClick: () => showPage(page - 1), onButtonDown: onNav }, '‹'),
        h('span', { className: 'rp-mono' }, `${page}/${pages}`),
        h(Btn, { disabled: busy || page >= pages, onClick: () => showPage(page + 1), onButtonDown: onNav }, '›')),
      h('div', { className: 'rp-unified-results-head', 'aria-hidden': true },
        h('span', null, 'Address'), h('span', null, 'Value'), h('span', null, 'Was')),
      h(DFL.Focusable, { className: 'rp-unified-results', 'flow-children': 'column', noFocusRing: true,
        role: 'listbox', 'aria-label': 'Memory search results' },
        ...rows.slice(0, 99).map((row, i) => {
          if (!matchesFilter(row)) return null;
          const choose = () => { setSelected({ ...row, index: i }); setEditValue(String(row.value ?? '')); };
          const selectedRow = selected?.index === i && selected?.address === row.address;
          return h(DFL.Focusable, {
            key: (row.address || row.offset || i) + ':' + i,
            className: 'rp-unified-result-row', role: 'option',
            'aria-selected': Boolean(selectedRow), onButtonDown: onNav,
            actionDescriptionMap: { [GamepadButton.OK]: 'Edit value',
              [GamepadButton.SECONDARY]: 'Address actions' },
            onOKButton: choose, onClick: choose,
            onSecondaryButton: () => onOpenActions?.({ target, row: { ...row }, index: i,
              type: rowType(row), pid: boundPid, appid: target === 'native' ? boundAppid : 0 }),
            autoFocus: Boolean(selectedRow),
          },
          h('span', { className: 'rp-unified-result-address' }, row.address || row.offset || 'Unknown',
            row.bits && h('span', { className: 'rp-unified-result-bits' }, String(row.bits))),
          h('span', { className: 'rp-unified-result-value' + (row.changed ? ' changed' : '') }, String(row.value ?? '—')),
          h('span', { className: 'rp-unified-result-previous' },
            row.previous == null ? '—' : String(row.previous)));
        })),
      h('div', { className: 'rp-find-hint' }, 'A edit · X actions')),
    token && scanActive && selected && h('div', { className: 'rp-card rp-find-selected' },
      h(DFL.Focusable, { className: 'rp-find-selected-head', 'flow-children': 'row', noFocusRing: true },
        h('span', { className: 'rp-mono' }, (selected.address || selected.offset) + ' · ' + TYPE_CHIP[selType] + ' · ' + String(currentValue ?? '')),
        h(Btn, { tone: 'quiet', onClick: () => setSelected(null), onButtonDown: onNav }, 'Cancel')),
      checking && h(Note,null,reading),
      h(DigitRoller, { value: editValue, type: selType, onChange: setEditValue,
        onEnter: () => {}, onLeave: () => {}, onNavigationButton: onNav, showType: false, autoFocus: true }),
      h(Grid, { cols: 4, label: 'Selected value actions' },
        h(Btn, { tone: 'primary', disabled: busy, onClick: applyEdit, onButtonDown: onNav }, 'Apply value'),
        h(Btn, { disabled: !onOpenActions, onButtonDown: onNav, label: 'Address actions',
          onClick: () => onOpenActions?.({ target, row: { ...selected, value:currentValue }, index: selected.index, type: selType,
            pid: boundPid, appid: target === 'native' ? boundAppid : 0 }) }, 'Actions'),
        !nes && h(Btn, { disabled: !onInspect || (!['duckstation','pcsx2','mgba','vbam','melonds','retroarch'].includes(target) && target !== 'native' && target !== 'eden' && target !== 'azahar' && target !== 'rpcs3' && target !== 'ppsspp' && target !== 'rmg' && target !== 'cemu' && target !== 'dolphin'),
          onClick: () => onInspect(target, selected.address), onButtonDown: onNav, label: 'Inspect in Memory' }, 'Memory'),
        !nes && h(Btn, { disabled: !onDebug || !token,
          onClick: openDebug, onButtonDown: onNav }, 'Debug'))),
    target === 'duckstation' && h(Note, null,
      'PS1: Exact, Unknown and XOR scans and verified value edits. For Debug, enable DuckStation’s GDB server in Advanced settings.'),
    target === 'pcsx2' && h(Note, null,
      'PS2: Use f32 for decimals or 8/16/32-bit for whole numbers. XOR requires whole numbers. Needs PINE on in PCSX2 (Tools › Show Advanced Settings, then Settings › Advanced › PINE). Debug runs at full speed with the normal recompiler.'),
    nes && h(Note, null, 'NES Find on stock Linux x64 MesenCE 2.2.1. Edit 8-bit RAM values in Find.'),
    ra && h(Note, null, game?.system
      ? 'RetroArch · ' + game.system + ' (' + (game.core || 'core') + '): console RAM in the console\'s own addresses and byte order. Press X on a result to freeze it, save it to the Library, browse memory or find what writes it.'
      : 'RetroArch: start a game, then choose RetroArch in Running now. NES, SNES, Game Boy/Color, GBA, Master System/Game Gear, Mega Drive, N64, DS, PSP, Dreamcast, PS1 and Saturn cores are supported; no RetroArch settings needed.'),
    target === 'xemu' && h(Note, null,
      'Xbox: Exact, Unknown, XOR and Auto scans of the Xbox RAM (8/16/32-bit integers or f32), shown in the game\'s own addresses. X on a result to freeze or save it.'),
    target === 'rpcs3' && h(Note, null,
      'PS3: Exact, Unknown, XOR and Auto scans of the game\'s memory (big-endian values handled for you). Needs RPCS3\'s IPC server on (Configuration menu › IPC › Enable IPC Server). X on a result to freeze or save it.'),
    target === 'ppsspp' && h(Note, null,
      'PSP: Exact, Unknown, XOR and Auto scans of PSP RAM; works with PPSSPP\'s debugger off. Debug (watch, code, live edits) needs it on: Settings › Tools › Developer tools › Allow remote debugger. X on a result to freeze or save it.'),
    target === 'rmg' && h(Note, null,
      'N64 (RMG): Exact, Unknown, XOR and Auto scans of N64 RAM, 8/16/32-bit and float values (N64 byte order handled for you). X on a result to keep or save it. Open Debug to review watch hits and code.'),
    target === 'dolphin' && h(Note, null,
      'GameCube / Wii (Dolphin): Exact, Unknown, XOR and Auto scans of MEM1 (and Wii MEM2), big-endian values handled for you. Works on any Dolphin build with no Dolphin setting. X on a result to freeze or save it. Debug › Watch names the instruction that writes a value.'),
    target === 'cemu' && h(Note, null,
      'Wii U (Cemu): Exact, Unknown, XOR and Auto scans of the game\'s memory (big-endian values handled for you). Works on any Cemu build with no Cemu setting. X on a result to freeze or save it. Debug › Watch names the instruction that writes a value, also with no setting.'),
    !token && h(Note, null, 'Choose the running game process once. All engines share these scan controls; selection never modifies an emulator.'),
  );
}
