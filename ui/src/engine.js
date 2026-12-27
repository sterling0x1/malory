import { TraceSummary } from './watch-summary.js';
import { HitCard, HitInstruction, TraceSite } from './hit-card.js';
import { Grid as SharedActionGrid, DebugTabs, Seg as EditFormat, QuickActions, PatchStep, EditorTools, PatchFooter } from './kit';
import { RegisterViewer, usePersistentRegisterVisibility, hitWindow } from './register-viewer.js';
import { instructionHint, shortIdea } from './instruction-hints.js';
import { RunBar } from './run-bar.js';
import { LibraryList, libraryGo, canLibraryGo } from './library-list.js';
import { RPMemoryBrowserV2, rpMemoryV2Cache } from './memory-browser.js';
import { $globalState, $settings, ActionSoundEffects, Backend, DialogButton, DigitRoller, Disclaimer, Focusable, GameProcess, InternalRouting, IsValueValid, Loading, Logger, PlaySound, ResolveAppIconURL, ScanResults, Settings, TextField, Trans, ValueTypeMap, ValueTypeOptions, ValueTypes, debug, error, globalState, settings, useEffect, useState } from './reroll-core.js';
import { callable, definePlugin } from './vendor/decky-api.js';
import { GamepadButton, GamepadButton$1 } from './vendor/decky-ui-enums.js';
import { RiDiceFill } from './vendor/react-icons.js';
import { snapshot, useSnapshot } from './vendor/valtio.js';


// ---- Malory addon: compiled from shipped TypeScript sources (upstream v0.2.1) ----
const MaloryExtension = (() => {
  const React = SP_REACT;
  const useEffect = SP_REACT.useEffect, useState = SP_REACT.useState;
  const PanelSectionRow = DFL.PanelSectionRow, ButtonItem = DFL.ButtonItem, DialogButton = DFL.DialogButton, TextField = DFL.TextField, Focusable = DFL.Focusable;
  const GamepadButton = GamepadButton$1;
/** Controller-native two-column action groups for Malory Tools.
 *
 * A flat CSS grid is NOT a Steam focus layout: its focus engine does not
 * necessarily follow the visual rows. A Focusable row for each pair tells
 * Steam to move horizontally inside a row, while the parent column handles
 * moving vertically between rows (and out to the next form control).
 * No synthetic document focus(), keyboard emulation or controller-hint footer.
 * The original scanner's DigitRoller remains completely independent.
 */
/** Pure geometry helper for unit tests and hosts without Steam focus. */
function nextGridIndex(index, count, columns, button) {
    if (count < 1)
        return 0;
    const current = Math.max(0, Math.min(index, count - 1));
    const width = Math.max(1, columns);
    const col = current % width;
    if (button === GamepadButton.DIR_LEFT && col > 0)
        return current - 1;
    if (button === GamepadButton.DIR_RIGHT && col < width - 1 && current + 1 < count)
        return current + 1;
    if (button === GamepadButton.DIR_UP && current >= width)
        return current - width;
    if (button === GamepadButton.DIR_DOWN && current + width < count)
        return current + width;
    // When a 2-column group's final row is incomplete, move to the existing
    // final item rather than trapping the right-column focus on the prior row.
    if (button === GamepadButton.DIR_DOWN && current + width >= count &&
        Math.floor(current / width) < Math.floor((count - 1) / width))
        return count - 1;
    return current;
}
function NativeActionGrid({ children, className, label }) {
    const entries = React.Children.toArray(children);
    const rows = [];
    for (let i = 0; i < entries.length; i += 2)
        rows.push(entries.slice(i, i + 2));
    // Fuzzy v0.3.7 painted a flat two-column CSS grid. Retain its exact
    // 2x2 visual arrangement despite the nested native-focus rows. Inline
    // row geometry also serves as a safe fallback if Steam changes its CSS.
    const fuzzy = className === 'rp-fuzzy-actions';
    return SP_REACT.createElement(Focusable, { className: className, role: "group", "aria-label": label, "flow-children": "column", navEntryPreferPosition: 2, noFocusRing: true, style: fuzzy ? { display: 'flex', flexDirection: 'column', gap: 8, minWidth: 0, width: '100%' } : undefined }, rows.map((cells, row) => SP_REACT.createElement(Focusable, { key: row, className: "rp-nav-row", "flow-children": "row", navEntryPreferPosition: 2, noFocusRing: true, style: { display: 'grid', gridTemplateColumns: 'repeat(2,minmax(0,1fr))', gap: fuzzy ? 8 : 9, width: '100%', minWidth: 0 } }, cells.map((child, col) => SP_REACT.createElement("div", { key: col, className: "rp-nav-slot", style: cells.length === 1 ? { gridColumn: '1 / -1' } : undefined }, child)))));
}

/** Persist original Reroll UI metadata; memscan remains the only results source.
 * A restored result list is ALWAYS reread from Kayon's current native engine.
 */
const load = callable('malory_load_ui');
const save = callable('malory_save_ui');
function useMalorySession(showPlusTools, setShowPlusTools, fuzzyMode, setFuzzyMode, fuzzyRange, setFuzzyRange, mainTab, setMainTab, emulatorTab, setEmulatorTab) {
    const snap = useSnapshot(globalState);
    const [loadedFor, setLoadedFor] = useState(0);
    const appid = snap.game?.appid ?? 0;
    // Load once per mounted frontend; a different game is handled by the
    // original Reroll setGame() reset path and a new saved session.
    useEffect(() => {
        let cancelled = false;
        const restore = async () => {
            if (!appid)
                return;
            try {
                const response = await load(appid);
                if (cancelled || !response.ok)
                    return;
                if (!response.state) {
                    // No snapshot does not mean the original scanner should be cleared.
                    // Keep the native engine authoritative until the user switches process.
                    return;
                }
                const saved = response.state;
                if (saved.pid) {
                    // IMPORTANT: SelectGameProcess can reset memscan's native candidates.
                    // If the running backend has an active scan, only READ the process
                    // metadata; never re-select (and reset) it on a panel remount.
                    // 0.9.5-alpha.28: while Find owns the process, re-selecting it on every panel open
                    // revoked Find's binding ("disconnects when leaving the plugin").
                    const hasScan = Boolean(response.live_results && response.live_results.Round > 0)
                        || Boolean(globalState.unifiedNativePid);
                    const active = hasScan
                        ? ((await Backend.GetGameProcesses(appid))?.find(p => p.PID === saved.pid) || (await Backend.GetRunningExecutables(appid))?.find(p => p.PID === saved.pid))
                        : await Backend.SelectGameProcess(appid, saved.pid);
                    if (cancelled || !active || active.PID !== saved.pid)
                        return;
                    globalState.process = active;
                }
                if (typeof saved.scanType === 'number')
                    globalState.scanType = saved.scanType;
                if (typeof saved.scanValue === 'string')
                    globalState.scanValue = saved.scanValue;
                if (typeof saved.changeValue === 'string')
                    globalState.changeValue = saved.changeValue;
                globalState.scanValueError = Boolean(saved.scanValueError);
                globalState.changeValueError = Boolean(saved.changeValueError);
                // Never show cached scan candidates when native scan state is gone.
                if (response.live_results && response.live_results.Round > 0) {
                    $globalState.setResults(response.live_results);
                    if (typeof saved.results_page === 'number') {
                        $globalState.setResultsCurrentPage(saved.results_page);
                    }
                }
                if (typeof saved.route === 'number' && [0, 1].includes(saved.route))
                    globalState.route = saved.route;
                if (typeof saved.fuzzyMode === 'boolean') {
                    const mode = Boolean(saved.fuzzyMode);
                    setFuzzyMode(mode);
                    uiFuzzyCache.selected = mode;
                }
                if (typeof saved.fuzzyRange === 'string' && ['any', '0-9999', '0-999999'].includes(saved.fuzzyRange)) {
                    setFuzzyRange(saved.fuzzyRange);
                    uiFuzzyCache.range = saved.fuzzyRange;
                }
                if ([512, 2048, 4096].includes(Number(saved.fuzzyBudget)))
                    uiFuzzyCache.budget = Number(saved.fuzzyBudget);
                if (['tools', 'search', 'emulator', 'find', 'inspect', 'debug', 'library'].includes(saved.mainTab)) setMainTab(saved.mainTab);
                else if (saved.toolsTab === 'mGBA' || saved.toolsTab === 'VBA-M') {setMainTab('emulator');setEmulatorTab(saved.toolsTab === 'VBA-M' ? 'vbam' : 'mgba');}
                else setShowPlusTools(Boolean(saved.plusToolsOpen));
                if (['mgba', 'vbam', 'eden', 'azahar', 'exact', 'unknown'].includes(saved.emulatorTab)) setEmulatorTab(saved.emulatorTab);
            }
            catch (err) {
                // Original Reroll must remain functional if the extension fails.
                console.warn('Malory session restore unavailable', err);
            }
            finally {
                if (!cancelled)
                    setLoadedFor(appid);
            }
        };
        void restore();
        return () => { cancelled = true; };
    }, [appid]);
    useEffect(() => {
        if (!appid || loadedFor !== appid)
            return;
        const state = {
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
            fuzzyBudget: uiFuzzyCache.budget,
            route: snap.route,
        };
        // Save immediately when a tab/mode changes. The former 450 ms debounce
        // dropped the final tab choice when Decky unmounted the panel quickly.
        void save(state).catch(e => console.warn('Malory save', e));
    }, [loadedFor, appid, snap.process?.PID, snap.scanValue, snap.scanType,
        snap.scanValueError, snap.changeValue, snap.changeValueError,
        snap.results_page, snap.results?.Round, snap.route, showPlusTools, fuzzyMode, fuzzyRange, mainTab, emulatorTab]);
}

/** Optional debugging tools layered onto original Kayon/Reroll. GPL-3.0-or-later.
 * Scanner and DigitRoller remain the original Reroll components; no scan UI here.
 */
const pointerOptions = [0x100, 0x400, 0x1000, 0x4000, 0x10000];
const chainId = (c) => `${c.module_path}:${c.module_offset}:${c.offsets.join(',')}`;
// UI-only x86 → ARM64 mnemonic glossary. NOT binary translation.
const x86Arm64Idea = (instruction) => {
    const text=(instruction||'').trim().toLowerCase();
    const match=/^(?:(?:lock|rep|repe|repne)\s+)?([a-z][a-z0-9_.]*)\b\s*(.*)$/.exec(text);
    if(!match||/^(?:rep|repe|repne|lock)\s+/.test(text))return null;
    const op=match[1],operands=match[2],parts=operands.split(',');
    const memDst=(parts[0]||'').includes('['),memSrc=parts.slice(1).join(',').includes('['),anyMem=memDst||memSrc;
    const idea=(arm,note)=>({op:arm,note});
    const cc={e:'EQ',z:'EQ',ne:'NE',nz:'NE',a:'HI',nbe:'HI',ae:'HS',nb:'HS',nc:'HS',b:'LO',c:'LO',nae:'LO',be:'LS',na:'LS',g:'GT',nle:'GT',ge:'GE',nl:'GE',l:'LT',nge:'LT',le:'LE',ng:'LE',s:'MI',ns:'PL',o:'VS',no:'VC',p:'VS?',pe:'VS?',np:'VC?',po:'VC?'};
    if(op==='mov'||op==='movabs'){
        if(memDst)return idea('STR','write to memory; addressing syntax differs');
        if(memSrc)return idea('LDR','read from memory; addressing syntax differs');
        return idea(op==='movabs'?'MOVZ/MOVK':'MOV','copy register/immediate; large constants may need a sequence');
    }
    if(op==='movzx'||op==='movsx'||op==='movsxd'){
        const signed=op!=='movzx',byte=/\bbyte\b/.test(operands),word=/\bword\b/.test(operands),suffix=byte?'B':word?'H':'W';
        return idea(memSrc?(signed?'LDRS'+suffix:'LDR'+suffix):(signed?'SXT'+suffix:'UXT'+suffix),'load/extend to a wider register; exact width matters');
    }
    if(op==='lea')return idea('ADD / ADR','calculate an address; no memory read');
    if(op==='push'||op==='pop')return idea(op==='push'?'STR + SP':'LDR + SP','stack adjustment is explicit on ARM64');
    if(op==='call')return idea(memSrc?'LDR + BLR':/\b(?:r(?:ax|bx|cx|dx|si|di|[89]|1[0-5])|e(?:ax|bx|cx|dx))\b/.test(operands)?'BLR':'BL','branch with link; ARM64 uses LR rather than pushing a return address');
    if(op==='jmp')return idea(memSrc?'LDR + BR':/\b(?:r(?:ax|bx|cx|dx|si|di|[89]|1[0-5]))\b/.test(operands)?'BR':'B','unconditional branch');
    if(op==='ret'||op==='retn'||op==='retf')return idea('RET','return; x86 pops return address, ARM64 normally uses LR');
    if(op==='nop')return idea('NOP','do nothing');
    if(op==='int3')return idea('BRK','debugger breakpoint');
    if(op==='syscall')return idea('SVC','supervisor call; OS calling convention differs');
    if(op==='ud2')return idea('UDF','undefined instruction / intentional trap');
    if(op==='cmp')return idea(anyMem?'LDR + CMP':'CMP','compare and set flags; signed conditions differ');
    if(op==='test')return idea(anyMem?'LDR + TST':'TST','bitwise AND for condition flags; flags differ');
    const arithmetic={add:'ADD/ADDS',sub:'SUB/SUBS',and:'AND/ANDS',or:'ORR',xor:'EOR',inc:'ADD #1',dec:'SUB #1',neg:'NEG',not:'MVN',imul:'MUL',mul:'MUL',idiv:'SDIV',div:'UDIV',shl:'LSL',sal:'LSL',shr:'LSR',sar:'ASR',shld:'EXTR/LSL',shrd:'EXTR/LSR'};
    if(arithmetic[op])return idea(anyMem?`LDR + ${arithmetic[op]} + STR`:arithmetic[op],anyMem?'x86 can modify memory directly; ARM64 needs load/operate/store':/^(?:div|idiv|mul|imul)$/.test(op)?'implicit operands/results differ from x86':'similar operation; flag updates and operand forms may differ');
    if(op==='xchg')return idea(anyMem?'LDXR/STXR loop':'MOV via temp','memory exchange may need atomic operations');
    if(op==='sete'||op==='setz')return idea('CSET EQ','write 1 or 0 from condition flags');
    if(op.startsWith('set')&&cc[op.slice(3)]&&!cc[op.slice(3)].endsWith('?'))return idea('CSET '+cc[op.slice(3)],'write 1 or 0 from condition flags');
    if(op.startsWith('cmov')&&cc[op.slice(4)]&&!cc[op.slice(4)].endsWith('?'))return idea('CSEL '+cc[op.slice(4)],'conditional register select; operand order differs');
    if(op.startsWith('j')&&cc[op.slice(1)]&&!cc[op.slice(1)].endsWith('?'))return idea('B.'+cc[op.slice(1)],'conditional branch; depends on prior flag-setting instruction');
    if(op==='movss'||op==='movsd'||op==='movaps'||op==='movups')return idea(memDst?'STR':memSrc?'LDR':'FMOV / MOV','floating-point/vector move; lane widths differ');
    if(op==='addss'||op==='addsd')return idea('FADD','scalar floating-point add');
    if(op==='subss'||op==='subsd')return idea('FSUB','scalar floating-point subtract');
    if(op==='mulss'||op==='mulsd')return idea('FMUL','scalar floating-point multiply');
    if(op==='divss'||op==='divsd')return idea('FDIV','scalar floating-point divide');
    if(op==='ucomiss'||op==='ucomisd')return idea('FCMP','floating-point comparison; flags/NaN behavior differ');
    return null;
};
// Each ARM64 Wn is the low 32 bits of Xn. Display it as an unsigned game value.
const formatArm64Register = (name,value) => {
    if(!/^X(?:[0-9]|[12][0-9]|30)$/i.test(name)||!/^0x[0-9a-f]+$/i.test(value))return value;
    try{return `${value} · W${Number(name.slice(1))} dec ${(BigInt(value)&0xFFFFFFFFn).toString(10)}`;}
    catch{return value;}
};
const ask = callable('malory_request');
const guestAsk = callable('malory_eden_guest');
const savedArm64Ask = callable('malory_arm64_patches');
const loadSaved = callable('malory_load_ui');
const saveTools = callable('malory_save_tools_ui');
const loadPointerLibrary = callable('malory_load_pointer_chains');
const savePointerLibrary = callable('malory_save_pointer_chains');
const tabs = ['Debugger', 'Cheats', 'Pointers', 'Patches'];
// mGBA emulator adapter: compact layout and universal XOR 8/16/32. Shared with VBA-M.
/** Standalone mGBA scanning, using the existing native Go scanner and original DigitRoller. */





const rpMgbaRequest = callable('malory_mgba');
const rpVbamRequest = callable('malory_vbam');
const rpMgbaRefinements = ['exact', 'changed', 'unchanged', 'increased', 'decreased'];
const rpMgbaTypes = [8, 16, 32];
const rpMgbaButtonStyle = { boxSizing: 'border-box', width: '100%', minWidth: 0, height: 30, minHeight: 30, maxHeight: 30, lineHeight: '14px', padding: '0 6px', fontSize: 11 };
const rpMgbaGridStyle = { display: 'grid', gridTemplateColumns: 'repeat(2,minmax(0,1fr))', gap: 6, margin: '0 0 6px' };
const rpMgbaRowStyle = { display: 'grid', gridTemplateColumns: '14px minmax(0,1fr) minmax(36px,auto) 14px', alignItems: 'center', height: 26, minHeight: 26, padding: '0 6px', gap: 6, borderBottom: '1px solid rgba(255,255,255,.07)', fontFamily: 'var(--mono, monospace)', fontSize: 11, lineHeight: '19px', boxSizing: 'border-box', borderRadius: 2, cursor: 'pointer' };
function RpMgbaButton({ text, click, disabled = false }) {
    return SP_REACT.createElement(DialogButton, { style: rpMgbaButtonStyle, disabled: disabled, onClick: click }, text);
}
const rpEmulatorUICache = {mgba:{bits:16,value:'100',firstMode:'exact',mode:'exact',selected:'',newValue:'100'},vbam:{bits:16,value:'100',firstMode:'exact',mode:'exact',selected:'',newValue:'100'}};
function RPMgbaView({ emulator = "mgba", onNavigationButton } = {}) {
    const request = emulator === "vbam" ? rpVbamRequest : rpMgbaRequest;
    const emulatorTitle = emulator === "vbam" ? "VBA-M" : "mGBA";
    const [bits, setBits] = SP_REACT.useState(rpEmulatorUICache[emulator].bits), [value, setValue] = SP_REACT.useState(rpEmulatorUICache[emulator].value);
    const [firstMode, setFirstMode] = SP_REACT.useState(rpEmulatorUICache[emulator].firstMode);
    const [mode, setMode] = SP_REACT.useState(rpEmulatorUICache[emulator].mode);
    const [found, setFound] = SP_REACT.useState(null), [selected, setSelected] = SP_REACT.useState(rpEmulatorUICache[emulator].selected);
    const [liveEnabled,setLiveEnabled]=SP_REACT.useState(true),[liveError,setLiveError]=SP_REACT.useState('');
    const [focusedAddress, setFocusedAddress] = SP_REACT.useState('');
    const [newValue, setNewValue] = SP_REACT.useState(rpEmulatorUICache[emulator].newValue);
    const [notice, setNotice] = SP_REACT.useState(emulator === 'vbam' ? 'Press Connect · native VBA-M RAM' : 'Press Connect · native RAM first, Lua fallback');
    const [busy, setBusy] = SP_REACT.useState(false), [game, setGame] = SP_REACT.useState('');
    const [processes, setProcesses] = SP_REACT.useState([]), [emulatorPid, setEmulatorPid] = SP_REACT.useState(0);
    SP_REACT.useEffect(() => {rpEmulatorUICache[emulator] = {bits,value,firstMode,mode,selected,newValue};}, [emulator,bits,value,firstMode,mode,selected,newValue]);
    const refreshProcesses = async () => {
        try {
            const reply = await request('processes', {});
            if (reply.ok) {
                setProcesses(reply.result?.processes || []);
                setEmulatorPid(reply.result?.selected || 0);
            }
        }
        catch (e) {
            setNotice(String(e));
        }
    };
    const cycleProcess = async () => {
        if (busy)
            return;
        const choices = [0, ...processes.map(p => p.pid)];
        const pid = choices[(choices.indexOf(emulatorPid) + 1) % choices.length] || 0;
        try {
            const reply = await request('select-process', { pid });
            if (reply.ok) {
                setEmulatorPid(pid);
                setFound(null);
                setSelected('');
                setFocusedAddress('');
                setGame('');
                setNotice(pid ? `PID ${pid} selected · Connect to scan` : 'Auto detection · Connect to scan');
            }
            else
                setNotice(reply.error || 'Unable to select process');
        }
        catch (e) {
            setNotice(String(e));
        }
    };
    const run = async (action, args = {}) => {
        if (busy)
            return;
        setBusy(true);
        try {
            const reply = await request(action, args);
            if (!reply.ok) {
                setNotice(reply.error || `${emulatorTitle} request failed`);
                if (reply.error?.includes('game changed')) {
                    setFound(null);
                    setSelected('');
                    setFocusedAddress('');
                }
                return;
            }
            const res = reply.result;
            if (action === 'status') {
                void refreshProcesses();
                setGame(res?.game || 'GBA game');
                setNotice(`Connected · ${res?.game || 'GBA game'}`);
                if ((res?.round || 0) > 0) {
                    setFirstMode((res?.mode === 'xor' || res?.mode === 'xor-money') ? 'xor' : res?.mode === 'unknown' ? 'unknown' : 'exact');
                    setBits(res?.bits || 16);
                }
                if ((res?.round || 0) > 0) {
                    const page = await request('page', { page: 1 });
                    if (page.ok && page.result)
                        setFound(page.result);
                }
            }
            else if (action === 'reset') {
                setFound(null);
                setSelected('');
                setFocusedAddress('');
                setNotice('Scan reset');
            }
            else if (action === 'diagnose') {
                setNotice(res?.diagnostics || 'RAM diagnostics unavailable');
            }
            else if (action === 'edit') {
                setNotice(`Verified ${res?.address} = ${res?.value}`);
                const page = await request('page', { page: found?.page || 1 });
                if (page.ok && page.result)
                    setFound(page.result);
            }
            else if (res) {
                if (action === 'first' || action === 'next' || action === 'page') {
                    setSelected('');
                    setFocusedAddress('');
                }
                setFound(res);
                setNotice(res.awaiting ? (res.hint || 'Change money, then Next scan') : `${res.count} matches · scan ${res.round}${res.diagnostics ? ' · ' + res.diagnostics : ''}${res.hint ? ' · ' + res.hint : ''}`);
            }
        }
        catch (e) {
            setNotice(String(e));
        }
        finally {
            setBusy(false);
        }
    };
    SP_REACT.useEffect(() => {
        void refreshProcesses();
        void request('status', {}).then(async (r) => {
            if (!r.ok)
                return;
            setGame(r.result?.game || 'GBA game');
            setNotice('Connected: ' + (r.result?.transport || 'mGBA'));
            if ((r.result?.round || 0) > 0) {
                setFirstMode((r.result?.mode === 'xor' || r.result?.mode === 'xor-money') ? 'xor' : r.result?.mode === 'unknown' ? 'unknown' : 'exact');
                setBits(r.result?.bits || 16);
                const p = await request('page', { page: 1 });
                if (p.ok && p.result)
                    setFound(p.result);
            }
        }).catch(() => { });
    }, []);
    SP_REACT.useEffect(()=>{
        setLiveError('');
        if(!liveEnabled||busy||!found?.rows.length)return;
        let cancelled=false,inFlight=false;
        const page=found.page,round=found.round,count=found.count;
        const poll=async()=>{
            if(inFlight||(typeof document!=='undefined'&&document.hidden))return;
            inFlight=true;
            try{
                const reply=await request('page',{page});
                if(cancelled)return;
                const latest=reply.result;
                if(!reply.ok){setLiveError(reply.error||'Memory unavailable');return;}
                if(latest&&latest.page===page&&latest.round===round&&latest.count===count){
                    setFound(previous=>previous?.page===page&&previous.round===round&&previous.count===count
                        ?{...previous,rows:latest.rows}:previous);
                    setLiveError('');
                }
            }catch(error){if(!cancelled)setLiveError(String(error));}
            finally{inFlight=false;}
        };
        void poll();
        const timer=setInterval(()=>void poll(),1200);
        return()=>{cancelled=true;clearInterval(timer);};
    },[emulator,liveEnabled,busy,found?.page,found?.round,found?.count,found?.rows.length]);
    const rollType = bits === 8 ? ValueTypes.Int8 : bits === 16 ? ValueTypes.Int16 : ValueTypes.Int32;
    const button = (text, click, disabled = false) => SP_REACT.createElement(RpMgbaButton, { text: text, click: click, disabled: disabled });
    const grouped = (...children) => SP_REACT.createElement(Focusable, { noFocusRing: true, "flow-children": "row", navEntryPreferPosition: 2, style: rpMgbaGridStyle }, children);
    const roller = (label, v, set) => SP_REACT.createElement("div", { className: "rp-mgba-roller", style: { minWidth: 0, margin: '3px 0 2px' } },
        SP_REACT.createElement("div", { style: { fontSize: 10, opacity: .7, lineHeight: '13px' } }, label),
        SP_REACT.createElement(DigitRoller, { value: v, type: rollType, onChange: set, showType: false,
            autoFocus: label === 'Value', onNavigationButton }));
    const chooseRow = (row) => { setSelected(row.address); setNewValue(String(row.value)); };
    const firstLabel = { exact: 'Exact', unknown: 'Unknown', xor: 'XOR' }[firstMode];
    return SP_REACT.createElement(Focusable, { className: "rp-mgba-panel", noFocusRing: true, "flow-children": "column", navEntryPreferPosition: 2, style: { width: '100%', minWidth: 0, maxWidth: '100%', fontSize: 11, overflowX: 'hidden', overflowWrap: 'anywhere' } },
        SP_REACT.createElement("style", null, `.rp-mgba-panel .rp-mgba-result.gpfocus,
    .rp-mgba-panel .rp-mgba-result:focus-within {background:rgba(66,155,207,.30)!important;box-shadow:inset 0 0 0 1px rgba(110,206,255,.90)!important}
    .rp-mgba-panel .rp-mgba-result {scroll-margin-block:4px}
    .rp-mgba-panel .rp-mgba-result .rp-mgba-address {white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    .rp-mgba-panel .rp-mgba-results {scrollbar-width:thin;overscroll-behavior:contain}
    .rp-mgba-panel .rp-mgba-roller {max-width:100%}`),
        SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement(Focusable, { noFocusRing: true, "flow-children": "row", navEntryPreferPosition: 2, style: { display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 68px 66px', alignItems: 'center', gap: 5, marginBottom: 3 } },
                SP_REACT.createElement("div", { style: { minWidth: 0, overflow: 'hidden', whiteSpace: 'nowrap', textOverflow: 'ellipsis', fontSize: 12, fontWeight: 600 }, title: game || 'GBA RAM' },
                    emulatorTitle,
                    game ? ' · ' + game : ''),
                button(busy ? 'Working…' : 'Connect', () => void run('status'), busy),
                button('Test RAM', () => void run('diagnose'), busy)),
            (processes.length > 1 || emulatorPid !== 0) && SP_REACT.createElement(Focusable, { noFocusRing: true, "flow-children": "row", navEntryPreferPosition: 2, style: { display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 66px', gap: 5, margin: '3px 0' } },
                button(emulatorPid ? `PID ${emulatorPid} ▸` : `${emulatorTitle}: Auto ▸`, () => void cycleProcess(), busy),
                button('Refresh', () => void refreshProcesses(), busy))),
        SP_REACT.createElement(PanelSectionRow, null,
            grouped(button(`${bits}-bit ▸`, () => setBits(rpMgbaTypes[(rpMgbaTypes.indexOf(bits) + 1) % rpMgbaTypes.length]), busy || !!found), button(`First: ${firstLabel} ▸`, () => { setFirstMode(v => v === 'exact' ? 'unknown' : v === 'unknown' ? 'xor' : 'exact'); setFound(null); setSelected(''); setFocusedAddress(''); }, busy)),
            roller('Value', value, setValue),
            grouped(button('First scan', () => void run('first', { bits: bits, mode: firstMode, value }), busy), button('Reset', () => void run('reset'), busy)),
            found && grouped(firstMode === 'xor' ? SP_REACT.createElement("span", { style: { fontSize: 10, opacity: .8, alignSelf: 'center', lineHeight: '13px' } }, "XOR \u00B7 new value above") :
                button(`Refine: ${mode} ▸`, () => setMode(rpMgbaRefinements[(rpMgbaRefinements.indexOf(mode) + 1) % rpMgbaRefinements.length]), busy), button('Next scan', () => void run('next', { bits: bits, mode: firstMode === 'xor' ? 'xor' : mode, value }), busy)),
            SP_REACT.createElement("div", { role: "status", title: notice, style: { fontSize: 10, lineHeight: '13px', opacity: .88, margin: '3px 0', maxHeight: 39, overflowY: 'auto', overflowWrap: 'anywhere' } }, busy ? 'Scanning GBA RAM…' : notice)),
        found && SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement(Focusable, { noFocusRing: true, "flow-children": "row", navEntryPreferPosition: 2, style: { display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 27px 42px 27px', alignItems: 'center', gap: 4, marginBottom: 3 } },
                SP_REACT.createElement("strong", { style: { fontSize: 11, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } },
                    found.count,
                    " results"),
                button('‹', () => void run('page', { page: found.page - 1 }), busy || found.page <= 1),
                SP_REACT.createElement("span", { style: { fontSize: 10, textAlign: 'center', whiteSpace: 'nowrap' } },
                    found.page,
                    "/",
                    found.pages),
                button('›', () => void run('page', { page: found.page + 1 }), busy || found.page >= found.pages)),
            button(`Live values: ${liveEnabled?'ON':'OFF'} ▸`,()=>setLiveEnabled(enabled=>!enabled)),
            liveEnabled&&SP_REACT.createElement('div',{style:{fontSize:10,opacity:.75,marginBottom:2}},
                liveError?`Live preview: ${liveError}`:'Visible values refresh about every 1.2 seconds without refining the scan.'),
            SP_REACT.createElement(Focusable, { className: "rp-mgba-results", noFocusRing: true, "flow-children": "column", style: { maxHeight: 164, overflowY: 'auto', overflowX: 'hidden', borderTop: '1px solid rgba(255,255,255,.1)', borderBottom: '1px solid rgba(255,255,255,.1)' } },
                found.rows.map((row) => {
                    const active = focusedAddress === row.address, chosen = selected === row.address;
                    return SP_REACT.createElement(Focusable, { key: row.address, className: "rp-mgba-result", onGamepadFocus: () => setFocusedAddress(row.address), onGamepadBlur: () => setFocusedAddress(prev => prev === row.address ? '' : prev), onOKButton: () => chooseRow(row), onClick: () => chooseRow(row), style: { ...rpMgbaRowStyle, background: active ? 'var(--raised-2)' : chosen ? 'var(--accent-soft)' : undefined,
                            boxShadow: chosen ? 'inset 2px 0 0 var(--accent)' : undefined } },
                        SP_REACT.createElement("span", { style: { color: chosen ? 'var(--accent)' : 'var(--faint)', textAlign: 'center' } }, chosen ? '✓' : active ? '›' : '·'),
                        SP_REACT.createElement("span", { className: "rp-mgba-address", style: { color: 'var(--host)' } }, row.address),
                        SP_REACT.createElement("span", { style: { textAlign: 'right', color: 'var(--text)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', fontVariantNumeric: 'tabular-nums' } }, row.value),
                        SP_REACT.createElement("span", { style: { textAlign: 'center', opacity: .55 } }, "\u203A"));
                }),
                !found.rows.length && SP_REACT.createElement("div", { style: { padding: '4px 2px', fontSize: 10, opacity: .7 } }, found.awaiting ? 'Change value, then Next scan' : 'No results on this page')),
            selected && SP_REACT.createElement("div", { style: { paddingTop: 4, borderTop: '1px solid rgba(255,255,255,.09)' } },
                roller(`Edit ${selected}`, newValue, setNewValue),
                button('Write & verify', () => void run('edit', { address: selected, bits: bits, value: newValue }), busy))));
}

// One native trigger event must never change two tabs when controls are nested.
const handledToolTriggers = new WeakSet();
// TopTabs and Tools live in sibling focus branches. Steam routes native
// trigger events through the focused branch only, so the header needs a
// bridge to the currently mounted Tools tab controller.
let activeToolTriggerHandler = null;
function dispatchToolsTriggerFromHeader(event) {
    return activeToolTriggerHandler?.(event) ?? false;
}
function dispatchToolsTrigger(event, current, change, disabled) {
    const key = event.detail?.button;
    if (key !== GamepadButton.TRIGGER_LEFT && key !== GamepadButton.TRIGGER_RIGHT)
        return false;
    if (event.detail?.is_repeat)
        return true;
    if (handledToolTriggers.has(event))
        return true;
    handledToolTriggers.add(event);
    event.stopPropagation?.();
    if (!disabled)
        change(key === GamepadButton.TRIGGER_RIGHT ? 1 : -1);
    return true;
}
const cache = { tab: 'Debugger', debugPage: 'Watch', debugEngine: 'Host x86', address: '0x400000', watchAddress: '0x400000', value: '100', kind: 'i32',
    instructions: [], message: '', selectedPID: 0, appid: 0,
    pointerScan: null, pointerDepth: 3, pointerOffset: 0x1000, pointerBudget: 128, pointerWidth: 8,
    pendingJump: null };
const rpPendingGuestMemory={address:'',page:'Code'};
function queueGuestMemoryTool(action,address){
    rpPendingGuestMemory.address=address;rpPendingGuestMemory.page=action==='Watch'?'Watch':'Code';
    cache.tab='Debugger';cache.debugEngine='Guest ARM64';cache.debugPage=rpPendingGuestMemory.page;
}
function queueAzaharTool(page) {
    cache.tab = 'Debugger'; cache.debugEngine = 'Azahar ARM11'; cache.debugPage = page === 'Code' ? 'Code' : 'Watch';
}
function queueAddressTool(tab, context) {
    const jumpTab = tab === 'Pointers' || tab === 'Cheats' ? tab : 'Debugger';
    cache.pendingJump = { tab: jumpTab, context };
    cache.tab = jumpTab;
    cache.debugPage = tab === 'Disassembler' ? 'Code' : tab === 'Trace' ? 'Watch' : 'Control';
    cache.debugEngine = 'Host x86';
    cache.address = context.address;
    cache.watchAddress = context.address;
    cache.value = context.value;
    cache.selectedPID = context.pid;
    cache.kind = { 1: 'i8', 2: 'i16', 3: 'i32', 4: 'i64', 5: 'f32', 6: 'f64' }[context.type] || 'i32';
}
function Field({ label, value, onChange, readOnly=false }) {
    return SP_REACT.createElement("div", { className: "rp-field" },
        SP_REACT.createElement("label", { className: "rp-field-label" }, label),
        SP_REACT.createElement(TextField, { value: value, disabled: readOnly, onChange: (e) => onChange(e.target.value) }));
}
function Act({ text, click, disabled, selected }) {
    return SP_REACT.createElement("div", { className: "rp-action", style: { minWidth: 0, maxWidth: '100%' } },
        SP_REACT.createElement(DialogButton, { className: "rp-btn", disabled: disabled, "aria-pressed": selected, onClick: click }, text));
}
function ActionGrid({ children }) {
  return SP_REACT.createElement(SharedActionGrid, { cols: 2 }, children);
}
// Use real Decky ButtonItems for gamepad navigation but constrain their
// containing tracks. Full-width Decky buttons here used to push the QAM wider.
function TabArrow({ label, click, direction, onBumper }) {
    return SP_REACT.createElement("div", { className: "rp-tab-arrow" },
        SP_REACT.createElement(ButtonItem, { layout: "below", onClick: click, onButtonDown: onBumper, "aria-label": label, title: label }, direction === 'previous' ? '‹' : '›'));
}
const compactStyles = `/* v0.8: superseded by Bench theme (ui/src/theme.ts) */`;
function MaloryTools({ game, process, edenTarget, onMainBumper, onOpenProcess, section, onSectionChange, renderAzahar, targetBackend }) {
    // v0.8: when `section` is given the Bench shell owns tab navigation (Debug / Library).
    const embedded = Boolean(section);
    const hostPageSize=10;
    // The production bundle imports these shared helpers. Keep the isolated
    // legacy debugger test harness usable when it evaluates just this function.
    const registerOpen=(scope,defaultOpen)=>typeof usePersistentRegisterVisibility==='function'
        ?usePersistentRegisterVisibility(scope,defaultOpen):useState(defaultOpen);
    const registerDisplay=(props)=>typeof RegisterViewer==='function'
        ?SP_REACT.createElement(RegisterViewer,props)
        :SP_REACT.createElement('div',{className:'rp-register-list'},
            ...(props.registers||[]).map(([name,value])=>SP_REACT.createElement('div',
                {key:name,className:'rp-register-line'},SP_REACT.createElement('strong',null,name),
                SP_REACT.createElement('span',null,value))));
    const centeredHit=(rows,pc,options)=>typeof hitWindow==='function'?hitWindow(rows,pc,options)
        :{hitAddress:pc,pageStart:0};
    const hostRegisterEntries=(reply)=>{
        if(!reply||typeof reply!=='object')return [];
        const data=reply.registers&&typeof reply.registers==='object'?reply.registers:
            reply.regs&&typeof reply.regs==='object'?reply.regs:reply;
        return Object.entries(data).filter(([key,value])=>/^(?:r(?:ax|bx|cx|dx|si|di|bp|sp|ip|[89]|1[0-5])|e(?:ax|bx|cx|dx|si|di|bp|sp|ip)|(?:r(?:[89]|1[0-5])d)|(?:rip|eflags|rflags|cs|ss|ds|es|fs|gs))$/i.test(key)
            &&(typeof value==='string'||typeof value==='number')).map(([key,value])=>[key,String(value)]);
    };
    const formatHostRegister=(name,value)=>{
        try{
            const n=/^0x/i.test(value)?BigInt(value):/^[0-9]+$/.test(value)?BigInt(value):null;
            if(n===null)return value;
            const hex='0x'+n.toString(16).toUpperCase();
            const lower=name.toLowerCase();
            const alias=lower==='rax'?'EAX':lower==='rbx'?'EBX':lower==='rcx'?'ECX':lower==='rdx'?'EDX':lower==='rsi'?'ESI':lower==='rdi'?'EDI':lower==='rbp'?'EBP':lower==='rsp'?'ESP':/^r(?:[89]|1[0-5])$/.test(lower)?lower.toUpperCase()+'D':'';
            return `${hex} · ${n.toString(10)}${alias?` · ${alias}: ${(n&0xFFFFFFFFn).toString(10)}`:''}`;
        }catch{return value;}
    };
    const [tab, setTab] = useState(section || cache.tab);
    useEffect(() => { if (section && section !== tab) setTab(section); }, [section]);
    useEffect(() => { if (embedded) onSectionChange?.(tab); }, [tab]);
    const [debugPage, setDebugPage] = useState(cache.debugPage);
    // The ARM64 debugger can be opened immediately, even before an X handoff.
    const [debugEngine, setDebugEngine] = useState(cache.debugEngine);
    // In the shared interface, CPU/debugger selection follows the selected
    // backend. The old PC/Switch/3DS debugger sub-tab is only a classic fallback.
    useEffect(() => {
        const engine = { native: 'Host x86', eden: 'Guest ARM64', azahar: 'Azahar ARM11' }[targetBackend];
        if (engine) setDebugEngine(engine);
    }, [targetBackend]);
    const [toolsReady, setToolsReady] = useState(false);
    const [address, setAddress] = useState(cache.address);
    const [watchAddress, setWatchAddress] = useState(cache.watchAddress);
    const [value, setValue] = useState(cache.value);
    const [kind, setKind] = useState(cache.kind);
    const [items, setItems] = useState(cache.instructions);
    const [status, setStatus] = useState(cache.message || 'Attach to the game selected by original Reroll.');
    const [target, setTarget] = useState(edenTarget?.pid ? 0 : cache.selectedPID);
    const [busy, setBusy] = useState(false);
    const [debug, setDebug] = useState(null);
    const [guestStatus, setGuestStatus] = useState(null);
    const [guestRegs, setGuestRegs] = useState(null);
    const [guestCode, setGuestCode] = useState([]);
    const [guestSelectedCode, setGuestSelectedCode] = useState(null);
    const [guestDecoder, setGuestDecoder] = useState('');
    const [guestAddress, setGuestAddress] = useState('PC');
    const [guestWatchAddress, setGuestWatchAddress] = useState('');
    const [guestAddressCopyNotice, setGuestAddressCopyNotice] = useState('');
    const [guestAdvanced, setGuestAdvanced] = useState(false);
    const seenGuestTrace = SP_REACT.useRef(0);
    // Guest GDB supplies real ARM64 stop PCs; host ptrace only captures x86 RIPs.
    const guestResolveAttempt = SP_REACT.useRef('');
    const [guestNotice, setGuestNotice] = useState('Eden ARM64 GDB handles guest code, registers and watchpoints.');
    const [guestBusy, setGuestBusy] = useState(false);
    // The background bridge owns initial GDB resume; this pane inspects it.
    const [regs, setRegs] = useState(null);
    const [events, setEvents] = useState([]);
    const [cheats, setCheats] = useState([]);
    const [cheatSel, setCheatSel] = useState('');
    const [cheatValue, setCheatValue] = useState('');
    const [cheatAdvanced, setCheatAdvanced] = useState(false);
    const [freezer, setFreezer] = useState(null);
    const pickedCheat = cheats.find(c => c.id === cheatSel) || null;
    const [patches, setPatches] = useState([]);
    const [profile, setProfile] = useState('my_cheats');
    const [patchId, setPatchId] = useState('patch1');
    const [patchBytes, setPatchBytes] = useState('90');
    const [pointerOffsets, setPointerOffsets] = useState('0x0');
    const [pointerResult, setPointerResult] = useState(null);
    const [pointerDepth, setPointerDepth] = useState(cache.pointerDepth);
    const [pointerOffset, setPointerOffset] = useState(cache.pointerOffset);
    const [pointerBudget, setPointerBudget] = useState(cache.pointerBudget);
    const [pointerScan, setPointerScan] = useState(cache.pointerScan);
    const [pointerSaved, setPointerSaved] = useState([]);
    const [pointerChecks, setPointerChecks] = useState([]);
    const [pointerNotice, setPointerNotice] = useState('');
    const [watched, setWatched] = useState(null);
    const [freeze, setFreeze] = useState(false);
    const [confirmReset, setConfirmReset] = useState(false);
    const [selectedInstruction, setSelectedInstruction] = useState(null);
    const [hostPaused, setHostPaused] = useState(false);
    const [hostEdits, setHostEdits] = useState({});
    useEffect(()=>setHostEdits({}),[target]);
    const lastHostPatch = hostEdits[selectedInstruction?.address];   // last verified x86 patch (offered for saving)
    const [pcPatches, setPcPatches] = useState([]);              // saved PC code patches for this game
    const [pcPatchOn, setPcPatchOn] = useState({});              // id -> applied in this debugger session
    const pcAppid = String(game?.appid || '');
    const [hostWatchKind,setHostWatchKind]=useState('write');
    const [guestWatchKind,setGuestWatchKind]=useState('write');
    const [guestAfterHit, setGuestAfterHit] = useState('continue');   // Switch watch: keep playing (log) or stop on first hit   // last run-bar action (ptrace state is not polled here)
    const [editMode, setEditMode] = useState('hex');
    const [editText, setEditText] = useState('90');
    const [editPreview, setEditPreview] = useState(null);
    const [editNotice, setEditNotice] = useState('');
    // alpha.69: code cave for a shared instruction (RegLatch code_cave_apply)
    const [caveForm, setCaveForm] = useState({ register: '', match: 'address', when: 'match', value: '' });
    const [guestPatchMode,setGuestPatchMode]=useState('asm');
    const [guestPatchText,setGuestPatchText]=useState('nop');
    const [guestPatchPreview,setGuestPatchPreview]=useState(null);
    const [guestPatchNotice,setGuestPatchNotice]=useState('');
    const [guestPatchName,setGuestPatchName]=useState('My ARM64 patch');
    const [guestPatchGame,setGuestPatchGame]=useState('');   // filled by the backend (alpha.54)
    const [savedArm64,setSavedArm64]=useState([]);
    const [savedArm64Id,setSavedArm64Id]=useState('');
    const [savedArm64Address,setSavedArm64Address]=useState('');
    const [savedArm64Notice,setSavedArm64Notice]=useState('');
    const [savedArm64Directory,setSavedArm64Directory]=useState('');
    const [resetDebuggerArmed,setResetDebuggerArmed]=useState(false);
    const [resetDebuggerNotice,setResetDebuggerNotice]=useState('');
    const [patchProfile,setPatchProfile]=useState(null);
    const [patchProfileBusy,setPatchProfileBusy]=useState(false);
    const [patchAdvanced,setPatchAdvanced]=useState(false);
    const [patchOtherGames,setPatchOtherGames]=useState(false);
    const [showHitRegisters,setShowHitRegisters]=registerOpen('eden:arm64',false);
    const guestDisasmLoading=SP_REACT.useRef(false);
    const guestDisasmEnd=SP_REACT.useRef(false);
    const guestDisasmStart=SP_REACT.useRef(false);
    const [guestPageStart,setGuestPageStart]=useState(0);
    const [guestHitAddress,setGuestHitAddress]=useState('');
    const [manageSavedPatchFiles,setManageSavedPatchFiles]=useState(false);
    const [deleteSavedPatchId,setDeleteSavedPatchId]=useState('');
    const [hostPageStart,setHostPageStart]=useState(0);
    const [hostShowRegisters,setHostShowRegisters]=registerOpen('host:x86-64',false);
    const [hostHitAddress,setHostHitAddress]=useState('');
    const [hostHitCandidate,setHostHitCandidate]=useState(false);
    const [hostAdvanced,setHostAdvanced]=useState(false);
    const [hostShowHits,setHostShowHits]=useState(false);
    const autoHostHit=SP_REACT.useRef({armed:false,after:0});
    const [pointerWidth,setPointerWidth]=useState(cache.pointerWidth);
    const [pointerJob,setPointerJob]=useState(null);
    const pointerCompletion=SP_REACT.useRef(false);
    const [hostCodeEnd,setHostCodeEnd]=useState(false);
    const [hostCodeStart,setHostCodeStart]=useState(false);
    const hostPageMarkers=SP_REACT.useRef([0]);
    const [guestSite,setGuestSite]=useState(null);
    const guestDetail=guestStatus?.trace?.by_pc?.find(row=>row.pc===guestSite) || guestStatus?.trace?.capture;
    const standaloneRegisters=typeof RegisterViewer!=='function';
    useEffect(() => {
        let cancelled = false;
        setToolsReady(false);
        const restore = async () => {
            if(rpPendingGuestMemory.address){
                setTab('Debugger');setDebugEngine('Guest ARM64');setDebugPage(rpPendingGuestMemory.page);
                setGuestAddress(rpPendingGuestMemory.address);setGuestWatchAddress(rpPendingGuestMemory.address);
                setAddress(rpPendingGuestMemory.address);rpPendingGuestMemory.address='';
                setToolsReady(true);return;
            }
            if (edenTarget?.pid) {
                setTab('Debugger');setAddress(edenTarget.address);setWatchAddress(edenTarget.address);setValue(edenTarget.value);
                setDebugPage(edenTarget.tab==='Trace'?'Watch':'Code');
                setDebugEngine('Guest ARM64');
                setGuestWatchAddress('');
                setGuestAddressCopyNotice('');
                setGuestAddress('PC');
                setKind(edenTarget.width===1?'i8':edenTarget.width===2?'i16':edenTarget.width===8?'i64':'i32');
                cache.pendingJump=null;setToolsReady(true);return;
            }
            if (!game?.appid) {
                setToolsReady(true);
                return;
            }
            try {
                const response = await loadSaved(game.appid);
                const state = response?.state;
                if (!cancelled && response?.ok && state) {
                    if (!embedded && !cache.pendingJump && typeof state.toolsTab === 'string' && tabs.includes(state.toolsTab))
                        setTab(state.toolsTab);
                    if (!cache.pendingJump && typeof state.toolsAddress === 'string')
                        setAddress(state.toolsAddress);
                    if (!cache.pendingJump)
                        setWatchAddress(typeof state.toolsWatchAddress === 'string' ? state.toolsWatchAddress :
                            typeof state.toolsAddress === 'string' ? state.toolsAddress : cache.watchAddress);
                    if (!cache.pendingJump && typeof state.toolsValue === 'string')
                        setValue(state.toolsValue);
                    if (!cache.pendingJump && typeof state.toolsKind === 'string')
                        setKind(state.toolsKind);
                    if (typeof state.toolsProfile === 'string')
                        setProfile(state.toolsProfile);
                }
            }
            catch (e) {
                console.warn('Malory tools restore', e);
            }
            finally {
                if (!cancelled) {
                    if (cache.pendingJump && cache.pendingJump.context.pid === (process?.PID || cache.selectedPID)) {
                        const jumpTab = cache.pendingJump.tab || 'Debugger';
                        setTab(jumpTab);if(jumpTab==='Debugger')setDebugPage(cache.debugPage);
                        setAddress(cache.pendingJump.context.address);
                        setWatchAddress(cache.pendingJump.context.address);
                        setValue(cache.pendingJump.context.value);
                        setKind({ 1: 'i8', 2: 'i16', 3: 'i32', 4: 'i64', 5: 'f32', 6: 'f64' }[cache.pendingJump.context.type] || 'i32');
                        cache.pendingJump = null;
                    }
                    setToolsReady(true);
                }
            }
        };
        void restore();
        return () => { cancelled = true; };
    }, [game?.appid, process?.PID, edenTarget?.pid, edenTarget?.address, edenTarget?.tab]);
    useEffect(() => {
        if (!edenTarget?.pid) return;
        let alive=true;
        setTarget(0);
        void ask('select',{pid:edenTarget.pid,starttime:edenTarget.starttime}).then(reply=>{
            if(!alive)return;
            if(!reply.ok){setStatus('Eden debugger handoff: '+(reply.error||'process selection failed'));return;}
            setTarget(edenTarget.pid);
            setStatus(`Eden PID ${edenTarget.pid} selected · RAM ${edenTarget.backing_offset} · watch target ${edenTarget.address}. Attach, then arm Trace.`);
        }).catch(error=>{if(alive)setStatus('Eden debugger handoff: '+String(error));});
        return ()=>{alive=false};
    }, [edenTarget?.pid,edenTarget?.starttime,edenTarget?.address]);
    useEffect(() => {
        let cancelled = false;
        setPointerSaved([]);
        setPointerChecks([]);
        if (!game?.appid || edenTarget?.pid)
            return;
        void loadPointerLibrary(game.appid).then(reply => {
            if (cancelled)
                return;
            if (reply.ok && Array.isArray(reply.chains))
                setPointerSaved(reply.chains);
            else if (!reply.ok)
                setPointerNotice(reply.error || 'Could not load saved chains');
        }).catch(e => { if (!cancelled)
            setPointerNotice(String(e)); });
        return () => { cancelled = true; };
    }, [game?.appid,edenTarget?.pid]);
    useEffect(() => {
        cache.pointerScan = pointerScan;
        cache.pointerDepth = pointerDepth;
        cache.pointerOffset = pointerOffset;
        cache.pointerBudget = pointerBudget;
        cache.pointerWidth = pointerWidth;
    }, [pointerScan, pointerDepth, pointerOffset, pointerBudget, pointerWidth]);
    useEffect(()=>{
        if(tab!=='Pointers'||!target)return;
        let alive=true,inFlight=false;
        const update=async()=>{
            if(!alive||inFlight)return;
            inFlight=true;
            try{
                const reply=await ask('pointer_chain_status',{});
                if(!alive||!reply.ok)return;
                const job=reply.result;
                setPointerJob(job);
                if(job.state==='done'&&job.result&&!pointerCompletion.current){
                    pointerCompletion.current=true;
                    setPointerScan(job.result);
                    setPointerChecks([]);
                    setPointerNotice(job.result.chains.length
                        ?`Found ${job.result.chains.length} anchored chain(s). Verify after restarting the game.`
                        :`No chains in sampled memory. ${job.result.reason||'Check coverage, width and module roots.'}`);
                }
                if(job.state==='error'&&!pointerCompletion.current){pointerCompletion.current=true;setPointerNotice(job.error||'Pointer search failed');}
                if(job.state==='cancelled'&&!pointerCompletion.current){pointerCompletion.current=true;setPointerNotice('Pointer search cancelled');}
            }catch(e){if(alive)console.warn('Malory pointer progress',e);}
            finally{inFlight=false;}
        };
        void update();
        const timer=setInterval(()=>void update(),850);
        return()=>{alive=false;clearInterval(timer);};
    },[tab,target]);
    useEffect(() => {
        if (!toolsReady || !game?.appid || edenTarget?.pid)
            return;
        void saveTools(game.appid, process?.PID ?? target ?? 0, {
            toolsTab: tab, toolsAddress: address, toolsWatchAddress: watchAddress, toolsValue: value, toolsKind: kind, toolsProfile: profile
        }).catch(e => console.warn('Malory tools persistence', e));
    }, [toolsReady, game?.appid, process?.PID, target, tab, address, watchAddress, value, kind, profile, edenTarget?.pid]);
    useEffect(() => {
        cache.tab = tab;
        cache.address = address;
        cache.watchAddress = watchAddress;
        cache.value = value;
        cache.kind = kind;
        cache.instructions = items;
        cache.message = status;
        cache.selectedPID = target;
        cache.debugPage = debugPage;
        cache.debugEngine = debugEngine;
    }, [tab, address, watchAddress, value, kind, items, status, target, debugPage, debugEngine]);
    const run = async (action, args = {}, cb) => {
        if (busy)
            return;
        setBusy(true);
        try {
            const r = await ask(action, args);
            if (!r.ok) {
                const msg = action + ': ' + (r.error || 'unknown error');
                setStatus(msg);
                if (action.startsWith('code_instruction_') || action === 'code_patch_restore' || action === 'code_cave_apply') setEditNotice(msg);
                return;
            }
            setStatus(action + ' succeeded');
            if (cb)
                cb(r.result);
        }
        catch (e) {
            const msg = action + ': ' + String(e);
            setStatus(msg);
            if (action.startsWith('code_instruction_') || action === 'code_patch_restore') setEditNotice(msg);
        }
        finally {
            setBusy(false);
        }
    };
    // Saved host cheats: loaded when the page opens, listed as rows, changed with one action each.
    const reloadCheats = async () => {
        try {
            const listed = await ask('cheats', {});
            if (listed.ok) setCheats(Array.isArray(listed.result) ? listed.result : []);
            else setStatus('cheats: ' + (listed.error || 'unknown error'));
            const state = await ask('freeze_status', {});
            if (state.ok) setFreezer(state.result || null);
        }
        catch (e) { setStatus('cheats: ' + String(e)); }
    };
    const toggleCheatFreeze = c => cheatAct(async () => {
        const r = await ask('cheat_set', { cheat: { ...c, freeze: !c.freeze } });
        if (!r.ok) throw Error(r.error || 'Could not change freeze');
        if (!c.freeze) {
            const started = await ask('freeze_start', {});
            if (!started.ok) throw Error(started.error || 'Could not start the freezer');
        }
    });
    const cheatAct = async (work) => {
        if (busy) return;
        setBusy(true);
        try { await work(); setStatus('Done'); }
        catch (e) { setStatus(String(e?.message || e)); }
        finally { setBusy(false); }
        await reloadCheats();
    };
    useEffect(() => { if (tab === 'Cheats' && target) void reloadCheats(); }, [tab, target]);
    useEffect(() => { if (tab === 'Cheats' && pcAppid && !edenTarget?.pid) void reloadPcPatches(); }, [tab, pcAppid]);
    const bindOriginalProcess = async () => {
        try {
            // Never auto-select here: Reroll's AutoSelectGameProcess can reset the
            // original memscan candidates. Only sync the process Reroll selected.
            const selected = process;
            if (!selected?.PID) {
                setStatus('First select the game process in original Reroll.');
                return;
            }
            const listed = await ask('processes', {});
            if (!listed.ok || !Array.isArray(listed.result)) {
                setStatus('Cannot list processes');
                return;
            }
            const found = listed.result.find(x => x.pid === selected.PID);
            if (!found) {
                setStatus('Original Reroll selected PID ' + selected.PID + ' but optional tools cannot access it');
                return;
            }
            const r = await ask('select', { pid: found.pid, starttime: found.starttime });
            if (!r.ok) {
                setStatus('Cannot sync target: ' + r.error);
                return;
            }
            setTarget(found.pid);
            setStatus('Using original Reroll game process PID ' + found.pid);
        }
        catch (e) {
            setStatus(String(e));
        }
    };
    useEffect(() => {
        if(edenTarget?.pid)return;
        const nextPid = process?.PID ?? 0;
        if ((cache.appid && cache.appid !== (game?.appid ?? 0)) ||
            (cache.selectedPID && nextPid && cache.selectedPID !== nextPid)) {
            cache.instructions = [];
            const isQueuedForNewProcess = cache.pendingJump?.context.pid === nextPid;
            if (!isQueuedForNewProcess) {
                cache.address = '0x400000';
                cache.watchAddress = '0x400000';
            }
            cache.message = 'Process changed; previous disassembly discarded.';
            setItems([]);
            setHostCodeEnd(false);setHostCodeStart(false);hostPageMarkers.current=[0];
            if (!isQueuedForNewProcess) {
                setAddress('0x400000');
                setWatchAddress('0x400000');
            }
            setRegs(null);
            setEvents([]);
            setWatched(null);
            setPointerScan(null);
            setPointerChecks([]);
            setPointerNotice('Game changed. Re-verify saved pointer chains after syncing.');
            setTarget(0);
        }
        cache.appid = game?.appid ?? 0;
        if (process?.PID)
            void bindOriginalProcess();
        else if (!cache.pendingJump)
            setTarget(0);
    }, [process?.PID, game?.appid, edenTarget?.pid]);
    // The Go helper collects events even while the side menu is CLOSED.
    // This refresh only reads the bounded event history: it must never interfere
    // with ptrace by repeatedly stopping/continuing a game from React.
    useEffect(() => {
        if (tab !== 'Debugger' || !target || debugEngine !== 'Host x86')
            return;
        let alive = true, inFlight = false;
        const refresh = async () => {
            if (!alive || inFlight)
                return;
            inFlight = true;
            try {
                const history = await ask('debug_events', {});
                if (alive && history.ok && Array.isArray(history.result)){
                    const incoming=history.result;
                    setEvents(incoming);
                    if(autoHostHit.current.armed){
                        const hit=[...incoming].reverse().find(e=>e.kind==='watchpoint'&&!!e.rip&&(e.sequence||0)>autoHostHit.current.after);
                        if(hit?.rip){
                            autoHostHit.current.armed=false;
                            disassembleAt(hit.rip,hit);
                            setStatus('Captured hit registers and opened x86 disassembler');
                        }
                    }
                }
                const state = await ask('debug_state', {});
                if (alive && state.ok)
                    setWatched(state.result);
            }
            catch (e) {
                if (alive)
                    console.warn('Malory trace refresh', e);
            }
            finally {
                inFlight = false;
            }
        };
        void refresh();
        const timer = setInterval(() => void refresh(), 900);
        return () => { alive = false; clearInterval(timer); };
    }, [tab, target, debugEngine]);
    const disassembleAt = (rip,hit) => {
        const snapshot=hit?.registers||events.find(e=>e.kind==='watchpoint'&&e.rip===rip)?.registers;
        if(snapshot){setRegs(snapshot);setHostShowRegisters(true);}
        setHostPageStart(0);
        setHostCodeEnd(false);
        setHostCodeStart(false);
        hostPageMarkers.current=[0];
        void ask('debug_state', {}).then(r => { if (r.ok) setWatched(r.result); });
        setAddress(rip);
        setTab('Debugger');setDebugEngine('Host x86');setDebugPage('Code');
        setSelectedInstruction(null);
        setEditPreview(null);
        setEditNotice('');
        setItems([]);
        setHostHitAddress('');
        setHostHitCandidate(false);
        if (!hit) {
            void run('disasm', { address: rip, length: 160, limit: 10, mode: 64 }, rows=>{
                setItems(rows);
                if(rows.length<10)setHostCodeEnd(true);
            });
            return;
        }
        // Linux ptrace gives a post-access RIP. Reverse-decode the preceding
        // x86 instructions and mark the closest prior instruction as a
        // *candidate*, never as a verified memory accessor.
        setBusy(true);
        void (async()=>{
            try {
                const before=await ask('disasm_before',{address:rip,limit:5,mode:64});
                const after=await ask('disasm',{address:rip,length:160,limit:10,mode:64});
                if(!after.ok)throw Error(after.error||'Cannot decode hit RIP');
                const earlier=before.ok&&Array.isArray(before.result)?before.result:[];
                const later=Array.isArray(after.result)?after.result:[];
                const combined=[...earlier,...later].filter((row,index,list)=>
                    index===list.findIndex(other=>String(other.address).toLowerCase()===String(row.address).toLowerCase()));
                // alpha.24: the backend tries every instruction ending at RIP and checks its target with the captured
                // registers; use that writer when it has one, the reverse-decoded guess otherwise.
                const writer=hit.writer&&hit.writer.address?hit.writer:null;
                const writerRow=writer?{address:writer.address,mnemonic:writer.mnemonic,size:writer.size}:null;
                const known=writerRow&&combined.some(row=>String(row.address).toLowerCase()===String(writerRow.address).toLowerCase());
                if(writerRow&&!known){
                    const at=combined.findIndex(row=>String(row.address).toLowerCase()===String(rip).toLowerCase());
                    // the reverse decode took another path: show the checked writer right before the stop RIP
                    combined.splice(at<0?0:at,0,writerRow);
                }
                const candidate=writerRow?writerRow.address:earlier.length?earlier[earlier.length-1]?.address:rip;
                const centered=centeredHit(combined,candidate);
                setHostHitAddress(centered.hitAddress);
                setHostHitCandidate(!(writer&&writer.verified)&&Boolean(earlier.length||writerRow));
                if(writer){
                    setItems(combined);setHostPageStart(centered.pageStart);
                    setHostCodeStart(earlier.length<5);setHostCodeEnd(later.length<10);
                    hostPageMarkers.current=[centered.pageStart];
                    setStatus((writer.verified?'Watchpoint: verified writer. ':writer.neighbour?'Watchpoint: neighbour hit. ':'Watchpoint: ')+String(writer.note||''));
                    return;
                }
                setItems(combined);
                setHostPageStart(centered.pageStart);
                setHostCodeStart(earlier.length<5);
                setHostCodeEnd(later.length<10);
                hostPageMarkers.current=[centered.pageStart];
                setStatus(earlier.length?'Watchpoint: highlighted preceding x86 candidate (approximate; RIP is post-access).'
                    :'Watchpoint: preceding x86 instruction unavailable; highlighted reported stop RIP.');
            }catch(error){setStatus('Hit disassembly: '+String(error));}
            finally{setBusy(false);}
        })();
    };
    const disasm = () => disassembleAt(address);
    const loadHostPage=(direction)=>{
        if(busy||!items.length)return;
        setSelectedInstruction(null);setEditPreview(null);setEditNotice('');
        const markers=hostPageMarkers.current;
        const markerIndex=markers.indexOf(hostPageStart);
        if(direction==='previous'){
            if(markerIndex>0){setHostPageStart(markers[markerIndex-1]);return;}
            if(hostPageStart>0){setHostPageStart(Math.max(0,hostPageStart-hostPageSize));return;}
            if(hostCodeStart)return;
            void run('disasm_before',{address:items[0].address,limit:10,mode:64},rows=>{
                if(!Array.isArray(rows)||!rows.length){setHostCodeStart(true);return;}
                const seen=new Set(items.map(row=>row.address.toUpperCase()));
                const earlier=rows.filter(row=>!seen.has(row.address.toUpperCase()));
                if(!earlier.length){setHostCodeStart(true);return;}
                hostPageMarkers.current=[0,...hostPageMarkers.current.map(n=>n+earlier.length)];
                setItems(previous=>earlier.concat(previous));
                setHostPageStart(0);
                if(earlier.length<10)setHostCodeStart(true);
                setStatus('Earlier x86 instructions loaded · backward boundaries are approximate.');
            });
            return;
        }
        if(markerIndex>=0&&markers[markerIndex+1]!==undefined){setHostPageStart(markers[markerIndex+1]);return;}
        if(hostPageStart+hostPageSize<items.length){
            const next=hostPageStart+hostPageSize;
            if(!markers.includes(next))hostPageMarkers.current.push(next);
            setHostPageStart(next);return;
        }
        if(hostCodeEnd)return;
        const last=items[items.length-1],hexBytes=(last.bytes||'').replace(/[^0-9a-f]/gi,'');
        const width=Number(last.size)||Math.max(1,Math.floor(hexBytes.length/2));
        if(!Number.isInteger(width)||width<1||width>15){setStatus('Invalid x86 instruction length; disassemble at a fresh address.');return;}
        try{
            const next=BigInt(last.address)+BigInt(width);
            void run('disasm',{address:`0x${next.toString(16).toUpperCase()}`,length:160,limit:10,mode:64},rows=>{
                if(!Array.isArray(rows)||!rows.length){setHostCodeEnd(true);setStatus('No more readable instructions at this address.');return;}
                const seen=new Set(items.map(row=>row.address.toUpperCase()));
                const newer=rows.filter(row=>!seen.has(row.address.toUpperCase()));
                if(!newer.length){setHostCodeEnd(true);return;}
                hostPageMarkers.current.push(items.length);
                setHostPageStart(items.length);
                setItems(previous=>previous.concat(newer));
                if(newer.length<10)setHostCodeEnd(true);
            });
        }catch(e){setStatus('Cannot continue disassembly: '+String(e));}
    };
    const armHostWatch=async(mode)=>{
        if(!target||busy)return;
        setBusy(true);
        try{
            if(!watched?.pid){const attached=await ask('debug_attach',{});
                if(!attached.ok)throw new Error('Attach: '+(attached.error||'failed'));}
            const width=kind==='i64'||kind==='f64'?8:kind==='i16'?2:kind==='i8'?1:4;
            const armed=await ask('watch_set',{slot:0,address:watchAddress,length:width,mode});
            if(!armed.ok)throw new Error('Watchpoint: '+(armed.error||'failed'));
            autoHostHit.current={armed:true,after:events.reduce((n,e)=>Math.max(n,e.sequence||0),0)};
            setRegs(null);
            setStatus(`Host x86 ${mode==='write'?'writes':'accesses'} watchpoint armed at ${watchAddress}`);
            const state=await ask('debug_state',{});
            if(state.ok)setWatched(state.result);
        }catch(e){setStatus(String(e));}
        finally{setBusy(false);}
    };
    const readHostRegisters=()=>void run('debug_regs',{},setRegs);
    const copyHostText=(value,label)=>{
        try{void navigator.clipboard.writeText(value).then(()=>setStatus(`Copied ${label}`)).catch(()=>setStatus('Clipboard unavailable'));}
        catch{setStatus('Clipboard unavailable');}
    };
    const pickInstruction = (ins) => {
        const closing=selectedInstruction?.address===ins.address;
        setStatus(closing?'Instruction collapsed':'Editor opened for ' + ins.address);
        setSelectedInstruction(closing?null:ins);
        setEditPreview(null);
        setEditNotice('');
        if(!closing)setEditText(editMode === 'hex' ? ins.bytes || '90' : 'nop');
    };
    const patchKey = (addr) => 'asm_' + addr.replace(/[^a-zA-Z0-9]/g, '_');
    const previewInstruction = () => {
        if (!selectedInstruction)
            return;
        setEditPreview(null);
        setEditNotice('');
        void run('code_instruction_preview', {
            address: selectedInstruction.address, mode: editMode, text: editText
        }, result => { setEditPreview({...result,draft:editText,mode:editMode}); setEditNotice('Preview ready — confirm to write and verify executable bytes.'); });
    };
    const applyInstruction = () => {
        if (!editPreview || !selectedInstruction || editPreview.address !== selectedInstruction.address)
            return;
        const preview = editPreview;
        void run('code_instruction_patch', {
            id: patchKey(preview.address), address: preview.address, before: preview.before, after: preview.after
        }, (r) => {
            setEditPreview(null);
            setHostEdits(old=>({...old,[preview.address]:{address:preview.address,before:old[preview.address]?.before||preview.before,after:preview.after}}));
            const how = r?.via === 'ptrace' ? 'brief one-thread ptrace write' : r?.via === 'mem' ? '/proc/PID/mem' : 'debugger';
            setEditNotice(`Written ${String(preview.after).toUpperCase()} at ${preview.address} in PID ${r?.pid ?? '?'} (${how}) and read back. Undo patch restores it. Save as patch keeps it in the library.`);
            void ask('disasm', { address: preview.address, length: 160, limit: 10, mode: 64 }).then(r => { if (r.ok && Array.isArray(r.result)) {
                setItems(r.result);setHostPageStart(0);setHostCodeEnd(r.result.length<10);setHostCodeStart(false);hostPageMarkers.current=[0];
            }});
        });
    };
    // Apply NOP (one press): 0x90 for every byte of the selected x86 instruction, through the same verified patch path.
    const applyHostNop = async (row) => {
        const size = String(row?.bytes || '').replace(/\s/g, '').length / 2;
        if (busy || !row?.address || !size) return;
        setBusy(true);
        try {
            const p = await ask('code_instruction_preview', { address: row.address, mode: 'hex', text: Array(size).fill('90').join(' ') });
            if (!p.ok) throw Error(p.error || 'Could not preview the NOP');
            const preview = p.result;
            const a = await ask('code_instruction_patch', { id: patchKey(preview.address), address: preview.address, before: preview.before, after: preview.after });
            if (!a.ok) throw Error(a.error || 'Could not write the NOP');
            setEditPreview(null);
            setHostEdits(old=>({...old,[preview.address]:{address:preview.address,before:old[preview.address]?.before||preview.before,after:preview.after}}));
            setEditNotice(`NOP × ${size} byte${size === 1 ? '' : 's'} applied and verified. Disable patch undoes it.`);
            const r = await ask('disasm', { address: preview.address, length: 160, limit: 10, mode: 64 });
            if (r.ok && Array.isArray(r.result)) { setItems(r.result); setHostPageStart(0); setHostCodeEnd(r.result.length < 10); setHostCodeStart(false); hostPageMarkers.current = [0]; }
        } catch (e) { setEditNotice(String(e?.message || e)); }
        finally { setBusy(false); }
    };
    // ---- saved PC code patches (module-relative; re-applied only over the original bytes)
    const reloadPcPatches = async () => {
        if (!pcAppid) return;
        const r = await ask('pc_patch_list', { appid: pcAppid });
        if (r.ok) setPcPatches(r.result?.patches || []);
    };
    const savePcPatch = async (row) => {
        if (!lastHostPatch || !pcAppid) return;
        const r = await ask('pc_patch_save', { appid: pcAppid, pid: target, address: lastHostPatch.address,
            before: lastHostPatch.before, after: lastHostPatch.after, name: `${row?.mnemonic || 'Patch'} @ ${lastHostPatch.address}` });
        if (!r.ok) { setEditNotice(r.error || 'Could not save the patch'); return; }
        setPcPatches(r.result?.patches || []);
        setPcPatchOn(m => ({ ...m, [r.result.patch.id]: true }));
        setEditNotice('Saved to Cheats › Code patches. A switches it on after a restart (needs the debugger attached).');
    };
    const togglePcPatch = (p) => cheatAct(async () => {
        if (!watched?.pid) { const a = await ask('debug_attach', {}); if (!a.ok) throw Error('Attach: ' + (a.error || 'failed')); }
        const where = await ask('pc_patch_resolve', { appid: pcAppid, id: p.id, pid: target });
        if (!where.ok) throw Error(where.error || 'Cannot find this patch in the game');
        const address = where.result.address;
        if (pcPatchOn[p.id]) {
            const r = await ask('code_patch_restore', { id: patchKey(address) });
            if (!r.ok) throw Error(r.error || 'Could not restore the original code');
            setPcPatchOn(m => ({ ...m, [p.id]: false }));
            return;
        }
        const pv = await ask('code_instruction_preview', { address, mode: 'hex', text: p.after.match(/../g).join(' ') });
        if (!pv.ok) throw Error(pv.error || 'Could not read the game code');
        if (String(pv.result.before || '').replace(/\s/g, '').toUpperCase() !== p.before)
            throw Error(`The game code at ${address} is not what it was when this patch was saved (different game version?). Nothing was written.`);
        const ap = await ask('code_instruction_patch', { id: patchKey(pv.result.address), address: pv.result.address, before: pv.result.before, after: pv.result.after });
        if (!ap.ok) throw Error(ap.error || 'Could not write the patch');
        setPcPatchOn(m => ({ ...m, [p.id]: true }));
    });
    const restoreInstruction = () => {
        if (!selectedInstruction)
            return;
        const current = selectedInstruction.address;
        void run('code_patch_restore', { id: patchKey(current) }, () => {
            setEditPreview(null);
            setHostEdits(old=>({...old,[current]:undefined}));
            setEditNotice('Original instruction restored and verified.');
            void ask('disasm', { address: current, length: 160, limit: 10, mode: 64 }).then(r => { if (r.ok && Array.isArray(r.result)) {
                setItems(r.result);setHostPageStart(0);setHostCodeEnd(r.result.length<10);setHostCodeStart(false);hostPageMarkers.current=[0];
            }});
        });
    };
    const findPointerChains=async()=>{
        if(busy||pointerJob?.state==='scanning')return;
        setPointerNotice('');setPointerChecks([]);setPointerScan(null);
        pointerCompletion.current=false;
        setPointerJob({state:'scanning',phase:'starting'});
        try{
            const reply=await ask('pointer_chain_start',{
                address,max_depth:pointerDepth,max_offset:pointerOffset,
                budget_mb:pointerBudget,pointer_size:pointerWidth
            });
            if(!reply.ok){pointerCompletion.current=true;setPointerJob(null);setPointerNotice('Pointer scan: '+(reply.error||'failed'));}
            else setPointerJob(reply.result);
        }catch(e){pointerCompletion.current=true;setPointerJob(null);setPointerNotice('Pointer scan: '+String(e));}
    };
    const cancelPointerChains=async()=>{
        const reply=await ask('pointer_chain_cancel',{});
        if(reply.ok)setPointerJob(reply.result);
        else setPointerNotice('Cannot cancel pointer scan: '+(reply.error||'unknown error'));
    };
    const verifyPointerChains = (chains) => {
        if (!chains.length) {
            setPointerNotice('No chains saved yet');
            return;
        }
        void run('pointer_chain_verify', { chains }, results => {
            setPointerChecks(results || []);
            setPointerNotice(`${(results || []).filter(x => x.ok).length}/${(results || []).length} chains resolved in this process`);
        });
    };
    const saveFoundChains = () => {
        if (!game?.appid || !pointerScan?.chains?.length)
            return;
        // Save only module-relative pointer descriptions, never old PIDs/addresses.
        void savePointerLibrary(game.appid, pointerScan.chains).then(reply => {
            if (reply.ok) {
                setPointerSaved(pointerScan.chains);
                setPointerNotice(`Saved ${reply.count || 0} chain(s) for this game`);
            }
            else
                setPointerNotice(reply.error || 'Could not save chains');
        }).catch(e => setPointerNotice(String(e)));
    };
    const eventPoll = () => { void run('debug_events', {}, r => setEvents(r || [])); };
    const guestRun = async (action, args = {}) => {
        if (guestBusy) return;
        setGuestBusy(true);
        try {
            const reply = await guestAsk(action, args);
            if (!reply.ok) throw Error(reply.error || 'Eden guest GDB request failed');
            const result = reply.result || {};
            if (['connect','status','pause','continue','step','disconnect','watch_set','watch_remove','trace_start','trace_stop','break_set','break_clear'].includes(action)) {
                setGuestStatus(result);
                if (action === 'continue' || action === 'disconnect') {setGuestRegs(null);setGuestCode([]);}
            }
            if (action === 'registers') setGuestRegs(result.registers || null);
            if (action === 'disassemble') {setGuestCode(result.instructions || []);setGuestPageStart(0);setGuestDecoder(result.decoder || '');setGuestSelectedCode(null);}
            if (action === 'resolve_address' && result.verified && result.addresses?.[0]) {
                setGuestWatchAddress(result.addresses[0]);setGuestAddress(result.addresses[0]);
            }
            if (action === 'trace_start') {
                if (result.trace?.address) setGuestWatchAddress(result.trace.address);
                setGuestCode([]);setGuestDecoder('');setGuestRegs(null);setShowHitRegisters(false);
            }
            setGuestNotice(action + ' succeeded' + (result.stop ? ' · ' + result.stop : ''));
        } catch (e) {setGuestNotice(action + ': ' + String(e));}
        finally {setGuestBusy(false);}
    };
    useEffect(()=>{
        const trace=guestStatus?.trace;
        if(!trace||trace.state!=='hit'||!trace.capture||seenGuestTrace.current===trace.id)return;
        seenGuestTrace.current=trace.id;
        const captured=trace.capture.instructions||[];
        const centered=centeredHit(captured,trace.capture.pc,{postAccessStop:true});
        setGuestCode(captured);
        setGuestHitAddress(centered.hitAddress);
        setGuestPageStart(centered.pageStart);
        setGuestDecoder(trace.capture.decoder||'');
        setGuestAddress(trace.capture.disassembly_address||trace.capture.pc||'PC');
        if(trace.address)setGuestWatchAddress(trace.address);
        setGuestNotice('Captured ARM64 stop PC '+(trace.capture.pc||'unavailable')+'; guest automatically resumed');
        setDebugPage('Code');
    },[guestStatus?.trace?.id,guestStatus?.trace?.state]);
    useEffect(()=>{
        if(!((tab==='Debugger'&&debugEngine==='Guest ARM64')||tab==='Patches'))return;
        let live=true,working=false;
        const refresh=async()=>{
            if(!live||working)return;
            working=true;
            try{
                const reply=await guestAsk('status',{});
                if(live&&reply.ok)setGuestStatus(reply.result||null);
                else if(live)setGuestNotice(reply.error||'Eden GDB is not available');
            }catch(e){if(live)setGuestNotice(String(e));}
            finally{working=false;}
        };
        void refresh();
        const interval=setInterval(()=>void refresh(),850);
        return()=>{live=false;clearInterval(interval);};
    },[tab,debugEngine]);
    const autoGuestTrace=(mode)=>{
        const address=/^0[xX][0-9a-fA-F]{1,16}$/.test(guestWatchAddress)?guestWatchAddress:'';
        setGuestSite(null);
        void guestRun('trace_start',{guest_address:address,host_aliases:edenTarget?.watch_addresses||[],
            live_raw_hex:edenTarget?.live_raw_hex||'',length:edenTarget?.width||4,mode,timeout_seconds:60,after_hit:guestAfterHit});
    };
    const watchedGuestAddress=(guestStatus?.watchpoints?.[0]?.address||guestWatchAddress).trim();
    const canCopyGuestAddress=/^0[xX][0-9a-fA-F]{1,16}$/.test(watchedGuestAddress);
    const copyGuestWatchAddress=()=>{
        if(!canCopyGuestAddress){setGuestAddressCopyNotice('No Switch guest address to copy yet.');return;}
        try{
            void navigator.clipboard.writeText(watchedGuestAddress)
                .then(()=>setGuestAddressCopyNotice(`Copied ${watchedGuestAddress} to clipboard`))
                .catch(()=>setGuestAddressCopyNotice('Clipboard unavailable. Use “Open in Code” to transfer the address.'));
        }catch{
            setGuestAddressCopyNotice('Clipboard unavailable. Use “Open in Code” to transfer the address.');
        }
    };
    const copyGuestText=(text,what)=>{
        if(!/^0[xX][0-9a-fA-F]{1,16}$/.test(text)){setGuestNotice('No verified '+what+' address yet');return;}
        try{void navigator.clipboard.writeText(text).then(()=>setGuestNotice('Copied '+what+' '+text))
            .catch(()=>setGuestNotice('Clipboard unavailable; use the direct transfer button'));}
        catch{setGuestNotice('Clipboard unavailable; use the direct transfer button');}
    };
    const lastGuestPC=guestStatus?.trace?.capture?.pc||'';
    const openGuestHit=(entry)=>{
        const access=(entry||guestStatus?.trace?.capture)?.access;
        const pc=access?.address||entry?.pc||lastGuestPC;
        if(!pc)return;
        setGuestAddress(pc);
        const captured=(entry?entry.instructions:guestStatus?.trace?.capture?.instructions)||[];
        // The found load/store is the instruction itself; only a bare stop PC is "after the access".
        const centered=centeredHit(captured,pc,{postAccessStop:!access});
        setGuestCode(captured);
        setGuestHitAddress(centered.hitAddress);
        setGuestPageStart(centered.pageStart);
        guestDisasmEnd.current=false;
        guestDisasmStart.current=false;
        setGuestSelectedCode(null);
        setDebugPage('Code');
    };
    const inspectGuestCode=async(at,direction='replace',count=30)=>{
        if(guestBusy||guestDisasmLoading.current)return;
        if(direction==='replace'){
            guestDisasmEnd.current=false;guestDisasmStart.current=false;
            if(typeof setGuestHitAddress==='function')setGuestHitAddress('');
        }
        guestDisasmLoading.current=true;
        setGuestBusy(true);
        let resume=false;
        try{
            const state=await guestAsk('status',{});
            if(!state.ok||!state.result?.connected)throw Error(state.error||'Eden GDB not connected');
            resume=state.result.state==='running';
            if(resume){const stopped=await guestAsk('pause',{});
                if(!stopped.ok)throw Error(stopped.error||'Cannot pause Eden for code read');}
            const reply=await guestAsk('disassemble',{address:at||guestAddress||'PC',count});
            if(!reply.ok)throw Error(reply.error||'ARM64 disassembly failed');
            const incoming=reply.result?.instructions||[];
            if(direction==='previous'){
                const known=new Set(guestCode.map(row=>row.address.toUpperCase()));
                const added=incoming.filter(row=>!known.has(row.address.toUpperCase()));
                if(added.length)setGuestPageStart(Math.max(0,added.length-10));
                setGuestCode(previous=>{
                    const known=new Set(previous.map(row=>row.address.toUpperCase()));
                    return [...incoming.filter(row=>!known.has(row.address.toUpperCase())),...previous];
                });
                guestDisasmStart.current=!added.length||incoming.length<count||BigInt(at||'0')===0n;
            }else if(direction==='next'){
                const known=new Set(guestCode.map(row=>row.address.toUpperCase()));
                const added=incoming.filter(row=>!known.has(row.address.toUpperCase()));
                if(added.length)setGuestPageStart(guestCode.length);
                setGuestCode(previous=>{
                    const known=new Set(previous.map(row=>row.address.toUpperCase()));
                    return [...previous,...incoming.filter(row=>!known.has(row.address.toUpperCase()))];
                });
                guestDisasmEnd.current=!added.length||incoming.length<count;
            }else{
                setGuestCode(incoming);setGuestPageStart(0);guestDisasmEnd.current=incoming.length<count;
            }
            setGuestDecoder(reply.result?.decoder||'');
            if(direction==='replace'){setGuestAddress(reply.result?.address||at||guestAddress);setGuestSelectedCode(null);}
            setGuestNotice(`${direction==='replace'?'Loaded':'Added'} ${incoming.length} ARM64 instructions from Eden GDB`);
        }catch(e){
            setGuestNotice('Disassembler: '+String(e));
        }
        finally{
            if(resume){const resumed=await guestAsk('continue',{});
                if(!resumed.ok)setGuestNotice('WARNING: Eden may still be paused: '+resumed.error);
                else setGuestStatus(resumed.result||null);}
            setGuestBusy(false);
            guestDisasmLoading.current=false;
        }
    };
    const loadMoreGuestCode=()=>{
        if(guestBusy||guestDisasmLoading.current||guestDisasmEnd.current||!guestCode.length)return;
        try{
            const address=BigInt(guestCode[guestCode.length-1].address)+4n;
            if(address>0xFFFFFFFFFFFFFFFFn){guestDisasmEnd.current=true;return;}
            void inspectGuestCode(`0x${address.toString(16).toUpperCase()}`,'next');
        }catch(e){setGuestNotice('Disassembler: '+String(e));}
    };
    const loadPreviousGuestCode=()=>{
        if(guestBusy||guestDisasmLoading.current||guestDisasmStart.current||!guestCode.length)return;
        try{
            const first=BigInt(guestCode[0].address);
            if(first<4n){guestDisasmStart.current=true;return;}
            const count=Number(first/4n<30n?first/4n:30n);
            const address=first-BigInt(count)*4n;
            void inspectGuestCode(`0x${address.toString(16).toUpperCase()}`,'previous',count);
        }catch(e){setGuestNotice('Disassembler: '+String(e));}
    };
    const previousGuestPage=()=>{
        if(guestBusy||guestDisasmLoading.current)return;
        if(guestPageStart>0){setGuestPageStart(Math.max(0,guestPageStart-10));return;}
        loadPreviousGuestCode();
    };
    const nextGuestPage=()=>{
        if(guestBusy||guestDisasmLoading.current)return;
        if(guestPageStart+10<guestCode.length){setGuestPageStart(guestPageStart+10);return;}
        loadMoreGuestCode();
    };
    const canPreviousGuestPage=guestPageStart>0||!guestDisasmStart.current;
    const canNextGuestPage=guestPageStart+10<guestCode.length||!guestDisasmEnd.current;
    const visibleGuestCode=guestCode.slice(guestPageStart,guestPageStart+10);
    // Apply NOP (one press) on Switch: preview + apply in one go, Eden paused and resumed like a normal patch.
    const guestApplyNop=async()=>{
        const selected=guestSelectedCode;
        if(guestBusy||!selected?.address||!selected.bytes)return;
        setGuestBusy(true);
        let resume=false;
        try{
            const state=await guestAsk('status',{});
            if(!state.ok||!state.result?.connected)throw Error(state.error||'Eden GDB is not connected');
            resume=state.result.state==='running';
            if(resume){const stopped=await guestAsk('pause',{});if(!stopped.ok)throw Error(stopped.error||'Cannot safely pause Eden');}
            const preview=await guestAsk('patch_preview',{address:selected.address,mode:'asm',text:'nop',expected:selected.bytes});
            if(!preview.ok)throw Error(preview.error||'Could not preview the NOP');
            const applied=await guestAsk('patch_apply',{address:selected.address,token:preview.result?.token});
            if(!applied.ok)throw Error(applied.error||'Could not write the NOP');
            const result=applied.result||{};
            setGuestPatchPreview(null);
            const updated={...selected,bytes:result.after||selected.bytes,mnemonic:result.mnemonic||'nop'};
            setGuestSelectedCode(updated);
            setGuestCode(previous=>previous.map(row=>row.address===selected.address?updated:row));
            setGuestPatchNotice('NOP applied and verified. Eden may retain old JIT code; test gameplay. Disable patch undoes it.');
            const latest=await guestAsk('status',{});
            if(latest.ok)setGuestStatus(latest.result||null);
        }catch(e){setGuestPatchPreview(null);setGuestPatchNotice(String(e?.message||e));}
        finally{
            if(resume){const continued=await guestAsk('continue',{});
                if(!continued.ok)setGuestPatchNotice('WARNING: Eden may still be paused: '+continued.error);
                else setGuestStatus(continued.result||null);}
            setGuestBusy(false);
        }
    };
    const guestPatchAction=async(action)=>{
        const selected=guestSelectedCode;
        if(guestBusy||!selected?.address||!selected.bytes)return;
        setGuestBusy(true);
        let resume=false;
        try{
            const state=await guestAsk('status',{});
            if(!state.ok||!state.result?.connected)throw Error(state.error||'Eden GDB is not connected');
            resume=state.result.state==='running';
            if(resume){const stopped=await guestAsk('pause',{});
                if(!stopped.ok)throw Error(stopped.error||'Cannot safely pause Eden');}
            const args={address:selected.address};
            if(action==='patch_preview')Object.assign(args,{mode:guestPatchMode,text:guestPatchText,expected:selected.bytes});
            if(action==='patch_apply'){
                if(!guestPatchPreview||guestPatchPreview.address!==selected.address)throw Error('Preview this instruction first');
                args.token=guestPatchPreview.token;
            }
            const reply=await guestAsk(action,args);
            if(!reply.ok)throw Error(reply.error||'ARM64 patch operation failed');
            const result=reply.result||{};
            if(action==='patch_preview'){
                setGuestPatchPreview({...result,draft:guestPatchText,mode:guestPatchMode});
                setGuestPatchNotice('Review the original and replacement before applying.');
            }else{
                setGuestPatchPreview(null);
                const updated={...selected,bytes:result.after||selected.bytes,mnemonic:result.mnemonic||selected.mnemonic};
                setGuestSelectedCode(updated);
                setGuestCode(previous=>previous.map(row=>row.address===selected.address?updated:row));
                setGuestPatchNotice(action==='patch_apply'
                    ?'Guest bytes verified. Eden may retain old JIT code; test gameplay.'
                    :'Original instruction restored and verified.');
            }
            const latest=await guestAsk('status',{});
            if(latest.ok)setGuestStatus(latest.result||null);
        }catch(e){setGuestPatchPreview(null);setGuestPatchNotice(String(e));}
        finally{
            if(resume){const continued=await guestAsk('continue',{});
                if(!continued.ok)setGuestPatchNotice('WARNING: Eden may still be paused: '+continued.error);
                else setGuestStatus(continued.result||null);}
            setGuestBusy(false);
        }
    };
    // Disassembler rows share the responsive two-line layout: address/bytes
    // above, full decoded instruction below. Long operands must not truncate.
    // Only Eden's guest GDB backend is used for instruction editing.
    const renderEdenInstructionRow=(row)=>{
        const selected=guestSelectedCode?.address===row.address;
        const patched=Boolean(guestStatus?.patches?.includes(row.address));
        const isHit=Boolean(guestHitAddress)&&String(guestHitAddress).toUpperCase()===String(row.address).toUpperCase();
        const isReportedPC=Boolean(lastGuestPC)&&String(lastGuestPC).toUpperCase()===String(row.address).toUpperCase()&&!isHit;
        const choose=()=>{
            setGuestSelectedCode(previous=>previous?.address===row.address?null:row);
            setGuestAddress(row.address);
            setGuestPatchMode('asm');
            setGuestPatchText(row.mnemonic||'nop');
            setGuestPatchPreview(null);
            setGuestPatchNotice('');
        };
        const previewReady=guestPatchPreview?.address===row.address && guestPatchPreview.draft===guestPatchText && guestPatchPreview.mode===guestPatchMode;
        const editBlocked=guestBusy||!guestStatus?.connected||guestStatus?.trace?.state==='armed';
        const hint=selected?instructionHint(row.mnemonic,'arm64'):null;
        const rowIdea=instructionHint(row.mnemonic,'arm64')?.x86;
        const opcode=(String(row.bytes||'').replace(/\s/g,'').match(/.{1,2}/g)||[]).join(' ').toUpperCase();
        return SP_REACT.createElement('div',{key:row.address},
            SP_REACT.createElement(DialogButton,{
                className:'rp-memory-row rp-disasm-insn rp-eden-insn'+(guestAddress===row.address?' here':'')+
                    (patched?' patched':'')+(isHit?' hit':'')+(isReportedPC?' reported':''),
                'aria-pressed':selected,onClick:choose,onButtonDown:handleBumper,
                onSecondaryButton:choose,                        // X opens / closes the instruction menu too
                actionDescriptionMap:{[GamepadButton.SECONDARY]:selected?'Close menu':'Instruction menu'},
            },
                SP_REACT.createElement('span',{className:'rp-disasm-cells rp-eden-code-cells'+(rowIdea?' has-idea':'')},
                    SP_REACT.createElement('span',{className:'rp-disasm-address rp-eden-code-address'},row.address),
                    SP_REACT.createElement('span',{className:'rp-disasm-mnemonic rp-eden-code-mnemonic'},row.mnemonic||'?',
                        isHit?'  ◀ HIT ≈':isReportedPC?'  · reported PC':''),
                    !!rowIdea&&SP_REACT.createElement('span',{className:'rp-disasm-idea'},'x86: '+shortIdea(rowIdea.op)),
                    SP_REACT.createElement('span',{className:'rp-disasm-bytes rp-eden-code-bytes'},opcode||'—'))),
            selected&&SP_REACT.createElement(Focusable,{className:'rp-arm64-detail rp-disasm-editor','flow-children':'column',onCancelButton:e=>{e?.stopPropagation?.();choose();},noFocusRing:true,
                onSecondaryButton:choose,actionDescriptionMap:{[GamepadButton.SECONDARY]:'Close menu'}},   // alpha.27: X inside the open menu closes it too
                patched&&SP_REACT.createElement('div',{className:'rp-pointer-note'},'Patched by Malory'),
                SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'Edit ARM64 instruction'),
                SP_REACT.createElement(EditFormat,{value:guestPatchMode,label:'Patch input format',
                    options:[{id:'asm',label:'Assembly'},{id:'hex',label:'Opcode hex'}],
                    onChange:m=>{setGuestPatchMode(m);setGuestPatchPreview(null);setGuestPatchText(m==='asm'?row.mnemonic||'nop':(row.bytes||'').match(/../g)?.reverse().join('')||'');}}),
                SP_REACT.createElement(Field,{label:guestPatchMode==='asm'
                    ?'Replacement ARM64 instruction (e.g. add x0, x0, #1)'
                    :'ARM64 instruction word (8 hex digits)',value:guestPatchText,
                    onChange:text=>{setGuestPatchText(text);setGuestPatchPreview(null);}}),
                SP_REACT.createElement(QuickActions,null,
                    SP_REACT.createElement(PatchStep,{live:patched,ready:previewReady,disabled:guestBusy||(!patched&&editBlocked),
                        preview:()=>guestPatchAction('patch_preview'),apply:()=>guestPatchAction('patch_apply'),undo:()=>guestPatchAction('patch_restore')}),
                    SP_REACT.createElement(Act,{text:'Apply NOP',disabled:editBlocked||guestBusy,click:()=>void guestApplyNop()}),
                    SP_REACT.createElement(Act,{text:(guestStatus?.breakpoints||[]).includes(guestSelectedCode?.address)?'Clear breakpoint':'Set breakpoint',
                        disabled:guestBusy||!guestStatus?.connected||!guestSelectedCode?.address,
                        click:()=>void guestRun((guestStatus?.breakpoints||[]).includes(guestSelectedCode?.address)?'break_clear':'break_set',{address:guestSelectedCode.address})}),
                ),
                previewReady&&SP_REACT.createElement('div',{role:'status',className:'rp-pointer-note rp-mono'},
                    'Original ',guestPatchPreview.before_word,' · ',guestPatchPreview.before_asm,
                    ' → ',guestPatchPreview.after_word,' · ',guestPatchPreview.after_asm),
                !!guestPatchNotice&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},
                    guestPatchNotice),
                SP_REACT.createElement(EditorTools,null,
                    SP_REACT.createElement(SharedActionGrid,{showAll:true},
                        SP_REACT.createElement(Act,{text:'Send to Watch',click:()=>{
                            setGuestWatchAddress(row.address);setDebugPage('Watch');}}),
                        SP_REACT.createElement(Act,{text:'Copy address',click:()=>copyGuestText(row.address,'code')}),
                        SP_REACT.createElement(Act,{text:'Copy instruction',click:()=>copyGuestText(row.mnemonic,'instruction')}),
                        SP_REACT.createElement(Act,{text:'Open in Memory',disabled:!canLibraryGo(),click:()=>libraryGo('eden',row.address,'memory')}),
                        !!row.target&&SP_REACT.createElement(Act,{text:'Follow branch',disabled:guestBusy,
                            click:()=>void inspectGuestCode(row.target)})),
                    !!hint&&SP_REACT.createElement('div',{className:'rp-instruction-hint'},
                        SP_REACT.createElement('strong',null,hint.mnemonic,' · ARM64'),
                        ' — ',hint.description),
                    !!hint?.x86&&SP_REACT.createElement('div',{className:'rp-pointer-note'},
                        'x86: ',hint.x86.op,' — ',hint.x86.note.replace(/\.$/,''),' (idea only, not patchable)')),
                patched&&SP_REACT.createElement(PatchFooter,null,
                    SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'Save this edit'),
                    SP_REACT.createElement(Field,{label:'Patch name',value:guestPatchName,onChange:setGuestPatchName}),
                    SP_REACT.createElement('div',{className:'rp-pointer-note'},'The game name and version are recorded automatically.'),
                    SP_REACT.createElement(Act,{text:'Save as patch',
                        disabled:guestBusy||!guestPatchName.trim(),
                        click:()=>void saveCurrentArm64()}))));
    };
    const refreshSavedArm64=async()=>{
        try{
            const reply=await savedArm64Ask('list',{});
            if(!reply.ok)throw Error(reply.error||'Could not open saved ARM64 patches');
            setSavedArm64(reply.result?.patches||[]);
            setSavedArm64Directory(reply.result?.directory||'');
        }catch(e){setSavedArm64Notice(String(e));}
    };
    const refreshPatchProfile=async()=>{
        if(patchProfileBusy)return;
        setPatchProfileBusy(true);
        try{
            const reply=await savedArm64Ask('profile',{});
            if(!reply.ok)throw Error(reply.error||'Could not inspect saved cheats');
            const result=reply.result;
            setSavedArm64(result?.patches||[]);
            setPatchProfile(result||null);
            setSavedArm64Notice(old=>result?.notice||(/^(Connect Eden|Detach the host)/.test(old)?'':old));
        }catch(e){setSavedArm64Notice(String(e));setPatchProfile(null);}
        finally{setPatchProfileBusy(false);}
    };
    useEffect(()=>{
        if(tab==='Patches')void refreshPatchProfile();
    },[tab]);
    const saveCurrentArm64=async()=>{
        if(guestBusy||!guestSelectedCode?.address)return;
        setGuestBusy(true);
        try{
            const reply=await savedArm64Ask('save',{address:guestSelectedCode.address,
                name:guestPatchName,game:guestPatchGame});
            if(!reply.ok)throw Error(reply.error||'ARM64 patch save failed');
            setSavedArm64Id(reply.result.id);
            setSavedArm64Address('');
            setSavedArm64Notice('Saved '+reply.result.name+' for '+reply.result.game+(reply.result.game_version?' '+reply.result.game_version:'')+' with a relocatable Switch code offset');
            setGuestPatchNotice('Saved portable .rpatch file. Open Tools → Patches to apply it after restarting the game.');
            await refreshSavedArm64();
        }catch(e){setSavedArm64Notice(String(e));}
        finally{setGuestBusy(false);}
    };
    const applySavedArm64=async(mode,id=savedArm64Id,manualAddress=savedArm64Address)=>{
        if(guestBusy||patchProfileBusy||!id)return;
        setGuestBusy(true);
        try{
            const reply=await savedArm64Ask(mode,{id,address:manualAddress});
            if(!reply.ok)throw Error(reply.error||'Saved ARM64 patch '+mode+' failed');
            const write=reply.result?.write||{};
            const at=write.address||manualAddress;
            const bytes=write.after?` · bytes ${write.after}`:'';
            setSavedArm64Notice(mode==='apply'
                ?`${write.already_set?'Already present':'Verified memory write'} at ${at}${bytes}. If gameplay is unchanged, Eden may still be running cached JIT code.`
                :`${write.already_set?'Already restored':'Original code verified and restored'} at ${at}${bytes}.`);
            const state=await guestAsk('status',{});
            if(state.ok)setGuestStatus(state.result||null);
            setGuestCode([]);setGuestSelectedCode(null);setGuestPatchPreview(null);
            setGuestNotice('Reload the disassembler to inspect the updated instructions');
            await refreshPatchProfile();
        }catch(e){setSavedArm64Notice(String(e));}
        finally{setGuestBusy(false);}
    };
    const deleteSavedArm64File=async(id)=>{
        if(guestBusy||patchProfileBusy||deleteSavedPatchId!==id)return;
        const item=savedArm64.find(patch=>patch.id===id);
        if(!item)return;
        if(item.state==='enabled'){
            setSavedArm64Notice('Turn this cheat OFF first. Deleting a file does not restore already patched game code.');
            return;
        }
        setPatchProfileBusy(true);
        try{
            const reply=await savedArm64Ask('delete',{id});
            if(!reply.ok)throw Error(reply.error||'Could not delete saved ARM64 patch file');
            setSavedArm64(previous=>previous.filter(patch=>patch.id!==id));
            setPatchProfile(previous=>previous?{...previous,patches:previous.patches.filter(patch=>patch.id!==id)}:null);
            if(savedArm64Id===id){setSavedArm64Id('');setSavedArm64Address('');}
            setDeleteSavedPatchId('');
            setSavedArm64Notice(`Deleted saved patch "${item.name}" from disk. Running game memory was not changed.`);
        }catch(e){setSavedArm64Notice('Delete failed: '+String(e));}
        finally{setPatchProfileBusy(false);}
    };
    const resetDebugger=async()=>{
        if(busy||guestBusy)return;
        if(!resetDebuggerArmed){setResetDebuggerArmed(true);setResetDebuggerNotice('Press again to reset this debugger. Scans, cheats and saved patch files will be kept.');return;}
        setResetDebuggerArmed(false);
        setResetDebuggerNotice('Resetting debugger…');
        if(debugEngine==='Guest ARM64'){
            setGuestBusy(true);
            try{
                const state=await guestAsk('status',{});
                if(!state.ok)throw Error(state.error||'Could not inspect Eden GDB');
                if(state.result?.patches?.length){
                    throw Error('Restore active ARM64 edits before resetting; disconnect would lose their undo records.');
                }
                const reply=await guestAsk('disconnect',{});
                if(!reply.ok)throw Error(reply.error||'Guest debugger did not disconnect');
                setGuestStatus(reply.result||null);setGuestRegs(null);setGuestCode([]);setGuestSelectedCode(null);
                setGuestDecoder('');setGuestPatchPreview(null);setGuestPatchNotice('');
                setGuestWatchAddress('');setGuestAddress('PC');setDebugPage('Watch');
                setResetDebuggerNotice('ARM64 debugger reset. Saved patches and scans untouched.');
            }catch(e){setResetDebuggerNotice('Reset failed: '+String(e));}
            finally{setGuestBusy(false);}
        }else{
            setBusy(true);
            try{
                const state=await ask('debug_state',{});
                if(!state.ok)throw Error(state.error||'Cannot inspect host debugger');
                if(state.result?.pid){
                    const reply=await ask('debug_detach',{});
                    if(!reply.ok)throw Error(reply.error||'Host debugger did not detach');
                }
                setWatched(null);setEvents([]);setRegs(null);setItems([]);
                setSelectedInstruction(null);setEditPreview(null);setEditNotice('');setDebugPage('Watch');
                setResetDebuggerNotice('Host debugger reset. Memory scans and saved files untouched.');
            }catch(e){setResetDebuggerNotice('Reset failed: '+String(e));}
            finally{setBusy(false);}
        }
    };
    useEffect(()=>{setResetDebuggerArmed(false);},[tab,debugEngine]);
    useEffect(() => {
        if (guestStatus?.state === 'disconnected') {guestResolveAttempt.current='';return;}
        if (guestStatus?.state !== 'stopped' || !edenTarget?.pid ||
            !edenTarget.watch_addresses?.length || !edenTarget.live_raw_hex) return;
        const key = `${edenTarget.pid}:${edenTarget.address}:${edenTarget.live_raw_hex}`;
        if (guestResolveAttempt.current === key) return;
        guestResolveAttempt.current = key;
        let live=true;
        void guestAsk('resolve_address', {host_aliases:edenTarget.watch_addresses,
            live_raw_hex:edenTarget.live_raw_hex}).then(reply => {
            if (!live) return;
            if (!reply.ok) {setGuestNotice('Guest address lookup: '+(reply.error||'unavailable'));return;}
            const candidate=reply.result?.addresses?.[0];
            if (candidate) {setGuestWatchAddress(candidate);setGuestAddress(candidate);
                setGuestNotice('Verified guest address '+candidate+' from Eden fastmem + live bytes');}
        }).catch(e=>{if(live)setGuestNotice('Guest address lookup: '+String(e));});
        return ()=>{live=false;};
    },[guestStatus?.state,edenTarget?.pid,edenTarget?.address,edenTarget?.live_raw_hex]);
    const watchHits = events.filter(e => e.kind === 'watchpoint');
    const selectedSavedArm64=savedArm64.find(row=>row.id===savedArm64Id);
    const activeGamePatches=savedArm64.filter(row=>row.version===2&&row.program_id===patchProfile?.program_id);
    const otherGamePatches=savedArm64.filter(row=>row.version===2&&row.program_id!==patchProfile?.program_id);
    const legacyGamePatches=savedArm64.filter(row=>row.version===1);
    const traceErrors = events.filter(e => e.kind === 'resume_error' || e.kind === 'emergency_detach' || e.kind === 'trace_auto_stop' || e.kind === 'unclassified_trap');
    const armed = watched?.watchpoints || {};
    const watchCount = Object.keys(armed).length;
    const formatAddress = (n) => '0x' + n.toString(16).toUpperCase();
    const capturedGuestRegisters=guestDetail?.registers;
    const capturedRegisterPanel=capturedGuestRegisters?SP_REACT.createElement('div',null,
        SP_REACT.createElement('div',{className:'rp-pointer-header'},SP_REACT.createElement('strong',null,'Registers at watchpoint hit')),
        SP_REACT.createElement(ActionGrid,null,
            standaloneRegisters&&SP_REACT.createElement(Act,{text:showHitRegisters?'Hide all registers':'Show all registers',click:()=>setShowHitRegisters(!showHitRegisters)}),
            SP_REACT.createElement(Act,{text:'Copy register snapshot',click:()=>{
                const dump=Object.entries(capturedGuestRegisters).map(([key,value])=>`${key} ${formatArm64Register(key,value)}`).join('\n');
                try{void navigator.clipboard.writeText(dump).then(()=>setGuestNotice('Copied ARM64 registers from the hit'))
                    .catch(()=>setGuestNotice('Clipboard unavailable; photograph the register panel'));}
                catch{setGuestNotice('Clipboard unavailable; photograph the register panel');}
            }})),
        (!standaloneRegisters||showHitRegisters)&&SP_REACT.createElement(SP_REACT.Fragment,null,
            SP_REACT.createElement('div',{className:'rp-pointer-note'},'Captured at the hit, not live. X registers include the unsigned W decimal value.'),
            registerDisplay({registers:Object.entries(capturedGuestRegisters)
                .map(([key,value])=>[key,formatArm64Register(key,value)]),
                title:'ARM64 registers at this hit (hex · decimal)',scope:'eden:arm64:captured',sampleKey:JSON.stringify([guestStatus?.trace?.address,guestDetail.pc]),revision:guestDetail.count}))):null;
    const lastHostHit=watchHits[watchHits.length-1];
    const visibleHostCode=items.slice(hostPageStart,hostPageStart+hostPageSize);
    const canNextHostPage=hostPageMarkers.current.some(n=>n>hostPageStart)||hostPageStart+hostPageSize<items.length||!hostCodeEnd;
    const hostRegisters=hostRegisterEntries(regs);
    // alpha.69 code cave: the register holding the object (guessed from the nearest `mov [reg+...], ...` store)
    const caveGuess=row=>{const at=items.findIndex(r=>r.address===row.address);
        for(const r of items.slice(Math.max(0,at),at+6)){const m=/^mov\s+(?:byte|word|dword|qword)?\s*(?:ptr\s*)?\[([a-z0-9]+)\s*[+\-\]]/i.exec(String(r.mnemonic||''));
            if(m&&!/^(rsp|rbp|rip)$/i.test(m[1]))return m[1].toLowerCase();}
        return 'r9';};
    const hostCavePanel=row=>{
        const register=(caveForm.register||caveGuess(row)).toLowerCase();
        const fromHit=hostRegisters.find(([key])=>String(key).toLowerCase()===register)?.[1];
        const value=caveForm.value||(fromHit!=null?String(fromHit):'');
        const set=patch=>setCaveForm(old=>({...old,...patch}));
        const ok=/^(0x)?[0-9a-f]+$/i.test(value)&&/^r(ax|bx|cx|dx|si|di|bp|8|9|1[0-5])$/i.test(register);
        return SP_REACT.createElement('div',{className:'rp-pointer-card'},
            SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'Patch for one object (code cave)'),
            SP_REACT.createElement('div',{className:'rp-pointer-note'},
                `For a shared instruction (e.g. damage for the player and every enemy): ${row.mnemonic} is skipped only for one object `+
                `(or for every other one). ${register} holds the object; its value at the last hit is filled in. Undo patch removes it.`),
            SP_REACT.createElement(Field,{label:'Register holding the object',value:register,onChange:t=>set({register:t.trim()})}),
            SP_REACT.createElement(ActionGrid,null,
                SP_REACT.createElement(Act,{text:caveForm.match==='address'?'This object ●':'This object ○',selected:caveForm.match==='address',click:()=>set({match:'address'})}),
                SP_REACT.createElement(Act,{text:caveForm.match==='type'?'Its type ●':'Its type ○',selected:caveForm.match==='type',click:()=>set({match:'type'})})),
            SP_REACT.createElement(Field,{label:caveForm.match==='type'?'An object of that type (address)':'Object address',value,onChange:t=>set({value:t.trim()})}),
            SP_REACT.createElement(ActionGrid,null,
                SP_REACT.createElement(Act,{text:caveForm.when==='match'?'Skip for it ●':'Skip for it ○',selected:caveForm.when==='match',click:()=>set({when:'match'})}),
                SP_REACT.createElement(Act,{text:caveForm.when==='other'?'Skip for all others ●':'Skip for all others ○',selected:caveForm.when==='other',click:()=>set({when:'other'})})),
            SP_REACT.createElement(Act,{text:'Apply code cave',disabled:busy||!watched?.pid||!ok,
                click:()=>void run('code_cave_apply',{id:patchKey(row.address),address:row.address,register,match:caveForm.match,
                    value:value.startsWith('0x')?value:'0x'+value,when:caveForm.when},result=>{
                    setEditPreview(null);
                    setEditNotice(`Code cave at ${result.cave}: ${row.mnemonic} now skipped ${caveForm.when==='match'?'for':'for everything but'} `+
                        `${caveForm.match==='type'?'objects of type '+result.value:'object '+result.value}. Moved: ${(result.moved||[]).join('; ')}.`);
                    void ask('disasm',{address:row.address,length:160,limit:10,mode:64}).then(r=>{if(r.ok&&Array.isArray(r.result)){
                        setItems(r.result);setHostPageStart(0);setHostCodeEnd(r.result.length<10);setHostCodeStart(false);hostPageMarkers.current=[0];}});
                })}));
    };
    const hostRegisterPanel=SP_REACT.createElement('div',{className:'rp-pointer-card'},
        SP_REACT.createElement('div',{className:'rp-pointer-header'},
            SP_REACT.createElement('strong',null,'x86-64 registers'),
            SP_REACT.createElement('span',null,hostRegisters.length?'Captured':'No snapshot')),
        SP_REACT.createElement(ActionGrid,null,
            standaloneRegisters&&SP_REACT.createElement(Act,{text:hostShowRegisters?'Hide all registers':'Show all registers',click:()=>setHostShowRegisters(!hostShowRegisters)}),
            SP_REACT.createElement(Act,{text:'Copy register snapshot',disabled:!hostRegisters.length,
                click:()=>copyHostText(hostRegisters.map(([key,value])=>`${key.toUpperCase()} ${formatHostRegister(key,value)}`).join('\n'),'x86 registers')})),
        (!standaloneRegisters||hostShowRegisters)&&SP_REACT.createElement(SP_REACT.Fragment,null,
            SP_REACT.createElement('div',{className:'rp-pointer-note'},'Hex · decimal · 32-bit alias. Hit snapshots remain available after detaching.'),
            hostRegisters.length?registerDisplay({registers:hostRegisters
                .map(([key,value])=>[key.toUpperCase(),formatHostRegister(key,value)]),
                title:'x86-64 · captured register snapshot',scope:'host:x86-64:captured'}):
                SP_REACT.createElement('div',{className:'rp-debug-muted'},'Start a watchpoint to capture registers automatically. Manual reading is in Advanced.')));
    const hostWatchPane=SP_REACT.createElement(SP_REACT.Fragment,null,
        SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'x86-64 · Watchpoint'),
        SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement('div',{className:'rp-pointer-card'},
            SP_REACT.createElement('div',{className:'rp-pointer-header'},SP_REACT.createElement('strong',null,'Selected memory value')),
            SP_REACT.createElement('div',{className:'rp-pointer-code'},watchAddress),
            SP_REACT.createElement('div',{className:'rp-pointer-note'},edenTarget?.pid?
                'Eden HostMemory alias: host watchpoints track x86 accesses, not guest ARM64 instructions.':
                'Tracks reads and writes to the selected process address. Captures the first hit or times out after 30 seconds.'))),
        SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(Field,{label:'Memory address (hex)',value:watchAddress,onChange:setWatchAddress})),
        SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(QuickActions,null,
            SP_REACT.createElement(Act,{text:'Start watch',disabled:!target||busy||watchCount>0,click:()=>void armHostWatch(hostWatchKind)}),
            SP_REACT.createElement(Act,{text:'Stop',disabled:busy||!watchCount,click:()=>void run('watch_remove',{slot:0},()=>{void ask('debug_state',{}).then(r=>{if(r.ok)setWatched(r.result);});})}))),
        SP_REACT.createElement(EditFormat,{label:'Watch kind',value:hostWatchKind,disabled:busy||!!watchCount,onChange:setHostWatchKind,
            options:[{id:'write',label:'Writes'},{id:'access',label:'Any'}]}),
        SP_REACT.createElement(Act,{text:'Continue game',disabled:busy||!watched?.pid,click:()=>void run('debug_continue',{})}),
        !!watchCount&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},watchCount,' watchpoint(s) active. Access the value in-game; captured hits appear automatically.'),
        !!lastHostHit&&SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(typeof HitCard==='function'?HitCard:'div',null,
            SP_REACT.createElement('div',{className:'rp-pointer-header'},SP_REACT.createElement('strong',null,'x86 watchpoint hit'),
                SP_REACT.createElement('span',null,'#',lastHostHit.sequence||watchHits.length)),
            SP_REACT.createElement('div',{className:'rp-pointer-code'},'RIP ',lastHostHit.rip||'unavailable'),
            SP_REACT.createElement('div',{className:'rp-pointer-note'},lastHostHit.module&&lastHostHit.module_offset?
                `${lastHostHit.module} + ${lastHostHit.module_offset}`:lastHostHit.details||'Captured host instruction',' · TID ',lastHostHit.tid),
            SP_REACT.createElement('div',{className:'rp-pointer-note'},lastHostHit.writer?.note?
                (lastHostHit.writer.verified?'✓ ':'')+(lastHostHit.writer.mnemonic?lastHostHit.writer.address+' '+lastHostHit.writer.mnemonic+' — ':'')+lastHostHit.writer.note
                :'RIP normally points after the triggering instruction.'),
            SP_REACT.createElement(ActionGrid,null,
                typeof HitInstruction==='function' && lastHostHit.rip ?
                  SP_REACT.createElement(HitInstruction,{pc:lastHostHit.writer?.verified?lastHostHit.writer.address:lastHostHit.rip,
                    text:lastHostHit.writer?.verified?lastHostHit.writer.mnemonic:'Stop RIP',open:()=>disassembleAt(lastHostHit.rip,lastHostHit)}):
                SP_REACT.createElement(Act,{text:'Open hit in Disassembler',disabled:!lastHostHit.rip,click:()=>disassembleAt(lastHostHit.rip,lastHostHit)}),
                SP_REACT.createElement(Act,{text:'Copy hit RIP',disabled:!lastHostHit.rip,click:()=>copyHostText(lastHostHit.rip,'hit RIP')}),
                SP_REACT.createElement(Act,{text:hostShowHits?'Hide history':'Show hit history ('+watchHits.length+')',click:()=>setHostShowHits(v=>!v)})),
            hostShowHits&&[...watchHits].reverse().slice(0,20).map((hit,i)=>SP_REACT.createElement('div',{key:hit.sequence||i,className:'rp-debug-hit'},
                SP_REACT.createElement(Act,{text:`#${hit.sequence||watchHits.length-i} · ${hit.rip||'Unknown RIP'}${hit.writer?.verified?' · ✓ writer checked':hit.writer?.neighbour?' · neighbour byte':''}`,disabled:!hit.rip,click:()=>disassembleAt(hit.rip,hit)}),
                SP_REACT.createElement('div',{className:'rp-pointer-note'},hit.address||watchAddress,' · TID ',hit.tid))))),
        hostRegisterPanel,
        traceErrors.length>0&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},
            traceErrors.slice(-2).map(e=>e.kind+': '+(e.details||'unknown')).join(' · ')));
    const hostCodePane=SP_REACT.createElement(SP_REACT.Fragment,null,
        SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'x86-64 · Disassembler'),
        SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(Field,{label:'Host instruction address',value:address,onChange:setAddress})),
        SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(ActionGrid,null,
            SP_REACT.createElement(Act,{text:'Disassemble',disabled:busy||!target,click:disasm}),
            SP_REACT.createElement(Act,{text:'Use last hit RIP',disabled:!lastHostHit?.rip,click:()=>disassembleAt(lastHostHit.rip,lastHostHit)}),
            SP_REACT.createElement(Act,{text:'Copy code address',click:()=>copyHostText(selectedInstruction?.address||address,'code address')}),
            SP_REACT.createElement(Act,{text:'Send address to Watch',click:()=>{setWatchAddress(selectedInstruction?.address||address);setDebugPage('Watch');}}))),
        hostRegisterPanel,
        SP_REACT.createElement('div',{className:'rp-debug-muted'},items.length,' decoded instructions buffered · fetch 10 at a time above or below. Backward x86 boundaries are best-effort. ≈ ARM64 hints explain similar operations, not translated bytes. A watchpoint RIP usually follows the triggering instruction.'),
        !!items.length&&SP_REACT.createElement('div',{className:'rp-code-pager-edge'},
            SP_REACT.createElement(Act,{text:'↑ Previous 10',disabled:busy||(hostPageStart===0&&hostCodeStart),click:()=>loadHostPage('previous')})),
        !!items.length&&SP_REACT.createElement('div',{className:'rp-debug-muted'},`Showing ${hostPageStart+1}–${Math.min(hostPageStart+hostPageSize,items.length)} of ${items.length} buffered`),
        SP_REACT.createElement(Focusable,{className:'rp-disasm-rows','flow-children':'column',noFocusRing:true},
            ...visibleHostCode.map(row=>SP_REACT.createElement('div',{key:row.address,className:'rp-debug-instruction'},
                SP_REACT.createElement(DialogButton,{className:'rp-disasm-insn'+
                    (hostHitAddress&&String(hostHitAddress).toLowerCase()===String(row.address).toLowerCase()?' hit':''),
                    'aria-pressed':selectedInstruction?.address===row.address,
                    onClick:()=>pickInstruction(row),onButtonDown:event=>handleBumper(event),
                    onSecondaryButton:()=>pickInstruction(row),   // X opens / closes the instruction menu too
                    actionDescriptionMap:{[GamepadButton.SECONDARY]:selectedInstruction?.address===row.address?'Close menu':'Instruction menu'}},
                    SP_REACT.createElement('span',{className:'rp-disasm-cells'+(x86Arm64Idea(row.mnemonic)?' has-idea':'')},
                        SP_REACT.createElement('span',{className:'rp-disasm-address'},row.address),
                        SP_REACT.createElement('span',{className:'rp-disasm-mnemonic'},row.mnemonic||'unknown',
                            hostHitAddress&&String(hostHitAddress).toLowerCase()===String(row.address).toLowerCase()
                                ?hostHitCandidate?'  ◀ HIT ≈':'  ◀ stop PC':''),
                        !!x86Arm64Idea(row.mnemonic)&&SP_REACT.createElement('span',{className:'rp-disasm-idea'},'arm64: '+shortIdea(x86Arm64Idea(row.mnemonic).op)),
                        SP_REACT.createElement('span',{className:'rp-disasm-bytes'},
                            (String(row.bytes||'').replace(/\s/g,'').match(/.{1,2}/g)||[]).join(' ').toUpperCase()||'—'))),
                selectedInstruction?.address===row.address&&SP_REACT.createElement(Focusable,{className:'rp-arm64-detail rp-disasm-editor','flow-children':'column',onCancelButton:e=>{e?.stopPropagation?.();pickInstruction(row);},noFocusRing:true,
                    onSecondaryButton:()=>pickInstruction(row),actionDescriptionMap:{[GamepadButton.SECONDARY]:'Close menu'}},   // alpha.27: X inside the open menu closes it too
                    SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'Edit x86 instruction'),
                    SP_REACT.createElement(EditFormat,{value:editMode,label:'Patch input format',
                        options:[{id:'asm',label:'Assembly'},{id:'hex',label:'Opcode hex'}],
                        onChange:m=>{setEditMode(m);setEditPreview(null);setEditNotice('');setEditText(m==='asm'?'nop':row.bytes||'');}}),
                    SP_REACT.createElement(Field,{label:editMode==='hex'?'Replacement bytes (hex pairs)':'Intel assembly (supported subset)',value:editText,onChange:t=>{setEditText(t);setEditPreview(null);setEditNotice('');}}),
                    SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(QuickActions,null,
                        SP_REACT.createElement(PatchStep,{live:hostEdits[row.address],ready:editPreview?.address===row.address&&editPreview.draft===editText&&editPreview.mode===editMode,
                            disabled:busy||!watched?.pid,preview:previewInstruction,apply:applyInstruction,undo:restoreInstruction}),
                        SP_REACT.createElement(Act,{text:'Apply NOP',disabled:busy||!watched?.pid,click:()=>void applyHostNop(row)}))),
                    !!editPreview&&editPreview.address===row.address&&editPreview.draft===editText&&editPreview.mode===editMode&&SP_REACT.createElement('div',{role:'status',className:'rp-pointer-card'},
                        SP_REACT.createElement('div',{className:'rp-pointer-note'},'Original: ',editPreview.before),
                        SP_REACT.createElement('div',{className:'rp-pointer-note'},'New: ',editPreview.after,' · ',editPreview.size,' bytes')),
                    !watched?.pid&&SP_REACT.createElement(Act,{text:'Attach debugger for editing',disabled:!target||busy,
                        click:()=>void run('debug_attach',{},()=>{void ask('debug_state',{}).then(r=>{if(r.ok)setWatched(r.result);});})}),
                    !!editNotice&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},editNotice),
                    SP_REACT.createElement(EditorTools,null,
                        !!x86Arm64Idea(row.mnemonic)&&SP_REACT.createElement('div',{className:'rp-pointer-note'},'arm64: ',x86Arm64Idea(row.mnemonic).op,' — ',x86Arm64Idea(row.mnemonic).note.replace(/\.$/,''),' (idea only, not patchable)'),
                        SP_REACT.createElement(SharedActionGrid,{showAll:true},
                            SP_REACT.createElement(Act,{text:'Send to Watch',click:()=>{setWatchAddress(row.address);setDebugPage('Watch');}}),
                            SP_REACT.createElement(Act,{text:'Copy address',click:()=>copyHostText(row.address,'instruction address')}),
                            SP_REACT.createElement(Act,{text:'Copy instruction',click:()=>copyHostText(row.mnemonic,'instruction')}),
                            SP_REACT.createElement(Act,{text:'Open in Memory',disabled:!canLibraryGo(),click:()=>libraryGo('native',row.address,'memory')}),
                            !hostEdits[row.address]&&SP_REACT.createElement(Act,{text:'Restore earlier session edit',disabled:busy||!watched?.pid,click:restoreInstruction}),
                            !!row.target&&SP_REACT.createElement(Act,{text:'Follow branch',disabled:busy,click:()=>disassembleAt(row.target)})),
                        hostCavePanel(row)),
                    lastHostPatch?.address===row.address&&SP_REACT.createElement(PatchFooter,null,
                        SP_REACT.createElement(Act,{text:'Save as patch',disabled:busy||!pcAppid,click:()=>void savePcPatch(row)}))))),
            !!items.length&&SP_REACT.createElement('div',{className:'rp-code-pager-edge'},
                SP_REACT.createElement(Act,{text:'Next 10 ↓',disabled:busy||!canNextHostPage,click:()=>loadHostPage('next')}))));
    const changeTab = (move) => setTab(old => tabs[(tabs.indexOf(old) + move + tabs.length) % tabs.length]);
    useEffect(() => {
        if (embedded) return;
        const handler = (event) => dispatchToolsTrigger(event, tab, changeTab, busy);
        activeToolTriggerHandler = handler;
        return () => { if (activeToolTriggerHandler === handler)
            activeToolTriggerHandler = null; };
    }, [tab, busy]);
    // Tools sub-tabs belong to L2/R2 (native Steam triggers 7 and 8).
    // L1/R1 remain reserved for primary Tools / Exact / Fuzzy navigation.
    const handleBumper = (event) => {
        if (event.detail?.button === GamepadButton.CANCEL && tab === 'Debugger' && debugPage !== 'Control' && !busy) {
            event.stopPropagation?.();
            setDebugPage('Watch');
            setConfirmReset(false);
            return;
        }
        if (embedded) {
            // Bench shell: L2/R2 on the debugger flips Watch / Code; elsewhere the shell cycles Library pages.
            const key = event.detail?.button;
            if (tab === 'Debugger' && (key === GamepadButton.TRIGGER_LEFT || key === GamepadButton.TRIGGER_RIGHT)) {
                if (event.detail?.is_repeat || handledToolTriggers.has(event)) return;
                handledToolTriggers.add(event);
                event.stopPropagation?.();
                if (!busy) setDebugPage(p => p === 'Code' ? 'Watch' : 'Code');
                return;
            }
            onMainBumper?.(event);
            return;
        }
        if (dispatchToolsTrigger(event, tab, changeTab, busy))
            return;
        onMainBumper?.(event);
    };
    return SP_REACT.createElement(Focusable, { noFocusRing: true, className: "rp-tools", "flow-children": "column", navEntryPreferPosition: 2, onButtonDown: handleBumper, 
        /* Keep L2/R2 native listeners, but do not advertise them in the huge Steam footer. */
        style: { width: '100%', maxWidth: '100%', minWidth: 0, boxSizing: 'border-box', maxHeight: 'min(500px, 72dvh)', overflowX: 'hidden', overflowY: 'auto', overflowWrap: 'anywhere', overscrollBehavior: 'contain', paddingBottom: 12, scrollbarWidth: 'thin' } },
        SP_REACT.createElement("style", null, compactStyles),
        !embedded && SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement(Focusable, { className: "rp-tab-navigation", role: "group", "aria-label": "Debugging tools tabs", "flow-children": "row", navEntryPreferPosition: 2, noFocusRing: true },
                SP_REACT.createElement(TabArrow, { direction: "previous", label: "Previous tools tab", click: () => changeTab(-1), onBumper: handleBumper }),
                SP_REACT.createElement("div", { className: "rp-tab-current", "aria-live": "polite" },
                    SP_REACT.createElement("strong", null, tab),
                    SP_REACT.createElement("span", null,
                        "L2 / R2 \u00B7 ",
                        tabs.indexOf(tab) + 1,
                        "/",
                        tabs.length)),
                SP_REACT.createElement(TabArrow, { direction: "next", label: "Next tools tab", click: () => changeTab(1), onBumper: handleBumper }))),
        // v0.8: the Bench context strip picks the process and tools auto-sync to it,
        // so the embedded view only offers a retry when that sync failed.
        embedded && !target && !!process?.PID && SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement(Act, { text: `Retry tools sync · PID ${process.PID}`, click: () => void bindOriginalProcess(), disabled: busy })),
        !embedded && SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement(Focusable, { className: "rp-sync-row", "flow-children": "row", navEntryPreferPosition: 2, noFocusRing: true },
                SP_REACT.createElement(Act, { text: "Find process", click: () => onOpenProcess?.(), disabled: busy || !game?.appid }),
                SP_REACT.createElement(Act, { text: "Sync PID", click: () => void bindOriginalProcess(), disabled: busy })),
            SP_REACT.createElement("div", { className: "rp-tools-pid" },
                "PID ",
                target || 'not selected')),
        !(tab === 'Debugger' && debugEngine === 'Azahar ARM11') && SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement("div", { role: "status", className: "rp-tools-status" },
                busy ? 'Working… ' : '',
                status)),
        tab === 'Debugger' && SP_REACT.createElement(PanelSectionRow,null,
            SP_REACT.createElement('div',{className:'rp-debug-menu'},
                SP_REACT.createElement('div',{className:'rp-debug-title'},debugEngine==='Guest ARM64'?'EDEN · ARM64 GDB':debugEngine==='Azahar ARM11'?'AZAHAR · ARM11':'HOST · x86-64'),
                !targetBackend && SP_REACT.createElement(RPQuickSwitch,{choices:
                    [{id:'Host x86',label:'PC'},{id:'Guest ARM64',label:'Switch'},{id:'Azahar ARM11',label:'3DS'}],
                    selected:debugEngine,onSelect:engine=>{setResetDebuggerArmed(false);setDebugEngine(engine);setDebugPage('Watch');},onNavigationButton:handleBumper}),
                SP_REACT.createElement(DebugTabs,{value:debugPage==='Code'?'Code':'Watch',onChange:id=>setDebugPage(id==='code'?'Code':'Watch'),onNav:handleBumper,externalPatches:true}))),
        tab === 'Debugger' && debugEngine === 'Host x86' && SP_REACT.createElement('div',{className:'rp-debug-pane'},
            SP_REACT.createElement(RunBar,{onNav:handleBumper,items:[
                {label:hostPaused?'Continue':'Pause',tone:'primary',disabled:busy||!watched?.pid,why:!watched?.pid?'attach the debugger first':'',
                    onClick:()=>{const action=hostPaused?'debug_continue':'debug_pause';setHostPaused(!hostPaused);void run(action,{});}},
                {label:'Step',disabled:busy||!watched?.pid,why:!watched?.pid?'attach the debugger first':'',onClick:()=>{setHostPaused(true);void run('debug_step',{});}},
                {label:'Break',disabled:busy||!watched?.pid||!/^(0x)?[0-9a-fA-F]+$/.test(String(selectedInstruction?.address||address||'')),
                    why:!watched?.pid?'attach the debugger first':'choose a code line',
                    onClick:()=>{setDebugPage('Code');void run('break_set',{address:selectedInstruction?.address||address});}},
                {label:'Watch',pressed:debugPage!=='Code',disabled:busy,onClick:()=>setDebugPage('Watch')},
                {label:'Regs',disabled:busy||!watched?.pid,why:!watched?.pid?'attach the debugger first':'',onClick:readHostRegisters},
            ]}),
            SP_REACT.createElement('div',{className:'rp-debug-muted'},'Host debugger · ',watched?.pid?'Attached':'Detached',' · PID ',target||'not selected',' · x86-64 process addresses'),
            debugPage==='Code'?hostCodePane:hostWatchPane,
            SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(Act,{
                text:hostAdvanced?'Advanced controls ▴':'Advanced controls ▾',click:()=>setHostAdvanced(v=>!v)})),
            hostAdvanced&&SP_REACT.createElement('div',{className:'rp-pointer-card'},
                SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'Manual x86 debugger controls'),
                SP_REACT.createElement(ActionGrid,null,
                    SP_REACT.createElement(Act,{text:'Read current registers',disabled:!watched?.pid||busy,click:readHostRegisters}),
                    SP_REACT.createElement(Act,{text:'Attach debugger',disabled:!target||busy||!!watched?.pid,click:()=>void run('debug_attach',{},()=>{void ask('debug_state',{}).then(r=>{if(r.ok)setWatched(r.result);});})}),
                    SP_REACT.createElement(Act,{text:'Detach debugger',disabled:busy||!watched?.pid,click:()=>void run('debug_detach',{},()=>setWatched(null))}),
                    SP_REACT.createElement(Act,{text:'Pause game',disabled:busy||!watched?.pid,click:()=>void run('debug_pause',{})}),
                    SP_REACT.createElement(Act,{text:'Continue game',disabled:busy||!watched?.pid,click:()=>void run('debug_continue',{})}),
                    SP_REACT.createElement(Act,{text:'Step x86 instruction',disabled:busy||!watched?.pid,click:()=>void run('debug_step',{})}),
                    SP_REACT.createElement(Act,{text:'Refresh hits',disabled:busy,click:eventPoll})),
                SP_REACT.createElement(Field,{label:'Code breakpoint address (hex)',value:address,onChange:setAddress}),
                SP_REACT.createElement(ActionGrid,null,
                    SP_REACT.createElement(Act,{text:'Set breakpoint',disabled:busy||!watched?.pid,click:()=>void run('break_set',{address})}),
                    SP_REACT.createElement(Act,{text:'Remove breakpoint',disabled:busy||!watched?.pid,click:()=>void run('break_remove',{address})}),
                    SP_REACT.createElement(Act,{text:resetDebuggerArmed?'Confirm debugger reset':'Reset debugger',disabled:busy||guestBusy,click:()=>void resetDebugger()})),
                !!resetDebuggerNotice&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},resetDebuggerNotice),
                SP_REACT.createElement('div',{className:'rp-pointer-note'},'Reset debugger preserves scans and saved patches. Instruction edits are temporary until detached.'))),
        // v0.9: Azahar ARM11 debugger is a Bench component supplied by the shell.
        tab === 'Debugger' && debugEngine === 'Azahar ARM11' && SP_REACT.createElement('div',{className:'rp-debug-pane'},
            renderAzahar ? renderAzahar({page:debugPage==='Code'?'Code':'Watch',setPage:setDebugPage})
              : SP_REACT.createElement('div',{className:'rp-debug-muted'},'The 3DS debugger needs the Malory 0.9 shell.')),
        tab === 'Debugger' && debugEngine === 'Guest ARM64' && SP_REACT.createElement('div',{className:'rp-debug-pane'},
            SP_REACT.createElement(RunBar,{onNav:handleBumper,items:[
                {label:guestStatus?.state==='stopped'?'Continue':'Pause',tone:'primary',disabled:guestBusy||!guestStatus||guestStatus.state==='disconnected',
                    why:!guestStatus||guestStatus.state==='disconnected'?'connect Eden GDB first':'',
                    onClick:()=>void guestRun(guestStatus?.state==='stopped'?'continue':'pause')},
                {label:'Step',disabled:guestBusy||guestStatus?.state!=='stopped',why:'pause first',onClick:()=>void guestRun('step')},
                (()=>{const at=guestSelectedCode?.address;const on=!!at&&(guestStatus?.breakpoints||[]).includes(at);
                    return {label:on?'Unbreak':'Break',pressed:on,disabled:guestBusy||!guestStatus?.connected||!at,
                        why:!guestStatus?.connected?'connect Eden GDB first':!at?'choose a code line':'',
                        onClick:()=>{setDebugPage('Code');void guestRun(on?'break_clear':'break_set',{address:at});}};})(),
                {label:'Watch',pressed:debugPage!=='Code',disabled:guestBusy,onClick:()=>setDebugPage('Watch')},
                {label:'Regs',disabled:guestBusy||guestStatus?.state!=='stopped',why:'pause first',onClick:()=>void guestRun('registers')},
            ]}),
            SP_REACT.createElement('div',{className:'rp-debug-muted'},'Eden GDB: ',guestStatus?.state||'connecting…',' · ',guestStatus?.bridge_notice||'Bridge monitors localhost:6543'),
            debugPage!=='Code'?SP_REACT.createElement(SP_REACT.Fragment,null,
                SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'ARM64 · Watchpoint'),
                SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement('div',{className:'rp-pointer-card'},
                    SP_REACT.createElement('div',{className:'rp-pointer-header'},SP_REACT.createElement('strong',null,'Selected game value')),
                    SP_REACT.createElement('div',{className:'rp-pointer-code'},edenTarget?.backing_offset?`HostMemory ${edenTarget.backing_offset}`:'Manual guest address'),
                    SP_REACT.createElement('div',{className:'rp-pointer-note'},'Eden GDB resolves a selected scan result to guest memory before arming. Host addresses are never ARM64 PCs.'))),
                SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(Field,{label:'Guest memory address (optional)',value:guestWatchAddress,onChange:setGuestWatchAddress})),
                SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(QuickActions,null,
                    SP_REACT.createElement(Act,{text:'Start watch',click:()=>autoGuestTrace(guestWatchKind),disabled:guestBusy||guestStatus?.trace?.state==='armed'||(!guestWatchAddress&&!edenTarget?.watch_addresses?.length)}),
                    SP_REACT.createElement(Act,{text:'Stop',click:()=>void guestRun('trace_stop'),disabled:guestBusy||guestStatus?.trace?.state!=='armed'}))),
                SP_REACT.createElement(EditFormat,{label:'Watch kind',value:guestWatchKind,onChange:setGuestWatchKind,disabled:guestBusy||guestStatus?.trace?.state==='armed',
                    options:[{id:'write',label:'Writes'},{id:'read',label:'Reads'},{id:'access',label:'Any'}]}),
                SP_REACT.createElement(EditFormat,{label:'After a hit',value:guestAfterHit,onChange:setGuestAfterHit,disabled:guestStatus?.trace?.state==='armed',
                    options:[{id:'continue',label:'Keep playing on hit'},{id:'stop',label:'Stop on first hit'}]}),
                SP_REACT.createElement(Act,{text:'Continue game',click:()=>void guestRun('continue'),disabled:guestBusy||guestStatus?.state!=='stopped'}),
                guestStatus?.trace?.state==='armed'&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},
                    'Watching ',guestStatus.trace.address,guestStatus.trace.after_hit==='continue'
                        ?` · keep playing: ${guestStatus.trace.total||0} hit${guestStatus.trace.total===1?'':'s'} logged, the game keeps running.`
                        :' · waiting for game access. Eden is running.'),
                guestStatus?.trace?.state==='limit'&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},
                    guestStatus.trace.limit_reason==='no_new'
                        ?`Stopped after ${guestStatus.trace.total} hits: the last 150 came from instructions already listed, so the list is complete.`
                        :`Stopped after ${guestStatus.trace.total} hits so the game stays smooth.`),
                !!guestStatus?.trace?.by_pc?.length&&SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement('div',{className:'rp-card flush rp-hit-list'},
                    // Same list as the 3DS debugger (0.9.5-alpha.54): the load/store behind each stop, ✓ checked
                    // with the registers, ≈ nearest match, PC only when none was found; sorted by count.
                    SP_REACT.createElement('div',{className:'rp-pointer-header',style:{padding:'8px 9px 4px'}},
                        SP_REACT.createElement('strong',null,`Instructions that ${guestStatus.trace.mode==='read'?'read':guestStatus.trace.mode==='access'?'touched':'wrote'} ${guestStatus.trace.address}`),
                        SP_REACT.createElement('span',null,`${guestStatus.trace.total||0} hits`)),
                    SP_REACT.createElement(Focusable,{'flow-children':'column',noFocusRing:true},
                        SP_REACT.createElement(TraceSummary,{trace:guestStatus.trace,onNav:handleBumper,onPick:row=>setGuestSite(row.pc)}),
                    ...[...guestStatus.trace.by_pc].sort((x,y)=>y.count-x.count).slice(0,32).map(entry=>
                            SP_REACT.createElement(TraceSite,{key:entry.pc,item:entry,onNav:handleBumper,
                              open:()=>openGuestHit(entry),selected:entry.pc===guestSite,onPick:()=>setGuestSite(guestSite===entry.pc?null:entry.pc)}))),
                    SP_REACT.createElement('div',{className:'rp-pointer-note',style:{padding:'6px 9px 9px'}},
                        'A opens details. Malory steps back from where Eden stopped to the load/store that did it: ✓ confirmed by the registers, ≈ nearest match. Counts keep rising while the game runs.'))),
                !!guestDetail?.pc&&SP_REACT.createElement(PanelSectionRow,null,
                    SP_REACT.createElement(typeof HitCard==='function'?HitCard:'div',{onNav:handleBumper,onClose:guestSite?()=>setGuestSite(null):undefined},
                        SP_REACT.createElement('div',{className:'rp-group-label'},'ARM64 watchpoint hit',guestDetail.count?' · '+guestDetail.count+'×':''),
                        SP_REACT.createElement('div',{className:'rp-pointer-note'},guestDetail.access
                          ?guestDetail.access.confirmed?'✓ Confirmed access':'≈ Nearest load/store, unconfirmed'
                          :'Stop PC only. The access may be earlier.'),
                        typeof HitInstruction==='function'?SP_REACT.createElement(HitInstruction,{pc:guestDetail.access?.address||guestDetail.pc,
                            text:guestDetail.access?.text,onNav:handleBumper,open:()=>openGuestHit(guestDetail)}):
                            SP_REACT.createElement(Act,{text:'Open hit in Disassembler',click:()=>openGuestHit(guestDetail)}),
                        SP_REACT.createElement('div',{className:'rp-mono'},'Stopped at ',guestDetail.pc,guestDetail.access?.skid!=null?' · '+guestDetail.access.skid+' instructions after access':''),
                        guestDetail.warning&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},guestDetail.warning),
                        capturedRegisterPanel,
                        SP_REACT.createElement(ActionGrid,null,
                            SP_REACT.createElement(Act,{text:'Copy hit PC',click:()=>copyGuestText(guestDetail.pc,'hit PC')}),
                            guestSite&&SP_REACT.createElement(Act,{text:'Follow latest',click:()=>setGuestSite(null)})))),
                guestStatus?.state==='stopped'&&SP_REACT.createElement(PanelSectionRow,null,
                    SP_REACT.createElement(Act,{text:'Read current ARM64 registers',disabled:guestBusy,click:()=>void guestRun('registers')})),
                !!guestRegs&&guestStatus?.state==='stopped'&&SP_REACT.createElement(PanelSectionRow,null,
                    SP_REACT.createElement('div',{className:'rp-pointer-card'},
                        SP_REACT.createElement('div',{className:'rp-pointer-header'},SP_REACT.createElement('strong',null,'Live ARM64 registers · guest paused')),
                        SP_REACT.createElement(ActionGrid,null,
                            SP_REACT.createElement(Act,{text:'Copy register snapshot',click:()=>copyGuestText(Object.entries(guestRegs).map(([k,v])=>k+' '+formatArm64Register(k,v)).join('\n'),'registers')})),
                        registerDisplay({registers:Object.entries(guestRegs)
                            .map(([k,v])=>[k,formatArm64Register(k,v)]),
                            title:'ARM64 · paused register snapshot',scope:'eden:arm64:live'}))),
                !!guestWatchAddress&&SP_REACT.createElement(PanelSectionRow,null,
                    SP_REACT.createElement(Act,{text:'Copy watched address',click:()=>copyGuestText(guestWatchAddress,'watched memory')})),
                ['timed_out','error','interrupted'].includes(guestStatus?.trace?.state||'')&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},
                    'Trace ',guestStatus?.trace?.state,': ',guestStatus?.trace?.error||'No access captured.'))
                :SP_REACT.createElement(SP_REACT.Fragment,null,
                SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'ARM64 · Disassembler'),
                SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(Field,{label:'Guest instruction address',value:guestAddress,onChange:setGuestAddress})),
                SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(ActionGrid,null,
                    SP_REACT.createElement(Act,{text:'Disassemble',disabled:guestBusy||!guestStatus?.connected,click:()=>void inspectGuestCode()}),
                    SP_REACT.createElement(Act,{text:'Use last hit PC',disabled:!lastGuestPC,click:openGuestHit}),
                    SP_REACT.createElement(Act,{text:'Copy last hit PC',disabled:!lastGuestPC,click:()=>copyGuestText(lastGuestPC,'hit PC')}),
                    SP_REACT.createElement(Act,{text:'Copy code address',click:()=>copyGuestText(guestSelectedCode?.address||guestAddress,'code')}),
                    SP_REACT.createElement(Act,{text:'Send code address to Watch',disabled:!/^0[xX][0-9a-fA-F]{1,16}$/.test(guestSelectedCode?.address||guestAddress),click:()=>{
                        setGuestWatchAddress(guestSelectedCode?.address||guestAddress);setDebugPage('Watch');}}))),
                !!capturedRegisterPanel&&SP_REACT.createElement(PanelSectionRow,null,capturedRegisterPanel),
                !!guestStatus?.trace?.capture?.warning&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},guestStatus.trace.capture.warning),
                SP_REACT.createElement('div',{className:'rp-debug-muted'},guestDecoder||'Select a watchpoint hit or inspect the current guest PC.',
                    ' · ',guestCode.length,' instructions buffered · D-pad safe pages.'),
                !!guestCode.length&&SP_REACT.createElement('div',{className:'rp-code-pager-edge'},
                    SP_REACT.createElement(Act,{text:'↑ Previous 10',disabled:guestBusy||!canPreviousGuestPage,click:previousGuestPage})),
                !!guestCode.length&&SP_REACT.createElement('div',{className:'rp-debug-muted'},'Showing ',guestPageStart+1,'–',Math.min(guestPageStart+10,guestCode.length),' of ',guestCode.length,' buffered'),
                !!guestCode.length&&SP_REACT.createElement('div',{className:'rp-card flush'},
                    SP_REACT.createElement(Focusable,{className:'rp-disasm-rows rp-eden-code-rows',
                        'flow-children':'column',noFocusRing:true},
                        ...visibleGuestCode.map(renderEdenInstructionRow))),
                !!guestCode.length&&SP_REACT.createElement('div',{className:'rp-code-pager-edge'},
                    SP_REACT.createElement(Act,{text:'Next 10 ↓',disabled:guestBusy||!canNextGuestPage,click:nextGuestPage})),
                !!guestCode.length&&SP_REACT.createElement(PanelSectionRow,null,
                    SP_REACT.createElement(Act,{text:'← Back to Watchpoint',click:()=>setDebugPage('Watch')}))),
            SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(Act,{
                text:guestAdvanced?'Advanced controls ▴':'Advanced controls ▾',click:()=>setGuestAdvanced(v=>!v)})),
            guestAdvanced&&SP_REACT.createElement('div',{className:'rp-pointer-card'},
                SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'Manual ARM64 debugger controls'),
                SP_REACT.createElement(ActionGrid,null,
                    SP_REACT.createElement(Act,{text:'Connect GDB',disabled:guestBusy||!!guestStatus?.connected,click:()=>void guestRun('connect')}),
                    SP_REACT.createElement(Act,{text:'Disconnect (resume)',disabled:guestBusy||!guestStatus?.connected,click:()=>void guestRun('disconnect')}),
                    SP_REACT.createElement(Act,{text:'Pause game',disabled:guestBusy||!guestStatus?.connected||guestStatus?.state!=='running',click:()=>void guestRun('pause')}),
                    SP_REACT.createElement(Act,{text:'Continue game',disabled:guestBusy||guestStatus?.state!=='stopped',click:()=>void guestRun('continue')}),
                    SP_REACT.createElement(Act,{text:'Step ARM64 instruction',disabled:guestBusy||guestStatus?.state!=='stopped',click:()=>void guestRun('step')}),
                    SP_REACT.createElement(Act,{text:'Refresh debugger status',disabled:guestBusy,click:()=>void guestRun('status')}),
                    SP_REACT.createElement(Act,{text:resetDebuggerArmed?'Confirm debugger reset':'Reset debugger',disabled:busy||guestBusy,click:()=>void resetDebugger()})),
                !!resetDebuggerNotice&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},resetDebuggerNotice)),
            SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},
                guestBusy?'Working… ':'',guestNotice))),
        tab === 'Cheats' && SP_REACT.createElement(SP_REACT.Fragment, null,
            SP_REACT.createElement(PanelSectionRow, null, SP_REACT.createElement(ActionGrid, null,
                SP_REACT.createElement(Act, { text: 'Refresh', disabled: busy || !target, click: () => void reloadCheats() }),
                SP_REACT.createElement(Act, { text: freezer?.running ? 'Freezer: ON · stop' : 'Freezer: OFF · start',
                    selected: !!freezer?.running, disabled: busy || !target,
                    click: () => void cheatAct(async () => {
                        const r = await ask(freezer?.running ? 'freeze_stop' : 'freeze_start', {});
                        if (!r.ok) throw Error(r.error || 'Freezer failed');
                    }) }))),
            cheats.length === 0 && SP_REACT.createElement('div', { className: 'rp-debug-muted' },
                'No saved cheats yet. Press X on a scan result and choose Save or Freeze, or add one from Advanced.'),
            // Same Library list as every platform: A = freeze on/off, X = menu.
            cheats.length > 0 && SP_REACT.createElement(LibraryList, { busy, onNav: handleBumper, hint: 'A freeze on/off · X menu',
                items: cheats.slice(0, 60).map(c => ({ id: c.id, name: c.name || c.address, on: !!c.freeze,
                    sub: `${c.address} · ${c.type} = ${c.value}` })),
                onToggle: x => { const c = cheats.find(k => k.id === x.id); if (c) void toggleCheatFreeze(c); },
                onRename: (x, name) => { const c = cheats.find(k => k.id === x.id); if (c) void cheatAct(async () => {
                    const r = await ask('cheat_set', { cheat: { ...c, name } }); if (!r.ok) throw Error(r.error || 'Could not rename'); }); },
                menu: x => { const c = cheats.find(k => k.id === x.id); return c ? [
                    { label: 'Go to address in Memory', disabled: !canLibraryGo(), onClick: () => libraryGo('native', c.address, 'memory') },
                    { label: 'Change value', onClick: () => { setCheatSel(c.id); setCheatValue(String(c.value)); } },
                    { label: 'Rename', rename: true },
                    { label: 'Delete', danger: true, onClick: () => void cheatAct(async () => {
                        const r = await ask('cheat_delete', { id: c.id }); if (!r.ok) throw Error(r.error || 'Could not delete');
                        setCheatSel(''); }) },
                ] : []; } }),
            // Saved x86 code patches (Save patch in Debug › Code). A applies/removes, X menu.
            !edenTarget?.pid && pcPatches.length > 0 && SP_REACT.createElement('div', { className: 'rp-debug-muted', style: { marginTop: 6 } },
                'Code patches · switched on through the debugger (it attaches if needed)'),
            !edenTarget?.pid && pcPatches.length > 0 && SP_REACT.createElement(LibraryList, { busy, onNav: handleBumper,
                items: pcPatches.map(p => ({ id: p.id, name: p.name, on: !!pcPatchOn[p.id],
                    sub: `${p.module ? p.module + '+0x' + Number(p.offset).toString(16).toUpperCase() : p.address} · ${p.before.match(/../g).join(' ')} → ${p.after.match(/../g).join(' ')}` })),
                onToggle: x => { const p = pcPatches.find(k => k.id === x.id); if (p) void togglePcPatch(p); },
                onRename: (x, name) => void cheatAct(async () => {
                    const r = await ask('pc_patch_rename', { appid: pcAppid, id: x.id, name }); if (!r.ok) throw Error(r.error || 'Could not rename');
                    setPcPatches(r.result?.patches || []); }),
                menu: x => { const p = pcPatches.find(k => k.id === x.id); return p ? [
                    { label: 'Go to address in Code', disabled: !canLibraryGo(), onClick: () => void ask('pc_patch_resolve', { appid: pcAppid, id: p.id, pid: target })
                        .then(r => libraryGo('native', r.ok ? r.result.address : p.address, 'code')) },
                    { label: 'Rename', rename: true },
                    { label: 'Delete', danger: true, disabled: !!pcPatchOn[p.id], why: pcPatchOn[p.id] ? 'switch it OFF first' : '',
                        onClick: () => void cheatAct(async () => {
                            const r = await ask('pc_patch_delete', { appid: pcAppid, id: p.id }); if (!r.ok) throw Error(r.error || 'Could not delete');
                            setPcPatches(r.result?.patches || []); }) },
                ] : []; } }),
            pickedCheat && SP_REACT.createElement('div', { className: 'rp-pointer-card' },
                SP_REACT.createElement('strong', null, pickedCheat.name || pickedCheat.address),
                SP_REACT.createElement(Field, { label: 'Value', value: cheatValue, onChange: setCheatValue }),
                SP_REACT.createElement(ActionGrid, null,
                    SP_REACT.createElement(Act, { text: 'Save value', disabled: busy || !cheatValue.trim() || cheatValue === String(pickedCheat.value),
                        click: () => void cheatAct(async () => {
                            const r = await ask('cheat_set', { cheat: { ...pickedCheat, value: cheatValue.trim() } });
                            if (!r.ok) throw Error(r.error || 'Could not save');
                        }) }),
                    SP_REACT.createElement(Act, { text: pickedCheat.freeze ? 'Unfreeze' : 'Freeze', disabled: busy || !target,
                        click: () => void toggleCheatFreeze(pickedCheat) }),
                    SP_REACT.createElement(Act, { text: 'Delete', disabled: busy,
                        click: () => void cheatAct(async () => {
                            const r = await ask('cheat_delete', { id: pickedCheat.id });
                            if (!r.ok) throw Error(r.error || 'Could not delete');
                            setCheatSel('');
                        }) }))),
            SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement(Act, { text: cheatAdvanced ? 'Advanced ▴' : 'Advanced ▾', click: () => setCheatAdvanced(v => !v) })),
            cheatAdvanced && SP_REACT.createElement('div', { className: 'rp-pointer-card' },
                SP_REACT.createElement('div', { className: 'rp-debug-pane-head' }, 'Add a cheat by address'),
                SP_REACT.createElement(Field, { label: 'Address', value: address, onChange: setAddress }),
                SP_REACT.createElement(Field, { label: 'Value', value: value, onChange: setValue }),
                SP_REACT.createElement(Field, { label: 'Type (i32, f32…)', value: kind, onChange: setKind }),
                SP_REACT.createElement(ActionGrid, null,
                    SP_REACT.createElement(Act, { text: 'Save cheat', disabled: busy || !target,
                        click: () => void cheatAct(async () => {
                            const r = await ask('cheat_set', { cheat: { id: 'saved_' + address.replace(/\W/g, ''), name: 'Saved ' + address, address, type: kind, value, freeze: false } });
                            if (!r.ok) throw Error(r.error || 'Could not save');
                        }) }),
                    SP_REACT.createElement(Act, { text: 'Save and freeze', disabled: busy || !target,
                        click: () => void cheatAct(async () => {
                            const r = await ask('cheat_set', { cheat: { id: 'saved_' + address.replace(/\W/g, ''), name: 'Saved ' + address, address, type: kind, value, freeze: true } });
                            if (!r.ok) throw Error(r.error || 'Could not save');
                            const started = await ask('freeze_start', {});
                            if (!started.ok) throw Error(started.error || 'Could not start the freezer');
                        }) })),
                SP_REACT.createElement('div', { className: 'rp-debug-pane-head' }, 'Profiles'),
                SP_REACT.createElement(Field, { label: 'Profile name', value: profile, onChange: setProfile }),
                SP_REACT.createElement(ActionGrid, null,
                    SP_REACT.createElement(Act, { text: 'Save profile', click: () => void run('profile_save', { name: profile }) }),
                    SP_REACT.createElement(Act, { text: 'Load profile', click: () => void run('profile_load', { name: profile }, () => void reloadCheats()) })))),
        tab === 'Pointers' && SP_REACT.createElement(SP_REACT.Fragment, null,
            SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement(Field, { label: "Target address", value: address, onChange: setAddress })),
            SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement(ActionGrid, null,
                    SP_REACT.createElement(Act, { text: `Depth: ${pointerDepth} ▸`, click: () => setPointerDepth(n => n === 6 ? 2 : n + 1), disabled: busy || pointerJob?.state==='scanning' }),
                    SP_REACT.createElement(Act, { text: `Offset: 0x${pointerOffset.toString(16).toUpperCase()} ▸`, click: () => setPointerOffset(n => pointerOptions[(pointerOptions.indexOf(n) + 1) % pointerOptions.length]), disabled: busy || pointerJob?.state==='scanning' }),
                    SP_REACT.createElement(Act, { text: `Coverage: ${pointerBudget} MiB ▸`, click: () => setPointerBudget(n => n === 64 ? 128 : n === 128 ? 256 : n === 256 ? 512 : n === 512 ? 1024 : 64), disabled: busy || pointerJob?.state==='scanning' }),
                    SP_REACT.createElement(Act, { text: `Pointer: ${pointerWidth*8}-bit ▸`, click: () => setPointerWidth(n=>n===8?4:8), disabled: busy || pointerJob?.state==='scanning' }),
                    SP_REACT.createElement(Act, { text: pointerJob?.state==='scanning'?'Scanning…':'Find chains', click: () => void findPointerChains(), disabled: !target || busy || pointerJob?.state==='scanning' }),
                    pointerJob?.state==='scanning' && SP_REACT.createElement(Act,{text:"Cancel scan",click:()=>void cancelPointerChains()}))),
            pointerJob?.state==='scanning' && SP_REACT.createElement(PanelSectionRow,null,
                SP_REACT.createElement("div",{className:"rp-pointer-note",role:"status"},
                    pointerJob.phase||'Indexing'," · ",((pointerJob.bytes_scanned||0)/(1024*1024)).toFixed(0),
                    " MiB read / ",((pointerJob.eligible_bytes||0)/(1024*1024)).toFixed(0),
                    " MiB eligible · ",(pointerJob.indexed_pointers||0).toLocaleString()," pointer slots",
                    pointerJob.depth_scanned?` · depth ${pointerJob.depth_scanned}/${pointerDepth}`:'')),
            pointerNotice && SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { className: "rp-pointer-note", role: "status" }, pointerNotice)),
            pointerScan && SP_REACT.createElement(SP_REACT.Fragment, null,
                SP_REACT.createElement(PanelSectionRow, null,
                    SP_REACT.createElement("div", { className: "rp-pointer-note" },
                        pointerScan.chains.length,
                        " anchored \u00B7 depth ",
                        pointerScan.depth_scanned,
                        " \u00B7 ",
                        (pointerScan.bytes_scanned / (1024 * 1024)).toFixed(1),
                        " MiB read",
                        pointerScan.eligible_bytes?` / ${(pointerScan.eligible_bytes/(1024*1024)).toFixed(1)} MiB eligible`:'',
                        " · ",(pointerScan.indexed_pointers||0).toLocaleString()," pointers indexed",
                        pointerScan.truncated && SP_REACT.createElement("div", { style: { color: '#ffcea2' } },
                            "Limited results/coverage: ",
                            pointerScan.reason || 'scan limits reached'))),
                pointerScan.chains.length > 0 && SP_REACT.createElement(PanelSectionRow, null,
                    SP_REACT.createElement(ActionGrid, null,
                        SP_REACT.createElement(Act, { text: "Save results", click: saveFoundChains, disabled: !game?.appid || busy }),
                        SP_REACT.createElement(Act, { text: "Verify results", click: () => verifyPointerChains(pointerScan.chains), disabled: !target || busy })))),
            pointerSaved.length > 0 && SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement(ActionGrid, null,
                    SP_REACT.createElement(Act, { text: `Verify saved (${pointerSaved.length})`, click: () => verifyPointerChains(pointerSaved), disabled: !target || busy }),
                    SP_REACT.createElement(Act, { text: "Clear saved", click: () => {
                            if (!game?.appid)
                                return;
                            void savePointerLibrary(game.appid, []).then(reply => {
                                if (reply.ok) {
                                    setPointerSaved([]);
                                    setPointerNotice('Saved chains cleared');
                                }
                                else
                                    setPointerNotice(reply.error || 'Cannot clear saved chains');
                            });
                        }, disabled: busy }))),
            (pointerScan?.chains?.length ? pointerScan.chains : pointerSaved).slice(0, 80).map((chain, i) => {
                const check = pointerChecks.find(c => chainId(c.chain) === chainId(chain));
                return SP_REACT.createElement(PanelSectionRow, { key: chainId(chain) },
                    SP_REACT.createElement("div", { className: "rp-pointer-card" },
                        SP_REACT.createElement("div", { className: "rp-pointer-header" },
                            SP_REACT.createElement("strong", null, chain.module),
                            SP_REACT.createElement("span", null,
                                chain.depth,
                                " level",
                                chain.depth === 1 ? '' : 's')),
                        SP_REACT.createElement("div", { className: "rp-pointer-code" },
                            "+",
                            chain.module_offset,
                            " \u2192 ",
                            chain.offsets.join(' → ')),
                        check && SP_REACT.createElement("div", { className: "rp-pointer-note", style: { color: check.ok ? '#a4f3ca' : '#ffcea2' } }, check.ok ? `Resolved: ${check.resolved}` : check.error || 'Not resolved'),
                        !check && chain.target && SP_REACT.createElement("div", { className: "rp-pointer-note" },
                            "Found at ",
                            chain.target),
                        SP_REACT.createElement(Act, { text: "Verify chain", click: () => verifyPointerChains([chain]), disabled: !target || busy })));
            }),
            !pointerScan?.chains?.length && pointerSaved.length === 0 && SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { className: "rp-pointer-note" }, "Reverse-scans 32/64-bit host pointers, favoring game-module roots. Save and verify chains after a restart. Eden physical backing (+0x) needs a separate guest-pointer search.")),
            SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { className: "rp-pointer-advanced" },
                    SP_REACT.createElement("div", { className: "rp-pointer-header" }, "Manual pointer tools"),
                    SP_REACT.createElement(Field, { label: "Offsets (comma-separated)", value: pointerOffsets, onChange: setPointerOffsets }),
                    SP_REACT.createElement(ActionGrid, null,
                        SP_REACT.createElement(Act, { text: "Resolve manually", disabled: !target || busy, click: () => void run('pointer_resolve', {
                                address, offsets: pointerOffsets.split(',').map(s => s.trim()).filter(Boolean)
                            }, setPointerResult) }),
                        SP_REACT.createElement(Act, { text: "Scan 1-level", disabled: !target || busy, click: () => void run('pointer_scan', {
                                address, max_offset: 4096, limit: 100
                            }, setPointerResult) })),
                    pointerResult != null && SP_REACT.createElement("pre", { style: { fontSize: 10, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' } }, JSON.stringify(pointerResult, null, 2))))),
        tab === 'Patches' && SP_REACT.createElement(SP_REACT.Fragment, null,
            SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'Switch cheat manager'),
            SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(ActionGrid,null,
                SP_REACT.createElement(Act,{text:patchProfileBusy?'Checking…':'Refresh cheats',disabled:guestBusy||patchProfileBusy,click:()=>void refreshPatchProfile()}),
                SP_REACT.createElement(Act,{text:'Create ARM64 patch',click:()=>{setTab('Debugger');setDebugEngine('Guest ARM64');setDebugPage('Code');}}))),
            SP_REACT.createElement('div',{className:'rp-debug-muted'},patchProfile?.connected?
                `Connected · ${activeGamePatches[0]?.game||'Current Switch game'} · ${patchProfile.program_id}`:
                'Connect Eden ARM64 GDB to manage cheats for the running game.'),
            savedArm64.length===0&&!patchProfileBusy&&SP_REACT.createElement('div',{className:'rp-debug-muted'},
                'No saved cheats. Create one in the ARM64 disassembler, then save it as a .rpatch file.'),
            !!patchProfile?.connected&&activeGamePatches.length===0&&!patchProfileBusy&&SP_REACT.createElement('div',{className:'rp-debug-muted'},
                'No saved cheats for this game yet.'),
            activeGamePatches.length>0&&SP_REACT.createElement(SP_REACT.Fragment,null,
                SP_REACT.createElement(LibraryList,{busy:guestBusy||patchProfileBusy,onNav:handleBumper,
                    items:activeGamePatches.slice(0,50).map(patch=>({id:patch.id,name:patch.name,on:patch.state==='enabled',
                        state:patch.state==='enabled'?'ON':patch.state==='disabled'?'OFF':'CHECK',
                        toggleDisabled:patch.state!=='enabled'&&patch.state!=='disabled',
                        sub:[patch.address||patch.guest_address||'',patch.status_error||patch.summary||''].filter(Boolean).join(' · ')})),
                    onToggle:x=>{const patch=activeGamePatches.find(p=>p.id===x.id);if(patch)void applySavedArm64(patch.state==='enabled'?'restore':'apply',patch.id,'');},
                    menu:x=>{const patch=activeGamePatches.find(p=>p.id===x.id);const at=patch?.address||patch?.guest_address||'';return patch?[
                        {label:'Go to address in Code',disabled:!at||!canLibraryGo(),why:at?'':'this cheat has no single address',onClick:()=>libraryGo('eden',at,'code')},
                        {label:'Delete file',danger:true,disabled:patch.state==='enabled',why:patch.state==='enabled'?'switch it OFF first':'',
                            onClick:()=>void deleteSavedArm64File(patch.id)},
                    ]:[];}})),
            otherGamePatches.length>0&&SP_REACT.createElement(SP_REACT.Fragment,null,
                SP_REACT.createElement(Act,{text:`${patchOtherGames?'Hide':'Show'} other games (${otherGamePatches.length})`,click:()=>setPatchOtherGames(!patchOtherGames)}),
                patchOtherGames&&SP_REACT.createElement('div',{className:'rp-pointer-note'},
                    ...otherGamePatches.map(patch=>SP_REACT.createElement('div',{key:patch.id},`${patch.game}: ${patch.name}`)))),
            savedArm64.length>0&&SP_REACT.createElement(SP_REACT.Fragment,null,
                SP_REACT.createElement(Act,{text:manageSavedPatchFiles?'Hide saved patch files':`Manage saved files (${savedArm64.length})`,
                    click:()=>{setManageSavedPatchFiles(!manageSavedPatchFiles);setDeleteSavedPatchId('');}}),
                manageSavedPatchFiles&&SP_REACT.createElement('div',{className:'rp-pointer-card'},
                    SP_REACT.createElement('div',{className:'rp-pointer-note'},
                        'Delete removes the actual .rpatch file from Decky settings, including offline or other-game patches. It cannot be undone here. Turn an active cheat OFF first.'),
                    ...savedArm64.slice(0,50).map(patch=>SP_REACT.createElement('div',{key:patch.id,
                        style:{padding:'5px 0',borderBottom:'1px solid rgba(255,255,255,.12)'}},
                        SP_REACT.createElement('div',{className:'rp-pointer-header'},
                            SP_REACT.createElement('strong',null,patch.name),
                            SP_REACT.createElement('span',null,patch.game)),
                        patch.state==='enabled'?SP_REACT.createElement('div',{className:'rp-pointer-note'},
                            '● ON — switch this cheat OFF before deleting its file.'):
                            deleteSavedPatchId===patch.id?SP_REACT.createElement(ActionGrid,null,
                                SP_REACT.createElement(Act,{text:'Confirm delete file',disabled:guestBusy||patchProfileBusy,
                                    click:()=>void deleteSavedArm64File(patch.id)}),
                                SP_REACT.createElement(Act,{text:'Cancel',click:()=>setDeleteSavedPatchId('')})):
                                SP_REACT.createElement(Act,{text:'Delete file',disabled:guestBusy||patchProfileBusy,
                                    click:()=>setDeleteSavedPatchId(patch.id)}))),
                    savedArm64.length>50&&SP_REACT.createElement('div',{className:'rp-pointer-note'},
                        'Showing the first 50 files. Refresh and clean up the list to reach older patches.'))),
            !!savedArm64Notice&&SP_REACT.createElement('div',{role:'status',className:'rp-debug-muted'},savedArm64Notice),
            SP_REACT.createElement(Act,{text:patchAdvanced?'Hide advanced options':'Advanced options',click:()=>setPatchAdvanced(!patchAdvanced)}),
            patchAdvanced&&SP_REACT.createElement(SP_REACT.Fragment,null,
                SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'Manual patch controls'),
                legacyGamePatches.length>0&&SP_REACT.createElement('div',{className:'rp-debug-muted'},
                    `${legacyGamePatches.length} older patch(es) need a manually identified current address.`),
                SP_REACT.createElement('div',{className:'rp-pointer-card',style:{maxHeight:160,overflowY:'auto'}},
                    ...savedArm64.slice(0,50).map(patch=>SP_REACT.createElement('div',{key:patch.id},
                        SP_REACT.createElement(Act,{text:`Edit target: ${patch.name}`,selected:savedArm64Id===patch.id,
                            click:()=>{setSavedArm64Id(patch.id);setSavedArm64Address('');setSavedArm64Notice('');}})))),
                !!selectedSavedArm64&&SP_REACT.createElement('div',{className:'rp-pointer-card'},
                    SP_REACT.createElement('div',{className:'rp-pointer-code'},selectedSavedArm64.name),
                    SP_REACT.createElement('div',{className:'rp-pointer-note'},'Saved PC ',selectedSavedArm64.address,' · ',
                        selectedSavedArm64.version===2?'Leave blank for automatic relocation':'Legacy v1: current address required'),
                    SP_REACT.createElement(Field,{label:'Current guest ARM64 address (optional for v2)',value:savedArm64Address,onChange:setSavedArm64Address}),
                    SP_REACT.createElement(ActionGrid,null,
                        SP_REACT.createElement(Act,{text:'Apply',disabled:guestBusy||patchProfileBusy||!guestStatus?.connected,click:()=>void applySavedArm64('apply')}),
                        SP_REACT.createElement(Act,{text:'Restore',disabled:guestBusy||patchProfileBusy||!guestStatus?.connected,click:()=>void applySavedArm64('restore')}))),
                !!savedArm64Directory&&SP_REACT.createElement('div',{className:'rp-debug-muted'},'Patch files: ',savedArm64Directory),
                SP_REACT.createElement('div',{className:'rp-debug-pane-head'},'Host x86 patches'),
                SP_REACT.createElement(PanelSectionRow,null,
                    SP_REACT.createElement(Field,{label:'Patch ID',value:patchId,onChange:setPatchId}),
                    SP_REACT.createElement(Field,{label:'Code address',value:address,onChange:setAddress}),
                    SP_REACT.createElement(Field,{label:'New hex bytes',value:patchBytes,onChange:setPatchBytes})),
                SP_REACT.createElement(PanelSectionRow,null,SP_REACT.createElement(ActionGrid,null,
                    SP_REACT.createElement(Act,{text:'Apply x86 patch',click:()=>void run('code_patch_apply',{id:patchId,address,hex:patchBytes})}),
                    SP_REACT.createElement(Act,{text:'Restore x86 patch',click:()=>void run('code_patch_restore',{id:patchId})}))),
                SP_REACT.createElement(PanelSectionRow,null,
                    SP_REACT.createElement(Act,{text:'List x86 patches',click:()=>void run('patches',{},setPatches)}),
                    SP_REACT.createElement('pre',{style:{fontSize:11,whiteSpace:'pre-wrap',overflowWrap:'anywhere'}},JSON.stringify(patches,null,2))))));
}

/** Controller-first X actions for an ORIGINAL Reroll scan result.
 * Uses Reroll's DigitRoller and scanner backend; does not replace memscan.
 */
const action = callable('malory_address_action');
const resolve = callable('malory_resolve_address');
const typeKind = { 1: 'i8', 2: 'i16', 3: 'i32', 4: 'i64', 5: 'f32', 6: 'f64' };
function AddressActions({ context, onClose, onEdit, onOpenTools, onBrowseMemory }) {
    const [editing, setEditing] = useState(false);
    const [nextValue, setNextValue] = useState(context.value);
    const [status, setStatus] = useState('Choose an action. A selects · B returns to scan.');
    const [busy, setBusy] = useState(false);
    const [frozen, setFrozen] = useState(false);
    const [saved, setSaved] = useState(false);
    const [resolved, setResolved] = useState(false);
    const [pid, setPid] = useState(context.pid || 0);
    const [candidates, setCandidates] = useState([]);
    const activeContext = { ...context, pid };
    const canEdit = Boolean(context.appid > 0 && /^0x[0-9a-f]+$/i.test(context.address));
    const ready = Boolean(resolved && pid > 0 && canEdit);
    useEffect(() => {
        let alive = true;
        void resolve(context).then(r => {
            if (!alive)
                return;
            if (!r?.ok) {
                setStatus(r?.error || 'Cannot resolve selected scan result');
                return;
            }
            setCandidates(r.candidates || []);
            setPid(r.pid || 0);
            setStatus(r.message || 'Choose an action. A selects · B returns to scan.');
            setResolved(true);
        }).catch(e => { if (alive)
            setStatus('Process detection failed: ' + String(e)); });
        return () => { alive = false; };
    }, [context.address, context.index, context.appid, context.pid]);
    useEffect(() => {
        let alive = true;
        if (ready)
            void action({ action: 'status', context: activeContext }).then(r => {
                if (alive && r?.ok) {
                    setFrozen(Boolean(r.frozen));
                    setSaved(Boolean(r.saved));
                }
            }).catch(() => { });
        return () => { alive = false; };
    }, [resolved, pid, context.appid, context.address, context.type]);
    const ask = async (requested, value) => {
        if (!ready || busy)
            return;
        setBusy(true);
        try {
            const r = await action({ action: requested, context: activeContext, value });
            if (!r?.ok) {
                setStatus(r?.error || 'Action failed');
                return;
            }
            setStatus(r.message || `${requested} completed`);
            if (requested === 'freeze' || requested === 'unfreeze')
                setFrozen(Boolean(r.frozen));
            if (requested === 'save')
                setSaved(true);
            if (requested === 'watch') {
                // Watchpoint is armed; jump straight to the readable captured-hits
                // screen so the user isn't left staring at a successful toast.
                try {
                    await onOpenTools('Trace', activeContext);
                }
                catch (e) {
                    setStatus('Watchpoint armed, but Trace could not open: ' + String(e));
                }
            }
        }
        catch (e) {
            setStatus(String(e));
        }
        finally {
            setBusy(false);
        }
    };
    const tool = (tab) => {
        if (!ready || busy)
            return;
        setBusy(true);
        Promise.resolve().then(() => onOpenTools(tab, activeContext))
            .catch(e => setStatus('Cannot open ' + tab + ': ' + String(e)))
            .finally(() => setBusy(false));
    };
    const button = (label, run, disabled = false) => SP_REACT.createElement(PanelSectionRow, { key: label },
        SP_REACT.createElement(ButtonItem, { layout: "below", disabled: busy || disabled, onClick: run }, label));
    return SP_REACT.createElement(Focusable, { autoFocus: true, noFocusRing: true, onCancelButton: onClose },
        SP_REACT.createElement("div", { style: { maxHeight: 'min(520px, 80vh)', overflowY: 'auto', overscrollBehavior: 'contain', paddingBottom: 50 } },
            button('← Back to scan results', onClose),
            SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { style: { fontSize: 15, fontWeight: 'bold' } },
                    "Address Actions ",
                    SP_REACT.createElement("span", { style: { fontSize: 11, opacity: .8 } }, "X"))),
            SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { style: { fontFamily: 'monospace', fontSize: 12, overflowWrap: 'anywhere' } },
                    context.address,
                    " \u00B7 ",
                    typeKind[context.type] || '?',
                    " \u00B7 PID ",
                    pid || 'not yet resolved',
                    SP_REACT.createElement("br", null),
                    "Scanned value: ",
                    context.value)),
            SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { role: "status", style: { fontSize: 12, color: '#d8e2ea', overflowWrap: 'anywhere' } }, status)),
            !resolved && SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { style: { fontSize: 12 } }, "Checking which running game process owns this memory address\u2026")),
            resolved && !pid && candidates.length > 1 && SP_REACT.createElement(SP_REACT.Fragment, null,
                SP_REACT.createElement(PanelSectionRow, null,
                    SP_REACT.createElement("div", { style: { fontSize: 12, color: '#ffe29c' } }, "Several processes map this address. Choose the actual game executable to enable debugger actions (without restarting the scan):")),
                candidates.map(p => button(`${p.name} · PID ${p.pid}`, () => { setPid(p.pid); setStatus(`Selected ${p.name}, PID ${p.pid}`); }))),
            resolved && !pid && !candidates.length && SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { style: { fontSize: 12, color: '#ffbaba' } }, "No matching game process found. You can still edit using original Reroll; for debugger actions check that Steam recognises the game.")),
            editing ? SP_REACT.createElement(SP_REACT.Fragment, null,
                SP_REACT.createElement(PanelSectionRow, null,
                    SP_REACT.createElement("div", { style: { fontSize: 12 } }, "Edit using original Reroll digit roller:")),
                SP_REACT.createElement(PanelSectionRow, null,
                    SP_REACT.createElement(DigitRoller, { value: nextValue, type: context.type, onChange: setNextValue, onEnter: () => { }, onLeave: () => { }, isError: !nextValue || !IsValueValid(nextValue, context.type), showType: true })),
                button('Apply to this address only', () => {
                    if (!nextValue || !IsValueValid(nextValue, context.type)) {
                        setStatus('Enter a valid number for this type');
                        return;
                    }
                    if (busy)
                        return;
                    setBusy(true);
                    Promise.resolve(onEdit(nextValue, context.index)).then(() => { setBusy(false); onClose(); })
                        .catch((e) => { setStatus('Edit failed: ' + String(e)); setBusy(false); });
                }, !canEdit),
                button('Back to address actions', () => setEditing(false))) : SP_REACT.createElement(SP_REACT.Fragment, null,
                button('Edit value (DigitRoller)', () => setEditing(true), !canEdit),
                button(saved ? 'Save as cheat ✓' : 'Save as cheat', () => void ask('save'), !ready),
                button(frozen ? 'Unfreeze this address' : 'Freeze this value', () => void ask(frozen ? 'unfreeze' : 'freeze'), !ready),
                button('Set write watchpoint', () => void ask('watch'), !ready),
                button('Find what writes here / Trace', () => tool('Trace'), !ready),
                button('Open in disassembler', () => tool('Disassembler'), !ready),
                button('Browse memory at this address',()=>{
                    if(!ready||busy||!onBrowseMemory)return;
                    setBusy(true);
                    Promise.resolve(onBrowseMemory(activeContext)).catch(e=>setStatus(String(e))).finally(()=>setBusy(false));
                },!ready||!onBrowseMemory),
                button('Pointer tools', () => tool('Pointers'), !ready),
                button('Cheat manager', () => tool('Cheats'), !ready),
                button('Copy address', () => { try {
                    navigator.clipboard.writeText(context.address).then(() => setStatus('Address copied')).catch(() => setStatus('Clipboard unavailable; address shown above'));
                }
                catch {
                    setStatus('Clipboard unavailable; address shown above');
                } }, !ready)),
            button('B · Back to scan results', onClose),
            SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { style: { fontSize: 11, opacity: .7 } }, "Write tracing captures a maximum of four hits, then automatically detaches the debugger. Trace shows the post-write RIP and module offset. Freeze requires debugger detached. Offline games only."))));
}

/** Malory unknown-value scan controls. Uses the upstream memscan native
 * process selection and results without introducing a second scanner.
 */
const fuzzyFirst = callable('fuzzy_first_scan');
const fuzzyNext = callable('fuzzy_next_scan');
const fuzzyStatus = callable('fuzzy_status');
const fuzzyApplyRange = callable('fuzzy_apply_range');
const fuzzySetBudget = callable('fuzzy_set_budget');
const saveFuzzyBudget = callable('malory_save_fuzzy_budget');
const fuzzyCoverage = callable('fuzzy_coverage');
const uiFuzzyCache = { selected: false, state: null, message: '', range: '0-9999', budget: 2048 };
// Compact toolbar shared with Tools: no extra full-height Decky button rows.
const fuzzyStyles = `/* v0.8: superseded by Bench theme (ui/src/theme.ts) */`;
function SelectFuzzyMode({ selected, onChange, disabled }) {
    return SP_REACT.createElement(Focusable, { className: "rp-fuzzy-mode", role: "group", "aria-label": "Search mode", noFocusRing: true, "flow-children": "row", navEntryPreferPosition: 2 },
        SP_REACT.createElement("style", null, fuzzyStyles),
        SP_REACT.createElement(DialogButton, { disabled: disabled, "aria-pressed": !selected, onClick: () => { if (selected)
                onChange(false); } }, "Exact"),
        SP_REACT.createElement(DialogButton, { disabled: disabled, "aria-pressed": selected, onClick: () => { if (!selected)
                onChange(true); } }, "Unknown"));
}
function FuzzyScan({ appid, valueType, loading, setLoading, onResult, onReset, renderResults, range, onRangeChange }) {
    const [info, setInfo] = useState(uiFuzzyCache.state);
    const [message, setMessage] = useState(uiFuzzyCache.message || 'Scan without knowing the starting value.');
    const [busy, setBusy] = useState(false);
    const [coverageInput, setCoverageInput] = useState('');
    const [coverageMessage, setCoverageMessage] = useState('');
    const [snapshotBudget, setSnapshotBudget] = useState(uiFuzzyCache.budget);
    const integerType = valueType >= 1 && valueType <= 4;
    const rangeTitle = range === '0-9999' ? '0–9,999' : range === '0-999999' ? '0–999,999' : 'Any';
    const cycleRange = async () => {
        if (busy || loading)
            return;
        const items = ['0-9999', '0-999999', 'any'];
        const next = items[(items.indexOf(range) + 1) % items.length];
        uiFuzzyCache.range = next;
        onRangeChange(next);
        // Immediately remove out-of-range candidates from the existing list.
        // This does not count as a new scan or read process memory.
        if (info?.Active && !info.Initial && integerType && next !== 'any') {
            setBusy(true);
            setLoading(true);
            try {
                const result = await fuzzyApplyRange(next);
                if (!result || result.Error) {
                    setMessage(result?.Error || 'Range filter failed');
                    return;
                }
                const status = result.Fuzzy || await fuzzyStatus();
                setInfo(status);
                uiFuzzyCache.state = status;
                onResult(result);
                setMessage('Filtered stored candidates to ' + (next === '0-9999' ? '0–9,999' : '0–999,999') + '. Reset scan to recover discarded addresses.');
            }
            catch (e) {
                setMessage('Range filter failed: ' + String(e));
            }
            finally {
                setBusy(false);
                setLoading(false);
            }
        }
        else if (next === 'any') {
            setMessage('Any values selected. Removed candidates are not restored; start a new scan to widen search.');
        }
    };
    useEffect(() => {
        let active = true;
        void fuzzyStatus().then(r => {
            if (!active)
                return;
            setInfo(r?.Active ? r : null);
            uiFuzzyCache.state = r?.Active ? r : null;
            // Do not clear exact-mode results just because the user viewed Fuzzy.
        }).catch(() => { });
        return () => { active = false; };
    }, [appid]);
    const run = async (mode) => {
        if (busy || loading || !appid)
            return;
        setBusy(true);
        setLoading(true);
        setMessage(mode ? `Refining: ${mode}…` : 'Saving initial memory snapshot…');
        try {
            if (!mode) {
                const setup = await fuzzySetBudget(snapshotBudget);
                if (!setup?.Ok)
                    throw Error(setup?.Error || 'Could not set snapshot limit');
            }
            const r = mode ? await fuzzyNext(mode + (integerType && range !== 'any' ? '@' + range : '')) : await fuzzyFirst(appid, valueType);
            if (!r || r.Error) {
                setMessage(r?.Error || 'Scan failed');
                return;
            }
            const state = r.Fuzzy || await fuzzyStatus();
            setInfo(state);
            uiFuzzyCache.state = state;
            uiFuzzyCache.message = state.Truncated ? 'Candidate limit reached: only part of the matches were saved. Reset with a narrower initial strategy.' : state.Limited ? 'Partial coverage: not all game memory was sampled. A zero-match result does NOT rule out the target.' : 'Snapshot completed. Candidates still require verification.';
            if (state.Count === 0 && state.Round > 1 && (state.Limited || state.Truncated))
                uiFuzzyCache.message = 'No candidates remain, but the baseline was incomplete. Check a known Exact address below, then reset with a larger budget.';
            setMessage(uiFuzzyCache.message);
            onResult(r);
        }
        catch (e) {
            setMessage('Scan failed: ' + String(e));
        }
        finally {
            setBusy(false);
            setLoading(false);
        }
    };
    const fmt = (v) => (v / 1048576).toFixed(0) + ' MiB';
    const cycleBudget = () => { const sizes = [512, 2048, 4096]; const next = sizes[(sizes.indexOf(snapshotBudget) + 1) % sizes.length]; setSnapshotBudget(next); uiFuzzyCache.budget = next; if (appid)
        void saveFuzzyBudget(appid, next).catch(e => console.warn('Cannot save fuzzy budget', e)); };
    const checkCoverage = async () => { setCoverageMessage('Checking original baseline…'); try {
        const res = await fuzzyCoverage(coverageInput);
        setCoverageMessage(res?.Error || res?.Coverage?.Reason || 'No coverage information');
    }
    catch (e) {
        setCoverageMessage('Coverage check failed: ' + String(e));
    } };
    const step = (name, kind) => SP_REACT.createElement(DialogButton, { key: kind, disabled: busy || loading, onClick: () => void run(kind) }, name);
    return SP_REACT.createElement(Focusable, { className: "rp-fuzzy", noFocusRing: true, "flow-children": "column", navEntryPreferPosition: 2, style: { minWidth: 0, maxWidth: '100%', overflowX: 'hidden' } },
        SP_REACT.createElement("style", null, fuzzyStyles),
        SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement("div", { className: "rp-fuzzy-head" },
                "Unknown value \u00B7 ",
                { 1: '8-bit', 2: '16-bit', 3: '32-bit', 4: '64-bit', 5: 'Float', 6: 'Double' }[valueType] || '32-bit')),
        !info?.Active ? SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement("div", { style: { minWidth: 0 } },
                SP_REACT.createElement(Focusable, { className: "rp-fuzzy-init", noFocusRing: true, "flow-children": "row", navEntryPreferPosition: 2, style: { display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 100px', gap: 5 } },
                    SP_REACT.createElement(DialogButton, { disabled: !appid || busy || loading, style: { minWidth: 0, width: '100%', height: 32, minHeight: 32, padding: '2px 5px', fontSize: 12 }, onClick: () => void run() }, "Start snapshot"),
                    SP_REACT.createElement(DialogButton, { disabled: busy || loading, style: { minWidth: 0, width: '100%', height: 32, minHeight: 32, padding: '2px 4px', fontSize: 11 }, onClick: cycleBudget },
                        snapshotBudget === 512 ? '512 MiB' : (snapshotBudget / 1024) + ' GiB',
                        " \u25BE")),
                SP_REACT.createElement("div", { className: "rp-fuzzy-note" },
                    "Scans up to ",
                    snapshotBudget === 512 ? '512 MiB' : (snapshotBudget / 1024) + ' GiB',
                    " of memory. Some addresses may be missed. Use ",
                    SP_REACT.createElement("strong", null, "Any"),
                    " for negative or large values."))) : SP_REACT.createElement(SP_REACT.Fragment, null,
            SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { style: { fontSize: 12 } },
                    info.Initial ? 'Baseline captured' : 'Refined candidates',
                    " \u00B7 ",
                    info.Count.toLocaleString(),
                    " \u00B7 Round ",
                    info.Round,
                    SP_REACT.createElement("div", { style: { fontSize: 11, opacity: .75 } },
                        fmt(info.Bytes),
                        " of ",
                        fmt(info.EligibleBytes || info.Bytes),
                        " eligible (",
                        Math.round(info.Bytes / Math.max(info.EligibleBytes || 1, 1) * 100),
                        "%) ",
                        info.FaultBytes ? ` · ${fmt(info.FaultBytes)} unreadable` : '',
                        info.Limited ? ' · Partial' : '',
                        info.Truncated ? ' · Candidate limit' : ''))),
            SP_REACT.createElement(PanelSectionRow, null,
                SP_REACT.createElement("div", { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 4, minWidth: 0, marginBottom: 5 } },
                    SP_REACT.createElement("span", { style: { fontSize: 11, opacity: .85 } }, "Refine after changing value:"),
                    integerType && SP_REACT.createElement(DialogButton, { "aria-label": "Integer candidate range", disabled: busy || loading, onClick: () => void cycleRange(), style: { width: 'auto', minWidth: 95, maxWidth: '48%', padding: '3px 5px', fontSize: 11, flexShrink: 0 } },
                        "Range: ",
                        rangeTitle)),
                SP_REACT.createElement(NativeActionGrid, { className: "rp-fuzzy-actions", label: "Refine unknown value" },
                    step('↑ Increased', 'increased'),
                    step('↓ Decreased', 'decreased'),
                    step('≠ Changed', 'changed'),
                    step('= Unchanged', 'unchanged')))),
        SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement("div", { role: "status", style: { fontSize: 11, opacity: .85, overflowWrap: 'anywhere' } }, message)),
        info?.Active && !info.Initial && renderResults(),
        info?.Active && SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement("div", { style: { width: '100%', minWidth: 0 } },
                SP_REACT.createElement("div", { style: { fontSize: 11, marginBottom: 5, opacity: .8 } }, "Coverage check \u2014 enter an address found with Exact search"),
                SP_REACT.createElement(Focusable, { className: "rp-fuzzy-coverage", noFocusRing: true, "flow-children": "row", navEntryPreferPosition: 2, style: { display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 68px', gap: 6, minWidth: 0, alignItems: 'center' } },
                    SP_REACT.createElement("div", { style: { minWidth: 0, maxWidth: '100%', overflow: 'hidden' } },
                        SP_REACT.createElement(TextField, { value: coverageInput, onChange: e => setCoverageInput(e.target.value), placeholder: "0xADDRESS" })),
                    SP_REACT.createElement(DialogButton, { disabled: busy || loading || !coverageInput.trim(), onClick: () => void checkCoverage() }, "Check")),
                coverageMessage && SP_REACT.createElement("div", { role: "status", style: { fontSize: 11, marginTop: 4, overflowWrap: 'anywhere' } }, coverageMessage))),
        info?.Active && SP_REACT.createElement(PanelSectionRow, null,
            SP_REACT.createElement("div", { className: "rp-fuzzy-reset" },
                SP_REACT.createElement(DialogButton, { disabled: busy || loading, onClick: () => { void (async () => { setBusy(true); setLoading(true); try {
                        await onReset();
                        setInfo(null);
                        uiFuzzyCache.state = null;
                        setMessage('Unknown scan reset.');
                    }
                    catch (e) {
                        setMessage('Reset failed: ' + String(e));
                    }
                    finally {
                        setBusy(false);
                        setLoading(false);
                    } })(); } }, "Reset unknown scan"))));
}

/** Shared primary navigation; retain Reroll native controls underneath. */
const mainTabs = ['tools', 'search', 'emulator'];
const handledBumpers = new WeakSet();
const handledSubTriggers = new WeakSet();
const navigationStyles = `/* v0.8: superseded by Bench theme (ui/src/theme.ts) */`;
function dispatchMainTabBumper(event, selected, onSelect, disabled) {
    const key = event.detail?.button;
    if (key !== GamepadButton.BUMPER_LEFT && key !== GamepadButton.BUMPER_RIGHT) return;
    if (event.detail?.is_repeat || handledBumpers.has(event)) return;
    handledBumpers.add(event);
    event.stopPropagation?.();
    if (disabled) return;
    const at = mainTabs.indexOf(selected);
    onSelect(mainTabs[(at + (key === GamepadButton.BUMPER_RIGHT ? 1 : 2)) % 3]);
}
function dispatchSubTabTrigger(event, change, disabled) {
    const key=event.detail?.button;
    if(key!==GamepadButton.TRIGGER_LEFT && key!==GamepadButton.TRIGGER_RIGHT) return false;
    if(event.detail?.is_repeat || handledSubTriggers.has(event)) return true;
    handledSubTriggers.add(event);
    event.stopPropagation?.();
    if(!disabled) change(key===GamepadButton.TRIGGER_RIGHT?1:-1);
    return true;
}
function SubTabs({choices, selected, onSelect, disabled, onNavigationButton}) {
    const change = move => onSelect((selected + move + choices.length) % choices.length);
    return SP_REACT.createElement(Focusable, {className:'rp-sub-navigation',noFocusRing:true,role:'group','aria-label':'Sub-tabs','flow-children':'row',navEntryPreferPosition:2,onButtonDown:onNavigationButton},
      SP_REACT.createElement(DialogButton,{disabled,'aria-label':'Previous sub-tab',onButtonDown:onNavigationButton,onClick:()=>change(-1)},'‹'),
      SP_REACT.createElement('div',{className:'rp-sub-current','aria-live':'polite'},
        SP_REACT.createElement('strong',null,choices[selected]),
        SP_REACT.createElement('span',null,`L2 / R2 · ${selected+1}/${choices.length}`)),
      SP_REACT.createElement(DialogButton,{disabled,'aria-label':'Next sub-tab',onButtonDown:onNavigationButton,onClick:()=>change(1)},'›'));
}
function TopTabs({ selected, onSelect, disabled, onToolsTrigger, children }) {
    const onButtonDown = event => {
        const key = event.detail?.button;
        if(key===GamepadButton.TRIGGER_LEFT || key===GamepadButton.TRIGGER_RIGHT) {
            onToolsTrigger?.(event);
            return;
        }
        dispatchMainTabBumper(event,selected,onSelect,disabled);
    };
    return SP_REACT.createElement(Focusable,{className:'rp-top-shell',noFocusRing:true,onButtonDown,'flow-children':'column'},
      SP_REACT.createElement('style',null,navigationStyles),
      SP_REACT.createElement(Focusable,{className:'rp-top-navigation',role:'group','aria-label':'Malory main tabs','flow-children':'row',navEntryPreferPosition:2,noFocusRing:true},
        mainTabs.map(tab=>SP_REACT.createElement(DialogButton,{key:tab,disabled,'aria-pressed':selected===tab,onButtonDown,onClick:()=>{if(!disabled && selected!==tab) onSelect(tab)}},
          tab==='tools'?'Tools':tab==='search'?'Search':'Emulator Search'))), children);
}

// Malory reusable compact switcher (Eden v0.6.5 design, retained for future Tools).
function RPQuickSwitch({choices,selected,onSelect,onNavigationButton,disabled=false}) {
    // v0.8 Bench: a segmented track; the pressed segment is styled by aria-pressed.
    return SP_REACT.createElement(Focusable,{className:'rp-quick',noFocusRing:true,'flow-children':'row',navEntryPreferPosition:2,
        onButtonDown:onNavigationButton,style:{gridTemplateColumns:`repeat(${choices.length},minmax(0,1fr))`}},
        ...choices.map(choice=>SP_REACT.createElement(DialogButton,{key:choice.id,disabled,
            onButtonDown:onNavigationButton,onClick:()=>{if(!disabled&&choice.id!==selected)onSelect(choice.id);},
            'aria-pressed':selected===choice.id,style:{width:'100%',minWidth:0}},
            choice.label)));
}

// Malory v0.6.6: bounded Eden memory scanner; native Reroll-style results.
// Source component: src/components/EdenView.tsx. Original scanner/tools untouched.
const rpEdenRequest = callable('malory_eden');
const rpEdenHitAction = callable('malory_eden_hit_action');
const rpEdenGuestRequest = callable('malory_eden_guest');
const rpEdenCache = {mode:'text',value:'Player',encoding:'utf8',preset:'MOD0',budget:8,pid:0,
    view:'numeric',bits:32,firstKind:'exact',compare:'exact',numericValue:'100',newValue:'999',numericBudget:64,startMiB:'0'};

// v0.6.6 native Reroll-style Eden result panel.
const rpEdenNativeCache={bits:32,floatMode:false,firstKind:'exact',compare:'exact',numericValue:'100',newValue:'999',numericBudget:256,startMiB:'0',pid:0,scanScope:'full',hitPage:'Value'};
const rpEdenNativeCompare=['exact','changed','unchanged','increased','decreased'];
const rpEdenFirstModes=['exact','unknown','xor'];
const rpEdenNativeTypes=['U8','U16','U32','U64','Float32','Float64'];
function RPEdenNativeView({onNavigationButton,onOpenDebugger,onOpenMemory}) {
    const [bits,setBits]=SP_REACT.useState(rpEdenNativeCache.bits);
    const [firstKind,setFirstKind]=SP_REACT.useState(rpEdenNativeCache.firstKind);
    const [compare,setCompare]=SP_REACT.useState(rpEdenNativeCache.compare);
    const [numericValue,setNumericValue]=SP_REACT.useState(rpEdenNativeCache.numericValue);
    const [newValue,setNewValue]=SP_REACT.useState(rpEdenNativeCache.newValue);
    const [numericBudget,setNumericBudget]=SP_REACT.useState(rpEdenNativeCache.numericBudget);
    const [startMiB,setStartMiB]=SP_REACT.useState(rpEdenNativeCache.startMiB);
    const [scanScope,setScanScope]=SP_REACT.useState(rpEdenNativeCache.scanScope);
    const [pid,setPid]=SP_REACT.useState(rpEdenNativeCache.pid);
    const [processes,setProcesses]=SP_REACT.useState([]);
    const [result,setResult]=SP_REACT.useState(null);
    const [selected,setSelected]=SP_REACT.useState(null);
    const [liveEnabled,setLiveEnabled]=SP_REACT.useState(true);
    const [liveValues,setLiveValues]=SP_REACT.useState({});
    const [liveError,setLiveError]=SP_REACT.useState('');
    const [menuHit,setMenuHit]=SP_REACT.useState(null);
    const [hitPage,setHitPage]=SP_REACT.useState(rpEdenNativeCache.hitPage);
    const [hitFrozen,setHitFrozen]=SP_REACT.useState(false);
    const [hitResolved,setHitResolved]=SP_REACT.useState(null);
    const [traceAliasIndex,setTraceAliasIndex]=SP_REACT.useState(0);
    const menuAddressRef=SP_REACT.useRef('');
    const [focusedAddress,setFocusedAddress]=SP_REACT.useState('');
    const [notice,setNotice]=SP_REACT.useState('Start Eden + Pokémon, then Connect');
    const [busy,setBusy]=SP_REACT.useState(false);
    const [autoRunning,setAutoRunning]=SP_REACT.useState(false);
    const continueRef=SP_REACT.useRef(false);
    const mountedRef=SP_REACT.useRef(true);
    const autoExactRef=SP_REACT.useRef(false);
    const [floatMode,setFloatMode]=SP_REACT.useState(rpEdenNativeCache.floatMode);
    SP_REACT.useEffect(()=>{Object.assign(rpEdenNativeCache,{bits,floatMode,firstKind,compare,numericValue,newValue,numericBudget,startMiB,pid,scanScope,hitPage});},
        [bits,floatMode,firstKind,compare,numericValue,newValue,numericBudget,startMiB,pid,scanScope,hitPage]);
    SP_REACT.useEffect(()=>{mountedRef.current=true;return ()=>{continueRef.current=false;mountedRef.current=false;};},[]);
    const livePage=result?.scan_page,liveRound=result?.scan_round,liveCount=result?.scan_count;
    SP_REACT.useEffect(()=>{
        setLiveValues({});setLiveError('');
        if(!liveEnabled||busy||autoRunning||menuHit||!result?.scan_active||result.scan_hits_hidden||!result.scan_matches?.length)return;
        let cancelled=false,inFlight=false;
        const poll=async()=>{
            if(inFlight||(typeof document!=='undefined'&&document.hidden))return;
            inFlight=true;
            try{
                const reply=await rpEdenRequest('numeric-live',{});
                if(cancelled)return;
                const latest=reply.result;
                if(!reply.ok){setLiveError(reply.error||'Live values unavailable');return;}
                if(latest&&latest.scan_page===livePage&&latest.scan_round===liveRound&&latest.scan_count===liveCount){
                    setLiveValues(Object.fromEntries((latest.scan_live_values||[]).map(row=>[row.address,row.value])));
                    setLiveError('');
                }
            }catch(error){if(!cancelled)setLiveError(String(error));}
            finally{inFlight=false;}
        };
        void poll();
        const timer=setInterval(()=>void poll(),1200);
        return()=>{cancelled=true;clearInterval(timer);};
    },[liveEnabled,busy,autoRunning,menuHit,pid,livePage,liveRound,liveCount,result?.scan_active,result?.scan_hits_hidden]);
    const refresh=async()=>{
        try{const reply=await rpEdenRequest('processes',{});
            if(reply.ok){setProcesses(reply.result?.processes||[]);setPid(reply.result?.selected||0);}}
        catch(error){setNotice(String(error));}
    };
    const selectNext=async()=>{
        if(busy)return;
        const options=[0,...processes.map(p=>p.pid)];
        const next=options[(options.indexOf(pid)+1)%options.length]||0;
        try{const reply=await rpEdenRequest('select-process',{pid:next});
            if(reply.ok){setPid(next);setResult(null);setSelected(null);setMenuHit(null);setFocusedAddress('');
                setNotice(next?`Selected PID ${next}`:'Automatic Eden process selection');}
            else setNotice(reply.error||'Cannot select Eden process');}
        catch(error){setNotice(String(error));}
    };
    const applyResult=(data,action)=>{
        setResult(data);
        if(['numeric-first','numeric-more','numeric-next','numeric-page','numeric-reset'].includes(action)){
            setSelected(null);setMenuHit(null);setFocusedAddress('');}
        if(action==='numeric-edit'&&data.edited){setSelected({address:data.edited.address,value:data.edited.value});setNewValue(data.edited.value);}
        if(action==='diagnose')setNotice(`${data.readable_samples||0}/${data.samples?.length||0} RAM samples readable · ${data.hint||''}`);
        else if(action==='numeric-edit')setNotice(`Verified ${data.edited?.address} = ${data.edited?.value}`);
        else if(action==='numeric-page')setNotice(`Page ${data.scan_page||1}/${data.scan_pages||1}`);
        else if(action==='numeric-reset')setNotice('Eden numeric scan cleared');
        else if(action.startsWith('numeric')&&data.scan_kind==='exact'&&!data.scan_count&&data.scan_more)
            setNotice(`No hits yet · only ${data.scan_cursor_mib||0}/${data.scan_total_mib||0} MiB covered. Continue scanning.`);
        else if(action.startsWith('numeric'))setNotice(data.scan_kind==='xor'&&(data.scan_round||1)===1?
            `XOR ${data.scan_xor_refining?'refining':'captured'} · ${data.scan_xor_refining?data.scan_xor_refine_mib:data.scan_cursor_mib||0}/${data.scan_total_mib||0} MiB${data.scan_xor_storage_limit?' · compressed storage cap reached':''}`:
            `${data.scan_count||0} candidates · ${data.scan_cursor_mib||0}/${data.scan_total_mib||0} MiB covered${data.scan_hits_hidden?' · refine below 100 to show addresses':''}${data.scan_baseline_storage_limit?' · disk space limit reached':''}`);
        else setNotice(`${data.region_count||0} mappings · ${data.hint||''}`);
    };
    const run=async(action,page=1)=>{
        if(busy)return;
        setBusy(true);
        try{const args=action==='numeric-first'?{kind:firstKind,width:bits/8,type:(floatMode?'f':'u')+bits,value:numericValue,budget_mib:numericBudget,start_mib:startMiB}
            :action==='numeric-more'?{budget_mib:numericBudget}
            :action==='numeric-next'?{mode:result?.scan_kind==='xor'?'xor':compare,value:numericValue}
            :action==='numeric-page'?{page}
            :action==='numeric-edit'?{address:selected?.address,expected:selected?.value,value:newValue}:{};
            const reply=await rpEdenRequest(action,args);
            if(!reply.ok){setNotice(reply.error||'Eden request failed');return;}
            applyResult(reply.result||{},action);
        }catch(error){setNotice(String(error));}finally{setBusy(false);}
    };
    // v0.6.11: exact full coverage lives in one backend worker; the UI only
    // polls lightweight progress and can request cancellation immediately.
    const stopScan=()=>{
        continueRef.current=false;
        if(autoExactRef.current)void rpEdenRequest('numeric-auto-stop',{}).catch(error=>setNotice(String(error)));
    };
    const monitorExact=async()=>{
        continueRef.current=true;autoExactRef.current=true;setAutoRunning(true);setBusy(true);
        try{
            while(mountedRef.current){
                const reply=await rpEdenRequest('numeric-auto-status',{});
                if(!reply.ok){setNotice(reply.error||'Eden progress unavailable');break;}
                const current=reply.result||{};
                setResult(current);
                if(!current.scan_auto_running){
                    if(current.scan_auto_error)setNotice(current.scan_auto_error);
                    else if(current.scan_auto_stopped)setNotice(`Stopped at ${current.scan_cursor_mib||0}/${current.scan_total_mib||0} MiB · resume with Scan remaining`);
                    else if(!current.scan_count)setNotice('Full backing covered · no exact matches for this value/type.');
                    else setNotice(`${current.scan_count} candidates · full Eden backing covered${current.scan_hits_hidden?' · refine below 100 to reveal addresses':''}`);
                    break;
                }
                setNotice(`${current.scan_count||0} candidates · ${current.scan_cursor_mib||0}/${current.scan_total_mib||8192} MiB covered`);
                await new Promise(resolve=>setTimeout(resolve,250));
            }
        }catch(error){if(mountedRef.current)setNotice(String(error));}
        finally{continueRef.current=false;autoExactRef.current=false;
            if(mountedRef.current){setAutoRunning(false);setBusy(false);}}
    };
    const scanExactContinuous=async(restart=false)=>{
        if(busy||(!restart&&!result?.scan_more))return;
        continueRef.current=true;setAutoRunning(true);setBusy(true);
        try{
            const reply=await rpEdenRequest(restart?'numeric-auto-start':'numeric-auto-resume',
                restart?{kind:'exact',width:bits/8,type:(floatMode?'f':'u')+bits,value:numericValue}:{});
            if(!reply.ok){setNotice(reply.error||'Could not start continuous Eden scan');return;}
            if(!continueRef.current)await rpEdenRequest('numeric-auto-stop',{});
            if(!mountedRef.current)return;
            setSelected(null);setFocusedAddress('');setResult(reply.result||{});
            await monitorExact();
        }catch(error){setNotice(String(error));}
        finally{if(!autoExactRef.current){continueRef.current=false;setAutoRunning(false);setBusy(false);}}
    };
    const scanRemaining=async(restart=false)=>{
        if(busy||(!restart&&!result?.scan_more))return;
        if(firstKind==='exact'&&(restart||result?.scan_kind==='exact')){
            await scanExactContinuous(restart);return;
        }
        continueRef.current=true;setAutoRunning(true);setBusy(true);
        let current=result||{};
        try{
            if(restart){
                const first=await rpEdenRequest('numeric-first',{
                    kind:firstKind,width:bits/8,type:(floatMode?'f':'u')+bits,value:numericValue,budget_mib:256,start_mib:0});
                if(!first.ok){setNotice(first.error||'Cannot start full scan');return;}
                current=first.result||{};
                setSelected(null);setFocusedAddress('');setResult(current);
            }
            while(continueRef.current&&current.scan_more){
                const reply=await rpEdenRequest('numeric-more',{budget_mib:256});
                if(!reply.ok){setNotice(reply.error||'Eden range scan failed');break;}
                current=reply.result||{};
                setResult(current);
                setNotice(current.scan_kind==='xor'?
                    `XOR baseline ${current.scan_cursor_mib||0}/${current.scan_total_mib||0} MiB · temporary ${current.scan_xor_spool_mib||0} MiB`:
                    `${current.scan_count||0} results · ${current.scan_cursor_mib||0}/${current.scan_total_mib||0} MiB covered`);
                if(current.scan_xor_storage_limit||current.scan_baseline_storage_limit){setNotice('Temporary baseline storage limit reached · partial coverage. Free disk space to scan more.');break;}
            }
            if(current.scan_xor_storage_limit||current.scan_baseline_storage_limit)
                setNotice('Baseline storage limit reached · partial coverage.');
            else if(current.scan_kind==='xor'&&!current.scan_more&&continueRef.current)
                setNotice('XOR baseline ready. Change money in-game, enter the new amount, then Next scan.');
            else if(current.scan_kind==='exact'&&!current.scan_more&&!current.scan_count&&continueRef.current)
                setNotice('Full backing covered · no exact matches for this value/type. Try another width or scan mode.');
        }catch(error){setNotice(String(error));}
        finally{continueRef.current=false;setAutoRunning(false);setBusy(false);}
    };
    const refineBaseline=async()=>{
        if(busy||!result?.scan_active)return;
        continueRef.current=true;setAutoRunning(true);setBusy(true);
        try{
            let more=true;
            while(continueRef.current&&more){
                const xor=result?.scan_kind==='xor';
                const reply=await rpEdenRequest('numeric-next',{mode:xor?'xor':compare,value:numericValue,budget_mib:256});
                if(!reply.ok){setNotice(reply.error||'Baseline refinement failed');break;}
                const data=reply.result||{};
                setResult(data);setSelected(null);setFocusedAddress('');
                more=!!(xor?data.scan_xor_refining:data.scan_unknown_refining);
                setNotice(more?`Refining ${xor?data.scan_xor_refine_mib:data.scan_unknown_refine_mib||0}/${data.scan_total_mib||0} MiB`:
                    `${data.scan_count||0} candidates · refine again after changing the value`);
            }
        }catch(error){setNotice(String(error));}
        finally{continueRef.current=false;setAutoRunning(false);setBusy(false);}
    };
    SP_REACT.useEffect(()=>{void refresh();void rpEdenRequest('numeric-auto-status',{}).then(reply=>{
        if(reply.ok&&reply.result?.scan_auto_running){setFirstKind('exact');void monitorExact();return;}
        if(reply.ok&&reply.result?.scan_active){setResult(reply.result);
            if(reply.result.scan_kind==='xor'||reply.result.scan_kind==='unknown')setFirstKind(reply.result.scan_kind);
            if(reply.result.scan_width)setBits(reply.result.scan_width*8);
            setFloatMode(!!reply.result.scan_type?.startsWith('f'));
            setNotice(`${reply.result.scan_count||0} saved Eden results`);}
    }).catch(()=>{});},[]);
    const rollType=bits===8?ValueTypes.Int8:bits===16?ValueTypes.Int16:bits===32?ValueTypes.Int32:ValueTypes.Int64;
    const button=(label,click,disabled=busy)=>SP_REACT.createElement(DialogButton,{
        style:{boxSizing:'border-box',width:'100%',minWidth:0,height:30,minHeight:30,maxHeight:30,
            lineHeight:'18px',padding:'0 5px',fontSize:11},disabled,onButtonDown:onNavigationButton,onClick:click},label);
    const grid=(...items)=>SP_REACT.createElement(Focusable,{noFocusRing:true,'flow-children':'row',navEntryPreferPosition:2,
        onButtonDown:onNavigationButton,style:{display:'grid',gridTemplateColumns:'repeat(2,minmax(0,1fr))',gap:6,margin:'0 0 6px'}},...items);
    const roller=(label,value,set)=>SP_REACT.createElement('div',{className:'rp-eden-roller',style:{minWidth:0,margin:'3px 0 2px'}},
        SP_REACT.createElement('div',{style:{fontSize:10,opacity:.7,lineHeight:'13px'}},label),
        floatMode?SP_REACT.createElement(TextField,{value,onChange:event=>set(event.target.value),placeholder:'e.g. 12.5'}):
          SP_REACT.createElement(DigitRoller,{value,type:rollType,onChange:set,showType:false,autoFocus:label==='Value',onNavigationButton}));
    const changeType=()=>{
        const current=(floatMode?'Float':'U')+bits;
        const allowed=firstKind==='xor'?rpEdenNativeTypes.slice(0,4):rpEdenNativeTypes;
        const next=allowed[(allowed.indexOf(current)+1)%allowed.length];
        setBits(Number(next.replace(/\D/g,'')));setFloatMode(next.startsWith('Float'));
    };
    const chooseRow=(row)=>{setSelected(row);setNewValue(row.value);};
    const closeHitMenu=()=>{menuAddressRef.current='';setMenuHit(null);};
    const openHitMenu=(row)=>{
        menuAddressRef.current=row.address;
        setSelected(row);setNewValue(row.value);setMenuHit(row);
        setHitFrozen(false);setHitResolved(null);setTraceAliasIndex(0);
        setNotice('Checking freeze state and debugger aliases…');
        void rpEdenHitAction('status',row.address).then(reply=>{
            if(menuAddressRef.current!==row.address)return;
            if(reply.ok)setHitFrozen(!!reply.frozen);
            else setNotice(reply.error||'Could not check frozen value');
        }).catch(error=>{if(menuAddressRef.current===row.address)setNotice(String(error));});
        void rpEdenRequest('numeric-target',{address:row.address,allow_changed:true}).then(reply=>{
            if(menuAddressRef.current!==row.address)return;
            if(reply.ok&&reply.result?.target){setHitResolved(reply.result.target);
                setNotice(reply.result.target.changed?
                    'Value changed in-game · tracing is allowed; refine before freezing or editing':
                    `Address ready · ${reply.result.target.watch_alias_count||0} writable trace aliases`);}
            else setNotice(reply.error||'Could not verify the current Eden mapping');
        }).catch(error=>{if(menuAddressRef.current===row.address)setNotice(String(error));});
    };
    const toggleFreeze=async()=>{
        if(busy||!menuHit)return;
        setBusy(true);
        try{const reply=await rpEdenHitAction(hitFrozen?'unfreeze':'freeze',menuHit.address);
            if(!reply.ok){setNotice(reply.error||'Freeze action failed');return;}
            setHitFrozen(!!reply.frozen);setNotice(reply.message||'Freeze updated');
        }catch(error){setNotice(String(error));}finally{setBusy(false);}
    };
    const sendToDebugger=async(tab)=>{
        if(busy||!menuHit||!onOpenDebugger)return;
        setBusy(true);
        try{
            if(tab==='Trace')setNotice('Connecting to Eden GDB and arming the watchpoint…');
            const reply=await rpEdenRequest('numeric-target',{address:menuHit.address,allow_changed:true});
            if(!reply.ok||!reply.result?.target){setNotice(reply.error||'Could not resolve live Eden address');return;}
            const resolved=reply.result.target;
            const choices=resolved.watch_addresses||[];
            const alias=choices[Math.min(traceAliasIndex,choices.length-1)]||resolved.address;
            if(tab==='Trace'){
                const armed=await rpEdenGuestRequest('trace_start',{
                    host_aliases:choices,live_raw_hex:resolved.live_raw_hex||'',
                    length:resolved.width,mode:'write',timeout_seconds:60});
                if(!armed.ok||armed.result?.trace?.state!=='armed'){
                    setNotice('Watchpoint not armed: '+(armed.error||'Eden GDB did not confirm an active watchpoint. Try again.'));
                    return;
                }
            }
            onOpenDebugger(tab,{...resolved,value:resolved.live_value||resolved.value,
                address:alias,backing_address:resolved.address});
            closeHitMenu();
        }catch(error){setNotice(String(error));}finally{setBusy(false);}
    };
    const count=result?.scan_count||0,coverage=result?.scan_cursor_mib||0,total=result?.scan_total_mib||8192;
    const percent=total?Math.min(100,Math.round(1000*coverage/total)/10):0;
    const fullScope=scanScope==='full';
    const xorSession=result?.scan_kind==='xor';
    if(menuHit)return SP_REACT.createElement(Focusable,{className:'rp-eden-panel',autoFocus:true,noFocusRing:true,
        'flow-children':'column',onCancelButton:closeHitMenu,onButtonDown:onNavigationButton,
        style:{width:'100%',minWidth:0,fontSize:11}},
        SP_REACT.createElement(DFL.PanelSectionRow,null,
            SP_REACT.createElement('strong',{style:{fontSize:14}},'Value actions · X')),
        SP_REACT.createElement(DFL.PanelSectionRow,null,
            SP_REACT.createElement('div',{style:{fontFamily:'monospace',overflowWrap:'anywhere'}},
                `${menuHit.address} · ${menuHit.value} · U${result?.scan_width?result.scan_width*8:bits}`)),
        SP_REACT.createElement(DFL.PanelSectionRow,null,grid(
            button('Edit value',()=>{chooseRow(menuHit);closeHitMenu();}),
            button(hitFrozen?'Unfreeze':'Freeze',()=>void toggleFreeze()))),
        SP_REACT.createElement(DFL.PanelSectionRow,null,grid(
            button('Watch writes · ARM64',()=>void sendToDebugger('Trace'),busy||!onOpenDebugger),
            button('Disassembler · ARM64',()=>void sendToDebugger('Debugger'),busy||!onOpenDebugger))),
        SP_REACT.createElement(DFL.PanelSectionRow,null,
            button('Browse physical backing at this hit',()=>{onOpenMemory?.(menuHit.address);closeHitMenu();},busy||!onOpenMemory)),
        (hitResolved?.watch_addresses?.length||0)>1&&SP_REACT.createElement(DFL.PanelSectionRow,null,
            button(`Memory alias ${traceAliasIndex+1}/${hitResolved.watch_addresses.length} ▸`,
                ()=>setTraceAliasIndex(index=>(index+1)%hitResolved.watch_addresses.length))),
        SP_REACT.createElement(DFL.PanelSectionRow,null,button('← Back',closeHitMenu)),
        SP_REACT.createElement(DFL.PanelSectionRow,null,
            SP_REACT.createElement('div',{role:'status',style:{fontSize:11,overflowWrap:'anywhere'}},notice)));
    const rowStyle={display:'grid',gridTemplateColumns:'14px minmax(0,1fr) minmax(36px,auto) 14px',
        alignItems:'center',height:20,minHeight:20,padding:'0 4px',gap:4,borderBottom:'1px solid rgba(255,255,255,.08)',
        fontFamily:'monospace',fontSize:11,lineHeight:'19px',boxSizing:'border-box',borderRadius:2,cursor:'pointer'};
    return SP_REACT.createElement(Focusable,{className:'rp-eden-panel',noFocusRing:true,'flow-children':'column',
        onButtonDown:onNavigationButton,navEntryPreferPosition:2,
        style:{width:'100%',minWidth:0,maxWidth:'100%',overflowX:'hidden',overflowWrap:'anywhere',fontSize:11}},
        SP_REACT.createElement('style',null,`.rp-eden-panel input{box-sizing:border-box!important;min-width:0!important;width:100%!important;max-width:100%!important;min-height:30px!important;height:30px!important;font-size:12px!important}
          .rp-eden-panel .rp-eden-result.gpfocus,.rp-eden-panel .rp-eden-result:focus-within{background:rgba(66,155,207,.30)!important;box-shadow:inset 0 0 0 1px rgba(110,206,255,.90)!important}
          .rp-eden-panel .rp-eden-result{scroll-margin-block:4px}
          .rp-eden-panel .rp-eden-address{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
          .rp-eden-panel .rp-eden-results{scrollbar-width:thin;overscroll-behavior:contain}
          .rp-eden-panel .rp-eden-roller{max-width:100%}`),
        SP_REACT.createElement(DFL.PanelSectionRow,null,
            SP_REACT.createElement(Focusable,{noFocusRing:true,'flow-children':'row',navEntryPreferPosition:2,
                style:{display:'grid',gridTemplateColumns:'minmax(0,1fr) 68px 66px',alignItems:'center',gap:5,marginBottom:3}},
                SP_REACT.createElement('div',{style:{minWidth:0,overflow:'hidden',whiteSpace:'nowrap',textOverflow:'ellipsis',fontSize:12,fontWeight:600}},'Eden · Switch RAM'),
                button(busy?'Working…':'Connect',()=>void run('status'),busy),
                button('Test RAM',()=>void run('diagnose'),busy)),
            (processes.length>1||pid>0)&&grid(button(pid?`PID ${pid} ▸`:'Auto PID ▸',()=>void selectNext()),button('Refresh PID',()=>void refresh()))),
        SP_REACT.createElement(DFL.PanelSectionRow,null,
            grid(button(`Type: ${floatMode?'Float':'U'}${bits} ▸`,changeType,busy||!!result?.scan_active),
                button(`First: ${firstKind.toUpperCase()} ▸`,()=>setFirstKind(v=>{const next=rpEdenFirstModes[(rpEdenFirstModes.indexOf(v)+1)%rpEdenFirstModes.length];if(next==='xor')setFloatMode(false);return next;}),busy||!!result?.scan_active)),
            (firstKind!=='unknown'||(result?.scan_active&&compare==='exact'))&&roller('Value',numericValue,setNumericValue),
            grid(button(`Scope: ${scanScope==='full'?'Full':'Window'} ▸`,
                ()=>setScanScope(v=>v==='full'?'window':'full'),busy),
                button(autoRunning?'Stop scan':'First scan',()=>autoRunning?stopScan():
                    fullScope?void scanRemaining(true):void run('numeric-first'),autoRunning?false:busy)),
            !result?.scan_active&&!fullScope&&SP_REACT.createElement('div',{style:{margin:'3px 0'}},
                button(`Window: ${numericBudget} MiB ▸`,()=>setNumericBudget(v=>v===16?64:v===64?128:v===128?256:16)),
                SP_REACT.createElement('div',{style:{fontSize:10,opacity:.7}},'Starting backing offset (MiB)'),
                SP_REACT.createElement(TextField,{value:startMiB,onChange:e=>setStartMiB(e.target.value),placeholder:'0'})),
            !!result?.scan_active&&SP_REACT.createElement(SP_REACT.Fragment,null,
                grid(button(xorSession?'Refine: XOR':`Refine: ${compare} ▸`,
                    ()=>setCompare(v=>rpEdenNativeCompare[(rpEdenNativeCompare.indexOf(v)+1)%rpEdenNativeCompare.length]),busy||xorSession),
                    button(autoRunning?'Stop scan':'Next scan',()=>autoRunning?stopScan():
                        (xorSession||result.scan_kind==='unknown')&&(result.scan_round||1)===1?void refineBaseline():void run('numeric-next'),autoRunning?false:busy)),
                grid(button('More range',()=>void run('numeric-more'),busy||!result.scan_more),
                    button(autoRunning?'Stop scan':'Scan remaining',()=>autoRunning?stopScan():void scanRemaining(),
                        autoRunning?false:busy||!result.scan_more)),
                button('Reset',()=>void run('numeric-reset')),
                SP_REACT.createElement('div',{style:{fontSize:10,opacity:.85}},`Backing coverage: ${coverage}/${total} MiB (${percent}%)`),
                (result.scan_round||1)===1&&
                  SP_REACT.createElement('div',{style:{fontSize:10,opacity:.78,overflowWrap:'anywhere'}},
                    `${result.scan_kind==='exact'?'Scan engine: ':'Capture engine: '}${result.scan_kind!=='exact'?result.scan_engine:
                      result.scan_engine?.startsWith('memscan')?`Kayon ${result.scan_engine}`:
                      result.scan_engine?.startsWith('native fast')?result.scan_engine:
                      result.scan_engine==='native'||result.scan_engine==='native C'?'Native C':
                      result.scan_engine==='python fallback'?'Python fallback':'Python'}`+
                    ` · ${result.scan_last_mib||0} MiB in ${Math.round(result.scan_last_ms||0)} ms · ${result.scan_last_mib_s||0} MiB/s`,
                    result.scan_kind!=='exact'&&
                      ` · Native ${result.scan_native_capture_mib||0} MiB / Python ${result.scan_fallback_capture_mib||0} MiB · v0.9.1a5`,
                    (result.scan_skipped_mib||0)>0&&` · ${result.scan_skipped_mib} MiB empty skipped`,
                    result.scan_engine?.startsWith('native fast')&&
                      ` · Core ${((result.scan_native_total_ms||0)/1000).toFixed(1)}s`,
                    (result.scan_auto_elapsed_ms||0)>0&&` · Total ${(result.scan_auto_elapsed_ms/1000).toFixed(1)}s`,
                    result.scan_fallback_reason&&SP_REACT.createElement('div',null,`Reason: ${result.scan_fallback_reason}`)),
                xorSession&&SP_REACT.createElement('div',{style:{fontSize:10,opacity:.72}},result.scan_xor_refining?
                    `XOR comparison: ${result.scan_xor_refine_mib||0}/${total} MiB`:
                    (result.scan_round||1)===1?`XOR baseline: ${result.scan_xor_spool_mib||0} MiB temporarily stored. Change money before Next scan.`:
                    'XOR keys inferred; further Next scans verify the same key.')),
            SP_REACT.createElement('div',{role:'status',title:notice,
                style:{fontSize:10,lineHeight:'13px',opacity:.88,margin:'3px 0',maxHeight:39,overflowY:'auto',overflowWrap:'anywhere'}},
                busy?(autoRunning?'Continuing through Eden RAM…':'Scanning Eden RAM…'):notice),
            (result?.scan_failures||0)>0&&SP_REACT.createElement('div',{style:{fontSize:10}},`Unreadable chunks: ${result?.scan_failures}`)),
        !!result?.scan_active&&!(xorSession&&(result.scan_round||1)===1)&&SP_REACT.createElement(DFL.PanelSectionRow,null,
            SP_REACT.createElement(Focusable,{noFocusRing:true,'flow-children':'row',navEntryPreferPosition:2,
                style:{display:'grid',gridTemplateColumns:'minmax(0,1fr) 27px 42px 27px',alignItems:'center',gap:4,marginBottom:3}},
                SP_REACT.createElement('strong',{style:{fontSize:11,whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}},`${count} candidates`),
                !result.scan_hits_hidden&&button('‹',()=>void run('numeric-page',(result.scan_page||1)-1),busy||(result.scan_page||1)<=1),
                !result.scan_hits_hidden&&SP_REACT.createElement('span',{style:{fontSize:10,textAlign:'center',whiteSpace:'nowrap'}},`${result.scan_page||1}/${result.scan_pages||1}`),
                !result.scan_hits_hidden&&button('›',()=>void run('numeric-page',(result.scan_page||1)+1),busy||(result.scan_page||1)>=(result.scan_pages||1))),
            !result.scan_hits_hidden&&!!result.scan_matches?.length&&SP_REACT.createElement(SP_REACT.Fragment,null,
                button(`Live values: ${liveEnabled?'ON':'OFF'} ▸`,()=>setLiveEnabled(enabled=>!enabled)),
                liveEnabled&&SP_REACT.createElement('div',{style:{fontSize:10,opacity:.75,marginBottom:2}},
                    liveError?`Live preview: ${liveError}`:'Live preview updates every ~1.2s · amber means changed since last scan.')),
            result.scan_hits_hidden?SP_REACT.createElement('div',{style:{fontSize:11,padding:'8px 3px',opacity:.8}},
                'Addresses hidden. Keep refining until fewer than 100 matches remain.',
                result.scan_kind==='exact'&&(result.scan_round||1)===1&&result.scan_more&&
                ' Complete the full scan before refining to avoid missing memory.'):
            SP_REACT.createElement(Focusable,{className:'rp-eden-results',noFocusRing:true,'flow-children':'column',
                style:{maxHeight:164,overflowY:'auto',overflowX:'hidden',borderTop:'1px solid rgba(255,255,255,.1)',
                    borderBottom:'1px solid rgba(255,255,255,.1)'}},
                ...(result.scan_matches||[]).map(row=>{
                    const active=focusedAddress===row.address,chosen=selected?.address===row.address;
                    return SP_REACT.createElement(Focusable,{key:row.address,className:'rp-eden-result',
                        onGamepadFocus:()=>setFocusedAddress(row.address),
                        onGamepadBlur:()=>setFocusedAddress(prev=>prev===row.address?'':prev),
                        onSecondaryButton:()=>openHitMenu(row),
                        actionDescriptionMap:{[GamepadButton.OK]:'Edit value',[GamepadButton.SECONDARY]:'Address actions'},
                        onOKButton:()=>chooseRow(row),onClick:()=>chooseRow(row),
                        style:{...rowStyle,background:active?'rgba(66,155,207,.30)':chosen?'rgba(107,204,98,.12)':undefined,
                            boxShadow:active?'inset 0 0 0 1px rgba(110,206,255,.9)':chosen?'inset 0 0 0 1px rgba(107,204,98,.40)':undefined}},
                        SP_REACT.createElement('span',{style:{color:active?'#9ddcff':chosen?'#95df93':'#808b92',textAlign:'center'}},active?'›':chosen?'✓':'·'),
                        SP_REACT.createElement('span',{className:'rp-eden-address',style:{color:active?'#fff':'#e0e4e7'}},row.address),
                        SP_REACT.createElement('span',{title:liveValues[row.address]!==undefined&&liveValues[row.address]!==row.value?'Changed since scan; refine before editing':'',
                            style:{textAlign:'right',color:liveValues[row.address]!==undefined&&liveValues[row.address]!==row.value?'#ffd17e':'#8de485',whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}},
                            liveValues[row.address]===undefined?row.value:(liveValues[row.address]??'—')),
                        SP_REACT.createElement('span',{role:'button',title:'X · Address actions',
                            'aria-label':'Address actions',style:{textAlign:'center',opacity:.75,cursor:'pointer'},
                            onClick:event=>{event.stopPropagation();openHitMenu(row);}},'⋯'));
                }),
                !(result.scan_matches||[]).length&&SP_REACT.createElement('div',{style:{padding:'4px 2px',fontSize:10,opacity:.7}},
                    'No matches in covered RAM. More range scans the next physical window.')),
            selected&&SP_REACT.createElement('div',{style:{paddingTop:4,borderTop:'1px solid rgba(255,255,255,.09)'}},
                roller(`Edit ${selected.address}`,newValue,setNewValue),
                button('Write & verify',()=>void run('numeric-edit')))));
}

  // Tester reset: every Tools-side cache back to its start-up value. The pristine copy is taken once, when the
  // bundle loads (before any scan or edit), so "reset" means "as after a fresh plugin start".
  const rpToolsPristine = (() => {
    try { return JSON.stringify({ cache, rpEdenCache, rpEdenNativeCache, rpEmulatorUICache, uiFuzzyCache }); }
    catch { return '{}'; } // extracted-fragment test fixtures do not define every cache
  })();
  function resetUiCaches() {
    const fresh = JSON.parse(rpToolsPristine);
    if (!fresh.cache) return;
    const live = { cache, rpEdenCache, rpEdenNativeCache, rpEmulatorUICache, uiFuzzyCache };
    for (const name of Object.keys(live)) {
      for (const key of Object.keys(live[name])) delete live[name][key];
      Object.assign(live[name], fresh[name]);
    }
  }

  return { useSession: useMalorySession, Tools: MaloryTools, Actions: AddressActions, Fuzzy: FuzzyScan, FuzzyMode: SelectFuzzyMode, FuzzyCache: uiFuzzyCache, TopTabs, SubTabs, Emulator: RPMgbaView, Eden: RPEdenNativeView, QuickSwitch: RPQuickSwitch, dispatchSubTabTrigger, dispatchMainTabBumper, nextGridIndex, NativeActionGrid, dispatchToolsTrigger, dispatchToolsTriggerFromHeader, queueAddressTool, queueGuestMemoryTool, queueAzaharTool, x86Arm64Idea,
    jump(tab, context) {
      queueAddressTool(tab, context);
      if (typeof this.openTools === 'function') this.openTools();
    },
    openTools: null,
    resetUiCaches
  };
})();


// Tester reset (module-level half; the Tools half lives inside MaloryExtension).
const rpMemoryPristine = JSON.stringify(rpMemoryV2Cache);
function resetEngineUiCaches() {
    MaloryExtension.resetUiCaches();
    for (const key of Object.keys(rpMemoryV2Cache)) delete rpMemoryV2Cache[key];
    Object.assign(rpMemoryV2Cache, JSON.parse(rpMemoryPristine));
}

// ---- Malory 0.8: engine exports for the redesigned shell (ui/src/app.tsx) ----
export {
  callable, definePlugin, globalState, $globalState, settings, $settings, useSnapshot, Backend, Logger,
  InternalRouting, ValueTypeOptions, ValueTypeMap, ValueTypes, IsValueValid, PlaySound, ActionSoundEffects, Trans,
  DigitRoller, ScanResults, GameProcess, ResolveAppIconURL, Settings, Disclaimer, Loading, RiDiceFill, GamepadButton$1 as GamepadButton,
  MaloryExtension, RPMemoryBrowserV2, rpMemoryV2Cache, resetEngineUiCaches,
};
