import { TraceSummary } from './watch-summary.js';
import { HitCard, HitInstruction, HitValue, TraceSite } from './hit-card.js';
import { LibraryList } from './library-list.js';
// Malory 0.9 — Azahar (Nintendo 3DS) search, address sheet and ARM11 debugger.
// Backend: malory_azahar (native page-table-aware FCRAM engine) and
// malory_azahar_debug (Azahar's GDB stub). Addresses are 3DS guest virtual addresses.
declare const SP_REACT: any;
declare const DFL: any;

import { callable, DigitRoller, IsValueValid, globalState, GamepadButton } from './engine.js';
import { ActionMenu, QuickActions, PatchStep, EditorTools, PatchFooter, Btn, Grid, Seg, Label, Note, Status, SheetHead, Flag, TypePicker, TYPE_SHORT } from './kit';
import { RegisterViewer, sameCodeAddress } from './register-viewer.js';
import { instructionHint, shortIdea } from './instruction-hints.js';
import { RunBar } from './run-bar.js';

const { Focusable, DialogButton, TextField } = DFL;
const { useState, useEffect, useRef } = SP_REACT;

const az = callable('malory_azahar');
const azDebug = callable('malory_azahar_debug');

const TYPE_NAME: Record<number, string> = { 1: 'Int8', 2: 'Int16', 3: 'Int32', 4: 'Int64', 5: 'Float32', 6: 'Float64' };
const TYPE_WIDTH: Record<number, number> = { 1: 1, 2: 2, 3: 4, 4: 8, 5: 4, 6: 8 };

export const REFINES: { id: string; label: string; needs: boolean }[] = [
  { id: 'exact', label: 'Exact', needs: true },
  { id: 'changed', label: 'Changed', needs: false },
  { id: 'unchanged', label: 'Unchanged', needs: false },
  { id: 'increased', label: 'Increased', needs: false },
  { id: 'decreased', label: 'Decreased', needs: false },
  { id: 'increased-by', label: 'Increased by', needs: true },
  { id: 'decreased-by', label: 'Decreased by', needs: true },
  { id: 'greater', label: 'Greater than', needs: true },
  { id: 'less', label: 'Less than', needs: true },
  { id: 'not', label: 'Not equal', needs: true },
];

/** Survives Quick Access remounts (module scope), never persisted. */
export const azCache = {
  type: 3, firstMode: 'exact' as 'exact' | 'unknown', value: '100', refine: 'exact', refineValue: '100',
  found: null as any, status: null as any, live: true, sheet: null as any,
  watchAddress: '', watchLength: 4, watchMode: 'write', codeAddress: '', codeThumb: false, codeHit: '', page: 'Watch',
  afterHit: 'continue' as 'pause' | 'continue',
  codeView: null as null | { address: string; thumb: boolean; rows: any[]; start: string; selected: any },
  pending: null as null | { address: string; length: number; mode: string; auto: boolean },
};

const hitKey = (hit: any) => `${hit.time}|${hit.pc}|${hit.data_address}`;
/** Point the Code page at a watchpoint hit's PC. */
/** The instruction that made the access: Malory walks back over Azahar's JIT skid. */
export const hitTarget = (hit: any) => hit?.access?.address || hit?.pc;
function openAtHit(hit: any) {
  azCache.codeAddress = hitTarget(hit); azCache.codeThumb = Boolean(hit.thumb); azCache.codeHit = hitKey(hit);
  azCache.codeView = null;
}

/** Queue a debugger handoff (Find sheet or Inspect › 3DS). */
export function queueAzahar(target: { address: string; length?: number; mode?: string; auto?: boolean; code?: boolean }) {
  if (target.code) { azCache.codeAddress = target.address; azCache.page = 'Code'; return; }
  azCache.watchAddress = target.address;
  azCache.watchLength = target.length || 4;
  azCache.watchMode = target.mode || 'write';
  azCache.page = 'Watch';
  azCache.pending = { address: target.address, length: azCache.watchLength, mode: azCache.watchMode, auto: Boolean(target.auto) };
}

function useRequest() {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const run = async (fn: any, action: string, args: any = {}, quiet = false) => {
    if (!quiet) setBusy(true);
    try {
      const reply = await fn(action, args);
      if (!reply?.ok) { if (!quiet) setNotice(reply?.error || 'Request failed'); return null; }
      return reply.result;
    } catch (e) { if (!quiet) setNotice(String(e)); return null; }
    finally { if (!quiet) setBusy(false); }
  };
  return { busy, notice, setNotice, run };
}

function Field(props: { label: string; value: string; onChange: (v: string) => void; placeholder?: string }) {
  return (
    <div className="rp-field">
      <label className="rp-field-label">{props.label}</label>
      <TextField value={props.value} placeholder={props.placeholder} onChange={(e: any) => props.onChange(e.target.value)} />
    </div>
  );
}

/** Icon, name and title ID of the running (or selected) 3DS title. */
export function GameBadge(props: { game: any; sub?: string }) {
  const g = props.game;
  if (!g) return null;
  const meta = [g.publisher, g.title_id, g.product_code && g.product_code !== 'homebrew' ? g.product_code : ''].filter(Boolean).join(' · ');
  return (
    <div className="rp-az-game">
      {g.icon ? <img className="rp-az-icon" src={g.icon} alt="" /> : <div className="rp-az-icon blank">3DS</div>}
      <div style={{ minWidth: 0 }}>
        <div className="rp-az-game-name">{g.name || g.title_id || 'Unknown 3DS title'}</div>
        <div className="rp-az-game-meta">{props.sub || meta || (g.file || '')}</div>
      </div>
    </div>
  );
}

function ConnectionCard(props: { status: any; busy: boolean; onConnect: () => void; onNav: (e: any) => void;
  processes: any[]; selected: number; onCycle: () => void }) {
  const s = props.status;
  const choice = props.processes.find(p => p.pid === props.selected);
  return (
    <div className="rp-card">
      <Focusable flow-children="row" noFocusRing style={{ display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 96px', gap: 8, alignItems: 'center', marginBottom: 8 }}>
        <div style={{ minWidth: 0 }}>
          <div className="rp-context-title">{s ? `Azahar · PID ${s.pid}` : 'Azahar · 3DS'}</div>
          <div className="rp-context-sub">
            {s ? (s.page_table ? `${s.mapped_mib} MiB of game memory · page table found` : 'FCRAM found · page table missing (scans all 256 MiB)')
              : 'Start a 3DS game in Azahar, then connect'}
          </div>
        </div>
        <Btn onClick={props.onConnect} disabled={props.busy} onButtonDown={props.onNav}>{s ? 'Refresh' : 'Connect'}</Btn>
      </Focusable>
      {s?.game && <GameBadge game={s.game} />}
      {s?.game?.encrypted && <Note>This game file is encrypted, so only the title ID could be read.</Note>}
      {(props.processes.length > 1 || props.selected !== 0 || !s) && <Grid cols={2}>
        <Btn onClick={props.onCycle} disabled={props.busy} onButtonDown={props.onNav}>
          {choice ? `PID ${choice.pid} ${choice.name} ▸` : 'Process: Auto ▸'}
        </Btn>
        <span className="rp-note" style={{ margin: 0, alignSelf: 'center' }}>
          {props.processes.length ? `${props.processes.length} Azahar process${props.processes.length === 1 ? '' : 'es'}` : 'No Azahar process'}
        </span>
      </Grid>}
      {s && s.kind === 'retroarch' && <Note>RetroArch core: search and edit work; the debugger needs standalone Azahar.</Note>}
    </div>
  );
}

// ------------------------------------------------------------------ Find › 3DS
export function AzaharFind(props: {
  onNav: (e: any) => void;
  goInspect: (address: string) => void;
  openDebugger: (target: { address: string; length: number; mode: string; auto: boolean }) => void;
}) {
  const [type, setType] = useState(azCache.type);
  const [firstMode, setFirstMode] = useState(azCache.firstMode);
  const [value, setValue] = useState(azCache.value);
  const [refine, setRefine] = useState(azCache.refine);
  const [refineValue, setRefineValue] = useState(azCache.refineValue);
  const [found, setFound] = useState(azCache.found);
  const [status, setStatus] = useState(azCache.status);
  const [live, setLive] = useState(azCache.live);
  const [sheet, setSheet] = useState(azCache.sheet);
  const [timing, setTiming] = useState('');
  const { busy, notice, setNotice, run } = useRequest();
  const foundRef = useRef(found);
  foundRef.current = found;

  useEffect(() => { Object.assign(azCache, { type, firstMode, value, refine, refineValue, found, status, live, sheet }); },
    [type, firstMode, value, refine, refineValue, found, status, live, sheet]);

  const [processes, setProcesses] = useState([] as any[]);
  const [selected, setSelected] = useState(0);
  const loadProcesses = async () => {
    const r = await run(az, 'processes', {}, true);
    if (r) { setProcesses((r.processes || []).filter((p: any) => p.kind !== 'helper')); setSelected(r.selected || 0); }
  };
  const cycle = async () => {
    const choices = [0, ...processes.map((p: any) => p.pid)];
    const pid = choices[(choices.indexOf(selected) + 1) % choices.length] || 0;
    const r = await run(az, 'select-process', { pid });
    if (r) { setSelected(pid); setFound(null); void connect(); }
  };
  const connect = async () => {
    void loadProcesses();
    // The process chosen in Malory (context strip) is tried first.
    const r = await run(az, 'status', { force: true, hint: globalState.process?.PID || 0 });
    if (r) { setStatus(r); setNotice(''); if (r.round > 0) { const p = await run(az, 'page', { page: 1 }); if (p) setFound(p); } }
    else { setStatus(null); }
  };
  useEffect(() => { if (!status) void connect(); }, []);

  // Live values: refresh the visible page without refining.
  useEffect(() => {
    if (!live || busy || !found?.rows?.length || sheet) return;
    let cancelled = false, inFlight = false;
    const tick = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const page = foundRef.current?.page || 1;
        const r = await run(az, 'page', { page }, true);
        if (!cancelled && r && r.round === foundRef.current?.round && r.count === foundRef.current?.count) setFound((old: any) => ({ ...old, rows: r.rows }));
      } finally { inFlight = false; }
    };
    const timer = setInterval(() => void tick(), 1200);
    return () => { cancelled = true; clearInterval(timer); };
  }, [live, busy, found?.round, found?.page, found?.count, sheet]);

  const showTiming = (r: any) => setTiming(r.ms != null ? `${r.mib} MiB in ${r.ms} ms${r.mib_s ? ` · ${r.mib_s} MiB/s` : ''}` : '');
  const first = async () => {
    if (firstMode === 'exact' && (!value || !IsValueValid(value, type))) { setNotice('Enter a valid value for ' + TYPE_SHORT[TYPE_NAME[type]]); return; }
    const r = await run(az, 'first', { type, mode: firstMode, value });
    if (r) { setFound(r); showTiming(r); setNotice(''); if (!status) void connect(); }
  };
  const next = async () => {
    const needs = REFINES.find(x => x.id === refine)?.needs;
    if (needs && (!refineValue || !IsValueValid(refineValue, type))) { setNotice('Enter a valid value to compare with'); return; }
    const r = await run(az, 'next', { op: refine, value: refineValue });
    if (r) { setFound(r); showTiming(r); setNotice(r.count ? '' : 'No results left. Reset and try a different type or value.'); }
  };
  const reset = async () => { await run(az, 'reset'); setFound(null); setTiming(''); setNotice(''); };
  const page = async (n: number) => { const r = await run(az, 'page', { page: n }); if (r) setFound(r); };

  if (sheet) return <AzaharSheet row={sheet} type={found?.type || type} onNav={props.onNav}
    onClose={() => { setSheet(null); if (found) void page(found.page); }}
    goInspect={props.goInspect} openDebugger={props.openDebugger} />;

  const scanning = Boolean(found && found.round > 0);
  const refineMeta = REFINES.find(x => x.id === refine) || REFINES[0];
  return <>
    <ConnectionCard status={status} busy={busy} onConnect={() => void connect()} onNav={props.onNav}
      processes={processes} selected={selected} onCycle={() => void cycle()} />
    {!scanning && <>
      <Label>Value type</Label>
      <TypePicker value={type} disabled={busy} onButtonDown={props.onNav}
        onChange={(t: number) => { setType(t); setValue(''); }} />
      <Seg options={[{ id: 'exact', label: 'Known value' }, { id: 'unknown', label: 'Unknown value' }]}
        value={firstMode} onChange={(m: any) => setFirstMode(m)} disabled={busy} onButtonDown={props.onNav} label="First scan" />
      {firstMode === 'exact' && <>
        <Label>Value to find</Label>
        <DigitRoller value={value} type={type} onChange={setValue} onEnter={() => { }} onLeave={() => { }}
          isError={!!value && !IsValueValid(value, type)} showType={false} autoFocus={true} onNavigationButton={props.onNav} />
      </>}
      <Grid cols={2}>
        <Btn tone="primary" tall onClick={first} disabled={busy} onButtonDown={props.onNav}>{firstMode === 'unknown' ? 'Take snapshot' : 'First scan'}</Btn>
        <Btn tone="quiet" tall onClick={reset} disabled={busy || !found} onButtonDown={props.onNav}>Reset</Btn>
      </Grid>
    </>}
    {scanning && <>
      <Label>Compare with previous scan</Label>
      <Grid cols={2}>
        <Btn onClick={() => setRefine(REFINES[(REFINES.indexOf(refineMeta) + 1) % REFINES.length].id)} disabled={busy} onButtonDown={props.onNav}>{refineMeta.label} ▸</Btn>
        <Btn tone="quiet" onClick={() => setRefine(REFINES[(REFINES.indexOf(refineMeta) + REFINES.length - 1) % REFINES.length].id)} disabled={busy} onButtonDown={props.onNav}>◂ Previous rule</Btn>
      </Grid>
      {refineMeta.needs && <DigitRoller value={refineValue} type={type} onChange={setRefineValue} onEnter={() => { }} onLeave={() => { }}
        isError={!!refineValue && !IsValueValid(refineValue, type)} showType={true} autoFocus={true} onNavigationButton={props.onNav} />}
      <Grid cols={2}>
        <Btn tone="primary" tall onClick={next} disabled={busy} onButtonDown={props.onNav}>Next scan</Btn>
        <Btn tone="quiet" tall onClick={reset} disabled={busy} onButtonDown={props.onNav}>New scan</Btn>
      </Grid>
    </>}
    <Status tone={busy ? 'busy' : notice ? 'bad' : found?.count ? 'ok' : undefined}>
      {busy ? 'Scanning 3DS memory…' : notice || (found ? `${found.count.toLocaleString()} result${found.count === 1 ? '' : 's'} · scan ${found.round} · ${TYPE_SHORT[TYPE_NAME[found.type]]}${timing ? ' · ' + timing : ''}` : '')}
    </Status>
    {found?.rows?.length > 0 && <>
      <Focusable flow-children="row" noFocusRing style={{ display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 34px 52px 34px', gap: 6, alignItems: 'center', margin: '0 0 6px' }}>
        <Btn tone="quiet" onClick={() => setLive((v: boolean) => !v)} onButtonDown={props.onNav} pressed={live}>{live ? 'Live values on' : 'Live values off'}</Btn>
        <Btn onClick={() => void page(found.page - 1)} disabled={busy || found.page <= 1} onButtonDown={props.onNav} label="Previous page">‹</Btn>
        <span className="rp-mono" style={{ textAlign: 'center', fontSize: 11, color: 'var(--muted)' }}>{found.page}/{found.pages}</span>
        <Btn onClick={() => void page(found.page + 1)} disabled={busy || found.page >= found.pages} onButtonDown={props.onNav} label="Next page">›</Btn>
      </Focusable>
      <Focusable className="rp-card flush rp-az-results" flow-children="column" noFocusRing>
        {found.rows.map((row: any) => (
          <DialogButton key={row.offset} className="rp-az-row" onClick={() => setSheet(row)} onButtonDown={props.onNav}
            onSecondaryButton={() => setSheet(row)} aria-label={`${row.address} value ${row.value}`}>
            <span className="rp-az-addr">{row.address}</span>
            <span className={'rp-az-val' + (row.changed ? ' changed' : '')}>{row.value}</span>
            <span className="rp-az-flag">{row.frozen ? '❄' : '›'}</span>
          </DialogButton>
        ))}
      </Focusable>
      <Note>A or X opens a result: edit, freeze, watch, cheat code.</Note>
    </>}
    {!found && !busy && <Note>Known value: type what the game shows (money, HP). Unknown value: snapshot first, then refine with Increased / Decreased as it changes.</Note>}
  </>;
}

// --------------------------------------------------------------- address sheet
function AzaharSheet(props: {
  row: any; type: number; onClose: () => void; onNav: (e: any) => void;
  goInspect: (address: string) => void;
  openDebugger: (target: { address: string; length: number; mode: string; auto: boolean }) => void;
}) {
  const { row, type } = props;
  const [editing, setEditing] = useState(false);
  const [next, setNext] = useState(row.value);
  const [frozen, setFrozen] = useState(Boolean(row.frozen));
  const [current, setCurrent] = useState(row.value);
  const [code, setCode] = useState('');
  const { busy, notice, setNotice, run } = useRequest();
  const guest = !String(row.address).startsWith('+');
  const valid = Boolean(next) && IsValueValid(next, type);

  const write = async () => {
    if (!valid) { setNotice('Enter a valid value for this type'); return; }
    const r = await run(az, 'edit', { address: row.address, type, value: next });
    if (r) { setCurrent(r.value); setEditing(false); setNotice(`Wrote ${r.value} and read it back`); }
  };
  const toggleFreeze = async () => {
    const r = await run(az, frozen ? 'unfreeze' : 'freeze', { address: row.address, type });
    if (r) { setFrozen(r.frozen); setNotice(r.message); }
  };
  const gateway = async () => {
    const r = await run(az, 'gateway', { address: row.address, type });
    if (!r) return;
    setCode(r.code);
    try { await (navigator as any).clipboard.writeText(r.code); setNotice('Gateway cheat copied. Paste it into Azahar › Cheats.'); }
    catch { setNotice('Clipboard unavailable; the code is shown below.'); }
  };
  const [saved, setSaved] = useState(false);
  const saveCheat = async () => {
    const r = await run(az, 'cheat-from-address', { address: row.address, type, value: current, enabled: true });
    if (r) { setSaved(true); setNotice(`Saved "${r.cheat?.name || row.address}" to Library › 3DS and switched it on`); }
  };
  const watch = (mode: string) => props.openDebugger({ address: row.address, length: TYPE_WIDTH[type], mode, auto: true });

  return (
    <Focusable noFocusRing flow-children="column" onCancelButton={editing ? () => setEditing(false) : props.onClose}>
      <SheetHead title="3DS address" sub={`Azahar · FCRAM ${row.offset}`} onBack={editing ? () => setEditing(false) : props.onClose} onButtonDown={props.onNav} />
      <div className="rp-hero">
        <div className="rp-hero-meta">
          <span className="rp-as n3ds">{row.address}</span>
          <span>{TYPE_SHORT[TYPE_NAME[type]]}</span>
        </div>
        <div className="rp-hero-value">{current}</div>
        <div className="rp-hero-meta">
          <span>Previous scan {row.previous}</span>
          <Flag on={frozen}>{frozen ? 'Frozen' : 'Not frozen'}</Flag>
        </div>
      </div>
      <Status tone={busy ? 'busy' : undefined}>{busy ? 'Working…' : notice}</Status>
      {editing ? <>
        <Label>New value</Label>
        <DigitRoller value={next} type={type} onChange={setNext} onEnter={() => { }} onLeave={() => { }} isError={!valid} showType={true} autoFocus={true} />
        <Grid cols={2}>
          <Btn tone="primary" onClick={write} disabled={busy || !valid}>Write value</Btn>
          <Btn onClick={() => setEditing(false)}>Cancel</Btn>
        </Grid>
        <Note>Writes straight into the emulated 3DS memory and reads it back.</Note>
      </> : <>
        <QuickActions>
          <Btn tone="primary" onClick={() => setEditing(true)} disabled={busy} autoFocus onButtonDown={props.onNav}>Edit value</Btn>
          <Btn onClick={toggleFreeze} disabled={busy} pressed={frozen} onButtonDown={props.onNav}>{frozen ? 'Unfreeze' : 'Freeze'}</Btn>
          <Btn onClick={() => watch('write')} disabled={busy || !guest} onButtonDown={props.onNav}>Find what writes</Btn>
          <Btn onClick={() => props.goInspect(row.address)} disabled={busy || !guest} onButtonDown={props.onNav}>Browse memory</Btn>
        </QuickActions>
        <ActionMenu title="Address tools" onNav={props.onNav}>
          <Grid showAll>
            <Btn onClick={() => { try { (navigator as any).clipboard.writeText(row.address); setNotice('Address copied'); } catch { setNotice('Clipboard unavailable'); } }} disabled={busy} onButtonDown={props.onNav}>Copy address</Btn>
            <Btn onClick={gateway} disabled={busy || !guest} onButtonDown={props.onNav}>Copy Gateway cheat</Btn>
            <Btn onClick={() => watch('read')} disabled={busy || !guest} onButtonDown={props.onNav}>Find what reads</Btn>
            <Btn onClick={() => watch('access')} disabled={busy || !guest} onButtonDown={props.onNav}>Any access</Btn>
          </Grid>
          <Note>Watchpoints use Azahar’s GDB stub.</Note>
          {code && <pre className="rp-az-code">{code}</pre>}
        </ActionMenu>
        {!guest && <Note>This value has no guest address (the page table was not found), so watchpoints and cheat codes are unavailable.</Note>}
        <PatchFooter>
          <Btn tone="primary" onClick={saveCheat} disabled={busy || !guest || saved} onButtonDown={props.onNav}>{saved ? 'Saved as cheat' : 'Save as cheat'}</Btn>
        </PatchFooter>
      </>}
    </Focusable>
  );
}

// ------------------------------------------------------------- ARM11 debugger
export function AzaharDebug(props: { page: 'Watch' | 'Code'; setPage: (p: string) => void; onNav: (e: any) => void }) {
  const [status, updateStatus] = useState(null as any);
  const statusEpoch = useRef(0);
  const reading = useRef(false);
  const setStatus = (next:any) => { statusEpoch.current++; updateStatus(next); };
  const [address, setAddress] = useState(azCache.watchAddress);
  const [length, setLength] = useState(azCache.watchLength);
  const [mode, setMode] = useState(azCache.watchMode);
  const [selectedSite,setSelectedSite] = useState(null as any);
  const [regs, setRegs] = useState(null as any);
  const [afterHit, setAfterHit] = useState(azCache.afterHit);
  const [codeSel, setCodeSel] = useState(null as any);       // line selected on the Code page (for Break)
  const { busy, notice, setNotice, run } = useRequest();

  useEffect(() => { Object.assign(azCache, { watchAddress: address, watchLength: length, watchMode: mode, afterHit }); },
    [address, length, mode, afterHit]);

  const refresh = async () => {
    if (reading.current) return;
    const epoch = statusEpoch.current;
    reading.current = true;
    try {
      const r = await run(azDebug, 'status', {}, true);
      if (r && epoch === statusEpoch.current) updateStatus(r);
    } finally { reading.current = false; }
  };
  const connect = async () => { const r = await run(azDebug, 'connect', {}); if (r) { setStatus(r); setNotice(''); } return r; };
  const act = async (action: string, args: any = {}) => { const r = await run(azDebug, action, args); if (r) setStatus(r.connected !== undefined ? r : { ...status, ...r }); return r; };

  const startWatch = async (target?: { address: string; length: number; mode: string }) => {
    const t = target || { address, length, mode };
    if (!/^0x[0-9a-f]{1,8}$/i.test(t.address)) { setNotice('Enter a 3DS address such as 0x08001234'); return; }
    let s = status;
    if (!s?.connected) s = await connect();
    if (!s) return;
    const r = await run(azDebug, 'trace_start', { address: t.address, length: t.length, mode: t.mode, after_hit: azCache.afterHit });
    if (r) { setStatus(r); setNotice(''); }
  };

  useEffect(() => {
    void refresh();
    const pending = azCache.pending;
    if (pending) {
      azCache.pending = null;
      setAddress(pending.address); setLength(pending.length); setMode(pending.mode);
      if (pending.auto) void startWatch(pending);
    }
  }, []);

  // Poll while connected so watchpoint hits arrive without pressing anything.
  useEffect(() => {
    if (!status?.connected) return;
    const fast = status.trace?.state === 'armed';
    const timer = setInterval(() => void refresh(), fast ? 500 : 1500);
    return () => clearInterval(timer);
  }, [status?.connected, status?.trace?.state]);

  // A fresh hit opens Code at the hit PC (the instruction), never the watched data address.
  const lastHit = useRef('');
  const [codeSeq, setCodeSeq] = useState(0);
  const pointCode = (fn: () => void) => { fn(); setCodeSeq((n: number) => n + 1); };
  useEffect(() => {
    const hit = status?.trace?.hit;
    if (hit && lastHit.current !== hit.time + hit.pc) {
      lastHit.current = hit.time + hit.pc;
      // On the Code page a new hit only updates the "Latest hit" strip; it never yanks the listing.
      if (props.page !== 'Code') pointCode(() => openAtHit(hit));
      setRegs(null);
    }
  }, [status?.trace?.hit]);

  const connected = Boolean(status?.connected);
  const state = status?.state || 'disconnected';
  const trace = status?.trace || { state: 'idle' };
  const hit = trace.hit;

  /** One press between the two pages; Code opens at the latest hit if nothing is loaded. */
  const swap = () => {
    if (props.page !== 'Code' && hit && azCache.codeHit !== hitKey(hit)) pointCode(() => openAtHit(hit));
    props.setPage(props.page === 'Code' ? 'Watch' : 'Code');
  };
  const openCode = (pc: string, thumb: boolean) => { pointCode(() => { azCache.codeAddress = pc; azCache.codeThumb = thumb; azCache.codeHit = hit ? hitKey(hit) : ''; }); props.setPage('Code'); };
  const continuous = trace.after_hit === 'continue';
  const byPc: any[] = trace.by_pc || [];

  const readRegs = async () => { const r = await run(azDebug, 'registers', {}); if (r) { setRegs(r.registers); } };
  const header = (<>
    {connected && <RunBar onNav={props.onNav} items={[
      { label: state === 'stopped' ? 'Continue' : 'Pause', tone: 'primary', disabled: busy,
        onClick: () => void act(state === 'stopped' ? 'continue' : 'pause') },
      { label: 'Step', disabled: busy || state !== 'stopped', why: state !== 'stopped' ? 'pause first' : '', onClick: () => void act('step') },
      (() => {
        const on = Boolean(codeSel && (status?.breakpoints || []).includes(codeSel.address));
        return { label: on ? 'Unbreak' : 'Break', pressed: on, disabled: busy || !codeSel,
          why: !codeSel ? 'choose a code line' : '',
          onClick: () => { props.setPage('Code'); void act(on ? 'break_clear' : 'break_set', { address: codeSel.address, thumb: codeSel.thumb }); } };
      })(),
      { label: 'Watch', pressed: props.page !== 'Code', disabled: busy, onClick: () => props.setPage('Watch') },
      { label: 'Regs', disabled: busy || state !== 'stopped', why: state !== 'stopped' ? 'pause first' : '', onClick: () => void readRegs() },
    ]} />}
    <div className="rp-card">
      <Focusable flow-children="row" noFocusRing style={{ display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 96px', gap: 8, alignItems: 'center', marginBottom: 8 }}>
        <div style={{ minWidth: 0 }}>
          <div className="rp-context-title">Azahar GDB · {connected ? state : 'not connected'}</div>
          <div className="rp-context-sub">{connected ? `localhost:${status.port} · ARM11` : 'Needs Enable GDB stub in Azahar (port 24689)'}</div>
        </div>
        <Btn onClick={() => void (connected ? act('disconnect') : connect())} disabled={busy} onButtonDown={props.onNav}>{connected ? 'Disconnect' : 'Connect'}</Btn>
      </Focusable>
      {!connected && <Note>In Azahar: Emulation › Configure › Debug › Enable GDB stub. Start the game, then Connect. Search works without it.</Note>}
    </div>
  </>);

  const registerList = regs && (
    <div className="rp-card">
      <RegisterViewer registers={regs} title="ARM11 registers · hex / decimal" scope="azahar:arm11" onButtonDown={props.onNav} />
      <div className="rp-register-actions">
        <Btn onClick={() => { try { (navigator as any).clipboard.writeText(regs.map(([k, v]: any) => `${k} ${v}`).join('\n')); setNotice('Registers copied'); } catch { setNotice('Clipboard unavailable'); } }}>Copy registers</Btn>
      </div>
    </div>
  );
  const detail = selectedSite?.last || selectedSite || hit;
  const selectedAccess = detail?.access;
  useEffect(()=>setSelectedSite(null),[trace.address, trace.state==='armed']);
  if (props.page === 'Code') return <>
    {header}
    <AzaharCode status={status} hit={hit} seq={codeSeq} onNav={props.onNav} setStatus={setStatus} onSelect={setCodeSel}
      onWatch={(a: string) => { setAddress(a); props.setPage('Watch'); }} />
    {registerList || (detail?.registers && <RegisterViewer registers={detail.registers} title="ARM11 registers at this hit (hex · decimal)" scope="azahar:hit" sampleKey={JSON.stringify([trace.address,detail.pc])} revision={detail.time} onButtonDown={props.onNav}/>)}
  </>;

  return <>
    {header}
    <Label>Watchpoint</Label>
    <Field label="3DS address" value={address} onChange={setAddress} placeholder="0x08000000" />
    <QuickActions>
      <Btn tone="primary" onClick={() => void startWatch()} disabled={busy || trace.state === 'armed'} onButtonDown={props.onNav}>Start watch</Btn>
      <Btn onClick={() => void act('trace_stop')} disabled={busy || trace.state !== 'armed'} onButtonDown={props.onNav}>Stop</Btn>
    </QuickActions>
    <Seg options={[{ id: 'write', label: 'Writes' }, { id: 'read', label: 'Reads' }, { id: 'access', label: 'Any' }]}
      value={mode} onChange={setMode} disabled={busy || trace.state === 'armed'} onButtonDown={props.onNav} label="Watch kind" />
    <Seg options={[{ id: '1', label: '1 byte' }, { id: '2', label: '2' }, { id: '4', label: '4' }, { id: '8', label: '8' }]}
      value={String(length)} onChange={(v: string) => setLength(Number(v))} disabled={busy || trace.state === 'armed'} onButtonDown={props.onNav} label="Width" />
    <Seg options={[{ id: 'continue', label: 'Keep playing on hit' }, { id: 'pause', label: 'Pause on hit' }]}
      value={afterHit} onChange={(v: any) => setAfterHit(v)} disabled={busy || trace.state === 'armed'} onButtonDown={props.onNav} label="After a hit" />
    <Status tone={busy ? 'busy' : notice ? 'bad' : trace.state === 'hit' ? 'ok' : trace.state === 'armed' ? 'busy' : undefined}>
      {busy ? 'Working…' : notice || (trace.state === 'armed'
        ? (continuous ? `Watching ${trace.address} · ${trace.total || 0} hit${trace.total === 1 ? '' : 's'} · game keeps running · ${trace.remaining ?? ''}s left`
          : `Watching ${trace.address} for ${trace.mode}s · play until it changes`)
        : trace.state === 'timed_out' ? (trace.total ? `Finished: ${trace.total} hits in 60 s.` : 'Nothing touched it within 60 s. The game kept running.')
          : trace.state === 'limit' ? (trace.limit_reason === 'no_new'
            ? `Stopped after ${trace.total} hits: the last 150 came from instructions already listed, so the list is complete. This value is written very often (often every frame).`
            : `Stopped after ${trace.total} hits so the game stays smooth.`)
            : trace.state === 'stopped' ? (trace.total ? `Stopped after ${trace.total} hits.` : 'Watchpoint stopped.')
              : trace.state === 'canceled' ? 'Watchpoint canceled.' : '')}
    </Status>
    {trace.elsewhere > 0 && <Note>
      {`Ignored ${trace.elsewhere} stop${trace.elsewhere === 1 ? '' : 's'} where Azahar halted on an instruction that provably accesses a different address and the value did not change`}
      {trace.last_elsewhere?.access ? ` (last: ${trace.last_elsewhere.access.address} ${trace.last_elsewhere.access.text} → ${trace.last_elsewhere.access.ea})` : ''}
      {'. Azahar does not say which watchpoint fired, so Malory checks each stop itself.'}
    </Note>}
    {(trace.filtered > 0 || trace.ignored > 0 || trace.unconfirmed > 0) && <Note>
      {trace.filtered > 0 ? `Skipped ${trace.filtered} report${trace.filtered === 1 ? '' : 's'} where the value did not change and no instruction writes it (likely false). ` : ''}
      {trace.unconfirmed > 0 ? `${trace.unconfirmed} of the hits left the value unchanged (marked ≠). ` : ''}

    </Note>}
    {byPc.length > 0 && <div className="rp-card flush rp-hit-list">
      <div className="rp-pointer-header" style={{ padding: '8px 9px 4px' }}>
        <strong>Instructions that {trace.mode === 'read' ? 'read' : trace.mode === 'access' ? 'touched' : 'wrote'} {trace.address}</strong><span>{trace.total} hits</span>
      </div>
      <Focusable flow-children="column" noFocusRing>
        <TraceSummary trace={trace} onNav={props.onNav} onPick={setSelectedSite}/>
        {byPc.map((row: any) => <TraceSite key={row.pc} item={row} onNav={props.onNav}
          selected={selectedSite?.pc===row.pc} open={()=>openCode(row.access?.address||row.pc,row.thumb)} onPick={()=>setSelectedSite(selectedSite?.pc===row.pc?null:row)}/>)}
      </Focusable>
      <div style={{ padding: '6px 9px 9px' }}>
        <Grid cols={2}>
          <Btn onClick={() => void startWatch()} disabled={busy || trace.state === 'armed'} onButtonDown={props.onNav}>Watch again</Btn>
        </Grid>
        <Note>A opens details. Malory steps back over the JIT's delay to the load/store that did it: ✓ confirmed by the registers, ≈ nearest match, ≠ never changed the value. {status?.jit_note}</Note>
      </div>
    </div>}
    {detail && <HitCard onNav={props.onNav} onClose={selectedSite ? ()=>setSelectedSite(null) : undefined}>
      <Label>{detail.data_address || trace.address} · {selectedSite ? selectedSite.count+(selectedSite.count===1?' hit':' hits') : 'Latest watchpoint hit'}</Label>
      <Note>{selectedAccess ? selectedAccess.confirmed ? '✓ Confirmed access' : '≈ Nearest instruction' : 'Reported PC only'} · {detail.thumb?'Thumb':'ARM'}</Note>
      <HitInstruction pc={selectedAccess?.address || detail.pc} text={selectedAccess?.text} onNav={props.onNav}
        open={()=>{if(detail===hit){pointCode(()=>openAtHit(hit));props.setPage('Code');}else openCode(selectedAccess?.address || detail.pc,detail.thumb);}}/>
      {selectedAccess?.skid > 0 && <Note>Reported stop follows the access by {selectedAccess.skid} instructions.</Note>}
      <div className="rp-mono">{detail.time} {detail.mode || trace.mode} {selectedAccess?.ea?' · Accessed '+selectedAccess.ea:''}</div>
      {state==='stopped' && <Note>Game paused. Select Continue game to resume.</Note>}
      <div className="rp-mono">PC {detail.pc} {detail.lr?' · LR '+detail.lr:''} {detail.stop || ''}</div>
      {detail.verdict==='same' && <Note>Value unchanged. This access may be unrelated.</Note>}
      <HitValue before={detail.value_before} after={detail.value_after}/>
      {detail.registers ? <RegisterViewer registers={detail.registers} title="ARM11 registers at this hit (hex · decimal)" scope="azahar:hit" sampleKey={JSON.stringify([trace.address,detail.pc])} revision={detail.time} onButtonDown={props.onNav}/>
        : <Note>No register snapshot for this site.</Note>}
      <Grid cols={2}>
        {selectedSite && <Btn onClick={()=>setSelectedSite(null)}>Follow latest</Btn>}
        {!continuous && <Btn onClick={() => void act(state === 'stopped' ? 'continue' : 'pause')} disabled={busy} onButtonDown={props.onNav}>{state === 'stopped' ? 'Continue game' : 'Pause'}</Btn>}
        {!continuous && <Btn onClick={() => void startWatch()} disabled={busy} onButtonDown={props.onNav}>Watch again</Btn>}
      </Grid>
    </HitCard>}
    {registerList}
  </>;
}

function AzaharCode(props: { status: any; hit?: any; seq?: number; setStatus: (s: any) => void; onNav: (e: any) => void; onWatch: (a: string) => void; onSelect?: (row: any) => void }) {
  const [address, setAddress] = useState(azCache.codeAddress);
  const [thumb, setThumb] = useState(azCache.codeThumb);
  // Restore the last listing when swapping back, unless a new address was handed over.
  const kept = azCache.codeView && azCache.codeView.address === azCache.codeAddress && azCache.codeView.thumb === azCache.codeThumb
    ? azCache.codeView : null;
  const [rows, setRows] = useState(kept ? kept.rows : [] as any[]);
  const [start, setStart] = useState(kept ? kept.start : '');
  const [selected, setSelected] = useState(kept ? kept.selected : null as any);
  const [patchMode, setPatchMode] = useState('asm');
  const [patchText, setPatchText] = useState('');
  const [candidate, setPreview] = useState(null as any);
  const preview = candidate && candidate.draft === patchText && candidate.mode === patchMode &&
    candidate.thumbMode === thumb && candidate.at === selected?.address ? candidate : null;
  const { busy, notice, setNotice, run } = useRequest();

  const load = async (at: string, before = 4, asThumb = thumb) => {
    const r = await run(azDebug, 'disassemble', { address: at, count: 10 - before, before, thumb: asThumb });
    if (r) { setRows(r.rows); setStart(r.start); setAddress(r.address); azCache.codeAddress = r.address; setNotice(''); }
  };
  useEffect(() => { if (azCache.codeAddress && !kept) void load(azCache.codeAddress); }, []);
  // Follow every handoff (hit, "Open in Code", a row of the hit list) even if this page stayed mounted.
  const seenSeq = useRef(props.seq);
  useEffect(() => {
    if (props.seq === seenSeq.current) return;
    seenSeq.current = props.seq;
    if (!azCache.codeAddress) return;
    setThumb(azCache.codeThumb); setSelected(null); setPreview(null);
    void load(azCache.codeAddress, 4, azCache.codeThumb);
  }, [props.seq]);
  useEffect(() => { azCache.codeThumb = thumb; }, [thumb]);
  useEffect(() => { if (rows.length) azCache.codeView = { address, thumb, rows, start, selected }; }, [rows, start, selected, address, thumb]);

  const step = thumb ? 2 : 4;
  const shift = (n: number) => {
    const base = parseInt(start || address, 16);
    if (isNaN(base)) return;
    void load('0x' + Math.max(0, base + n * 10 * step).toString(16).toUpperCase(), 0);
  };
  const choose = (row: any) => {
    if (selected?.address === row.address) { setSelected(null); props.onSelect?.(null); return; }
    setSelected(row); props.onSelect?.({ address: row.address, thumb }); setPreview(null); setPatchText(row.text); setPatchMode('asm');
  };
  const doPreview = async () => {
    const r = await run(azDebug, 'patch_preview', { address: selected.address, mode: patchMode, text: patchText, thumb });
    if (r) setPreview({ ...r, draft: patchText, mode: patchMode, thumbMode: thumb, at: selected.address });
  };
  const apply = async () => {
    const r = await run(azDebug, 'patch_apply', { address: selected.address, mode: patchMode, text: patchText, thumb, expected_hex: preview?.before_hex });
    if (r) { props.setStatus(r); setPreview(null); setNotice(`Patched ${r.address} and verified`); void load(start || address, 0); }
  };
  // One press: replace the selected instruction with a NOP of the same size (verified, Disable patch undoes it).
  const applyNop = async (row: any) => {
    const size = String(row.bytes || '').replace(/\s/g, '').length / 2;
    const already = (props.status?.patches || []).includes(row.address);
    const r = await run(azDebug, 'patch_apply', { address: row.address, mode: 'asm', text: thumb && size === 4 ? 'nop.w' : 'nop', thumb,
      ...(already ? {} : { expected_hex: String(row.bytes || '').replace(/\s/g, '').toUpperCase() }) });
    if (r) { props.setStatus(r); setPreview(null); setNotice(`NOP at ${r.address}, verified. Disable patch undoes it.`); void load(start || address, 0); }
  };
  const restore = async () => {
    const r = await run(azDebug, 'patch_restore', { address: selected.address });
    if (r) { props.setStatus(r); setPreview(null); setNotice(`Restored ${r.address}`); void load(start || address, 0); }
  };
  const patched = new Set(props.status?.patches || []);
  // Save an applied patch (or all of them) as a Gateway cheat, like Eden's .rpatch save.
  const [game, setGame] = useState(null as any);
  const [cheatName, setCheatName] = useState('');
  const [savedAt, setSavedAt] = useState({} as Record<string, string>);
  useEffect(() => { void run(az, 'game', {}, true).then((r: any) => r && setGame(r.game)); }, []);
  const savePatch = async (one: string | null, exportToo: boolean) => {
    const made = await run(azDebug, 'patch_cheat', one ? { address: one } : {});
    if (!made) return;
    const name = (one ? cheatName : '').trim() || made.name;
    const r = await run(az, 'cheat-add-gateway', { name, code: made.code, notes: made.notes, enabled: true });
    if (!r) return;
    let extra = '';
    if (exportToo) {
      const e = await run(az, 'cheats-export', {});
      if (!e) return;
      extra = ` and exported to Azahar (${e.exported} cheat${e.exported === 1 ? '' : 's'})`;
    }
    setSavedAt((old: any) => ({ ...old, [one || 'all']: name }));
    setNotice(`Saved "${r.cheat?.name || name}" to Library › 3DS${extra}. It re-applies whenever this game runs, only while the original instruction is there.`);
  };

  const hit = props.hit;
  const target = hit ? hitTarget(hit) : '';
  const atHit = hit && parseInt(address, 16) === parseInt(target, 16);
  const goHit = () => { setThumb(Boolean(hit.thumb)); azCache.codeThumb = Boolean(hit.thumb); azCache.codeHit = hitKey(hit); void load(target, 4, Boolean(hit.thumb)); };
  const showingHit = Boolean(hit && azCache.codeHit === hitKey(hit));
  const isHitRow = (row: any) => showingHit && sameCodeAddress(row.address, target);
  return <>
    {hit && <div className="rp-card">
      <div className="rp-pointer-header"><strong>Latest hit · {target}{hit.thumb ? ' · Thumb' : ''}</strong><span>{hit.time}</span></div>
      <div className="rp-pointer-note rp-mono">{hit.access ? `${hit.access.text}${hit.access.confirmed ? ' ✓' : ' ≈'} · ` : ''}{hit.mode === 'rwatch' ? 'read' : hit.mode === 'awatch' ? 'accessed' : 'wrote'} {hit.data_address}</div>
      <div className="rp-pointer-note rp-mono">Reported PC {hit.pc} · LR {hit.lr}</div>
      {!atHit && <Btn tone="primary" onClick={goHit} disabled={busy} onButtonDown={props.onNav}>Go to hit {target}</Btn>}
    </div>}
    <Label>Disassembler</Label>
    <Field label="Instruction address" value={address} onChange={setAddress} placeholder="0x00100000" />
    <Seg options={[{ id: 'arm', label: 'ARM' }, { id: 'thumb', label: 'Thumb' }]} value={thumb ? 'thumb' : 'arm'}
      onChange={(v: string) => { setPreview(null); setThumb(v === 'thumb'); }} disabled={busy} onButtonDown={props.onNav} label="Instruction set" />
    <Grid cols={2}>
      <Btn tone="primary" onClick={() => { azCache.codeHit = ''; void load(address); }} disabled={busy} onButtonDown={props.onNav}>Disassemble</Btn>
      <Btn onClick={() => { azCache.codeHit = ''; void load('PC'); }} disabled={busy || !props.status?.pc} onButtonDown={props.onNav}>Current PC</Btn>
    </Grid>
    <Status tone={busy ? 'busy' : notice ? 'bad' : undefined}>{busy ? 'Working…' : notice}</Status>
    {rows.length > 0 && <>
      <div className="rp-code-pager-edge"><Btn onClick={() => shift(-1)} disabled={busy} onButtonDown={props.onNav}>↑ Previous 10</Btn></div>
      <Focusable className="rp-disasm-rows" flow-children="column" noFocusRing>
        {rows.map((row: any) => (
          <div key={row.address}>
            <DialogButton className={'rp-disasm-insn' + (row.address === address ? ' here' : '') + (patched.has(row.address) ? ' patched' : '')
              + (isHitRow(row) ? ' hit' : '') + (showingHit && hit.pc === row.address && !isHitRow(row) ? ' reported' : '')}
              aria-pressed={selected?.address === row.address} onClick={() => choose(row)} onButtonDown={props.onNav}
              onSecondaryButton={() => choose(row)}
              actionDescriptionMap={{ [GamepadButton.SECONDARY]: selected?.address === row.address ? 'Close menu' : 'Instruction menu' }}>
              <span className={'rp-disasm-cells' + (instructionHint(row.text, 'arm')?.arm64 ? ' has-idea' : '')}>
                <span className="rp-disasm-address">{row.address}</span>
                <span className="rp-disasm-mnemonic">{row.text}{isHitRow(row) ? (hit.access?.confirmed ? '  ◀ HIT ✓' : '  ◀ HIT ≈') : showingHit && hit.pc === row.address ? '  · reported PC' : ''}</span>
                {instructionHint(row.text, 'arm')?.arm64 && <span className="rp-disasm-idea">{'arm64: ' + shortIdea(instructionHint(row.text, 'arm')?.arm64?.op)}</span>}
                <span className="rp-disasm-bytes">{(String(row.bytes || '').replace(/\s/g, '').match(/.{1,2}/g) || []).join(' ').toUpperCase() || '—'}</span>
              </span>
            </DialogButton>
            {selected?.address === row.address && <Focusable className="rp-arm64-detail rp-disasm-editor" flow-children="column" noFocusRing
              onCancelButton={(e:any) => { e?.stopPropagation?.(); setSelected(null); props.onSelect?.(null); }}
              onSecondaryButton={() => { setSelected(null); props.onSelect?.(null); }} /* alpha.27: X inside the open menu closes it too */
              actionDescriptionMap={{ [GamepadButton.SECONDARY]: 'Close menu' }}>
              <div className="rp-pointer-note rp-mono">Bytes {row.bytes}{patched.has(row.address) ? ' · patched by Malory' : ''}</div>
              <Label>Edit ARM / Thumb instruction</Label>
              <Seg options={[{ id: 'asm', label: 'Assembly' }, { id: 'hex', label: 'Opcode hex' }]} value={patchMode}
                onChange={(m: string) => { setPatchMode(m); setPreview(null); setPatchText(m === 'hex' ? row.bytes.match(/../g).reverse().join('') : row.text); }} />
              <Field label={patchMode === 'asm' ? (thumb ? 'Thumb instruction' : 'ARM instruction (e.g. mov r0, #99)') : 'Instruction word (hex)'}
                value={patchText} onChange={(v: string) => { setPatchText(v); setPreview(null); }} />
              <QuickActions>
                <PatchStep live={patched.has(row.address)} ready={preview} disabled={busy || !props.status?.connected}
                  empty={!patchText.trim()} onNav={props.onNav} preview={doPreview} apply={apply} undo={restore} />
                <Btn onClick={() => void applyNop(row)} disabled={busy || !props.status?.connected}>Apply NOP</Btn>
                <Btn disabled={busy || !props.status?.connected} onClick={async () => {
                  const on = (props.status?.breakpoints || []).includes(row.address);
                  const r = await run(azDebug, on ? 'break_clear' : 'break_set', { address: row.address, thumb });
                  if (r) { props.setStatus(r); setNotice(on ? 'Breakpoint cleared.' : `Breakpoint at ${row.address}: the game pauses when it gets there.`); }
                }}>{(props.status?.breakpoints || []).includes(row.address) ? 'Clear breakpoint' : 'Set breakpoint'}</Btn>
              </QuickActions>
              {preview && <div className="rp-pointer-note rp-mono">{preview.before_hex} {preview.before}<br />→ {preview.after_hex} {preview.after}</div>}
              {!props.status?.connected && <Note>Patching goes through the GDB stub so Azahar's JIT picks it up. Connect first.</Note>}
              <EditorTools onNav={props.onNav}>
                <Grid showAll>
                  <Btn onClick={() => props.onWatch(row.address)}>Send to Watch</Btn>
                  <Btn onClick={() => { try { (navigator as any).clipboard.writeText(row.address); setNotice('Address copied'); } catch { setNotice('Clipboard unavailable'); } }}>Copy address</Btn>
                  <Btn onClick={() => { try { (navigator as any).clipboard.writeText(row.text); setNotice('Instruction copied'); } catch { setNotice('Clipboard unavailable'); } }}>Copy instruction</Btn>
                  {row.target && <Btn onClick={() => void load(row.target)} disabled={busy}>Follow branch</Btn>}
                </Grid>
                {instructionHint(row.text, 'arm') && <div className="rp-instruction-hint">
                  <strong>{instructionHint(row.text, 'arm')?.mnemonic} · {row.thumb ? 'Thumb' : 'ARM'}</strong>
                  {' — '}{instructionHint(row.text, 'arm')?.description}
                </div>}
                {instructionHint(row.text, 'arm')?.arm64 && <div className="rp-pointer-note">
                  arm64: {instructionHint(row.text, 'arm')?.arm64?.op} — {String(instructionHint(row.text, 'arm')?.arm64?.note || '').replace(/\.$/, '')} (idea only, not patchable)
                </div>}
              </EditorTools>
              {patched.has(row.address) && <PatchFooter>
                <Label>Save this edit</Label>
                <Field label="Cheat name (optional)" value={cheatName} onChange={setCheatName} placeholder={`Patch ${row.address}: new instruction`} />
                <div className="rp-pointer-note">{game ? `For ${game.name} · ${game.title_id}` : 'For the running 3DS game'} · guarded by the original instruction</div>
                <Grid cols={2}>
                  <Btn tone="primary" onClick={() => void savePatch(row.address, false)} disabled={busy}>{savedAt[row.address] ? 'Saved as patch ✓' : 'Save as patch'}</Btn>
                  <Btn onClick={() => void savePatch(row.address, true)} disabled={busy}>Save + export to Azahar</Btn>
                </Grid>
              </PatchFooter>}
            </Focusable>}
          </div>
        ))}
      </Focusable>
      <div className="rp-code-pager-edge"><Btn onClick={() => shift(1)} disabled={busy} onButtonDown={props.onNav}>Next 10 ↓</Btn></div>
      {patched.size > 1 && <Grid cols={2}>
        <Btn onClick={() => void savePatch(null, false)} disabled={busy}>{savedAt.all ? `Saved all ${patched.size} ✓` : `Save all ${patched.size} patches as one cheat`}</Btn>
        <Btn onClick={() => void savePatch(null, true)} disabled={busy}>Save all + export to Azahar</Btn>
      </Grid>}
      <Note>Code is read through the page table, so the game can keep running. Patches last until the game restarts; save one as a cheat to keep it.</Note>
    </>}
  </>;
}

// ------------------------------------------------------------- Library › 3DS
const cheatCache = { titleId: '' as string, data: null as any };

function cheatSummary(c: any) {
  if (c.kind === 'value') return `${TYPE_SHORT[TYPE_NAME[c.type]] || ''} ${c.value}`;
  return `${c.lines} line${c.lines === 1 ? '' : 's'}`;
}

type CheatNav = { goInspect?: (address: string) => void; openDebugger?: (t: { address: string; length?: number; mode?: string; auto?: boolean; code?: boolean }) => void };

export function AzaharCheats(props: { patchesOnly?: boolean; onNav: (e: any) => void } & CheatNav) {
  const [viewing, setViewing] = useState(cheatCache.titleId);
  const [data, setData] = useState(cheatCache.data);
  const [open, setOpen] = useState(null as any);
  const [adding, setAdding] = useState(false);
  const { busy, notice, setNotice, run } = useRequest();
  const scope = () => (viewing ? { title_id: viewing } : {});

  const load = async (quiet = false) => {
    const r = await run(az, 'cheats', scope(), quiet);
    if (r) { setData(r); cheatCache.data = r; if (!quiet) setNotice(''); }
    else if (!quiet) { setData(null); cheatCache.data = null; }
    return r;
  };
  useEffect(() => { cheatCache.titleId = viewing; void load(); }, [viewing]);
  useEffect(() => {
    const t = setInterval(() => { if (!open && !adding) void load(true); }, 3000);
    return () => clearInterval(t);
  }, [viewing, open, adding]);

  const call = async (action: string, args: any, message?: (r: any) => string) => {
    const r = await run(az, action, { ...scope(), ...args });
    if (r) { if (message) setNotice(message(r)); await load(true); }
    return r;
  };
  const toggle = (c: any) => call('cheat-toggle', { id: c.id, enabled: !c.enabled },
    r => `${c.enabled ? 'Off' : 'On'}: ${c.name}${r.restored ? ` · restoring the original code (${r.restored} place${r.restored === 1 ? '' : 's'})` : ''}`);

  if (open) {
    const fresh = data?.cheats?.find((c: any) => c.id === open.id) || open;
    return <CheatSheet key={fresh.id} cheat={fresh} busy={busy} notice={notice} onNav={props.onNav} onClose={() => { setOpen(null); setNotice(''); }}
      goInspect={props.goInspect} openDebugger={props.openDebugger}
      onToggle={() => void toggle(fresh)}
      onSave={(change: any) => call('cheat-update', { id: fresh.id, ...change }, () => 'Saved')}
      onDelete={async () => { if (await call('cheat-delete', { id: fresh.id }, r => `Deleted ${fresh.name}${r.restored ? ' · restoring the original code' : ''}`)) setOpen(null); }} />;
  }
  if (adding) return <AddGateway busy={busy} notice={notice} onNav={props.onNav} onClose={() => { setAdding(false); setNotice(''); }}
    onAdd={async (name: string, code: string) => {
      const r = await call('cheat-add-gateway', { name, code, enabled: true }, x => `Added ${x.cheat.name}`);
      if (r) setAdding(false);
    }} />;

  const cheats = (data?.cheats || []).filter((c:any)=>!props.patchesOnly || c.code_patch);
  const on = cheats.filter((c: any) => c.enabled).length;
  return <>
    <div className="rp-card">
      {data ? <GameBadge game={data.game} sub={[data.game?.publisher, data.title_id].filter(Boolean).join(' · ') + (data.running ? '' : ' · not running')} />
        : <div className="rp-context-sub">{busy ? 'Looking for the 3DS game…' : 'Start a 3DS game in Azahar to manage its cheats.'}</div>}
      {data && <div className="rp-context-sub" style={{ marginTop: 6 }}>
        {cheats.length ? `${cheats.length} cheat${cheats.length === 1 ? '' : 's'} · ${on} on` : 'No cheats yet'}
        {data.running ? (on ? ' · applied 10× a second' : '') : ' · they apply when this game runs'}
      </div>}
      {viewing && <Grid cols={2}><Btn onClick={() => setViewing('')} disabled={busy} onButtonDown={props.onNav}>← Running game</Btn><span /></Grid>}
    </div>
    <Status tone={busy ? 'busy' : undefined}>{busy ? 'Working…' : notice}</Status>
    {props.patchesOnly && <Note>{cheats.length?'Saved ARM11 code patches':'No saved code patches for this game.'}</Note>}
    {cheats.length > 0 && <>
      <LibraryList items={cheats.map((c: any) => ({ id: c.id, name: c.name,
        sub: (c.enabled && c.runtime && !c.runtime.ok ? '⚠ ' : '') + cheatSummary(c),
        on: Boolean(c.enabled), className: 'rp-az-cheat', cheat: c }))}
        busy={busy} onNav={props.onNav} onToggle={(item: any) => void toggle(item.cheat)}
        onRename={(item: any, name: string) => void call('cheat-update', { id: item.id, name }, () => 'Renamed')}
        menu={(item: any) => {
          const c = item.cheat;
          const at = c.kind === 'value' ? c.address : c.targets?.[0]?.address;
          return [
            { label: 'Go to address in Code', disabled: !at || !props.openDebugger,
              onClick: () => props.openDebugger?.({ address: at, code: true }) },
            { label: 'Go to address in Memory', disabled: !at || !props.goInspect,
              onClick: () => props.goInspect?.(at) },
            { label: 'Watch this address', disabled: !at || !props.openDebugger,
              onClick: () => props.openDebugger?.({ address: at, length: TYPE_WIDTH[c.type] || 4, mode: 'write', auto: true }) },
            { label: 'Edit value / code', onClick: () => setOpen(c) },
            { label: 'Rename', rename: true },
            { label: 'Export (cheat file)', disabled: !data,
              onClick: () => void call('cheats-export', {}, r => `Exported ${r.exported} to Azahar's cheats file`) },
            { label: 'Delete…', danger: true, onClick: () => setOpen(c) },
          ];
        }} />
    </>}
    {data && !props.patchesOnly && <>
      <Label>Cheats</Label>
      <Grid cols={2}>
        <Btn tone="primary" onClick={() => setAdding(true)} disabled={busy} onButtonDown={props.onNav}>Add Gateway code</Btn>
        <Btn onClick={() => void call('cheats-import', {}, r => r.imported ? `Imported ${r.imported} of ${r.found} from Azahar (off until you switch them on)` : `Nothing new: all ${r.found} are already here`)}
          disabled={busy || !data.azahar_count} onButtonDown={props.onNav}>{data.azahar_count ? `Import from Azahar (${data.azahar_count})` : 'Import from Azahar'}</Btn>
        <Btn onClick={() => void call('cheats-export', {}, r => `Exported ${r.exported} to Azahar's cheats file${r.kept ? `, kept ${r.kept} of Azahar's own` : ''}`)}
          disabled={busy || !cheats.length} onButtonDown={props.onNav}>Export to Azahar</Btn>
        <Btn onClick={() => void load()} disabled={busy} onButtonDown={props.onNav}>Refresh</Btn>
      </Grid>
      <Note>Malory runs these cheats itself. Exported copies are written switched off in Azahar so a cheat is never applied twice.</Note>
    </>}
    {data?.others?.length > 0 && <>
      <Label>Other games</Label>
      <Focusable className="rp-card flush" flow-children="column" noFocusRing>
        {data.others.map((t: any) => (
          <DialogButton key={t.title_id} className="rp-az-row rp-az-cheat" onClick={() => setViewing(t.title_id)} onButtonDown={props.onNav}>
            <span className="rp-az-text">{t.name}</span>
            <span className="rp-az-val">{t.count} · {t.enabled} on</span>
            <span className="rp-az-flag">›</span>
          </DialogButton>
        ))}
      </Focusable>
    </>}
    {!data && !busy && <Note>Find › 3DS shows whether Azahar is detected. Saved cheats are kept per game (title ID) and switch on again next time you play.</Note>}
  </>;
}

function CheatSheet(props: { cheat: any; busy: boolean; notice: string; onNav: (e: any) => void; onClose: () => void;
  onToggle: () => void; onSave: (change: any) => Promise<any>; onDelete: () => void } & CheatNav) {
  const c = props.cheat;
  const [name, setName] = useState(c.name);
  const [value, setValue] = useState(c.value || '');
  const [code, setCode] = useState(c.code || '');
  const [confirm, setConfirm] = useState(false);
  const valueOk = c.kind !== 'value' || (Boolean(value) && IsValueValid(value, c.type));
  const save = () => {
    const change: any = { name };
    if (c.kind === 'value') change.value = value; else change.code = code;
    void props.onSave(change);
  };
  return (
    <Focusable noFocusRing flow-children="column" onCancelButton={props.onClose}>
      <SheetHead title={c.kind === 'value' ? 'Value cheat' : 'Gateway cheat'} sub={c.kind === 'value' ? `${c.address} · ${TYPE_NAME[c.type]}` : `${c.lines} code line${c.lines === 1 ? '' : 's'}`}
        onBack={props.onClose} onButtonDown={props.onNav} />
      <div className="rp-hero">
        <div className="rp-hero-meta"><Flag on={c.enabled}>{c.enabled ? 'On' : 'Off'}</Flag>{c.source === 'azahar' && <span>Imported from Azahar</span>}</div>
        <div className="rp-hero-value" style={{ fontSize: 15, lineHeight: '19px' }}>{c.name}</div>
        {c.runtime && <div className="rp-hero-meta">{c.runtime.ok ? 'Applying' : `Not applied: ${c.runtime.error}`}</div>}
      </div>
      <Status tone={props.busy ? 'busy' : undefined}>{props.busy ? 'Working…' : props.notice}</Status>
      <Grid cols={2}>
        <Btn tone="primary" onClick={props.onToggle} disabled={props.busy} pressed={c.enabled} autoFocus onButtonDown={props.onNav}>{c.enabled ? 'Disable' : 'Enable'}</Btn>
        <Btn onClick={save} disabled={props.busy || !valueOk || !name.trim()} onButtonDown={props.onNav}>Save changes</Btn>
      </Grid>
      <Field label="Name" value={name} onChange={setName} />
      {c.kind === 'value' ? <>
        <Label>Keep at value</Label>
        <DigitRoller value={value} type={c.type} onChange={setValue} onEnter={() => { }} onLeave={() => { }} isError={!valueOk} showType={true} autoFocus={false} />
      </> : <>
        <Field label="Code (XXXXXXXX YYYYYYYY pairs)" value={code} onChange={setCode} />
        <pre className="rp-az-code">{c.code}</pre>
        {c.joker && <Note>This code waits for a button combo (DD). Malory cannot read the 3DS buttons, so that part never fires; export it to Azahar if you need it.</Note>}
        {c.code_patch && <Note>Writes into game code through Azahar's GDB stub (Malory attaches by itself when the stub is enabled). Disabling it puts the original instructions back.</Note>}
      </>}
      {c.notes && <Note>{c.notes}</Note>}
      <CheatTargets cheat={c} busy={props.busy} onNav={props.onNav} goInspect={props.goInspect} openDebugger={props.openDebugger} />
      <Label>Remove</Label>
      <Grid cols={2}>
        <Btn tone="danger" onClick={() => { if (confirm) props.onDelete(); else setConfirm(true); }} disabled={props.busy} onButtonDown={props.onNav}>{confirm ? 'Press again to delete' : 'Delete cheat'}</Btn>
        <Btn onClick={props.onClose} onButtonDown={props.onNav}>Done</Btn>
      </Grid>
    </Focusable>
  );
}

/** "Go to" for the addresses a cheat touches: code opens in the disassembler, data in the
 * memory browser or a write watchpoint. */
function CheatTargets(props: { cheat: any; busy: boolean; onNav: (e: any) => void } & CheatNav) {
  const c = props.cheat;
  const list: { address: string; kind: string }[] = c.kind === 'value'
    ? [{ address: c.address, kind: 'data' }] : (c.targets || []);
  if (!list.length) return c.kind === 'gateway' ? <Note>This code uses a pointer or offset, so its addresses are only known while it runs.</Note> : null;
  const width = c.kind === 'value' ? TYPE_WIDTH[c.type] || 4 : 4;
  return <>
    <Label>Go to</Label>
    {list.map(t => t.kind === 'code'
      ? <Grid cols={2} key={t.address}>
        <Btn tone="primary" onClick={() => props.openDebugger?.({ address: t.address, code: true })} disabled={props.busy || !props.openDebugger} onButtonDown={props.onNav}>Code {t.address}</Btn>
        <Btn onClick={() => props.goInspect?.(t.address)} disabled={props.busy || !props.goInspect} onButtonDown={props.onNav}>Memory {t.address}</Btn>
      </Grid>
      : <Grid cols={2} key={t.address}>
        <Btn tone="primary" onClick={() => props.goInspect?.(t.address)} disabled={props.busy || !props.goInspect} onButtonDown={props.onNav}>Memory {t.address}</Btn>
        <Btn onClick={() => props.openDebugger?.({ address: t.address, length: width, mode: 'write', auto: true })} disabled={props.busy || !props.openDebugger} onButtonDown={props.onNav}>Find what writes</Btn>
      </Grid>)}
  </>;
}

function AddGateway(props: { busy: boolean; notice: string; onNav: (e: any) => void; onClose: () => void; onAdd: (name: string, code: string) => void }) {
  const [name, setName] = useState('');
  const [code, setCode] = useState('');
  const pairs = (code.match(/[0-9A-Fa-f]{8}/g) || []).length;
  return (
    <Focusable noFocusRing flow-children="column" onCancelButton={props.onClose}>
      <SheetHead title="Add Gateway code" sub="Action Replay / Gateway format" onBack={props.onClose} onButtonDown={props.onNav} />
      <Status tone={props.busy ? 'busy' : undefined}>{props.busy ? 'Working…' : props.notice}</Status>
      <Field label="Name" value={name} onChange={setName} placeholder="Infinite money" />
      <Field label="Code" value={code} onChange={setCode} placeholder="08000100 0098967F" />
      <Note>{pairs ? `${pairs / 2 | 0} line${pairs / 2 === 1 ? '' : 's'}${pairs % 2 ? ' · one value is missing its pair' : ''}` : 'Paste or type lines of two 8-digit hex values; spaces or new lines between them are fine.'}</Note>
      <Grid cols={2}>
        <Btn tone="primary" onClick={() => props.onAdd(name.trim() || 'New cheat', code)} disabled={props.busy || !pairs || pairs % 2 === 1} onButtonDown={props.onNav}>Add and switch on</Btn>
        <Btn onClick={props.onClose} onButtonDown={props.onNav}>Cancel</Btn>
      </Grid>
    </Focusable>
  );
}
