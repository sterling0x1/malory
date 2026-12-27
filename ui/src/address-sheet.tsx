import { QuickActions, ActionMenu, PatchFooter } from './kit';
// Address sheet: everything you can do with one scan result, opened with X.
// Rebuilt for 0.8 on the same backend calls as the 0.7 "Address Actions" panel:
//   malory_resolve_address  → which process owns the address
//   malory_address_action   → status / save / freeze / unfreeze / watch
declare const SP_REACT: any;
declare const DFL: any;

import { callable, DigitRoller, IsValueValid } from './engine.js';
import { Btn, Grid, Label, Note, Status, SpaceChip, Flag, SheetHead } from './kit';

const resolveAddress = callable('malory_resolve_address');
const addressAction = callable('malory_address_action');
const TYPE_KIND: Record<number, string> = { 1: 'i8', 2: 'i16', 3: 'i32', 4: 'i64', 5: 'f32', 6: 'f64' };

export type AddressContext = { index: number; address: string; value: string; type: number; appid: number; pid: number };
type Tool = 'Trace' | 'Disassembler' | 'Pointers' | 'Cheats';

export function AddressSheet(props: {
  context: AddressContext;
  onClose: () => void;
  onEdit: (value: string, index: number) => Promise<any> | void;
  onOpenTools: (tab: Tool, ctx: AddressContext) => Promise<void> | void;
  onBrowseMemory: (ctx: AddressContext) => Promise<void> | void;
}) {
  const { useState, useEffect } = SP_REACT;
  const { context } = props;
  const [editing, setEditing] = useState(false);
  const [nextValue, setNextValue] = useState(context.value);
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const [frozen, setFrozen] = useState(false);
  const [saved, setSaved] = useState(false);
  const [resolved, setResolved] = useState(false);
  const [pid, setPid] = useState(context.pid || 0);
  const [candidates, setCandidates] = useState([] as { name: string; pid: number }[]);
  const active = { ...context, pid };
  const canEdit = Boolean(context.appid > 0 && /^0x[0-9a-f]+$/i.test(context.address));
  const ready = Boolean(resolved && pid > 0 && canEdit);

  useEffect(() => {
    let alive = true;
    resolveAddress(context).then((r: any) => {
      if (!alive) return;
      if (!r?.ok) { setStatus(r?.error || 'Cannot resolve this scan result'); return; }
      setCandidates(r.candidates || []);
      setPid(r.pid || 0);
      setStatus(r.message || '');
      setResolved(true);
    }).catch((e: any) => { if (alive) setStatus('Process detection failed: ' + String(e)); });
    return () => { alive = false; };
  }, [context.address, context.index, context.appid, context.pid]);

  useEffect(() => {
    let alive = true;
    if (ready) addressAction({ action: 'status', context: active }).then((r: any) => {
      if (alive && r?.ok) { setFrozen(Boolean(r.frozen)); setSaved(Boolean(r.saved)); }
    }).catch(() => { });
    return () => { alive = false; };
  }, [resolved, pid, context.appid, context.address, context.type]);

  const ask = async (requested: string, value?: string) => {
    if (!ready || busy) return;
    setBusy(true);
    try {
      const r: any = await addressAction({ action: requested, context: active, value });
      if (!r?.ok) { setStatus(r?.error || 'Action failed'); return; }
      setStatus(r.message || `${requested} completed`);
      if (requested === 'freeze' || requested === 'unfreeze') setFrozen(Boolean(r.frozen));
      if (requested === 'save') setSaved(true);
      if (requested === 'watch') {
        // The watchpoint is armed: go straight to the captured-hits screen.
        try { await props.onOpenTools('Trace', active); }
        catch (e) { setStatus('Watchpoint armed, but the debugger could not open: ' + String(e)); }
      }
    } catch (e) { setStatus(String(e)); }
    finally { setBusy(false); }
  };

  const tool = (tab: Tool) => {
    if (!ready || busy) return;
    setBusy(true);
    Promise.resolve().then(() => props.onOpenTools(tab, active))
      .catch(e => setStatus('Cannot open ' + tab + ': ' + String(e)))
      .finally(() => setBusy(false));
  };

  const copy = () => {
    try {
      (navigator as any).clipboard.writeText(context.address)
        .then(() => setStatus('Address copied'))
        .catch(() => setStatus('Clipboard unavailable; the address is shown above'));
    } catch { setStatus('Clipboard unavailable; the address is shown above'); }
  };

  const validNext = Boolean(nextValue) && IsValueValid(nextValue, context.type);
  const applyEdit = () => {
    if (!validNext) { setStatus('Enter a valid number for this type'); return; }
    if (busy) return;
    setBusy(true);
    Promise.resolve(props.onEdit(nextValue, context.index))
      .then(() => { setBusy(false); props.onClose(); })
      .catch((e: any) => { setStatus('Edit failed: ' + String(e)); setBusy(false); });
  };

  return (
    <DFL.Focusable noFocusRing onCancelButton={editing ? () => setEditing(false) : props.onClose} flow-children="column">
      <SheetHead title="Address" sub="X on a result · B to go back" onBack={editing ? () => setEditing(false) : props.onClose} />

      <div className="rp-hero">
        <div className="rp-hero-meta">
          <SpaceChip space="host">{context.address}</SpaceChip>
          <span>{TYPE_KIND[context.type] || '?'}</span>
          <span className="rp-mono">PID {pid || '…'}</span>
        </div>
        <div className="rp-hero-value">{context.value}</div>
        <div className="rp-hero-meta">
          <span>Value at last scan</span>
          {resolved && <Flag on={frozen}>{frozen ? 'Frozen' : 'Not frozen'}</Flag>}
          {resolved && <Flag on={saved}>{saved ? 'Saved' : 'Not saved'}</Flag>}
        </div>
      </div>

      <Status tone={busy ? 'busy' : undefined}>
        {busy ? 'Working…' : !resolved ? (status || 'Checking which game process owns this address…') : status}
      </Status>

      {resolved && !pid && candidates.length > 1 && <>
        <Label>Choose the game process</Label>
        <Note>Several processes map this address. Pick the game executable to enable debugger actions; your scan is kept.</Note>
        <Grid cols={2}>
          {candidates.map(p => (
            <Btn key={p.pid} onClick={() => { setPid(p.pid); setStatus(`Using ${p.name} · PID ${p.pid}`); }}>{p.name} · {p.pid}</Btn>
          ))}
        </Grid>
      </>}
      {resolved && !pid && !candidates.length &&
        <Status tone="bad">No matching game process. You can still change the value; debugger actions need Steam to recognise the game.</Status>}

      {editing ? <>
        <Label>New value</Label>
        <DigitRoller value={nextValue} type={context.type} onChange={setNextValue}
          onEnter={() => { }} onLeave={() => { }} isError={!validNext} showType={true} />
        <Grid cols={2}>
          <Btn tone="primary" onClick={applyEdit} disabled={!canEdit || busy}>Write value</Btn>
          <Btn onClick={() => setEditing(false)}>Cancel</Btn>
        </Grid>
        <Note>Writes to this address only. Other results keep their values.</Note>
      </> : <>
        <QuickActions>
          <Btn tone="primary" onClick={() => setEditing(true)} disabled={!canEdit} autoFocus>Edit value</Btn>
          <Btn onClick={() => void ask(frozen ? 'unfreeze' : 'freeze')} disabled={!ready} pressed={frozen}>{frozen ? 'Unfreeze' : 'Freeze'}</Btn>
          <Btn onClick={() => tool('Trace')} disabled={!ready}>Find what writes</Btn>
          <Btn onClick={() => {
            if (!ready || busy) return;
            setBusy(true);
            Promise.resolve(props.onBrowseMemory(active)).catch(e => setStatus(String(e))).finally(() => setBusy(false));
          }} disabled={!ready}>Browse memory</Btn>
        </QuickActions>
        <ActionMenu title="Address tools">
          <Btn onClick={copy} disabled={!ready}>Copy address</Btn>
          <Btn onClick={() => void ask('watch')} disabled={!ready}>Arm watchpoint</Btn>
          <Btn onClick={() => tool('Disassembler')} disabled={!ready}>Disassemble</Btn>
          <Btn onClick={() => tool('Pointers')} disabled={!ready}>Pointer chains</Btn>
          <Btn onClick={() => tool('Cheats')} disabled={!ready}>Cheat library</Btn>
          <Note>Write tracing keeps up to four hits, then detaches the debugger. Trace shows the post-write RIP and module offset. Freezing needs the debugger detached. Offline games only.</Note>
        </ActionMenu>
        <PatchFooter>
          <Btn onClick={() => void ask('save')} disabled={!ready} pressed={saved}>{saved ? 'Saved as cheat ✓' : 'Save as cheat'}</Btn>
        </PatchFooter>
      </>}
    </DFL.Focusable>
  );
}
