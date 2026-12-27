// Shared Find's address sheet. Use the same Steam-native SheetHead / Grid / Btn
// layout as AddressSheet (PC) and the existing ARM guest address sheets.
// It is mounted as a top-level shell page, never nested inside a result row.
declare const SP_REACT: any;
declare const DFL: any;

import { DigitRoller, IsValueValid } from './engine.js';
import { QuickActions, ActionMenu, PatchFooter, Btn, Grid, Label, Note, SheetHead, Status } from './kit';

export type UnifiedAddressContext = {
  target: string;
  row: { address?: string; offset?: string; value?: string | number; [key: string]: any };
  index: number;
  type: number;
  pid: number;
  appid: number;
};

const TYPE_NAMES = ['u8', 'u8', 'u16', 'u32', 'u64', 'f32', 'f64'];
const SYSTEM_NAMES: Record<string, string> = {
  native: 'PC / Proton', mgba: 'mGBA', vbam: 'VBA-M', melonds: 'melonDS',
  duckstation: 'DuckStation · PS1', pcsx2: 'PCSX2 · PS2', eden: 'Eden · Switch', azahar: 'Azahar · 3DS',
  rpcs3: 'RPCS3 · PS3', ppsspp: 'PPSSPP · PSP', rmg: 'RMG · N64', cemu: 'Cemu · Wii U', dolphin: 'Dolphin · GC / Wii',
};

export function UnifiedAddressSheet(props: {
  context: UnifiedAddressContext;
  onClose: () => void;
  onEdit: (value: string) => Promise<void>;
  /** Find what writes (opens Debug › Watch on this address). */
  onWatch?: () => Promise<void>;
  onInspect?: () => void;
  /** PC: Library › Pointers with this address. */
  onPointers?: () => void;
  /** Freeze now / save to Library › Values. The same on every target (values.js valueKeep). */
  keep?: { freeze: (value: string) => Promise<void>; unfreeze: () => Promise<void>; isFrozen: () => Promise<boolean>;
    save: (value: string, name: string) => Promise<void> };
  libraryName?: string;
}) {
  const { useState, useEffect } = SP_REACT;
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(String(props.context.row.value ?? ''));
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const [keepName, setKeepName] = useState('');
  const [frozen, setFrozen] = useState(false);
  useEffect(() => { if (props.keep) props.keep.isFrozen().then(setFrozen, () => {}); }, []);
  const { context } = props;
  const address = String(context.row.address || context.row.offset || '');
  const valid = Boolean(value) && IsValueValid(value, context.type);

  const run = async (callback: () => Promise<void> | void, success?: string) => {
    if (busy) return;
    setBusy(true);
    setStatus('');
    try {
      await callback();
      if (success) setStatus(success);
    } catch (error: any) {
      setStatus(String(error?.message || error));
    } finally { setBusy(false); }
  };

  const copyAddress = () => void run(async () => {
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText)
      throw Error('Clipboard unavailable; address is displayed above.');
    await navigator.clipboard.writeText(address);
  }, 'Address copied');

  return (
    <DFL.Focusable noFocusRing flow-children="column"
      onCancelButton={editing ? () => setEditing(false) : props.onClose}>
      <SheetHead title="Address" sub="X on a result · B to go back"
        onBack={editing ? () => setEditing(false) : props.onClose} />

      <div className="rp-hero">
        <div className="rp-hero-meta">
          <span className="rp-mono">{address}</span>
          <span>{TYPE_NAMES[context.type] || 'Value'}</span>
          <span className="rp-mono">PID {context.pid}</span>
        </div>
        <div className="rp-hero-value">{String(context.row.value ?? '—')}</div>
        <div className="rp-hero-meta"><span>{SYSTEM_NAMES[context.target] || context.target} · Last scanned value</span></div>
      </div>

      <Status tone={busy ? 'busy' : status && status !== 'Address copied' ? 'bad' : undefined}>
        {busy ? 'Working…' : status}
      </Status>

      {editing ? <>
        <Label>New value</Label>
        <DigitRoller value={value} type={context.type} onChange={setValue}
          onEnter={() => {}} onLeave={() => {}} isError={!valid} autoFocus showType />
        <Grid cols={2}>
          <Btn tone="primary" disabled={busy || !valid}
            onClick={() => void run(() => props.onEdit(value), 'Value written and verified. You can edit it again.')}>Write value</Btn>
          <Btn disabled={busy} onClick={() => setEditing(false)}>Cancel</Btn>
        </Grid>
        <Note>Only this address is written; the scan and other results remain intact.</Note>
      </> : <>
        <QuickActions>
          <Btn tone="primary" autoFocus disabled={busy} onClick={() => setEditing(true)}>Edit value</Btn>
          {props.keep && <Btn disabled={busy || (!frozen && !valid)} onClick={() => void run(async () => {
            if (frozen) { await props.keep!.unfreeze(); setFrozen(false); }
            else { await props.keep!.freeze(value); setFrozen(true); }
          }, frozen ? 'Unfrozen: the game controls this value again.' : `Frozen at ${value} until you unfreeze it or the game closes.`)}>
            {frozen ? 'Unfreeze' : 'Freeze'}</Btn>}
          {props.onWatch && <Btn disabled={busy} onClick={() => void run(() => props.onWatch!())}>Find what writes</Btn>}
          {props.onInspect && <Btn disabled={busy} onClick={props.onInspect}>Browse memory</Btn>}
        </QuickActions>
        <ActionMenu title="Address tools">
          <Btn disabled={busy} onClick={copyAddress}>Copy address</Btn>
          {props.onPointers && <Btn disabled={busy} onClick={props.onPointers}>Pointer chains</Btn>}
        </ActionMenu>
        {props.keep && <PatchFooter>
          <Label>Keep</Label>
          <label className="rp-field-label">Name (optional)</label>
          <DFL.TextField value={keepName} placeholder="e.g. Lives" onChange={(e: any) => setKeepName(e.target.value)} />
          <Btn disabled={busy || !valid} onClick={() => void run(() => props.keep!.save(value, keepName.trim()),
            `Saved to Library › ${props.libraryName || 'Values'}: kept at ${value} whenever it is ON and this game runs.`)}>
            Save to Library</Btn>
        </PatchFooter>}
      </>}
    </DFL.Focusable>
  );
}
