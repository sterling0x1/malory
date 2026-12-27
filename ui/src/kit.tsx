// Bench design-system primitives. Every control is a Steam-native focus element
// (DFL.DialogButton / DFL.Focusable) so controller navigation keeps working; the
// look comes from theme.ts.
declare const SP_REACT: any;
import { MALORY_ICON } from './icon-data.js';
declare const DFL: any;

import { ValueTypeOptions } from './engine.js';

const { Focusable, DialogButton } = DFL;

export type Space = 'host' | 'guest' | 'backing';
export const SPACE_LABEL: Record<Space, string> = { host: 'Host', guest: 'Guest', backing: 'Backing' };

const cx = (...parts: any[]) => parts.filter(Boolean).join(' ');

export function Btn(props: {
  children: any; onClick?: () => void; disabled?: boolean; tone?: 'primary' | 'quiet' | 'danger';
  tall?: boolean; pressed?: boolean; expanded?: boolean; onCancelButton?: (event:any)=>void; onButtonDown?: (e: any) => void; autoFocus?: boolean; label?: string;
}) {
  return (
    <DialogButton
      className={cx('rp-btn', props.tone, props.tall && 'tall')}
      disabled={props.disabled}
      onClick={props.onClick}
      onButtonDown={props.onButtonDown}
      autoFocus={props.autoFocus}
      aria-pressed={props.pressed}
      onCancelButton={props.onCancelButton} aria-expanded={props.expanded}
      aria-label={props.label}
    >
      {props.children}
    </DialogButton>
  );
}

/** Shared task scope keeps compact menus out of Find and Inspect. */
const TaskContext = SP_REACT.createContext(null);
export function TaskScope({ children, onLibrary }: any) {
  return <TaskContext.Provider value={{ onLibrary }}><div className="rp-workspace">{children}</div></TaskContext.Provider>;
}

/** Focusable disclosure: B closes only the submenu; shoulder navigation still bubbles. */
export function ActionMenu({ title = 'More actions', children, onNav }: any) {
  const [open, setOpen] = SP_REACT.useState(false);
  const ref = SP_REACT.useRef(null);
  const close = (event?: any) => {
    event?.stopPropagation?.(); setOpen(false);
    requestAnimationFrame(() => ref.current?.querySelector('button, [tabindex]')?.focus?.());
  };
  return <div className="rp-action-menu" ref={ref}>
    <Btn pressed={open} expanded={open} onCancelButton={open ? close : undefined} onButtonDown={onNav} onClick={() => open ? close() : setOpen(true)} label={title}>
      {title}{open ? ' ▴' : ' ▾'}
    </Btn>
    {open && <DFL.Focusable className="rp-action-menu-body" flow-children="column" noFocusRing
      onCancelButton={close} onButtonDown={onNav} role="group" aria-label={title}>
      {children}<Btn tone="quiet" onClick={close} onButtonDown={onNav}>Close (B)</Btn>
    </DFL.Focusable>}
  </div>;
}

export const DEBUG_PAGES = [{ id: 'watch', label: 'Watch' }, { id: 'code', label: 'Code' }];
export function DebugTabs({ value, onChange, onNav, disabled }: any) {
  return <div className="rp-debug-tabs">
    <Seg options={DEBUG_PAGES} value={String(value).toLowerCase()} disabled={disabled} hint={['L2', 'R2']}
      label="Debugger page" onButtonDown={onNav}
      onChange={onChange} />
  </div>;
}

export function LibraryTabs(props: any) {
  const labels: any = { Pointers: 'Pointers', Patches: 'Patches', '3DS': '3DS', All: 'All' };
  return <Seg {...props} options={props.options.map((o: any) => ({ ...o, label: labels[o.id] || o.label }))} />;
}

/** Two-up (or three-up) controller grid. Each row is its own Focusable row so
 * Steam's focus engine moves left/right inside a row and up/down between rows. */
export function Grid(props: { children: any; cols?: 2 | 3 | 4; label?: string; showAll?: boolean }) {
  const scope = SP_REACT.useContext(TaskContext);
  const cols = props.cols || 2;
  const items = SP_REACT.Children.toArray(props.children).filter(Boolean);
  // Keep the first two actions visible; a single shared submenu holds secondary actions.
  const fold = scope && !props.showAll && items.length > 3;
  const primary = fold ? items.slice(0, 2) : items;
  const secondary = fold ? items.slice(2) : [];
  const rows: any[][] = [];
  for (let i = 0; i < primary.length; i += cols) rows.push(primary.slice(i, i + cols));
  return (
    <Focusable className="rp-grid" flow-children="column" navEntryPreferPosition={2} noFocusRing role="group" aria-label={props.label}>
      {rows.map((row, r) => (
        <Focusable key={r} className={cx('rp-grid-row', cols === 3 && 'three', cols === 4 && 'four')} flow-children="row" navEntryPreferPosition={2} noFocusRing>
          {row.map((child, c) => <div key={c} className="rp-cell">{child}</div>)}
        </Focusable>
      ))}
      {secondary.length > 0 && <ActionMenu title="More actions">{secondary}</ActionMenu>}
    </Focusable>
  );
}

/** Keep editing actions in controller order even when an optional action appears. */
export function QuickActions({ children }: { children: any }) {
  return <div className="rp-quick-actions"><Grid showAll label="Quick actions">{children}</Grid></div>;
}

/** Derive the next action from confirmed editor state. A failed request never advances it. */
export function PatchStep({ live, ready, disabled, empty, onNav, preview, apply, undo }: {
  live: unknown; ready: unknown; disabled?: boolean; empty?: boolean; onNav?: (e: any) => void;
  preview: () => void; apply: () => void; undo: () => void;
}) {
  const label = live ? 'Undo patch' : ready ? 'Apply patch' : 'Preview code';
  return <Btn tone={live ? 'danger' : 'primary'} disabled={disabled || (!live && !!empty)}
    onButtonDown={onNav} onClick={live ? undo : ready ? apply : preview}>{label}</Btn>;
}

export function EditorTools({ children, onNav }: any) {
  return <ActionMenu title="Instruction tools" onNav={onNav}>{children}</ActionMenu>;
}

export function PatchFooter({ children }: { children: any }) {
  return <div className="rp-patch-footer">{children}</div>;
}

/** Segmented control. `hint` shows which shoulder buttons cycle it. */
export function Seg<T extends string>(props: {
  options: { id: T; label: string }[]; value: T; onChange: (v: T) => void; disabled?: boolean;
  hint?: [string, string]; onButtonDown?: (e: any) => void; label?: string; itemClass?: (id: T) => string;
}) {
  const n = props.options.length;
  const track = (
    <Focusable className="rp-seg-track" style={{ gridTemplateColumns: `repeat(${n}, minmax(0,1fr))` }}
      flow-children="row" navEntryPreferPosition={2} noFocusRing role="group" aria-label={props.label}>
      {props.options.map(o => (
        <DialogButton key={o.id} className={cx('rp-seg-btn', props.itemClass?.(o.id))} aria-pressed={o.id === props.value}
          disabled={props.disabled} onButtonDown={props.onButtonDown}
          onClick={() => { if (!props.disabled && o.id !== props.value) props.onChange(o.id); }}>
          {o.label}
        </DialogButton>
      ))}
    </Focusable>
  );
  const cls = cx('rp-seg', n >= 5 && 'dense');
  if (!props.hint) return <div className={cls}>{track}</div>;
  return (
    <div className={cls} style={{ gridTemplateColumns: '16px minmax(0,1fr) 16px' }}>
      <span className="rp-seg-hint" aria-hidden="true">{props.hint[0]}</span>
      {track}
      <span className="rp-seg-hint" aria-hidden="true">{props.hint[1]}</span>
    </div>
  );
}

export const TYPE_SHORT: Record<string, string> = { Int8: 'i8', Int16: 'i16', Int32: 'i32', Int64: 'i64', Float32: 'f32', Float64: 'f64' };

/** Value-type picker: six compact chips in two rows (integers, then wide / float). */
export function TypePicker(props: { value: number; onChange: (t: number) => void; disabled: boolean; onButtonDown: (e: any) => void }) {
  const opts = ValueTypeOptions as { label: string; value: number }[];
  const rows = [opts.slice(0, 3), opts.slice(3, 6)];
  return (
    <div className="rp-seg">
      <Focusable className="rp-seg-track" flow-children="column" navEntryPreferPosition={2} noFocusRing role="group" aria-label="Value type"
        style={{ gridTemplateColumns: '1fr' }}>
        {rows.map((row, r) => (
          <Focusable key={r} flow-children="row" navEntryPreferPosition={2} noFocusRing style={{ display: 'grid', gridTemplateColumns: 'repeat(3,minmax(0,1fr))', gap: 2 }}>
            {row.map(o => (
              <DialogButton key={o.value} className="rp-seg-btn rp-mono" aria-pressed={o.value === props.value} aria-label={o.label}
                disabled={props.disabled} onButtonDown={props.onButtonDown}
                onClick={() => { if (!props.disabled && o.value !== props.value) props.onChange(o.value); }}>
                {TYPE_SHORT[o.label] || o.label}
              </DialogButton>
            ))}
          </Focusable>
        ))}
      </Focusable>
    </div>
  );
}


export function Card(props: { children: any; flush?: boolean; style?: any }) {
  return <div className={cx('rp-card', props.flush && 'flush')} style={props.style}>{props.children}</div>;
}

export function Label(props: { children: any }) {
  return <div className="rp-group-label">{props.children}</div>;
}

export function Note(props: { children: any }) {
  return <div className="rp-note">{props.children}</div>;
}

export function Status(props: { children: any; tone?: 'busy' | 'ok' | 'bad' }) {
  if (props.children == null || props.children === '') return null;
  return <div role="status" className={cx('rp-status', props.tone)}>{props.children}</div>;
}

export function SpaceChip(props: { space: Space; children?: any }) {
  return <span className={cx('rp-as', props.space)}>{props.children ?? SPACE_LABEL[props.space]}</span>;
}

export function Flag(props: { on: boolean; children: any }) {
  return <span className={cx('rp-flag', !props.on && 'off')}>{props.children}</span>;
}

/** Sheet header: a back button plus title, for screens pushed over a section. */
export function SheetHead(props: { title: any; sub?: any; onBack: () => void; onButtonDown?: (e: any) => void }) {
  return (
    <Focusable className="rp-sheet-head" flow-children="row" noFocusRing>
      <Btn tone="quiet" onClick={props.onBack} onButtonDown={props.onButtonDown} label="Back">‹ Back</Btn>
      <div style={{ minWidth: 0 }}>
        <div className="rp-sheet-title">{props.title}</div>
        {props.sub && <div className="rp-sheet-sub">{props.sub}</div>}
      </div>
    </Focusable>
  );
}

// ---------- Icons (24px grid, stroke) ----------
const icon = (d: any) => (props: any) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>{d}</svg>
);
/** Find: a byte grid with one cell located. */
export const IconFind = icon(<>
  <rect x="3" y="3" width="5" height="5" rx="1" /><rect x="10" y="3" width="5" height="5" rx="1" />
  <rect x="3" y="10" width="5" height="5" rx="1" /><rect x="10" y="10" width="5" height="5" rx="1" fill="currentColor" />
  <path d="M16.5 16.5 21 21" /><circle cx="14.5" cy="14.5" r="3.6" />
</>);
/** Inspect: a hex row with a cursor. */
export const IconInspect = icon(<>
  <rect x="3" y="5" width="18" height="14" rx="2" /><path d="M7 10h2M11 10h2M15 10h2M7 14h2M11 14h6" />
</>);
/** Debug: a breakpoint dot on a code line. */
export const IconDebug = icon(<>
  <path d="M10 7h10M10 12h10M10 17h10" /><circle cx="5" cy="12" r="2.2" fill="currentColor" />
</>);
/** Library: stacked records. */
export const IconLibrary = icon(<>
  <rect x="4" y="4" width="16" height="5" rx="1.5" /><rect x="4" y="11" width="16" height="5" rx="1.5" /><path d="M6 19h12" />
</>);
export const IconGear = icon(<>
  <circle cx="12" cy="12" r="3" />
  <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z" />
</>);
/** Plugin mark: a 3x3 memory grid with the found cell lit. */
/** Malory's icon (assets/malory-icon.png): the Quick Access list and the panel header. Pulses while busy. */
export function Mark(props: { size?: number; busy?: boolean }) {
  const s = props.size || 22;
  return <img src={MALORY_ICON} width={s} height={s} alt="" aria-hidden="true"
    style={{ display: 'block', flex: 'none', animation: props.busy ? 'rpMarkPulse 1s ease-in-out infinite' : undefined }} />;
}
