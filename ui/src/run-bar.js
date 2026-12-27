// Shared debugger run bar: Continue · Step · Break · Watch · Regs in one row that stays at the top of Debug on
// every emulator. Each debugger passes its own actions; a control a platform cannot do is shown greyed with the
// reason in `why` (shown as the button's description) instead of disappearing, so the layout never shifts.
import { Btn, ActionMenu } from './kit';

const h = SP_REACT.createElement;

export function RunBar({ items, onNav, note }) {
  const slots = ['Pause', 'Step', 'Break', 'Watch', 'Registers'];
  const key = label => /^(Continue|Pause)$/.test(label) ? 'Pause'
    : /^(Break|Unbreak)$/.test(label) ? 'Break' : /^(Regs|Registers)/.test(label) ? 'Registers' : label;
  const supplied = new Map(items.filter(Boolean).map(item => [key(item.label), item]));
  const shown = slots.map(slot => supplied.get(slot) || {
    label: slot, disabled: true, why: 'Not available through this emulator connection',
  });
  const unavailable = shown.filter(item => item.disabled && item.why);
  return h('div', { className: 'rp-runbar-wrap' },
    h(DFL.Focusable, { className: 'rp-runbar', 'flow-children': 'row', noFocusRing: true, role: 'toolbar',
      'aria-label': 'Debugger run controls', style: { gridTemplateColumns: 'repeat(5, minmax(0,1fr))' } },
    ...shown.map(item => h(Btn, { key: key(item.label), tone: item.tone, pressed: item.pressed, disabled: item.disabled,
      onClick: item.onClick, onButtonDown: onNav, label: item.why ? item.label + ' — ' + item.why : item.aria || item.label },
    key(item.label) === 'Registers' ? 'Registers' : item.label))),
    (unavailable.length > 0 || note) && h(ActionMenu, { title: 'Controls', onNav },
      note && h('div', { className: 'rp-runbar-note' }, note),
      ...unavailable.map(item => h('div', { key: item.label, className: 'rp-note' }, item.label + ': ' + item.why))));
}

/** Disassembly listing with ↑ Previous 10 above and Next 10 ↓ below (same on every debugger). */
export function CodePager({ onPrevious, onNext, canPrevious = true, canNext = true, busy, onNav, children, render }) {
  const btn = (text, onClick, enabled) => (render ? render(text, onClick, !enabled)
    : h(Btn, { disabled: busy || !enabled, onClick, onButtonDown: onNav }, text));
  return h('div', { className: 'rp-code-pager' },
    h('div', { className: 'rp-code-pager-edge' }, btn('↑ Previous 10', onPrevious, canPrevious)),
    children,
    h('div', { className: 'rp-code-pager-edge' }, btn('Next 10 ↓', onNext, canNext)));
}
