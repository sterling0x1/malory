// Shared Library list (every platform): each saved cheat/patch is one row with name, address · what it does and an
// ON/OFF pill. A switches it on/off; X opens a small menu (Go to address in Code / Memory, Rename, Export, Delete);
// B closes the menu.
import { Btn } from './kit';

const h = SP_REACT.createElement;
const { useState } = SP_REACT;

// The shell registers how to open an address in Debug › Code or Inspect (Memory) for a target.
let nav = null;
export const setLibraryNav = fn => { nav = fn; };
export const libraryGo = (target, address, where, length) => { if (nav) nav(target, address, where, length); };
export const canLibraryGo = () => Boolean(nav);

/**
 * items: [{ id, name, sub, on, state?: 'ON'|'OFF'|'STAGED', toggleDisabled?, why? }]
 * onToggle(item); menu(item) -> [{ label, onClick, disabled?, danger?, rename?: true }]; onRename(item, name)
 */
export function LibraryList({ items, busy, onNav, onToggle, menu, onRename, empty, hint = 'A on/off · X menu' }) {
  const [query, setQuery] = useState('');
  const [filterOpen, setFilterOpen] = useState(false);
  const [stars, setStars] = useState(() => {
    try { const saved = JSON.parse(localStorage.getItem('malory.stars') || '[]'); return Array.isArray(saved) ? saved : []; }
    catch { return []; }
  });
  const star = id => {
    const next = stars.includes(id) ? stars.filter(x=>x!==id) : [...stars, id].slice(-500);
    setStars(next);
    try { localStorage.setItem('malory.stars', JSON.stringify(next)); } catch {}
  };
  const visible = items.filter(x=>!filterOpen || (x.name+' '+x.sub).toLowerCase().includes(query.trim().toLowerCase()))
    .sort((a,b)=>Number(stars.includes(b.id))-Number(stars.includes(a.id)));
  const [open, setOpen] = useState('');
  const [renaming, setRenaming] = useState(false);
  const [name, setName] = useState('');
  const item = items.find(x => x.id === open) || null;
  const close = () => { setOpen(''); setRenaming(false); };
  if (!items.length) return empty || null;
  return h('div', { className: 'rp-lib' },
    h('div', { className: 'rp-lib-hint' }, h('span', null, `${items.length} saved`), h('span', null, hint)),
    h(Btn,{tone:'quiet', onButtonDown:onNav, onClick:()=>{close();setFilterOpen(!filterOpen);}},
      filterOpen?'Show all':'Search · Y to favourite'),
    filterOpen && h(DFL.TextField,{value:query,placeholder:'Name or address',onChange:e=>{close();setQuery(e.target.value);}}),
    !visible.length && h('div',{className:'rp-note'},'No matches'),
    h(DFL.Focusable, { className: 'rp-lib-rows', 'flow-children': 'column', noFocusRing: true, role: 'list' },
      ...visible.map(x => h(DFL.Focusable, {
        key: x.id, className: 'rp-lib-row' + (x.on ? ' on' : '') + (x.className ? ' ' + x.className : ''), role: 'listitem', onButtonDown: onNav,
        'aria-pressed': Boolean(x.on),
        'aria-label': `${x.name} ${x.state || (x.on ? 'ON' : 'OFF')}`,
        onOKButton: () => { if (!busy && !x.toggleDisabled) onToggle(x); },
        onClick: () => { if (!busy && !x.toggleDisabled) onToggle(x); },
        onOptionsButton: e => { e?.stopPropagation?.(); star(x.id); },
        onSecondaryButton: () => { setOpen(x.id); setRenaming(false); setName(x.name || ''); },
        onContextMenu: e => { e?.preventDefault?.(); setOpen(x.id); setRenaming(false); setName(x.name || ''); } },
      h('span', { className: 'rp-lib-text' },
        h('span', { className: 'rp-lib-name' }, (stars.includes(x.id)?'★ ':'') + (x.name || x.id)),
        h('span', { className: 'rp-lib-sub' }, x.sub || '')),
      h('span', { className: 'rp-lib-pill' + (x.on ? ' on' : '') + (x.state === 'STAGED' ? ' staged' : '') },
        x.state || (x.on ? 'ON' : 'OFF'))))),
    item && h(DFL.Focusable, { className: 'rp-lib-menu', 'flow-children': 'column', noFocusRing: true, autoFocus: true,
      onCancelButton: event=>{event?.stopPropagation?.(); if(renaming) setRenaming(false); else close();}, onButtonDown: onNav },
    h('div', { className: 'rp-lib-menu-title' }, (item.name || item.id) + ' · X menu'),
    !renaming && h(Btn,{onClick:()=>star(item.id),onButtonDown:onNav},stars.includes(item.id)?'Remove favourite':'Favourite'),
    renaming
      ? h('div', null,
        h(DFL.TextField, { value: name, onChange: e => setName(e.target.value) }),
        h(DFL.Focusable, { className: 'rp-lib-menu-row', 'flow-children': 'row', noFocusRing: true },
          h(Btn, { tone: 'primary', disabled: busy || !name.trim() || name.trim() === item.name, onButtonDown: onNav,
            onClick: () => { onRename?.(item, name.trim()); close(); } }, 'Save name'),
          h(Btn, { onButtonDown: onNav, onClick: () => setRenaming(false) }, 'Back')))
      : (menu(item) || []).filter(Boolean).map(m => h(Btn, { key: m.label, tone: m.danger ? 'danger' : undefined,
        disabled: busy || m.disabled, onButtonDown: onNav, label: m.why ? m.label + ' — ' + m.why : m.label,
        onClick: () => { if (m.rename) { setRenaming(true); return; } m.onClick?.(); if (!m.keepOpen) close(); } }, m.label)),
    h(Btn, { tone: 'quiet', onButtonDown: onNav, onClick: close }, 'Close (B)')));
}
