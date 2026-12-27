// Shared, controller-paged CPU register viewer. Only UI preferences persist across
// Quick Access remounts; register snapshots remain owned by the current debugger.
const h = SP_REACT.createElement;
const { useState, useEffect } = SP_REACT;
const pages = Object.create(null);
const visibility = Object.create(null);
export function resetHitVisibility(scope) {
  delete visibility['panel:' + scope];
  delete pages[scope];
}
export function resetRegisterViewerState() {
  for (const key of Object.keys(pages)) delete pages[key];
  for (const key of Object.keys(visibility)) delete visibility[key];
}
const PAGE_SIZE = 6;

export function sameCodeAddress(left, right) {
  if (left == null || right == null || left === '' || right === '') return false;
  try { return BigInt(left) === BigInt(right); }
  catch { return String(left).toLowerCase() === String(right).toLowerCase(); }
}

/** Place an instruction at visible index four, where preceding context exists. */
export function hitWindow(rows, address, { postAccessStop = false } = {}) {
  const stop = Array.isArray(rows) ? rows.findIndex(row => sameCodeAddress(row.address, address)) : -1;
  const hit = postAccessStop && stop > 0 ? stop - 1 : stop;
  return { hitAddress: hit >= 0 ? rows[hit].address : '',
    pageStart: Math.max(0, hit - 4), candidate: postAccessStop && stop > 0 };
}

export function usePersistentRegisterVisibility(scope, initiallyOpen = true) {
  const [current, setCurrent] = useState(() => ({ scope, open: visibility[scope] ?? initiallyOpen }));
  const open = current.scope === scope ? current.open : visibility[scope] ?? initiallyOpen;
  const setOpen = next => {
    const updated = Boolean(typeof next === 'function' ? next(open) : next);
    visibility[scope] = updated;
    setCurrent({ scope, open: updated });
  };
  return [open, setOpen];
}

function formatValue(raw) {
  const value = String(raw ?? '');
  // Partly known values: unknown hex digits are "?" (e.g. only the low 32 bits of a 64-bit register are proven).
  const partial = /^\s*(0x[0-9a-f?]*\?[0-9a-f?]*)(?:\s*·\s*(.*))?\s*$/i.exec(value);
  if (partial) return { hex: '0x' + partial[1].slice(2).toUpperCase(), decimal: (partial[2] || '').trim() || '—' };
  const match = /^\s*(0x[0-9a-f]+|[0-9]+)(?:\s*·\s*(.*))?\s*$/i.exec(value);
  if (!match) return { hex: value, decimal: '—' };
  try {
    const number = BigInt(match[1]);
    const decimal = number.toString(10);
    const extra = (match[2] || '').trim();
    const remainder = extra === decimal ? '' : extra.startsWith(decimal + ' · ')
      ? extra.slice(decimal.length + 3) : extra;
    return { hex: '0x' + number.toString(16).toUpperCase().padStart(/^0x/i.test(match[1]) ? match[1].length - 2 : 1, '0'),
      decimal: decimal + (remainder ? ' · ' + remainder : '') };
  } catch { return { hex: value, decimal: '—' }; }
}

/** Arrays of [name,value], { registers: ... } and plain register maps are accepted. */
export function RegisterViewer({ registers, title = 'CPU registers', scope = 'default', onButtonDown, onEdit, sampleKey=scope, revision }) {
  const source = registers?.registers || registers;
  const rows = Array.isArray(source) ? source : source && typeof source === 'object' ? Object.entries(source) : [];
  const [history] = useState(()=>({key:null,entries:[]}));
  const [base,setBase]=useState(null);
  const [compare,setCompare]=useState(false);
  const [only,setOnly]=useState(false);
  const [offset,setOffset]=useState(0);
  const [message,setMessage]=useState('');
  // Reusing a rendered snapshot (e.g. paging the table) needs no serialization.
  const fingerprint = history.source === source && history.revision === revision && history.key === sampleKey
    ? history.fingerprint : JSON.stringify([revision, rows]);
  Object.assign(history,{source, revision, fingerprint});
  if(history.key!==sampleKey){history.key=sampleKey;history.entries=[];}
  const entries=history.entries;
  if(rows.length && entries[0]?.fingerprint!==fingerprint){
    entries.unshift({key:sampleKey,fingerprint,values:new Map(rows.map(([k,v])=>[k,String(v)]))});
    if(entries.length>8)entries.pop();
  }
  const pin=base?.key===sampleKey?base:null;
  const distance = Math.min(offset, Math.max(0, entries.length-2));
  const prior=pin||entries[Math.min(1+distance,entries.length-1)];
  const old=prior?.values || new Map();
  const changed=new Set(rows.filter(([k,v])=>old.has(k)&&old.get(k)!==String(v)).map(([k])=>k));
  const comparing=compare && !!prior && (entries.length>1 || !!pin);
  const shown=comparing&&only?rows.filter(([k])=>changed.has(k)):rows;
  const cmd=(label,onClick,disabled=false)=>h(DFL.DialogButton,{className:'rp-btn quiet',onButtonDown,onClick,disabled},label);
  const togglePin=e=>{e?.stopPropagation?.();setBase(pin?null:entries[0]);setOffset(0);setCompare(true);setOnly(false);setPage(0);};
  const [expanded, setExpanded] = usePersistentRegisterVisibility('panel:' + scope);
  const count = shown.length;
  const [page, setPage] = useState(() => pages[scope] || 0);
  const lastPage = Math.max(0, Math.ceil(count / PAGE_SIZE) - 1);
  const current = Math.max(0, Math.min(page, lastPage));
  const start = current * PAGE_SIZE;
  useEffect(() => { setPage(pages[scope] || 0); }, [scope]);
  const changePage = next => { const value = Math.max(0, Math.min(lastPage, next)); pages[scope] = value; setPage(value); };
  if (!rows.length) return null;
  const collapse = event => {
    event?.stopPropagation?.();
    if (compare) { setCompare(false); setOnly(false); setOffset(0); setPage(0); return; }
    setExpanded(false);
    event?.currentTarget?.querySelector?.('[aria-expanded]')?.focus?.();
  };
  return h(DFL.Focusable, { noFocusRing:true,'flow-children':'column',onCancelButton:expanded?collapse:undefined,
    className: 'rp-hit-reg-panel' + (onEdit ? ' rp-register-editable' : ''), 'aria-label': title },
    h(DFL.DialogButton, { className: 'rp-btn quiet', onButtonDown, 'aria-expanded': expanded,
      onClick: () => setExpanded(!expanded), title }, (expanded ? '▾ ' : '▸ ') + title +
      (changed.size ? ' · ' + changed.size + ' changed' : '')),

    expanded && !onEdit && h(DFL.Focusable,{className:'rp-compare','flow-children':'column',noFocusRing:true,onOptionsButton:togglePin},
      h('div',{className:'rp-compare-actions'},
        cmd(compare?'Hide comparison':'Compare',()=>{setCompare(!compare);setPage(0);}),
        cmd(pin?'Clear baseline':'Y · Pin baseline',togglePin)),
      compare && h('div',null,
        h('div',{className:'rp-note'},pin?'Pinned → current':entries.length>1?'Earlier → current · '+distance+1+' snapshots back':'Waiting for another snapshot.'),
        !pin && entries.length>2 && h('div',{className:'rp-compare-actions'},
          cmd('‹ Older',()=>setOffset(distance+1),distance>=entries.length-2),cmd('Newer ›',()=>setOffset(distance-1),distance===0)),
        comparing && cmd(only?'Show all registers':'Changed only',()=>{setOnly(!only);setPage(0);}),
        cmd('Copy snapshot',async()=>{try{await navigator.clipboard.writeText(rows.map(([k,v])=>k+' '+v).join('\n'));setMessage('Copied');}catch{setMessage('Clipboard unavailable');}}),
        message && h('div',{role:'status'},message))),
    !count && expanded && h('div',{className:'rp-note'},'No changed registers'),
    expanded && h('div', { className: 'rp-hit-reg-head', 'aria-hidden': true },
      h('span', null, 'Reg'), h('span', null, comparing?'Before':'Hex'), h('span', null, comparing?'Current':'Decimal / flags')),
    expanded && h('div', { className: 'rp-register-list' },
      ...shown.slice(start, start + PAGE_SIZE).map(([key, raw], index) => {
        const { hex, decimal } = formatValue(raw);
        const before = old.has(key) ? formatValue(old.get(key)) : null;
        const display = value => value.decimal === '—' ? value.hex : value.decimal;
        return h('div', { key: String(key) + ':' + index, className: 'rp-register-line', 'data-changed': changed.has(key) },
          h('strong', null, String(key)),
          h('span', { className: 'rp-reg-hex', title: hex }, comparing ? (before?display(before):'—') : hex),
          h('span', { className: 'rp-reg-dec', title: decimal }, comparing && decimal === '—' ? hex : decimal),
          onEdit && h(DFL.DialogButton, { className: 'rp-reg-edit-btn', onButtonDown,
            onClick: () => onEdit(String(key), hex, raw) }, 'Edit'));
      })),
    expanded && count > PAGE_SIZE && h(DFL.Focusable,
      { className: 'rp-hit-reg-pager', 'flow-children': 'row', noFocusRing: true,
        role: 'group', 'aria-label': 'Page watchpoint registers' },
      h(DFL.DialogButton, { className: 'rp-hit-page-btn', disabled: current === 0,
        onButtonDown, onClick: () => changePage(current - 1) }, '↑ Prev'),
      h('span', { className: 'rp-hit-reg-count', 'aria-live': 'polite' },
        `${start + 1}–${Math.min(start + PAGE_SIZE, count)} / ${count}`),
      h(DFL.DialogButton, { className: 'rp-hit-page-btn', disabled: current === lastPage,
        onButtonDown, onClick: () => changePage(current + 1) }, 'Next ↓')));
}
