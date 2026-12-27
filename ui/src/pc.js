import { useWatchPoll, useHitSelection, HitCard, HitInstruction, HitValue } from './hit-card.js';
// PC (x86-64) Debug on the shared Watch / Code / Patches layout (0.9.4-alpha.70), the same screens as the emulator
// debuggers (psp.js is the model), over RegLatch through malory_pc_debug.py: watches that keep collecting hits
// grouped by their verified writer, the full Keystone x86-64 assembler, live edits, the code cave for shared
// instructions, and module-relative saved patches.
import { callable, GamepadButton, MaloryExtension } from './engine.js';
import { shortIdea } from './instruction-hints.js';
import { QuickActions, PatchStep, EditorTools, PatchFooter, Btn, Grid, Label, Note, Seg, Status, DebugTabs, ActionMenu } from './kit';
import { RunBar, CodePager } from './run-bar.js';
import { RegisterViewer } from './register-viewer.js';
import { LibraryList, libraryGo, canLibraryGo } from './library-list.js';

import { WatchSummary } from './watch-summary.js';
const h = SP_REACT.createElement;
const { useState, useEffect, useRef } = SP_REACT;
const debugRpc = callable('malory_pc_debug');
const x86Arm64Idea = text => MaloryExtension.x86Arm64Idea(text);

let queued = null;
export const queuePc = target => { queued = { ...target, nonce: Date.now() }; };
const fresh = () => ({ bits:64, page: 'watch', address: '', watchAddress: '', length: 4, mode: 'write', code: null, select: '', hit: '', hitRegs: null });
const cache = fresh();
export const pcClassic = { on: false };
const triggersSeen = new WeakSet();
let pcTriggerHandler = null;
export const pcTrigger = event => { if (!pcTriggerHandler) return false; pcTriggerHandler(event); return true; };
export function resetPcState() { queued = null; pcClassic.on = false; Object.assign(cache, fresh()); }

const PAGES = [{ id: 'watch', label: 'Watch' }, { id: 'code', label: 'Code' }];
const LENGTHS = [{ id: '1', label: '1 B' }, { id: '2', label: '2 B' }, { id: '4', label: '4 B' }, { id: '8', label: '8 B' }];
const MODES = [{ id: 'write', label: 'Writes' }, { id: 'access', label: 'Reads + writes' }];
const ADDRESS = /^(0x)?[0-9a-f]{1,16}$/i;
const big = text => { try { return BigInt(/^0x/i.test(text) ? text : '0x' + text); } catch { return null; } };
const hex = n => '0x' + BigInt.asUintN(64, n).toString(16).toUpperCase();
const back = (at, bytes) => { const n = big(at); return n == null ? at : hex(n > BigInt(bytes) ? n - BigInt(bytes) : 0n); };
const sameAt = (a, b) => { const x = big(String(a || '')), y = big(String(b || '')); return x != null && y != null && x === y; };
const spaced = text => (String(text || '').match(/.{1,2}/g) || []).join(' ') || '—';
const CAVE_REGS = /^r(ax|bx|cx|dx|si|di|bp|8|9|1[0-5])$/i;

function useRunner() {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const run = async (action, args = {}, done, quiet) => {
    if (!quiet) setBusy(true);
    try {
      const reply = await debugRpc(action, args);
      if (!alive.current) return null;
      if (!reply?.ok) throw Error(String(reply?.error || 'The PC debugger did not answer'));
      done?.(reply.result);
      return reply.result;
    } catch (error) { if (alive.current) setNotice(String(error?.message || error)); return null; }
    finally { if (alive.current && !quiet) setBusy(false); }
  };
  return { busy, notice, setNotice, run };
}

export function PcDebug({ onNav, onClassic }) {
  const { busy, notice, setNotice, run } = useRunner();
  const [registerRequest, setRegisterRequest] = useState(0);
  const [page, setPageState] = useState(() => {
    if (queued) {
      const q = queued; queued = null;
      const at = big(String(q.address || ''));
      if (at != null) {
        if (q.page === 'code') { cache.address = hex(at); cache.select = hex(at); cache.code = null; cache.page = 'code'; }
        else { cache.watchAddress = hex(at); cache.length = [1, 2, 4, 8].includes(q.length) ? q.length : 4;
          cache.watchNonce = (cache.watchNonce || 0) + 1; cache.page = 'watch'; }
      }
    }
    return cache.page;
  });
  const [status, setStatus] = useState(null);
  const [layout, setLayout] = useState('');
  const setPage = p => { cache.page = p; setPageState(p); };
  const loadStatus = quiet => void run('status', {}, setStatus, quiet);
  useEffect(() => loadStatus(), []);
  const navRef = useRef(null);
  useEffect(() => { const handler = e => navRef.current?.(e); pcTriggerHandler = handler;
    return () => { if (pcTriggerHandler === handler) pcTriggerHandler = null; }; }, []);
  const nav = event => {
    const button = event?.detail?.button;
    if (button === GamepadButton.TRIGGER_LEFT || button === GamepadButton.TRIGGER_RIGHT) {
      event.stopPropagation?.();
      if (event?.detail?.is_repeat || triggersSeen.has(event)) return;
      triggersSeen.add(event);
      const ids = PAGES.map(p => p.id);
      const at = Math.max(0, ids.indexOf(cache.page));
      setPage(ids[(at + (button === GamepadButton.TRIGGER_RIGHT ? 1 : ids.length - 1)) % ids.length]);
      return;
    }
    onNav?.(event);
  };
  navRef.current = nav;
  const control = action => void run(action, {}, r => { setStatus(r); setNotice(''); });
  return h('div', null,
    h(Status, { tone: busy ? 'busy' : undefined },
      status ? `${status.title} · PID ${status.pid} · ${status.attached ? (status.paused ? 'paused' : 'debugger attached') : 'not attached'}`
        : busy ? 'Connecting…' : 'Bind the PC game in Find, then open Debug.'),
    h(DebugTabs, { value: page, onChange: setPage, onNav: nav }),
    h(RunBar, { onNav: nav, items: [
      status?.paused ? { label: 'Continue', disabled: busy, onClick: () => control('continue') }
        : { label: 'Pause', disabled: busy || !status, onClick: () => control('pause') },
      { label: 'Step', disabled: busy || !status?.paused, onClick: () => control('step') },
      { label: 'Registers', disabled: busy || !status, onClick: () => { setPage('code'); setRegisterRequest(n => n + 1); } },
    ], note: 'Pause stops every game thread; Continue lets it run. Live edits stay until Undo or a game restart.' }),
    notice && h(Note, null, notice),
    page === 'watch' && h(WatchPage, { key: 'watch' + (cache.watchNonce || 0), onNav: nav, run, busy, setNotice,
      goCode: (at, regs, verified, label) => { cache.hitLabel = label || (verified ? 'HIT' : 'UNCONFIRMED'); cache.address = at; cache.select = at; cache.hit = at; cache.hitRegs = verified ? regs || null : null;
        cache.code = null; setPage('code'); } }),
    page === 'code' && h(CodePage, { registerRequest, onNav: nav, run, busy, notice, setNotice,
      goWatch: at => { cache.watchAddress = at; cache.watchNonce = (cache.watchNonce || 0) + 1; setPage('watch'); } }),
    h(ActionMenu, { title: 'Diagnostics', onNav: nav },
      h(Grid, { cols: 2 },
        h(Btn, { disabled: busy || !status?.attached, onButtonDown: nav, onClick: () => control('detach') }, 'Detach debugger'),
        h(Btn, { disabled: busy, onButtonDown: nav, onClick: () => loadStatus() }, 'Refresh status'),
        h(Btn, { disabled: busy || !status, onButtonDown: nav, onClick: () => void run('layout', {}, r => setLayout(r.text)) }, 'Memory layout'),
        onClassic && h(Btn, { tone: 'quiet', disabled: busy, onButtonDown: nav, onClick: onClassic }, 'Old PC debugger')),
      layout && h('div', { className: 'rp-card' },
        h(Label, null, 'Memory layout'),
        h('pre', { className: 'rp-mono', style: { whiteSpace: 'pre-wrap', fontSize: 10, margin: 0 } }, layout),
        h(Btn, { onButtonDown: nav, onClick: () => { try { navigator.clipboard.writeText(layout).then(() => setNotice('Copied'), () => setNotice('Clipboard unavailable')); } catch { setNotice('Clipboard unavailable'); } } }, 'Copy')),
      h(Note, null, 'Old PC debugger opens the previous screen (pointer tools, trace) until this one covers everything. ' +
        'Reset in Debug brings you back here.')));
}

function WatchPage({ onNav, run, busy, setNotice, goCode }) {
  const [address, setAddress] = useState(cache.watchAddress);
  const [length, setLength] = useState(cache.length);
  const [mode, setMode] = useState(cache.mode);
  const [watch, setWatch] = useWatchPoll(done => run('watch_hits', {}, done, true), 700);
  const [engine, setEngine] = useState(cache.watchEngine || 'kernel');
  const [pick, setPick] = useState('');
  const valid = ADDRESS.test(address.trim());
  const running = Boolean(watch?.running);
  const {site,pinned,toggle}=useHitSelection(watch,pick);
  return h('div', null,
    h(Label, null, 'Address to watch'),
    h(DFL.TextField, { value: address, placeholder: '0x7F12A3B40', onChange: e => { setAddress(e.target.value); cache.watchAddress = e.target.value; } }),
    h(QuickActions, null,
      h(Btn, { tone: 'primary', disabled: busy || !valid, onButtonDown: onNav,
        onClick: () => { setNotice(''); setPick(''); void run('watch_start', { address: address.trim(), length, mode, engine }, r => setWatch(r.watch)); } },
      running ? 'Restart watch' : 'Start watch'),
      h(Btn, { disabled: busy || !running, onButtonDown: onNav, onClick: () => void run('watch_stop', {}, r => setWatch(r.watch)) }, 'Stop')),
    h(Seg, { options: LENGTHS, value: String(length), onChange: v => { setLength(+v); cache.length = +v; }, onButtonDown: onNav, label: 'Watch size' }),
    h(Seg, { options: MODES, value: mode, onChange: v => { setMode(v); cache.mode = v; }, onButtonDown: onNav, label: 'Watch kind' }),
    h(Seg, { options: [{ id: 'kernel', label: 'Kernel (smooth)' }, { id: 'debugger', label: 'Debugger (can lag)' }],
      value: engine, onChange: v => { setEngine(v); cache.watchEngine = v; }, onButtonDown: onNav, label: 'Watch engine' }),
    !valid && address && h(Note, null, 'Enter a 0x… address (from Find or Memory).'),
    watch && (!sameAt(watch.address,address) || Number(watch.length)!==length || watch.mode!==mode) &&
      h(Note,null,'Results below belong to the previous watch. Start a new watch to use these settings.'),
    watch && h('div', { className: 'rp-card rp-hit-list' },
      h(Label, null, `${watch.address} · ${watch.length} B · ${watch.mode === 'write' ? 'writes' : 'reads + writes'} · ${watch.hits.toLocaleString()} hit${watch.hits === 1 ? '' : 's'} · ${running ? 'running ' + watch.elapsed + ' s' : 'stopped'}`),
      watch.engine && h(Note, null, 'Captured via ' + (watch.engine === 'kernel' ? 'Kernel' : 'Debugger') +
        (watch.engine !== engine ? ' · next start requests ' + (engine==='kernel'?'Kernel':'Debugger') : '')),
      watch.note && h(Note, null, watch.note),
      watch.stats?.mode && h(ActionMenu,{title:'Capture details',onNav},
        h(Note,null,`${watch.stats.mode} · ${watch.stats.events} events · ${watch.stats.traps} traps · ${watch.stats.game} game samples · ${watch.stats.lost} lost`)),
      watch.ended && h(Note, null, watch.ended),
      watch.skipped > 0 && h(Note, null, `${watch.skipped} hit${watch.skipped === 1 ? '' : 's'} on neighbouring bytes of the watched window left out.`),
      h(WatchSummary,{key:watch.address,watch,onNav,onPick:id=>setPick(id)}),
      !watch.sites.length && h(Note, null, running ? 'Waiting for the game to touch this value… keep playing.' : 'No hits.'),
      h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column' },
        ...watch.sites.map(s => h(DFL.Focusable, { key: s.id, onButtonDown: onNav,
          className: 'rp-unified-result-row' + (s.id === pick ? ' selected' : ''),
          'aria-selected':s.id===pick, onOptionsButton:e=>{setPick(s.id);toggle(e,s);}, onClick: () => setPick(s.id === pick ? '' : s.id), onOKButton: () => setPick(s.id === pick ? '' : s.id),
          onSecondaryButton:()=>goCode(s.pc,s.registers,s.verified), actionDescriptionMap: { [GamepadButton.OPTIONS]:pinned && s.id===pick?'Follow latest':'Pin hit', [GamepadButton.SECONDARY]:s.verified?'Edit in Code':'View PC', [GamepadButton.OK]: 'Details' } },
          h('span', { className: 'rp-unified-result-address' }, s.pc),
          h('span', { className: 'rp-unified-result-value rp-mono' }, (s.verified ? '✓ ' : '? ') + (s.access ? s.access+' · ' : '') + (s.instruction || '…')),
          h('span', { className: 'rp-unified-result-previous' }, `${s.count}×`)))),
      watch.dropped > 0 && h(Note, null, `${watch.dropped} hits from other code places were counted but not listed.`)),
    site && h(HitCard, { key:site.id,onNav,watch,site,pinned,toggle, onClose:()=>setPick('') },
      h(Label, null, `${site.pc} · ${site.count.toLocaleString()} hit${site.count === 1 ? '' : 's'}` + (site.module ? ` · ${site.module}+${site.module_offset}` : '')),
      site.verified ? h(HitInstruction, {pc:site.pc,text:site.instruction,onNav,open:()=>goCode(site.pc, site.registers, true)})
        : h(Btn,{onButtonDown:onNav,onClick:()=>goCode(site.pc,null,false)},'View unconfirmed PC · '+site.pc),
      site.note && h(Note, null, site.note),
      site.candidates?.length > 0 && h(ActionMenu,{title:'Possible instructions',onNav},
        ...site.candidates.map(c=>h('div',{key:c.address},
          h(HitInstruction,{pc:c.address,text:c.mnemonic,onNav,
            open:()=>goCode(c.address,null,false,'CANDIDATE')}),
          c.effective && h(Note,null,c.access+' · '+c.width+' B at '+c.effective+
            (sameAt(c.effective,watch.address) && c.width===watch.length?' · same range':' · overlaps'))))),
      site.stop_rip && !sameAt(site.stop_rip, site.pc) && h(Note, null, `The CPU stopped at ${site.stop_rip}, after the possible access.`),
      h(HitValue,site),
      Array.isArray(site.registers) && site.registers.length > 0 &&
        h(RegisterViewer, { registers: site.registers,revision:site.count,sampleKey:watch.address+'-'+site.id, title: 'Registers at the last hit (hex · decimal)', scope: 'pc-hit', onButtonDown: onNav }),
      h(Grid, { cols: 2 },
        h(Btn, { disabled: busy || !canLibraryGo(), onButtonDown: onNav, onClick: () => libraryGo('native', watch.address, 'memory') }, 'Value in Memory'),
        h(Btn, { tone: 'quiet', onButtonDown: onNav, onClick: () => setPick('') }, 'Close'))),
    h(Note, null, 'Kernel samples while the game runs. Debugger pauses a thread on each hit. ✓ means the address matched. ? means the instruction is unresolved.'));
}

function Field({ title, value, onChange, hint }) {
  return h('div', { className: 'rp-field' },
    h('label', { className: 'rp-field-label' }, title),
    h(DFL.TextField, { value, placeholder: hint || '', onChange: e => onChange(e.target.value) }));
}

// Only suggest simple base+displacement operands. Indexed operands need review.
const caveGuess = text => {
  const m = /\[\s*(r\w+)\s*(?:[+-]\s*(?:0x[\da-f]+|\d+))?\s*\]/i.exec(text || '');
  if (!m || /^rbp$/i.test(m[1]) || !CAVE_REGS.test(m[1])) return '';
  const reg = m[1].toLowerCase();
  // A post-hit destination may have overwritten the base register.
  const dest = String(text).trim().split(/\s+/)[1]?.replace(',','').toLowerCase();
  return [reg, reg.replace(/^r/, 'e'), reg+'d', reg.slice(1)].includes(dest) ? '' : reg;
};

function CavePanel({ row, regs, onNav, run, busy, done }) {
  const guess = caveGuess(row.text);
  const captured = reg => String((regs || []).find(([k]) => k.toLowerCase() === reg)?.[1] || '').split(' ')[0];
  const [form, setForm] = useState({ register: guess, match: 'address', value: captured(guess), when: 'match' });
  const [plan, setPlan] = useState(null);
  const [manual, setManual] = useState(!captured(guess));
  const set = patch => { setPlan(null); setForm(old => ({ ...old, ...patch })); };
  const { register, match, value, when } = form;
  const ok = ADDRESS.test(value) && big(value) > 0n && CAVE_REGS.test(register);
  const subject = match === 'type' ? 'objects of this type' : 'this object';
  const scope = when === 'match' ? 'Skip for ' + subject + ' only.' : 'Run for ' + subject + ' only. Skip for everyone else.';
  return h('div', { className: 'rp-cave-flow' },
    h(Label, null, 'Patch for one object (code cave)'),
    h(Note, null, 'Skip this instruction for selected objects. For longer code, use Replace → Auto fit.'),
    h('div', {className:'rp-mono rp-plan-line'}, row.text),
    h(Label, null, '1 · Identify the object'),
    !manual && h(Note, null, 'Suggested from the watch hit · '+register.toUpperCase()+' = '+value+'. Check the base address.'),
    manual && h(SP_REACT.Fragment, null,
      h(Field, { title: 'Base register', value: register, hint: 'e.g. rbx', onChange: t => {
        const reg = t.trim().toLowerCase(); set({register: reg, value: captured(reg)});
      }}),
      h(Field, { title: 'Object base address (hex)', value, hint: '0x…', onChange: t => set({ value:t.trim() }) }),
      !ok && h(Note, null, 'Enter the register and its value, or open a verified watch hit to fill them in.')),
    !manual && h(Btn, {tone:'quiet',disabled:busy,onButtonDown:onNav,onClick:()=>{setPlan(null);setManual(true);}},'Change object'),
    h(Label, null, '2 · Choose who skips it'),
    h(Seg, {options:[{id:'match',label:match==='type'?'This type':'This object'},{id:'other',label:'Everyone else'}],
      value:when, disabled:busy, onButtonDown:onNav, onChange:v=>set({when:v}),label:'Who skips the instruction'}),
    h(ActionMenu,{title:'Advanced matching',onNav},
      h(Seg,{options:[{id:'address',label:'One address'},{id:'type',label:'Same type'}],
        value:match, disabled:busy,onButtonDown:onNav,onChange:v=>set({match:v}),label:'How to identify objects'}),
      h(Note,null,'Same type compares the first eight bytes of each object. Use only if they identify its type.')),
    h(Label, null, '3 · Review'),
    h(Note, null, scope),
    plan && h(Note,null, register.toUpperCase()+' = '+value+' · '+plan.size+' bytes moved automatically'),
    plan && h('div',{className:'rp-plan-box'},
      h('div',{className:'rp-plan-line'},'Conditional · '+plan.removed[0].text),
      ...plan.removed.slice(1).map(x=>h('div',{key:x.address,className:'rp-plan-line'},'Always runs · '+x.text)),
      h(Note,null,'Resumes at '+plan.resume+'. Applying stops the watch. Undo patch restores the original code.')),
    h(Btn,{tone:'primary',disabled:busy || !ok,onButtonDown:onNav,onClick:()=> plan
      ? run('cave_apply',{address:row.address,register,match,value:hex(big(value)),when,planId:plan.planId},done)
      : run('plan',{address:row.address,expected:row.bytes,bits:64,kind:'cave'},setPlan)},
      plan ? 'Apply code cave' : 'Preview code cave'));
}

function RangeReview({ plan }) {
  const n = plan.removed.length;
  return h('div',{className:'rp-plan-box'},
    h(Label,null, n+' instruction'+(n===1?'':'s')+' · '+plan.size+' bytes'),
    h(Note,null, plan.used ? plan.used+' replacement bytes + '+plan.padding+' NOP'+(plan.padding===1?'':'s') : 'Fill all '+plan.size+' bytes with NOPs'),
    ...plan.removed.map(r=>h('div',{className:'rp-plan-line rp-mono',key:r.address},'− '+r.address+' · '+r.text+' ('+r.size+' B)')),
    ...plan.rows.map(r=>h('div',{className:'rp-plan-line rp-mono rp-plan-new',key:'new'+r.address},'+ '+r.text)),
    h('div',{className:'rp-plan-line rp-mono'},spaced(plan.hex)),
    h(Note,null,'Next address · '+plan.resume),
    n>1 && h('div',{className:'rp-plan-warning'},'All listed originals will be removed. Pause the game and check for branches into this range before applying.'));
}

function CodePage({ registerRequest, onNav, run, busy, notice, setNotice, goWatch }) {
  const [address, setAddress] = useState(cache.address);
  const [view, setView] = useState(cache.code);
  const [selected, setSelected] = useState(() => { const at = cache.select; cache.select = ''; return at; });
  const [hit] = useState(() => cache.hit || '');
  const [mode, setMode] = useState('assembly');
  const [text, setText] = useState('');
  const [preview, setPreview] = useState(null);
  const [name, setName] = useState('');
  const [trail, setTrail] = useState([]);
  const [saved, setSaved] = useState([]);
  const [live, setLive] = useState([]);
  const [registers, setRegisters] = useState(null);
  const [cave, setCave] = useState(false);
  const [bits,setBits] = useState(cache.bits || 64);
  const [count,setCount] = useState(0);
  const range = n => { setCount(n); setPreview(null); setNotice(''); };
  const liveAt = at => live.find(e => sameAt(e.address, at));
  const load = (at, quiet, before, width=bits) => {
    if (!ADDRESS.test(String(at || '').trim())) { setNotice('Enter a 0x… instruction address'); return; }
    cache.address = at.trim();
    void run('disassemble', { address: at.trim(), bits:width, count: 10, before: Boolean(before) }, r => { setView(r); cache.code = r; setAddress(r.address); }, quiet);
  };
  const loadSaved = () => void run('patch_list', {}, r => setSaved(r.patches || []), true);
  useEffect(() => { if (cache.address && (!view || view.address !== cache.address)) load(cache.address); loadSaved();
    void run('live_list', {}, r => setLive(r.live?.edits || []), true); }, []);
  const rows = view?.rows || [];
  const row = rows.find(r => sameAt(r.address, selected)) || null;
  const savedAt = at => saved.find(p => sameAt(p.live_address || p.address, at));
  const textOf = r => (mode === 'hex' ? r.bytes : r.text);
  useEffect(() => { setCount(0); setPreview(null); setCave(false); setText(row ? textOf(row) : ''); setName(row ? savedAt(row.address)?.name || '' : ''); },
    [selected, row ? row.address : '', row?.bytes, bits]);
  const choose = r => setSelected(sameAt(r.address, selected) ? '' : r.address);
  const reload = () => { if (view) load(view.address, true); };
  const afterLive = r => { setNotice(r.note); setPreview(null); setLive(r.live?.edits || []); reload(); };
  const typed = () => (mode === 'hex' ? { hex: text } : { text });
  const planEdit = kind => {
    setNotice('');
    return run('plan',{address:row.address, expected:row.bytes, bits, count, kind, ...typed()},
      result=>setPreview({...result, draft:text, mode, bytes:row.bytes, bits, count}));
  };
  const previewHere = preview && preview.bits===bits && preview.count===count && preview.draft === text && preview.mode === mode && preview.bytes === row?.bytes && sameAt(preview.address, row?.address);
  const copy = value => { try { navigator.clipboard.writeText(value).then(() => setNotice('Copied to clipboard'), () => setNotice('Clipboard unavailable')); } catch { setNotice('Clipboard unavailable'); } };
  const follow = target => { setTrail(t => [...t, view.address]); setSelected(target); load(target); };

  const editor = r => {
    const idea = x86Arm64Idea(r.text);
    const kept = savedAt(r.address);
    const rangeCount = count || (previewHere ? preview.removed.length : 1);
    const liveEdit = liveAt(r.address);
    return h(DFL.Focusable, { className: 'rp-arm64-detail rp-disasm-editor', 'flow-children': 'column', noFocusRing: true,
      onCancelButton: e => { e?.stopPropagation?.(); setSelected(''); },
      onSecondaryButton: () => setSelected(''), actionDescriptionMap: { [GamepadButton.SECONDARY]: 'Close menu' } },
      h('div', { className: 'rp-pointer-note rp-mono' }, `Bytes ${spaced(r.bytes)} · ${r.size} byte${r.size === 1 ? '' : 's'}` + (kept ? ` · saved patch "${kept.name}"` : '')),
      liveEdit && h(Note, null, liveEdit.kind === 'cave' ? `Code cave live at ${liveEdit.cave} · moved ${(liveEdit.moved || []).join('; ')}`
        : `Live edit active · original ${spaced(liveEdit.before)}`),
      !liveEdit && bits === 64 && h(Seg, {
        options:[{id:'edit',label:'Replace'},{id:'cave',label:'Code Cave'}], value:cave?'cave':'edit',
        onChange:v=>{ setCave(v==='cave'); setPreview(null); setNotice(''); },disabled:busy,onButtonDown:onNav,label:'Edit type'}),
      cave && !liveEdit ? h(CavePanel, { key:r.address, row: r, regs: sameAt(r.address, hit) ? cache.hitRegs : null, onNav, run, busy,
        done: res => { setCave(false); afterLive(res); } }) :
      h(SP_REACT.Fragment,null,
        !liveEdit && h(SP_REACT.Fragment,null,
          h(Seg, { options: [{ id: 'assembly', label: 'Assembly' }, { id: 'hex', label: 'Opcode hex' }], value: mode,
            onChange: v => { setMode(v); setPreview(null); setText(v === 'hex' ? r.bytes : r.text); }, disabled: busy, onButtonDown: onNav, label: 'Patch input format' }),
          h(Field, { title: mode === 'hex' ? 'Replacement bytes (hex)' : 'Replacement code',
            value: text, hint: mode === 'hex' ? '90' : 'nop', onChange: v => { setText(v); setPreview(null); } }),
          h(Grid,{cols:3},
            h(Btn,{pressed:!count,disabled:busy,onButtonDown:onNav,onClick:()=>range(0)},'Auto fit'),
            h(Btn,{disabled:busy || rangeCount<=1,onButtonDown:onNav,onClick:()=>range(rangeCount-1)},'− 1 row'),
            h(Btn,{disabled:busy || rangeCount>=8,onButtonDown:onNav,onClick:()=>range(rangeCount+1)},'+ 1 row')),
          h(Note,null,count ? 'Replace exactly '+count+' instructions. Spare bytes become NOPs.' : 'Use the fewest whole instructions that fit. Spare bytes become NOPs.'),
          previewHere && h(RangeReview,{plan:preview})),
        h(QuickActions, null,
          h(PatchStep, { live: liveEdit, ready: previewHere, disabled: busy, empty: !text.trim() && !previewHere, onNav,
            preview: () => planEdit(mode),
            apply: () => run('live_apply', { address:r.address, planId:preview.planId }, afterLive),
            undo: () => run('live_undo', { address: r.address }, afterLive) }),
          !liveEdit && (previewHere
            ? h(Btn,{disabled:busy,onButtonDown:onNav,onClick:()=>setPreview(null)},'Cancel preview')
            : h(Btn,{disabled:busy,onButtonDown:onNav,onClick:()=>planEdit('nop')},'Preview NOP')))),
      notice && h(Note, null, notice),
      h(EditorTools, { onNav },
        h(Grid, { showAll: true },
          h(Btn, { onButtonDown: onNav, onClick: () => goWatch(r.address) }, 'Send to Watch'),
          h(Btn, { onButtonDown: onNav, onClick: () => copy(r.address) }, 'Copy address'),
          h(Btn, { onButtonDown: onNav, onClick: () => copy(r.text) }, 'Copy instruction'),
          r.target && h(Btn, { disabled: busy, onButtonDown: onNav, onClick: () => follow(r.target) }, 'Follow branch'),
          trail.length > 0 && h(Btn, { disabled: busy, onButtonDown: onNav,
            onClick: () => { const to = trail[trail.length - 1]; setTrail(t => t.slice(0, -1)); setSelected(''); load(to); } }, 'Back')),
        idea && h('div', { className: 'rp-pointer-note' }, 'arm64: ', idea.op, ' — ', idea.note.replace(/\.$/, ''), ' (idea only, not patchable)'),
        h(Note, null, 'Auto fit replaces consecutive instructions, up to 8 rows or 32 bytes. Save as patch keeps the whole edit in Library. Code caves are temporary.')),
      !cave && liveEdit?.kind !== 'cave' &&
      h(PatchFooter, null,
        h(Field, { title: 'Patch name (optional)', value: name, hint: 'e.g. Infinite health', onChange: setName }),
        h(Btn, { tone: 'primary', disabled: busy || (!previewHere && !liveEdit), onButtonDown: onNav,
          onClick: () => void run('patch_save', { address: r.address, name: name.trim() || undefined,
            ...(liveEdit ? { live:true } : { planId:preview.planId }) },
          res => { setNotice(res.note); setSaved(res.patches || []); }) }, 'Save as patch')));
  };

  useEffect(() => { if (registerRequest) void run('registers', {}, r => { setRegisters(r.registers); setNotice(r.note); }); }, [registerRequest]);

  return h('div', null,
    h(Label, null, 'Disassembler'),
    h(Field, { title: 'Instruction address', value: address, hint: '0x140001000', onChange: v => setAddress(v.trim()) }),
    h(Grid, { cols: 2 },
      h(Btn, { tone: 'primary', disabled: busy, onButtonDown: onNav, onClick: () => { setTrail([]); setSelected(''); load(address); } }, 'Disassemble'),
      h(Btn, { disabled: busy || !hit, onButtonDown: onNav,
        onClick: () => { setTrail([]); setSelected(hit); load(hit); } }, 'Go to watch hit')),
    h(Seg,{options:[{id:'64',label:'x86-64'},{id:'32',label:'x86-32'}],value:String(bits),label:'Instruction mode',disabled:busy,onButtonDown:onNav,
      onChange:v=>{ const width=Number(v); if(width===bits)return; cache.bits=width; setBits(width); setSelected(''); setView(null); cache.code=null; setTrail([]);
        if(view)load(view.address,false,false,width); }}),
    bits===32 && h(Note,null,'32-bit instruction mode · Object code caves require 64-bit code.'),
    h(Btn, { tone: 'quiet', disabled: busy, onButtonDown: onNav,
      onClick: () => void run('registers', {}, r => { setRegisters(r.registers); setNotice(r.note); }) }, registers ? 'Read registers again' : 'Read registers'),
    registers && h(RegisterViewer, { registers, title: 'x86-64 registers (hex · decimal)', scope: 'pc-code', onButtonDown: onNav }),
    live.length > 0 && h('div', { className: 'rp-card' },
      h(Label, null, `Live edits · ${live.length}`),
      ...live.map(e => h(Btn, { key: e.address, disabled:busy, onButtonDown:onNav,
        onClick:()=>{ const width=e.bits || 64; setBits(width); cache.bits=width; setSelected(e.address); load(e.address,false,false,width); } },
        e.kind === 'cave' ? `${e.address} · Code Cave` : `${e.address} · ${e.after.length/2} bytes · View edit`)),
      h(Btn, { tone: 'danger', disabled: busy, onButtonDown: onNav, onClick: () => void run('live_undo_all', {}, afterLive) }, 'Undo all live edits')),
    rows.length > 0 && h('div', { className: 'rp-card flush' },
      h(CodePager, { busy, onNav, canPrevious: true,
        onPrevious: () => { setSelected(''); load(view.address, false, true); },
        onNext: () => { const last = rows[rows.length - 1]; setSelected(''); load(hex(big(last.address) + BigInt(last.size || 1))); } },
        h(DFL.Focusable, { className: 'rp-disasm-rows', 'flow-children': 'column', noFocusRing: true },
          ...rows.map((r, i) => {
            const isHit = sameAt(r.address, hit);
            const kept = savedAt(r.address);
            const idea = x86Arm64Idea(r.text);
            const marks = [previewHere && preview.removed.some(x=>sameAt(x.address,r.address)) ? 'REPLACE' : '', isHit ? '◀ ' + (cache.hitLabel || 'HIT') : '', r.live === 'cave' ? 'CAVE' : r.live ? 'LIVE' : '', kept ? (kept.enabled ? 'PATCH' : 'PATCH off') : ''].filter(Boolean).join(' ');
            return h('div', { key: r.address + ':' + i },
              h(DFL.DialogButton, { className: 'rp-disasm-insn' + (kept || r.live ? ' patched' : '') + (isHit ? ' hit' : ''),
                'aria-pressed': sameAt(r.address, selected), onButtonDown: onNav, onClick: () => choose(r),
                onSecondaryButton: () => choose(r),
                actionDescriptionMap: { [GamepadButton.SECONDARY]: sameAt(r.address, selected) ? 'Close menu' : 'Instruction menu' } },
                h('span', { className: 'rp-disasm-cells' + (idea ? ' has-idea' : '') },
                  h('span', { className: 'rp-disasm-address' }, r.address),
                  h('span', { className: 'rp-disasm-mnemonic' }, r.text + (marks ? ` · ${marks}` : '')),
                  idea && h('span', { className: 'rp-disasm-idea' }, 'arm64: ' + shortIdea(idea.op)),
                  h('span', { className: 'rp-disasm-bytes' }, spaced(r.bytes)))),
              sameAt(r.address, selected) && editor(r));
          })))),
    !view && h(Note, null, 'Open an instruction from a watch hit (Edit in Code), or type an address and Disassemble.'));
}

function PatchPage({ onNav, run, busy }) {
  const [data, setData] = useState(null);
  const [note, setNote] = useState('');
  useEffect(() => { void run('patch_list', {}, setData); }, []);
  const done = r => { setData(r); if (r.note) setNote(r.note); };
  const items = (data?.patches || []).map(p => ({ id: p.id, name: p.name, on: Boolean(p.enabled),
    sub: `${p.module ? `${p.module}+0x${Number(p.offset).toString(16).toUpperCase()}` : p.address} · ${p.before} → ${p.after}` }));
  return h('div', null,
    h(LibraryList, { busy, onNav, items,
      empty: h(Note, null, 'No saved PC patches for this game. Select an instruction in Code, then Save as patch.'),
      onToggle: x => void run('patch_toggle', { id: x.id }, done),
      onRename: (x, name) => void run('patch_rename', { id: x.id, name }, done),
      menu: x => { const p = (data?.patches || []).find(e => e.id === x.id); return p ? [
        { label: 'Go to address in Code', disabled: !canLibraryGo(), onClick: () => libraryGo('native', p.live_address || p.address, 'code') },
        { label: 'Rename', rename: true },
        { label: 'Delete', danger: true, onClick: () => void run('patch_delete', { id: p.id }, done) },
      ] : []; } }),
    note && h(Note, null, note),
    h(Note, null, 'Saved by module + offset, so a patch finds its instruction again after the game restarts (ASLR). ON ' +
      'checks the original bytes are still there, then writes it live; OFF restores them. Patches are not applied ' +
      'automatically when the game starts yet.'));
}

// Library > Patches for PC games (0.9.4-alpha.72): the same saved patches as Debug > Patches.
export function PcPatchLibrary({ onNav }) {
  const { busy, notice, run } = useRunner();
  return h('div', null, notice && h(Note, null, notice), h(PatchPage, { onNav, run, busy }));
}
