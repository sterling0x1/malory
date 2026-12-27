import { useWatchPoll, useHitSelection, HitCard, HitInstruction, HitValue } from './hit-card.js';
// PS3 (RPCS3) Debug and Library. RPCS3 has no external debugger, so Debug offers what works from outside a stock
// RPCS3: hardware watches (game keeps running; hits name the RPCS3 thread and host instruction), a PowerPC code view
// with an assembler, and code patches saved as RPCS3 patches (applied at every boot, and live when saved / ON).
import { callable, GamepadButton } from './engine.js';
import { instructionHint, shortIdea } from './instruction-hints.js';
import { QuickActions, PatchStep, EditorTools, PatchFooter, Btn, Grid, Label, Note, Seg, Status, DebugTabs, ActionMenu } from './kit';
import { RunBar, CodePager } from './run-bar.js';
import { RegisterViewer } from './register-viewer.js';
import { LibraryList, libraryGo, canLibraryGo } from './library-list.js';

import { WatchSummary } from './watch-summary.js';
const h = SP_REACT.createElement;
const { useState, useEffect, useRef } = SP_REACT;
const scanRpc = callable('malory_rpcs3');
const debugRpc = callable('malory_rpcs3_debug');

// Find / Library hand an address to Debug through this queue (read once on mount).
let queued = null;
export const queuePs3 = target => { queued = { ...target, nonce: Date.now() }; };
const cache = { page: 'watch', address: '0x00010000', watchAddress: '', length: 4, mode: 'write', code: null, select: '', hit: '' };
const triggersSeen = new WeakSet();
let ps3TriggerHandler = null;
// The app calls this for L2 / R2 in Debug while the PS3 debugger is open (true = handled).
export const ps3Trigger = event => { if (!ps3TriggerHandler) return false; ps3TriggerHandler(event); return true; };
export function resetPs3State() { queued = null; Object.assign(cache, { page: 'watch', address: '0x00010000', watchAddress: '', length: 4, mode: 'write', code: null, select: '', hit: '' }); }

const PAGES = [{ id: 'watch', label: 'Watch' }, { id: 'code', label: 'Code' }];
const LENGTHS = [{ id: '1', label: '1 B' }, { id: '2', label: '2 B' }, { id: '4', label: '4 B' }, { id: '8', label: '8 B' }];
const MODES = [{ id: 'write', label: 'Writes' }, { id: 'access', label: 'Reads + writes' }];
const ADDRESS = /^0x[0-9a-f]{1,8}$/i;
const hex8 = n => '0x' + (n >>> 0).toString(16).toUpperCase().padStart(8, '0');

function useRunner() {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const run = async (rpc, action, args = {}, done, quiet) => {
    if (!quiet) setBusy(true);
    try {
      const reply = await rpc(action, args);
      if (!alive.current) return null;
      if (!reply?.ok) throw Error(String(reply?.error || 'RPCS3 did not answer'));
      done?.(reply.result);
      return reply.result;
    } catch (error) { if (alive.current) setNotice(String(error?.message || error)); return null; }
    finally { if (alive.current && !quiet) setBusy(false); }
  };
  return { busy, notice, setNotice, run };
}

function Probe({ onNav, run, busy }) {
  const [steps, setSteps] = useState(null);
  return h('div', null,
    h(Btn, { tone: 'quiet', disabled: busy, onButtonDown: onNav,
      onClick: () => void run(debugRpc, 'probe', {}, r => setSteps(r.steps || [])) }, 'Probe RPCS3 (what works here)'),
    steps && h('div', { className: 'rp-card' }, ...steps.map(s => h('div', { key: s.step, className: 'rp-probe-row' },
      h('strong', null, (s.ok ? '✓ ' : '✗ ') + s.step), h('div', { className: 'rp-probe-detail' }, s.detail)))));
}

export function Ps3Debug({ onNav }) {
  const [registerRequest, setRegisterRequest] = useState(0);
  const { busy, notice, setNotice, run } = useRunner();
  // An address handed over from Find / Library / Memory is applied BEFORE the first render, so the Watch and Code
  // pages start with it (reading it later left their fields empty).
  const [page, setPageState] = useState(() => {
    if (queued) {
      const q = queued; queued = null;
      const address = hex8(parseInt(q.address, 16));
      if (q.page === 'code') {
        cache.address = hex8(Math.max(0, parseInt(address, 16) - 16)); cache.select = address; cache.code = null;
        cache.page = 'code';
      } else {
        cache.watchAddress = address;
        cache.length = [1, 2, 4, 8].includes(q.length) ? q.length : 4;
        cache.watchNonce = (cache.watchNonce || 0) + 1;
        cache.page = 'watch';
      }
    }
    return cache.page;
  });
  const [status, setStatus] = useState(null);
  const setPage = p => { cache.page = p; setPageState(p); };
  useEffect(() => { void run(debugRpc, 'status', {}, setStatus); }, []);
  const navRef = useRef(null);
  useEffect(() => { const handler = e => navRef.current?.(e); ps3TriggerHandler = handler;
    return () => { if (ps3TriggerHandler === handler) ps3TriggerHandler = null; }; }, []);
  // The app leaves L2 / R2 to the debugger in Debug: they step through Watch / Code / Patches here. Pressed on a
  // control of this page they arrive through nav; pressed anywhere else (a text field) the app hands them over.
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
  return h('div', null,
    h(Status, { tone: busy ? 'busy' : undefined },
      status ? `${status.title || status.serial || 'PS3 game'} · ${status.serial || '?'} · ${status.exe_hash ? 'PPU hash known' : 'PPU hash not reported yet'}`
        : busy ? 'Connecting to RPCS3…' : 'Bind the RPCS3 game in Find, then open Debug.'),
    h(DebugTabs, { value: page, onChange: setPage, onNav: nav }),
    h(RunBar, { onNav: nav, items: [{ label: 'Watch', pressed: page === 'watch', disabled: busy, onClick: () => setPage('watch') }, { label: 'Registers', disabled: busy, onClick: () => { setPage('code'); setRegisterRequest(n => n + 1); } }], note: 'Execution controls depend on the emulator connection. See Controls for availability.' }),
    notice && h(Note, null, notice),
    page === 'watch' && h(WatchPage, { key: 'watch' + (cache.watchNonce || 0), onNav: nav, run, busy, setNotice, goCode: (at, label='HIT') => {
      cache.hitLabel = label;
      cache.address = hex8(Math.max(0, parseInt(at, 16) - 16)); cache.select = hex8(parseInt(at, 16));
      cache.hit = cache.select; setPage('code'); } }),
    page === 'code' && h(CodePage, { registerRequest, onNav: nav, run, busy, setNotice, status,
      goWatch: at => { cache.watchAddress = at; cache.watchNonce = (cache.watchNonce || 0) + 1; setPage('watch'); } }),
    h(ActionMenu, { title: 'Diagnostics', onNav: nav }, h(Probe, { onNav: nav, run, busy })));
}

function WatchPage({ onNav, run, busy, setNotice, goCode }) {
  const [address, setAddress] = useState(cache.watchAddress);
  const [length, setLength] = useState(cache.length);
  const [mode, setMode] = useState(cache.mode);
  const [watch, setWatch] = useWatchPoll(done => run(debugRpc, 'watch_hits', {}, done, true), 600);
  const [pick, setPick] = useState('');
  const [frozen, setFrozen] = useState(null);
  const valid = ADDRESS.test(address.trim()) && parseInt(address, 16) % length === 0;
  const running = Boolean(watch?.running);
  const {site,pinned,toggle}=useHitSelection(watch,pick);
  const watchType = { 1: 1, 2: 2, 4: 3, 8: 4 }[watch?.length] || 3;
  const choose = rip => {
    const next = rip === pick ? '' : rip;
    setPick(next);
  };
  useEffect(() => {
    if (!pick || !watch) return;
    let current = true;
    setFrozen(null);
    void ps3Keep.isFrozen(watch.address).then(value => {
      if (current) setFrozen(value);
    }, () => { if (current) setNotice('Freeze status unavailable.'); });
    return () => { current = false; };
  }, [pick, watch?.address]);
  const toggleFreeze = () => void run(scanRpc, frozen ? 'unfreeze' : 'freeze',
    frozen ? { address: watch.address } : { address: watch.address, type: watchType },
    () => { setFrozen(!frozen); setNotice(frozen ? 'Unfrozen.' : `Frozen ${watch.address} at its current value.`); });
  return h('div', null,
    h(Label, null, 'Guest address to watch'),
    h(DFL.TextField, { value: address, placeholder: '0x20012340', onChange: e => { setAddress(e.target.value); cache.watchAddress = e.target.value; } }),
    h(QuickActions, null,
      h(Btn, { tone: 'primary', disabled: busy || !valid, onButtonDown: onNav,
        onClick: () => { setNotice(''); setPick(''); void run(debugRpc, 'watch_start', { address: address.trim(), length, mode }, r => setWatch(r.watch)); } },
      running ? 'Restart watch' : 'Start watch'),
      h(Btn, { disabled: busy || !running, onButtonDown: onNav,
        onClick: () => void run(debugRpc, 'watch_stop', {}, r => setWatch(r.watch)) }, 'Stop')),
    h(Seg, { options: LENGTHS, value: String(length), onChange: v => { setLength(+v); cache.length = +v; }, onButtonDown: onNav, label: 'Watch size' }),
    h(Seg, { options: MODES, value: mode, onChange: v => { setMode(v); cache.mode = v; }, onButtonDown: onNav, label: 'Watch kind' }),
    !valid && address && h(Note, null, 'Enter a 0x… guest address aligned to the watch size.'),
    watch && h('div', { className: 'rp-card rp-hit-list' },
      h(Label, null, `${watch.address} · ${watch.mode === 'write' ? 'writes' : 'reads + writes'} · ${watch.hits.toLocaleString()} hit${watch.hits === 1 ? '' : 's'} · ${running ? 'running ' + watch.elapsed + ' s' : 'stopped'}`),
      watch.ended && h(Note, null, watch.ended),
      h(WatchSummary,{key:watch.address,watch,onNav,onPick:choose}),
      !watch.sites.length && h(Note, null, running ? 'Waiting for the game to touch this value… keep playing.' : 'No hits.'),
      h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column' },
        ...watch.sites.map(s => h(DFL.Focusable, { key: s.id, onButtonDown: onNav,
          className: 'rp-unified-result-row' + (s.id === pick ? ' selected' : ''),
          'aria-selected':s.id===pick, onOptionsButton:e=>{setPick(s.id);toggle(e,s);}, onClick: () => choose(s.id), onOKButton: () => choose(s.id),
          onSecondaryButton:()=>s.ps3?.candidates?.length===1?goCode(s.ps3.candidates[0].address,s.ps3.kind==='exact'?'HIT':'CANDIDATE'):choose(s.id), actionDescriptionMap: { [GamepadButton.OPTIONS]:pinned && s.id===pick?'Follow latest':'Pin hit', [GamepadButton.SECONDARY]:(s.ps3?.candidates?.length===1?'Edit in Code':'Details'), [GamepadButton.OK]: 'Details' } },
          h('span', { className: 'rp-unified-result-address' }, s.thread || 'thread'),
          h('span', { className: 'rp-unified-result-value' }, s.ps3?.bypassed ? '⚠ live edit bypassed' : s.ps3?.kind === 'exact' ? `PS3 ${s.ps3.address}`
            : s.ps3?.kind === 'function' ? `PS3 fn ${s.ps3.function}` : (s.instruction || s.rip)),
          h('span', { className: 'rp-unified-result-previous' }, `${s.count}×` + (s.after ? ` → ${s.after}` : ''))))),
      watch.dropped > 0 && h(Note, null, `${watch.dropped} hits from other code places were counted but not listed.`)),
    site && h(HitCard, { key:site.id,onNav,watch,site,pinned,toggle, onClose:()=>setPick('') },
      h(Label, null, `${site.thread || 'RPCS3 thread'} · ${site.count.toLocaleString()} hit${site.count === 1 ? '' : 's'}`),
      site.ps3?.note && h(Note, null, site.ps3.note),
      (site.ps3?.candidates || []).length > 0 && h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column', className: 'rp-code-list' },
        ...site.ps3.candidates.map(c => h(HitInstruction, {key:c.address,pc:c.address,
          text:[c.mnemonic,c.op_str].filter(Boolean).join(' '),onNav,open:()=>goCode(c.address,site.ps3.kind==='exact'?'HIT':'CANDIDATE')}))),
      h('div', { className: 'rp-mono' }, `RPCS3: ${site.instruction || '?'} at ${site.rip}`),
      h(HitValue,site),
      Array.isArray(site.registers) && site.registers.length > 0 &&
        h(RegisterViewer, { registers: site.registers,revision:site.count,sampleKey:watch.address+'-'+site.id, title: 'PS3 registers at this hit (hex · decimal)', scope: 'ps3-hit', onButtonDown: onNav }),
      site.registers_note && h(Note, null, site.registers_note),
      h(Grid, { cols: 2 },
        h(Btn, { tone: 'primary', disabled: busy || frozen == null, onButtonDown: onNav, onClick: toggleFreeze }, frozen ? 'Unfreeze value' : 'Freeze value'),
        h(Btn, { disabled: busy || !canLibraryGo(), onButtonDown: onNav,
          onClick: () => libraryGo('rpcs3', watch.address, 'memory') }, 'Value in Memory'),
        h(Btn, { disabled: busy || !canLibraryGo(), onButtonDown: onNav,
          onClick: () => libraryGo('rpcs3', watch.address, 'code') }, 'Code near value'),
        h(Btn, { tone: 'quiet', onButtonDown: onNav, onClick: () => setPick('') }, 'Close')),
      h(Note, null, 'A on a PS3 instruction opens it in Code, where you can NOP it or type new assembly and save it as an RPCS3 patch.')),
    h(Note, null, 'The game keeps running. Each row is one place that touched the value, with the PS3 code behind it: ' +
      'the exact instruction when the game runs on RPCS3\'s PPU Interpreter, otherwise the PS3 function and its ' +
      'stores of this size (usually one). A on a row for details. Watches stop by themselves after 60 s.'));
}

function Field({ title, value, onChange, hint }) {
  return h('div', { className: 'rp-field' },
    h('label', { className: 'rp-field-label' }, title),
    h(DFL.TextField, { value, placeholder: hint || '', onChange: e => onChange(e.target.value) }));
}
const spacedBytes = hex => (String(hex || '').replace(/\s/g, '').match(/.{1,2}/g) || []).join(' ').toUpperCase() || '—';
const sameAt = (a, b) => Boolean(a && b) && parseInt(a, 16) === parseInt(b, 16);

// Same layout as the GBA / DS / PS1 / PS2 / 3DS code views: address field, Disassemble, a paged list of
// instructions, and the editor opening under the selected row.
function CodePage({ registerRequest, onNav, run, busy, setNotice, status, goWatch }) {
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
  const [saveNote, setSaveNote] = useState('');
  const [live, setLive] = useState([]);
  const [threads, setThreads] = useState(null);
  const [threadPick, setThreadPick] = useState('');
  const liveAt = at => live.find(e => sameAt(e.address, at));
  const load = (at, quiet) => {
    if (!ADDRESS.test(String(at || '').trim())) { setNotice('Enter a 0x… PS3 address'); return; }
    cache.address = at.trim();
    void run(debugRpc, 'disassemble', { address: at.trim(), count: 10 }, r => { setView(r); cache.code = r; setAddress(r.address); }, quiet);
  };
  const loadSaved = () => void run(debugRpc, 'patch_list', {}, r => setSaved(r.patches || []), true);
  useEffect(() => { if (!view || view.address !== cache.address) load(cache.address); loadSaved();
    void run(debugRpc, 'live_list', {}, r => setLive(r.live?.edits || []), true); }, []);
  const rows = view?.rows || [];
  const row = rows.find(r => r.address === selected) || null;
  const savedAt = at => saved.find(p => sameAt(p.address, at) && p.exe_hash === status?.exe_hash);
  const textOf = r => (mode === 'hex' ? r.bytes : r.text || `${r.mnemonic} ${r.op_str}`.trim());
  useEffect(() => { setPreview(null); setSaveNote(''); setText(row ? textOf(row) : ''); setName(row ? savedAt(row.address)?.name || '' : ''); },
    [selected, row ? row.address : '']);
  const move = delta => load(hex8(Math.max(0, parseInt(view?.address || address, 16) + delta * 4)));
  const choose = r => setSelected(r.address === selected ? '' : r.address);
  const doPreview = () => void run(debugRpc, mode === 'hex' ? 'decode' : 'assemble',
    mode === 'hex' ? { address: row.address, hex: text } : { address: row.address, text }, result => setPreview({ ...result, draft: text, mode, bytes: row.bytes }));
  const write = args => void run(debugRpc, 'live_apply', { address: row.address, expected: row.bytes, ...args },
    r => { setNotice(r.note); setPreview(null); setLive(r.live?.edits || []); load(view.address, true); });
  const unlive = at => void run(debugRpc, 'live_undo', { address: at },
    r => { setNotice(r.note); setPreview(null); setLive(r.live?.edits || []); load(view.address, true); });
  const unliveAll = () => void run(debugRpc, 'live_undo_all', {},
    r => { setNotice(r.note); setPreview(null); setLive(r.live?.edits || []); load(view.address, true); });
  const typed = () => (mode === 'hex' ? { hex: text } : { text });
  const save = args => { setSaveNote(''); void run(debugRpc, 'patch_save', { address: row.address,
    name: name.trim() || undefined, ...args }, r => {
    setSaveNote(`✓ Saved "${r.patch?.name || name.trim() || 'patch'}" · ${r.patch ? `${r.patch.before} → ${r.patch.after}` : ''}${/Applied to the running game now|already active/.test(r.note || '') ? ' · active now' : ''}`);
    setNotice(r.note); if (Array.isArray(r.patches)) setSaved(r.patches); }); };
  const unsave = p => void run(debugRpc, 'patch_delete', { id: p.id }, r => { if (Array.isArray(r.patches)) setSaved(r.patches); setNotice(r.note ? 'Saved patch removed. ' + r.note : 'Saved patch removed from RPCS3.'); });
  const copy = value => { try { navigator.clipboard.writeText(value).then(() => setNotice('Copied to clipboard'), () => setNotice('Clipboard unavailable')); } catch { setNotice('Clipboard unavailable'); } };
  const follow = target => { setTrail(t => [...t, view.address]); setSelected(''); load(hex8(Math.max(0, parseInt(target, 16) - 16))); };
  const previewHere = preview && preview.draft === text && preview.mode === mode && preview.bytes === row?.bytes && sameAt(preview.address, row?.address);

  const editor = r => {
    const hint = instructionHint(r.text || r.mnemonic, 'ppc');
    const kept = savedAt(r.address);
    const liveEdit = liveAt(r.address);
    return h(DFL.Focusable, { className: 'rp-arm64-detail rp-disasm-editor', 'flow-children': 'column', noFocusRing: true,
      onCancelButton: e => { e?.stopPropagation?.(); setSelected(''); },
      onSecondaryButton: () => setSelected(''), actionDescriptionMap: { [GamepadButton.SECONDARY]: 'Close menu' } },  // alpha.27: X inside the open menu closes it too
      h('div', { className: 'rp-pointer-note rp-mono' }, `Bytes ${r.bytes}` + (kept ? ` · saved patch "${kept.name}" (${kept.before} → ${kept.after})` : '')),
      liveEdit && h(Note, null, `Live edit active · original ${liveEdit.before}` + (liveEdit.full ? '' : ' · partial (see note)')),
      h(Label, null, 'Edit PowerPC instruction'),
      h(Seg, { options: [{ id: 'assembly', label: 'Assembly' }, { id: 'hex', label: 'Opcode hex' }], value: mode,
        onChange: v => { setMode(v); setPreview(null); setText(v === 'hex' ? r.bytes : r.text || ''); },
        disabled: busy, onButtonDown: onNav, label: 'Patch input format' }),
      h(Field, { title: mode === 'hex' ? 'Instruction word(s) (hex)' : 'Replacement instruction', value: text,
        hint: mode === 'hex' ? '60000000' : 'nop', onChange: v => { setText(v); setPreview(null); setSaveNote(''); } }),
      h(QuickActions, null,
        h(PatchStep, { live: liveEdit, ready: previewHere, disabled: busy, empty: !text.trim(), onNav,
          preview: doPreview, apply: () => write({ hex: preview.hex }), undo: () => unlive(r.address) }),
        h(Btn, { disabled: busy, onButtonDown: onNav, onClick: () => write({ nop: true }) }, 'Apply NOP')),
      saveNote && h('div', { className: 'rp-pointer-note' }, saveNote),
      previewHere && h('div', { className: 'rp-pointer-note rp-mono' },
        `${preview.address}: ${r.bytes} → ${preview.hex} · ${r.text} → ${preview.rows.map(x => x.text || `${x.mnemonic} ${x.op_str}`).join('; ')}`),
      h(EditorTools, { onNav },
        h(Grid, { showAll: true },
          h(Btn, { onButtonDown: onNav, onClick: () => goWatch(r.address) }, 'Send to Watch'),
          h(Btn, { onButtonDown: onNav, onClick: () => copy(r.address) }, 'Copy address'),
          h(Btn, { onButtonDown: onNav, onClick: () => copy(r.text) }, 'Copy instruction'),
          r.target && h(Btn, { disabled: busy, onButtonDown: onNav, onClick: () => follow(r.target) }, 'Follow branch'),
          trail.length > 0 && h(Btn, { disabled: busy, onButtonDown: onNav,
            onClick: () => { const back = trail[trail.length - 1]; setTrail(t => t.slice(0, -1)); setSelected(''); load(back); } }, 'Back')),
        hint && h('div', { className: 'rp-instruction-hint' }, h('strong', null, `${hint.mnemonic} · PowerPC`), ' — ', hint.description),
        hint?.arm64 && h('div', { className: 'rp-pointer-note' },
          'arm64: ', hint.arm64.op, ' — ', hint.arm64.note.replace(/\.$/, ''), ' (idea only, not patchable)'),
        h(Note, null, 'Apply patch / Apply NOP change the running game now, at full speed; Undo patch restores it, and it is ' +
          'gone when the game restarts. Save as patch makes it permanent: RPCS3 applies it at every boot, and it is active in the ' +
          'running game straight away. After a live edit it ' +
          'saves that edit (both words of a two-instruction one), otherwise what is typed above.')),
      h(PatchFooter, null,
        h(Field, { title: 'Patch name (optional)', value: name, hint: 'e.g. Infinite ammo', onChange: setName }),
        h(Btn, { tone: 'primary', disabled: busy || !status?.exe_hash || (!text.trim() && !liveEdit), onButtonDown: onNav,
          onClick: () => save(liveEdit ? { live: true } : previewHere ? { hex: preview.hex } : typed()) },
        'Save as patch')));
  };

  useEffect(() => { if (registerRequest) { void run(debugRpc, 'registers', {}, r => { setThreads(r.threads || []); setThreadPick(r.threads?.[0]?.thread || ''); setNotice(r.note); }); } }, [registerRequest]);

  return h('div', null,
    h(Label, null, 'Disassembler'),
    h(Field, { title: 'Instruction address', value: address, hint: '0x00010000', onChange: v => setAddress(v.trim()) }),
    h(Grid, { cols: 2 },
      h(Btn, { tone: 'primary', disabled: busy, onButtonDown: onNav, onClick: () => { setTrail([]); setSelected(''); load(address); } }, 'Disassemble'),
      h(Btn, { disabled: busy || !hit, onButtonDown: onNav,
        onClick: () => { setTrail([]); setSelected(hit); load(hex8(Math.max(0, parseInt(hit, 16) - 16))); } }, 'Go to watch hit')),
    view && h(Note, null, `${view.region} · ${view.decoder}`),
    h(Btn, { tone: 'quiet', disabled: busy, onButtonDown: onNav,
      onClick: () => void run(debugRpc, 'registers', {}, r => { setThreads(r.threads || []); setThreadPick(r.threads?.[0]?.thread || ''); setNotice(r.note); }) },
    threads ? 'Read registers again' : 'Read registers'),
    threads && threads.length > 1 && h(Seg, { options: threads.slice(0, 6).map(t => ({ id: t.thread, label: t.thread.replace(/^PPU\[0x([0-9a-f]+)\].*/i, '$1') })),
      value: threadPick, onChange: setThreadPick, onButtonDown: onNav, label: 'PPU thread' }),
    threads && (() => { const t = threads.find(x => x.thread === threadPick) || threads[0];
      return t ? h(RegisterViewer, { registers: t.registers, title: `${t.thread} · ${t.state} (hex · decimal)`, scope: 'ps3-code', onButtonDown: onNav }) : null; })(),
    live.length > 0 && h('div', { className: 'rp-card' },
      h(Label, null, `Live edits · ${live.length}`),
      ...live.map(e => h('div', { key: e.address, className: 'rp-mono' }, `${e.address}  ${e.before} → ${e.after}` +
        ((e.compiled_nops || []).length ? '  · compiled store off' : '') + (e.full ? '' : '  (partial)'))),
      h(Btn, { tone: 'danger', disabled: busy, onButtonDown: onNav, onClick: unliveAll }, 'Undo all live edits')),
    rows.length > 0 && h('div', { className: 'rp-card flush' },
      h(CodePager, { busy, onNav, canPrevious: parseInt(view.address, 16) > 0, onPrevious: () => move(-10), onNext: () => move(10) },
        h(DFL.Focusable, { className: 'rp-disasm-rows', 'flow-children': 'column', noFocusRing: true },
          ...rows.map((r, i) => {
            const isHit = sameAt(r.address, hit);
            const kept = savedAt(r.address);
            const arm64Idea = instructionHint(r.text || r.mnemonic, 'ppc')?.arm64;
            const marks = [isHit ? '◀ ' + (cache.hitLabel || 'HIT') : '', liveAt(r.address) ? 'LIVE' : '', kept ? (kept.enabled ? 'PATCH' : 'PATCH off') : ''].filter(Boolean).join(' ');
            return h('div', { key: r.address + ':' + i },
              h(DFL.DialogButton, { className: 'rp-disasm-insn' + (kept || liveAt(r.address) ? ' patched' : '') + (isHit ? ' hit' : ''),
                'aria-pressed': r.address === selected, onButtonDown: onNav, onClick: () => choose(r),
                onSecondaryButton: () => choose(r),          // X opens / closes the instruction menu too
                actionDescriptionMap: { [GamepadButton.SECONDARY]: r.address === selected ? 'Close menu' : 'Instruction menu' } },
                h('span', { className: 'rp-disasm-cells' + (arm64Idea ? ' has-idea' : '') },
                  h('span', { className: 'rp-disasm-address' }, r.address),
                  h('span', { className: 'rp-disasm-mnemonic' }, (r.text || `${r.mnemonic} ${r.op_str}`.trim()) + (marks ? ` · ${marks}` : '')),
                  arm64Idea && h('span', { className: 'rp-disasm-idea' }, 'arm64: ' + shortIdea(arm64Idea.op)),
                  h('span', { className: 'rp-disasm-bytes' }, spacedBytes(r.bytes)))),
              r.address === selected && editor(r));
          })))),
    !status?.exe_hash && h(Note, null, 'Saving needs the game\'s PPU hash, which RPCS3 reports once the game has booted.'));
}

function PatchPage({ onNav, run, busy, status }) {
  const [data, setData] = useState(null);
  const [note, setNote] = useState('');
  useEffect(() => { void run(debugRpc, 'patch_list', {}, setData); }, []);
  const done = r => { setData(r); if (r.note) setNote(r.note); };
  const items = (data?.patches || []).map(p => ({ id: p.id, name: p.name, on: Boolean(p.enabled),
    sub: `${p.address} · ${p.before} → ${p.after}` + (status?.exe_hash && p.exe_hash !== status.exe_hash ? ' · other game version' : '') }));
  return h('div', null,
    h(LibraryList, { busy, onNav, items,
      empty: h(Note, null, 'No saved PS3 patches for this game. Select an instruction in Code, then Save as patch.'),
      onToggle: x => void run(debugRpc, 'patch_toggle', { id: x.id }, done),
      onRename: (x, name) => void run(debugRpc, 'patch_rename', { id: x.id, name }, done),
      menu: x => { const p = (data?.patches || []).find(e => e.id === x.id); return p ? [
        { label: 'Go to address in Code', disabled: !canLibraryGo(), onClick: () => libraryGo('rpcs3', p.address, 'code') },
        { label: 'Rename', rename: true },
        { label: 'Delete', danger: true, onClick: () => void run(debugRpc, 'patch_delete', { id: p.id }, done) },
      ] : []; } }),
    note && h(Note, null, note),
    h(Note, null, 'ON/OFF changes RPCS3\'s patch settings (every boot) and the running game, straight away. ' +
      'Close RPCS3\'s Patch Manager without saving before changing patches here.'));
}

export function Ps3Library({ onNav }) {
  const { busy, notice, setNotice, run } = useRunner();
  const [data, setData] = useState(null);
  const [freezes, setFreezes] = useState([]);
  useEffect(() => {
    void run(scanRpc, 'cheats', {}, setData);
    void run(scanRpc, 'freezes', {}, r => setFreezes(r.freezes || []), true);
  }, []);
  const items = (data?.cheats || []).map(c => ({ id: c.id, name: c.name, on: Boolean(c.enabled),
    sub: `${c.address} · ${['', 'u8', 'u16', 'u32', 'u64', 'f32', 'f64'][c.type] || ''} = ${c.value}` }));
  return h('div', null,
    h(Status, null, data ? `${data.serial} · ${items.length} saved value${items.length === 1 ? '' : 's'}` : busy ? 'Reading…' : ''),
    h(LibraryList, { busy, onNav, items,
      empty: h(Note, null, 'Nothing saved for this game yet. In Find, press X on a result and choose Save value.'),
      onToggle: x => void run(scanRpc, 'cheat_toggle', { id: x.id }, setData),
      onRename: (x, name) => void run(scanRpc, 'cheat_rename', { id: x.id, name }, setData),
      menu: x => { const c = (data?.cheats || []).find(e => e.id === x.id); return c ? [
        { label: 'Go to address in Memory', disabled: !canLibraryGo(), onClick: () => libraryGo('rpcs3', c.address, 'memory') },
        { label: 'Find what writes', disabled: !canLibraryGo(), onClick: () => libraryGo('rpcs3', c.address, 'watch', [0, 1, 2, 4, 8, 4, 8][c.type] || 4) },
        { label: 'Rename', rename: true },
        { label: 'Delete', danger: true, onClick: () => void run(scanRpc, 'cheat_delete', { id: c.id }, setData) },
      ] : []; } }),
    freezes.length > 0 && h('div', { className: 'rp-card' },
      h(Label, null, `Frozen now (this session) · ${freezes.length}`),
      ...freezes.map(f => h('div', { key: f.address, className: 'rp-mono' }, `${f.address} = ${f.value}`)),
      h(Btn, { disabled: busy, onButtonDown: onNav,
        onClick: () => void run(scanRpc, 'unfreeze_all', {}, r => { setFreezes(r.freezes || []); setNotice('All quick freezes released.'); }) }, 'Unfreeze all')),
    notice && h(Note, null, notice),
    h(Note, null, 'Saved values ON are written whenever this game runs in RPCS3, with the Malory panel closed too.'));
}

/** Address-sheet actions for a PS3 Find result. */
const sameAddress = (a, b) => parseInt(a, 16) === parseInt(b, 16);
export const ps3Keep = {
  freeze: (address, type, value) => scanRpc('freeze', { address, type, value }),
  unfreeze: address => scanRpc('unfreeze', { address }),
  isFrozen: async address => {
    const r = await scanRpc('freezes', {});
    return Boolean(r?.ok && (r.result.freezes || []).some(f => sameAddress(f.address, address)));
  },
  save: (address, type, value, name) => scanRpc('cheat_save', { address, type, value, name }),
};

export function Ps3PatchLibrary({onNav}) {
  const {run,busy,notice}=useRunner();
  const [status,setStatus]=useState(null);
  useEffect(()=>{ void run(debugRpc,'status',{},setStatus,true); },[]);
  return h('div',null,notice && h(Note,null,notice),h(PatchPage,{run,busy,status,onNav}));
}
