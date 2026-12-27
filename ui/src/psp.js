import { useWatchPoll, useHitSelection, HitCard, HitInstruction, HitValue } from './hit-card.js';
// PSP (PPSSPP) Debug and Library, through PPSSPP's own remote debugger: watches (memory breakpoints; the game keeps
// running), PPSSPP's MIPS disassembly with an assembler, live code edits (PPSSPP recompiles them) and patches saved as
// CWCheat codes in PPSSPP's cheat file.
import { callable, GamepadButton } from './engine.js';
import { instructionHint, shortIdea } from './instruction-hints.js';
import { QuickActions, PatchStep, EditorTools, PatchFooter, Btn, Grid, Label, Note, Seg, Status, DebugTabs, ActionMenu } from './kit';
import { RunBar, CodePager } from './run-bar.js';
import { RegisterViewer } from './register-viewer.js';
import { LibraryList, libraryGo, canLibraryGo } from './library-list.js';

import { WatchSummary } from './watch-summary.js';
const h = SP_REACT.createElement;
const { useState, useEffect, useRef } = SP_REACT;
const scanRpc = callable('malory_ppsspp');
const debugRpc = callable('malory_ppsspp_debug');

// Find / Library hand an address to Debug through this queue (read once on mount).
let queued = null;
export const queuePsp = target => { queued = { ...target, nonce: Date.now() }; };
const cache = { page: 'watch', address: '0x08804000', watchAddress: '', length: 4, mode: 'write', capture: 'off', code: null, select: '', hit: '' };
const triggersSeen = new WeakSet();
let pspTriggerHandler = null;
// The app calls this for L2 / R2 in Debug while the PSP debugger is open (true = handled).
export const pspTrigger = event => { if (!pspTriggerHandler) return false; pspTriggerHandler(event); return true; };
export function resetPspState() { queued = null; Object.assign(cache, { page: 'watch', address: '0x08804000', watchAddress: '', length: 4, mode: 'write', capture: 'off', code: null, select: '', hit: '' }); }

const PAGES = [{ id: 'watch', label: 'Watch' }, { id: 'code', label: 'Code' }];
const LENGTHS = [{ id: '1', label: '1 B' }, { id: '2', label: '2 B' }, { id: '4', label: '4 B' }, { id: '8', label: '8 B' }];
const MODES = [{ id: 'write', label: 'Writes' }, { id: 'access', label: 'Reads + writes' }];
const CAPTURE = [{ id: 'off', label: 'Hits only' }, { id: 'on', label: 'Registers at hits' }];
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
      if (!reply?.ok) throw Error(String(reply?.error || 'PPSSPP did not answer'));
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
      onClick: () => void run(debugRpc, 'probe', {}, r => setSteps(r.steps || [])) }, 'Probe PPSSPP (what works here)'),
    steps && h('div', { className: 'rp-card' }, ...steps.map(s => h('div', { key: s.step, className: 'rp-probe-row' },
      h('strong', null, (s.ok ? '✓ ' : '✗ ') + s.step), h('div', { className: 'rp-probe-detail' }, s.detail)))));
}

export function PspDebug({ onNav }) {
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
  const loadStatus = () => void run(debugRpc, 'status', {}, r => { setStatus(r);
    setNotice([r?.note, r?.resumed && 'PPSSPP was stuck paused on a Malory breakpoint; Malory resumed it.'].filter(Boolean).join(' ')); });
  useEffect(loadStatus, []);
  const navRef = useRef(null);
  useEffect(() => { const handler = e => navRef.current?.(e); pspTriggerHandler = handler;
    return () => { if (pspTriggerHandler === handler) pspTriggerHandler = null; }; }, []);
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
      status ? `${status.title || status.serial || 'PSP game'} · ${status.serial || '?'}` +
        (status.cheats_enabled === false ? ' · PPSSPP "Enable cheats" is off' : '')
        : busy ? 'Connecting to PPSSPP…' : 'Bind the PPSSPP game in Find, then open Debug.'),
    h(DebugTabs, { value: page, onChange: setPage, onNav: nav }),
    h(RunBar, { onNav: nav, items: [{ label: 'Watch', pressed: page === 'watch', disabled: busy, onClick: () => setPage('watch') }, { label: 'Registers', disabled: busy, onClick: () => { setPage('code'); setRegisterRequest(n => n + 1); } }], note: 'Execution controls depend on the emulator connection. See Controls for availability.' }),
    notice && h(Note, null, notice),
    status?.paused_elsewhere && h('div', { className: 'rp-card' },
      h(Note, null, 'PPSSPP is paused, but not by Malory (its own debugger, or a breakpoint set elsewhere). Malory ' +
        'leaves it paused; resume it only if you want the game to carry on.'),
      h(Btn, { disabled: busy, onButtonDown: nav, onClick: () => void run(debugRpc, 'resume', {}, r => { setNotice(r.note); loadStatus(); }) },
      'Resume PPSSPP')),
    page === 'watch' && h(WatchPage, { key: 'watch' + (cache.watchNonce || 0), onNav: nav, run, busy, setNotice, goCode: at => {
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
  const [capture, setCapture] = useState(cache.capture || 'off');
  const [watch, setWatch] = useWatchPoll(done => run(debugRpc, 'watch_hits', {}, done, true), 600);
  const [pick, setPick] = useState('');
  const [frozen, setFrozen] = useState(null);
  const valid = ADDRESS.test(address.trim()) && parseInt(address, 16) % length === 0;
  const running = Boolean(watch?.running);
  const {site,pinned,toggle}=useHitSelection(watch,pick);
  const watchType = { 1: 1, 2: 2, 4: 3, 8: 4 }[watch?.length] || 3;
  const choose = id => {
    const next = id === pick ? '' : id;
    setPick(next);
  };
  useEffect(() => {
    if (!pick || !watch) return;
    let current = true;
    setFrozen(null);
    void pspKeep.isFrozen(watch.address).then(value => {
      if (current) setFrozen(value);
    }, () => { if (current) setNotice('Freeze status unavailable.'); });
    return () => { current = false; };
  }, [pick, watch?.address]);
  const toggleFreeze = () => void run(scanRpc, frozen ? 'unfreeze' : 'freeze',
    frozen ? { address: watch.address } : { address: watch.address, type: watchType },
    () => { setFrozen(!frozen); setNotice(frozen ? 'Unfrozen.' : `Frozen ${watch.address} at its current value.`); });
  return h('div', null,
    h(Label, null, 'PSP address to watch'),
    h(DFL.TextField, { value: address, placeholder: '0x08A12340', onChange: e => { setAddress(e.target.value); cache.watchAddress = e.target.value; } }),
    h(QuickActions, null,
      h(Btn, { tone: 'primary', disabled: busy || !valid, onButtonDown: onNav,
        onClick: () => { setNotice(''); setPick(''); void run(debugRpc, 'watch_start', { address: address.trim(), length, mode,
          registers: capture === 'on' }, r => setWatch(r.watch)); } },
      running ? 'Restart watch' : 'Start watch'),
      h(Btn, { disabled: busy || !running, onButtonDown: onNav,
        onClick: () => void run(debugRpc, 'watch_stop', {}, r => setWatch(r.watch)) }, 'Stop')),
    h(Seg, { options: LENGTHS, value: String(length), onChange: v => { setLength(+v); cache.length = +v; }, onButtonDown: onNav, label: 'Watch size' }),
    h(Seg, { options: MODES, value: mode, onChange: v => { setMode(v); cache.mode = v; }, onButtonDown: onNav, label: 'Watch kind' }),
    h(Seg, { options: CAPTURE, value: capture, onChange: v => { setCapture(v); cache.capture = v; }, onButtonDown: onNav, label: 'At each hit' }),
    !valid && address && h(Note, null, 'Enter a 0x… PSP address aligned to the watch size.'),
    watch && h('div', { className: 'rp-card rp-hit-list' },
      h(Label, null, `${watch.address} · ${watch.mode === 'write' ? 'writes' : 'reads + writes'} · ${watch.hits.toLocaleString()} hit${watch.hits === 1 ? '' : 's'} · ${running ? 'running ' + watch.elapsed + ' s' : 'stopped'}`),
      watch.value && h(Note, null, 'Sampled value · ' + (watch.previous_sample ? watch.previous_sample + ' → ' : '') + watch.value + ' · independent of hit timing'),
      running && watch.capture && h(Note, null, 'Registers at hits: at each hit the game also waits while Malory reads the registers.'),
      watch.ended && h(Note, null, watch.ended),
      h(WatchSummary,{key:watch.address,watch,onNav,onPick:choose}),
      !watch.sites.length && h(Note, null, running ? 'Waiting for the game to touch this value… keep playing.' : 'No hits.'),
      h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column' },
        ...watch.sites.map(s => h(DFL.Focusable, { key: s.id, onButtonDown: onNav,
          className: 'rp-unified-result-row' + (s.id === pick ? ' selected' : ''),
          'aria-selected':s.id===pick, onOptionsButton:e=>{setPick(s.id);toggle(e,s);}, onClick: () => choose(s.id), onOKButton: () => choose(s.id),
          onSecondaryButton:()=>goCode(s.pc), actionDescriptionMap: { [GamepadButton.OPTIONS]:pinned && s.id===pick?'Follow latest':'Pin hit', [GamepadButton.SECONDARY]:'Edit in Code', [GamepadButton.OK]: 'Details' } },
          h('span', { className: 'rp-unified-result-address' }, s.pc),
          h('span', { className: 'rp-unified-result-value rp-mono' }, s.instruction || '…'),
          h('span', { className: 'rp-unified-result-previous' }, `${s.count}×` + (s.after ? ` → ${s.after}` : ''))))),
      watch.dropped > 0 && h(Note, null, `${watch.dropped} hits from other code places were counted but not listed.`)),
    site && h(HitCard, { key:site.id,onNav,watch,site,pinned,toggle, onClose:()=>setPick('') },
      h(Label, null, `${site.pc} · ${site.count.toLocaleString()} hit${site.count === 1 ? '' : 's'}`),
      h(HitInstruction, {pc:site.pc,text:site.instruction,onNav,open:()=>goCode(site.pc)}),
      site.access && h(Note, null, site.access === 'store' ? 'This instruction writes the value.' : 'This instruction reads the value.'),
      site.registers_check && h(Note, null, site.registers_check),
      h(HitValue,site),
      Array.isArray(site.registers) && site.registers.length > 0
        ? h(RegisterViewer, { registers: site.registers,revision:site.count,sampleKey:watch.address+'-'+site.id, title: 'Registers at this hit (hex · decimal)', scope: 'psp-hit', onButtonDown: onNav })
        : watch.capture ? null : h(Note, null, 'For registers at each hit, choose Registers at hits and start the watch again.'),
      h(Grid, { cols: 2 },
        h(Btn, { disabled: busy || frozen == null, onButtonDown: onNav, onClick: toggleFreeze }, frozen ? 'Unfreeze value' : 'Freeze value'),
        h(Btn, { disabled: busy || !canLibraryGo(), onButtonDown: onNav,
          onClick: () => libraryGo('ppsspp', watch.address, 'memory') }, 'Value in Memory'),
        h(Btn, { tone: 'quiet', onButtonDown: onNav, onClick: () => setPick('') }, 'Close'))),
    h(Note, null, 'The game pauses for an instant at each hit and carries on. Each row is one instruction that touched ' +
      'the value (PPSSPP reports the exact one), from the very first write. A on a row for details; Edit in Code opens ' +
      'it to NOP or change it. Watches stop by themselves after 60 s.'));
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
  const [registers, setRegisters] = useState(null);
  const liveAt = at => live.find(e => sameAt(e.address, at));
  const load = (at, quiet) => {
    if (!ADDRESS.test(String(at || '').trim())) { setNotice('Enter a 0x… PSP address'); return; }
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
  const unsave = p => void run(debugRpc, 'patch_delete', { id: p.id }, r => { if (Array.isArray(r.patches)) setSaved(r.patches); setNotice(r.note ? 'Saved patch removed. ' + r.note : 'Saved patch removed from PPSSPP\'s cheat file.'); });
  const copy = value => { try { navigator.clipboard.writeText(value).then(() => setNotice('Copied to clipboard'), () => setNotice('Clipboard unavailable')); } catch { setNotice('Clipboard unavailable'); } };
  const follow = target => { setTrail(t => [...t, view.address]); setSelected(''); load(hex8(Math.max(0, parseInt(target, 16) - 16))); };
  const previewHere = preview && preview.draft === text && preview.mode === mode && preview.bytes === row?.bytes && sameAt(preview.address, row?.address);

  const editor = r => {
    const hint = instructionHint(r.mnemonic || r.text, 'mips');
    const kept = savedAt(r.address);
    const liveEdit = liveAt(r.address);
    return h(DFL.Focusable, { className: 'rp-arm64-detail rp-disasm-editor', 'flow-children': 'column', noFocusRing: true,
      onCancelButton: e => { e?.stopPropagation?.(); setSelected(''); },
      onSecondaryButton: () => setSelected(''), actionDescriptionMap: { [GamepadButton.SECONDARY]: 'Close menu' } },  // alpha.27: X inside the open menu closes it too
      h('div', { className: 'rp-pointer-note rp-mono' }, `Bytes ${r.bytes}` + (kept ? ` · saved patch "${kept.name}" (${kept.before} → ${kept.after})` : '')),
      liveEdit && h(Note, null, `Live edit active · original ${liveEdit.before}` + (liveEdit.full ? '' : ' · partial (see note)')),
      h(Label, null, 'Edit MIPS instruction'),
      h(Seg, { options: [{ id: 'assembly', label: 'Assembly' }, { id: 'hex', label: 'Opcode hex' }], value: mode,
        onChange: v => { setMode(v); setPreview(null); setText(v === 'hex' ? r.bytes : r.text || ''); },
        disabled: busy, onButtonDown: onNav, label: 'Patch input format' }),
      h(Field, { title: mode === 'hex' ? 'Instruction bytes (hex, as shown)' : 'Replacement instruction', value: text,
        hint: mode === 'hex' ? '00000000' : 'nop', onChange: v => { setText(v); setPreview(null); setSaveNote(''); } }),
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
        hint && h('div', { className: 'rp-instruction-hint' }, h('strong', null, `${hint.mnemonic} · MIPS (Allegrex)`), ' — ', hint.description),
        hint?.arm64 && h('div', { className: 'rp-pointer-note' },
          'arm64: ', hint.arm64.op, ' — ', hint.arm64.note.replace(/\.$/, ''), ' (idea only, not patchable)'),
        h(Note, null, 'Apply patch / Apply NOP change the running game now, at full speed; Undo patch restores it, and it is ' +
          'gone when the game restarts. Save as patch saves it as a CWCheat code in PPSSPP\'s cheat file (every game start) and ' +
          'keeps it active in the running game. After a live edit it ' +
          'saves that edit (both words of a two-instruction one), otherwise what is typed above.')),
      h(PatchFooter, null,
        h(Field, { title: 'Patch name (optional)', value: name, hint: 'e.g. Infinite ammo', onChange: setName }),
        h(Btn, { tone: 'primary', disabled: busy || !status?.exe_hash || (!text.trim() && !liveEdit), onButtonDown: onNav,
          onClick: () => save(liveEdit ? { live: true } : previewHere ? { hex: preview.hex } : typed()) },
        'Save as patch')));
  };

  useEffect(() => { if (registerRequest) { void run(debugRpc, 'registers', {}, r => { setRegisters(r.registers); setNotice(r.note); }); } }, [registerRequest]);

  return h('div', null,
    h(Label, null, 'Disassembler'),
    h(Field, { title: 'Instruction address', value: address, hint: '0x08804000', onChange: v => setAddress(v.trim()) }),
    h(Grid, { cols: 2 },
      h(Btn, { tone: 'primary', disabled: busy, onButtonDown: onNav, onClick: () => { setTrail([]); setSelected(''); load(address); } }, 'Disassemble'),
      h(Btn, { disabled: busy || !hit, onButtonDown: onNav,
        onClick: () => { setTrail([]); setSelected(hit); load(hex8(Math.max(0, parseInt(hit, 16) - 16))); } }, 'Go to watch hit')),
    view && h(Note, null, `${view.region} · ${view.decoder}`),
    h(Btn, { tone: 'quiet', disabled: busy, onButtonDown: onNav,
      onClick: () => void run(debugRpc, 'registers', {}, r => { setRegisters(r.registers); setNotice(r.note); }) },
    registers ? 'Read registers again' : 'Read registers'),
    registers && h(RegisterViewer, { registers, title: 'CPU registers (hex · decimal)', scope: 'psp-code', onButtonDown: onNav }),
    live.length > 0 && h('div', { className: 'rp-card' },
      h(Label, null, `Live edits · ${live.length}`),
      ...live.map(e => h('div', { key: e.address, className: 'rp-mono' }, `${e.address}  ${e.before} → ${e.after}` +
        ((e.compiled_nops || []).length ? '  · compiled store off' : '') +
        (e.state && e.state !== 'verified' ? `  (${e.state})` : e.full ? '' : '  (partial)'))),
      h(Btn, { tone: 'danger', disabled: busy, onButtonDown: onNav, onClick: unliveAll }, 'Undo all live edits')),
    rows.length > 0 && h('div', { className: 'rp-card flush' },
      h(CodePager, { busy, onNav, canPrevious: parseInt(view.address, 16) > 0, onPrevious: () => move(-10), onNext: () => move(10) },
        h(DFL.Focusable, { className: 'rp-disasm-rows', 'flow-children': 'column', noFocusRing: true },
          ...rows.map((r, i) => {
            const isHit = sameAt(r.address, hit);
            const kept = savedAt(r.address);
            const arm64Idea = instructionHint(r.mnemonic || r.text, 'mips')?.arm64;
            const marks = [isHit ? '◀ HIT' : '', liveAt(r.address) ? 'LIVE' : '', kept ? (kept.enabled ? 'PATCH' : 'PATCH off') : ''].filter(Boolean).join(' ');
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
    status?.cheats_enabled === false && h(Note, null, 'PPSSPP\'s "Enable cheats" is off, so saved patches will not apply. Turn it on in PPSSPP: Settings > System.'));
}

function PatchPage({ onNav, run, busy, status }) {
  const [data, setData] = useState(null);
  const [note, setNote] = useState('');
  useEffect(() => { void run(debugRpc, 'patch_list', {}, setData); }, []);
  // alpha.27: while PPSSPP's cheat engine still writes a patch that is OFF, Malory keeps putting the original back;
  // refresh until it has let go so the row stops saying so.
  const takingOut = (data?.patches || []).some(p => p.taking_out);
  useEffect(() => {
    if (!takingOut) return undefined;
    const timer = setInterval(() => void run(debugRpc, 'patch_list', {}, setData, true), 1500);
    return () => clearInterval(timer);
  }, [takingOut]);
  const done = r => { setData(r); if (r.note) setNote(r.note); };
  const items = (data?.patches || []).map(p => ({ id: p.id, name: p.name, on: Boolean(p.enabled),
    sub: `${p.address} · ${p.before} → ${p.after}` + (status?.exe_hash && p.exe_hash !== status.exe_hash ? ' · other game' : '') +
      (p.taking_out ? ' · still applied by PPSSPP: open its pause menu > Cheats once' : '') }));
  return h('div', null,
    h(LibraryList, { busy, onNav, items,
      empty: h(Note, null, 'No saved PSP patches for this game. Select an instruction in Code, then Save as patch.'),
      onToggle: x => void run(debugRpc, 'patch_toggle', { id: x.id }, done),
      onRename: (x, name) => void run(debugRpc, 'patch_rename', { id: x.id, name }, done),
      menu: x => { const p = (data?.patches || []).find(e => e.id === x.id); return p ? [
        { label: 'Go to address in Code', disabled: !canLibraryGo(), onClick: () => libraryGo('ppsspp', p.address, 'code') },
        { label: 'Rename', rename: true },
        { label: 'Delete', danger: true, onClick: () => void run(debugRpc, 'patch_delete', { id: p.id }, done) },
      ] : []; } }),
    note && h(Note, null, note),
    h(Note, null, 'Patches are CWCheat codes in PPSSPP\'s cheat file (PSP/Cheats/<game ID>.ini), applied whenever the ' +
      'game starts (PPSSPP\'s "Enable cheats" setting must be on). Saving or switching ON also applies it to the running ' +
      'game straight away; OFF takes it out.'));
}

export function PspLibrary({ onNav }) {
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
        { label: 'Go to address in Memory', disabled: !canLibraryGo(), onClick: () => libraryGo('ppsspp', c.address, 'memory') },
        { label: 'Find what writes', disabled: !canLibraryGo(), onClick: () => libraryGo('ppsspp', c.address, 'watch', [0, 1, 2, 4, 8, 4, 8][c.type] || 4) },
        { label: 'Rename', rename: true },
        { label: 'Delete', danger: true, onClick: () => void run(scanRpc, 'cheat_delete', { id: c.id }, setData) },
      ] : []; } }),
    freezes.length > 0 && h('div', { className: 'rp-card' },
      h(Label, null, `Frozen now (this session) · ${freezes.length}`),
      ...freezes.map(f => h('div', { key: f.address, className: 'rp-mono' }, `${f.address} = ${f.value}`)),
      h(Btn, { disabled: busy, onButtonDown: onNav,
        onClick: () => void run(scanRpc, 'unfreeze_all', {}, r => { setFreezes(r.freezes || []); setNotice('All quick freezes released.'); }) }, 'Unfreeze all')),
    notice && h(Note, null, notice),
    h(Note, null, 'Saved values ON are written whenever this game runs in PPSSPP, with the Malory panel closed too.'));
}

/** Address-sheet actions for a PSP Find result. */
const sameAddress = (a, b) => parseInt(a, 16) === parseInt(b, 16);
export const pspKeep = {
  freeze: (address, type, value) => scanRpc('freeze', { address, type, value }),
  unfreeze: address => scanRpc('unfreeze', { address }),
  isFrozen: async address => {
    const r = await scanRpc('freezes', {});
    return Boolean(r?.ok && (r.result.freezes || []).some(f => sameAddress(f.address, address)));
  },
  save: (address, type, value, name) => scanRpc('cheat_save', { address, type, value, name }),
};

export function PspPatchLibrary({onNav}) {
  const {run,busy,notice}=useRunner();
  const [status,setStatus]=useState(null);
  useEffect(()=>{ void run(debugRpc,'status',{},setStatus,true); },[]);
  return h('div',null,notice && h(Note,null,notice),h(PatchPage,{run,busy,status,onNav}));
}
