import { siteLabel, useWatchPoll, useHitSelection, HitCard, HitInstruction, HitValue } from './hit-card.js';
// N64 (RMG, mupen64plus core) — alpha.29: Find, Keep, Memory and saved values over N64 RAM, plus a Probe for the
// on-device recon. RMG has no debugger, so Malory builds one from outside: alpha.37 Code view + CPU registers read
// from the core; alpha.38 Watch (x86 hardware watchpoints through RegLatch on RMG's memory). Live code edits and
// breakpoints come next.
import { callable, GamepadButton } from './engine.js';
import { instructionHint, shortIdea } from './instruction-hints.js';
import { QuickActions, PatchStep, EditorTools, PatchFooter, Btn, Grid, Label, Note, Seg, Status, DebugTabs, ActionMenu } from './kit';
import { RunBar, CodePager } from './run-bar.js';
import { RegisterViewer } from './register-viewer.js';
import { LibraryList, libraryGo, canLibraryGo } from './library-list.js';

import { WatchSummary } from './watch-summary.js';
const h = SP_REACT.createElement;
const { useState, useEffect, useRef } = SP_REACT;
const scanRpc = callable('malory_rmg');
const TYPE_NAMES = ['', 'u8', 'u16', 'u32', 'u64', 'f32', 'f64'];

function useRunner() {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const run = async (action, args = {}, done, quiet) => {
    if (!quiet) setBusy(true);
    try {
      const reply = await scanRpc(action, args);
      if (!alive.current) return null;
      if (!reply?.ok) throw Error(String(reply?.error || 'RMG did not answer'));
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
      onClick: () => void run('probe', {}, r => setSteps(r.steps || [])) }, 'Probe RMG (what works here)'),
    steps && h('div', { className: 'rp-card' }, ...steps.map(s => h('div', { key: s.step, className: 'rp-probe-row' },
      h('strong', null, (s.ok ? '✓ ' : '✗ ') + s.step), h('div', { className: 'rp-probe-detail' }, s.detail)))));
}

const ADDRESS = /^0x[0-9a-f]{1,8}$/i;
const hex8 = n => '0x' + (n >>> 0).toString(16).toUpperCase().padStart(8, '0');
const contextAddress = at => {
  const address = parseInt(at, 16) >>> 0;
  const segment = (address & 0xE0000000) >>> 0;
  return hex8(Math.max(segment, address - 16));
};
const spaced = hex => (String(hex || '').match(/.{1,2}/g) || []).join(' ') || '—';
const code = { address: '0x80000400', view: null, registers: null, page: 'watch', watchAddress: '', length: 4, mode: 'write', hit: '', hitKind: '', select: '' };
const PAGES = [{ id: 'watch', label: 'Watch' }, { id: 'code', label: 'Code' }];
const LENGTHS = [{ id: '1', label: '1 B' }, { id: '2', label: '2 B' }, { id: '4', label: '4 B' }, { id: '8', label: '8 B' }];
const MODES = [{ id: 'write', label: 'Writes' }, { id: 'access', label: 'Reads + writes' }];
const triggersSeen = new WeakSet();
let queuedN64 = null;
/** Library / Memory hand an address to the N64 Code page (read once on mount). */
export const queueN64 = target => { queuedN64 = { ...target, nonce: Date.now() }; };
export function resetN64State() { queuedN64 = null; Object.assign(code, { address: '0x80000400', view: null, registers: null, page: 'watch', watchAddress: '', length: 4, mode: 'write', hit: '', hitKind: '', select: '' }); }

/** Debug for N64: Code (step 1), Watch (step 2) and the Probe. */
export function N64Debug({ onNav }) {
  const [registerRequest, setRegisterRequest] = useState(0);
  const { busy, notice, setNotice, run } = useRunner();
  const [status, setStatus] = useState(null);
  const [page, setPageState] = useState(() => {
    if (queuedN64?.page === 'watch') {
      const q = queuedN64; queuedN64 = null;
      code.watchAddress = hex8(parseInt(q.address, 16) | 0x80000000);
      code.length = [1, 2, 4, 8].includes(q.length) ? q.length : 4;
      code.watchNonce = (code.watchNonce || 0) + 1; code.page = 'watch';
    } else if (queuedN64) code.page = 'code';
    return code.page;
  });
  const setPage = p => { code.page = p; setPageState(p); };
  useEffect(() => { void run('status', {}, setStatus); }, []);
  // L2 / R2 step through Code / Watch, as on the other debuggers
  const nav = event => {
    const button = event?.detail?.button;
    if (button === GamepadButton.TRIGGER_LEFT || button === GamepadButton.TRIGGER_RIGHT) {
      event.stopPropagation?.();
      if (event?.detail?.is_repeat || triggersSeen.has(event)) return;
      triggersSeen.add(event);
      const ids = PAGES.map(x => x.id);
      const at = Math.max(0, ids.indexOf(code.page));
      setPage(ids[(at + (button === GamepadButton.TRIGGER_RIGHT ? 1 : ids.length - 1)) % ids.length]);
      return;
    }
    onNav?.(event);
  };
  return h('div', null,
    h(Status, { tone: busy ? 'busy' : undefined },
      status ? `${status.rom_title || 'N64 game'} · ${status.rom_code || '?'} · ${status.emulator} · ${status.ram_mib} MiB RAM`
        : busy ? 'Looking at RMG…' : 'Bind the RMG game in Find, then open Debug.'),
    h(DebugTabs, { value: page, onChange: setPage, onNav: nav }),
    h(RunBar, { onNav: nav, items: [{ label: 'Watch', pressed: page === 'watch', disabled: busy, onClick: () => setPage('watch') }, { label: 'Registers', disabled: busy, onClick: () => { setPage('code'); setRegisterRequest(n => n + 1); } }], note: 'Execution controls depend on the emulator connection. See Controls for availability.' }),
    notice && h(Note, null, notice),
    page === 'code' && h(CodePage, { registerRequest, onNav: nav, run, busy, setNotice,
      goWatch: at => { code.watchAddress = at; code.length = 4; code.watchNonce = (code.watchNonce || 0) + 1; setPage('watch'); } }),
    page === 'watch' && h(WatchPage, { key: 'watch' + (code.watchNonce || 0), onNav: nav, run, busy, setNotice,
      goCode: (at, kind = 'hit') => {
        const hasTarget = ADDRESS.test(at || '');
        const target = hasTarget ? hex8(parseInt(at, 16)) : '';
        code.hit = target;
        code.hitKind = hasTarget ? kind : '';
        code.select = kind === 'block' ? '' : target;
        if (hasTarget) {
          code.address = contextAddress(at);
          code.view = null;
        }
        setNotice(hasTarget ? '' : 'Guest writer unknown. Enter an N64 instruction address or use Go to PC.');
        setPage('code');
      } }),
    h(ActionMenu, { title: 'Diagnostics', onNav: nav }, h(Probe, { onNav: nav, run, busy })));
}

function WatchPage({ onNav, run, busy, setNotice, goCode }) {
  const [address, setAddress] = useState(code.watchAddress);
  const [length, setLength] = useState(code.length);
  const [mode, setMode] = useState(code.mode);
  const [watch, setWatch] = useWatchPoll(done => run('watch_hits', {}, done, true), 700);
  const [pick, setPick] = useState('');
  const valid = ADDRESS.test(address.trim());
  const running = Boolean(watch?.running);
  const {site,pinned,toggle}=useHitSelection(watch,pick);
  const details = s => setPick(current => current === s.id ? '' : s.id);
  const codeTarget = s => s.verified ? { pc: s.pc, text: s.instruction, kind: 'hit' }
    : s.fits === 1 && s.candidates?.length === 1 ? { ...s.candidates[0], kind: 'candidate' } : null;
  const openHit = s => {
    const target = codeTarget(s);
    if (target) goCode(target.pc, target.kind);
    else details(s);
  };
  const openSiteCode = () => {
    const target = codeTarget(site);
    if (target) goCode(target.pc, target.kind);
    else goCode(site.block, 'block');
  };
  return h('div', null,
    h(Label, null, 'N64 address to watch'),
    h(DFL.TextField, { value: address, placeholder: '0x8010F290', onChange: e => { setAddress(e.target.value); code.watchAddress = e.target.value; } }),
    h(QuickActions, null,
      h(Btn, { tone: 'primary', disabled: busy || !valid, onButtonDown: onNav,
        onClick: () => { setNotice(''); setPick(''); void run('watch_start', { address: address.trim(), length, mode }, r => setWatch(r.watch)); } },
      running ? 'Restart watch' : 'Start watch'),
      h(Btn, { disabled: busy || !running, onButtonDown: onNav, onClick: () => void run('watch_stop', {}, r => setWatch(r.watch)) }, 'Stop')),
    h(Seg, { options: LENGTHS, value: String(length), onChange: v => { setLength(+v); code.length = +v; }, onButtonDown: onNav, label: 'Watch size' }),
    h(Seg, { options: MODES, value: mode, onChange: v => { setMode(v); code.mode = v; }, onButtonDown: onNav, label: 'Watch kind' }),
    !valid && address && h(Note, null, 'Enter a 0x8… N64 address.'),
    watch && h('div', { className: 'rp-card rp-hit-list' },
      h(Label, null, `${watch.address} · ${watch.mode === 'write' ? 'writes' : 'reads + writes'} · ${watch.hits.toLocaleString()} hit${watch.hits === 1 ? '' : 's'} · ${running ? 'running ' + watch.elapsed + ' s' : 'stopped'}`),
      watch.value!=null && watch.start_value!=null && h('div', { className: 'rp-mono' }, `Value ${watch.start_value} at start → ${watch.value} now`),
      watch.ended && h(Note, null, watch.ended),
      watch.note && h(Note, null, watch.note),
      h(WatchSummary,{key:watch.address,watch,onNav,onPick:id=>setPick(id)}),
      !watch.sites.length && h(Note, null, running ? 'Waiting for the game to touch this value… keep playing.' : 'No hits.'),
      h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column' },
        ...watch.sites.map((s, i) => {
          const target = codeTarget(s);
          return h(DFL.Focusable, { key: s.id, onButtonDown: onNav,
          className: 'rp-unified-result-row' + (s.id === pick ? ' selected' : ''),
          'aria-selected':s.id===pick, onOptionsButton:e=>{setPick(s.id);toggle(e,s);}, onClick: () => details(s), onOKButton: () => details(s), onSecondaryButton: () => openHit(s),
          actionDescriptionMap: { [GamepadButton.OPTIONS]:pinned && s.id===pick?'Follow latest':'Pin hit', [GamepadButton.OK]: 'Details',
            [GamepadButton.SECONDARY]: target ? (s.verified ? 'Edit in Code' : 'Open possible writer') : 'Details' } },
          h('span', { className: 'rp-unified-result-address' }, target?.pc || `RMG site ${i + 1}`),
          h('span', { className: 'rp-unified-result-value rp-mono' }, target ? (s.verified ? target.text : `Possible writer · ${target.text}`) : `${s.before} → ${s.after}`),
          h('span', { className: 'rp-unified-result-previous' }, `${s.count}×` + (s.verified ? ` → ${s.after}` : '')));
        })),
      watch.dropped > 0 && h(Note, null, `${watch.dropped} more RMG sites were counted but not listed.`)),
    site && h(HitCard, { key:site.id,onNav,watch,site,pinned,toggle, onClose:()=>setPick('') },
      h(Label, null, (site.verified ? site.pc : siteLabel(watch,site)) + ` · ${site.count.toLocaleString()} hit${site.count === 1 ? '' : 's'}`),
      site.verified && h(HitInstruction, {pc:site.pc,text:site.instruction,onNav,open:()=>openSiteCode()}),
      site.verified && h(Note, null, site.block
        ? `Store confirmed in the compiled block starting at ${site.block}.`
        : 'Guest instruction checked against the captured N64 registers.'),
      !site.verified && site.block && h(Note, null, `Compiled block starts at ${site.block}.`),
      !site.verified && site.store && h('div', { className: 'rp-mono' }, `Decoded host store covers ${site.store.width} byte${site.store.width > 1 ? 's' : ''} at ${site.store.address} (${site.store.x86})`),
      !site.verified && site.candidates?.length > 0 && h('div', { className: 'rp-card' },
        h(Label, null, (site.store ? `${site.fits} possible N64 stores` : 'These fit the registers at the hit') + ' · A to open one in Code'),
        h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column' },          // alpha.48: each one selectable
          ...site.candidates.map(c => h(DFL.Focusable, { key: c.pc, onButtonDown: onNav, className: 'rp-unified-result-row',
            onClick: () => goCode(c.pc, 'candidate'), onOKButton: () => goCode(c.pc, 'candidate'),
            actionDescriptionMap: { [GamepadButton.OK]: 'Edit in Code' } },
            h('span', { className: 'rp-unified-result-address' }, c.pc),
            h('span', { className: 'rp-unified-result-value rp-mono' }, c.text),
            h('span', { className: 'rp-unified-result-previous' }, 'Edit ›'))))),
      !site.verified && site.pc && h('div', { className: 'rp-mono' }, `PC at the hit ${site.pc} (${site.instruction || '?'}) · not verified: that instruction does not touch this value`),
      !site.verified && h('div', { className: 'rp-mono' }, `Host PC ${site.host_rip}${site.module ? ' · ' + site.module : ''}`),

      h(HitValue,site),
      Array.isArray(site.registers) && site.registers.length > 0 &&
        h(RegisterViewer, { registers: site.registers,revision:site.count,sampleKey:watch.address+'-'+site.id, title: 'Registers at this hit (hex · decimal)', scope: 'n64-hit', onButtonDown: onNav }),
      !site.verified && !site.candidates?.length && h(Note, null, 'RAM access caught. The N64 instruction is unresolved.'),
      h(Grid, { cols: 2 },
        h(Btn, { tone: 'primary', disabled: busy || (!codeTarget(site) && !site.block), onButtonDown: onNav, onClick: openSiteCode },
          site.verified ? 'Edit in Code' : 'Code View'),
        h(Btn, { disabled: busy || !canLibraryGo(), onButtonDown: onNav, onClick: () => libraryGo('rmg', watch.address, 'memory') }, 'Value in Memory'),
        h(Btn, { tone: 'quiet', onButtonDown: onNav, onClick: () => setPick('') }, 'Close'))),
    h(Note, null, `RMG keeps running; each hit pauses the writing thread for an instant. A watch stops by itself after ` +
      `${watch?.max_hits || 200} hits or ${watch?.seconds || 30} s.`));
}

function Field({ title, value, onChange, hint }) {
  return h('div', { className: 'rp-field' },
    h('label', { className: 'rp-field-label' }, title),
    h(DFL.TextField, { value, placeholder: hint || '', onChange: e => onChange(e.target.value) }));
}
const sameAt = (a, b) => Boolean(a && b) && (parseInt(a, 16) & 0x1FFFFFFF) === (parseInt(b, 16) & 0x1FFFFFFF);
const RECOMPILER_NOTE = 'RMG writes edits through its cheat engine at a frame boundary. ' +
  'A running compiled block can keep using its old instructions until execution leaves that block.';

// Same layout as the PSP / PS3 / PS1 / GBA / 3DS code views (alpha.41): address field, Disassemble, a paged list of
// instructions, and the editor opening under the selected row.
function CodePage({ registerRequest, onNav, run, busy, setNotice, goWatch }) {
  const [address, setAddress] = useState(() => {
    if (queuedN64) { const q = queuedN64; queuedN64 = null;
      code.address = contextAddress(hex8(parseInt(q.address, 16) | 0x80000000)); code.select = hex8(parseInt(q.address, 16) | 0x80000000); code.view = null; }
    return code.address;
  });
  const [view, setView] = useState(code.view);
  const [selected, setSelected] = useState(() => { const at = code.select || ''; code.select = ''; return at; });
  const [hit] = useState(() => code.hit || '');
  // alpha.45 (Deck: a checkpoint shown as "◀ HIT" looked like a false positive): only a verified writer is a HIT
  const [hitKind] = useState(() => code.hitKind || 'hit');
  const [registers, setRegisters] = useState(code.registers);
  const [trail, setTrail] = useState([]);
  const [mode, setMode] = useState('assembly');
  const [text, setText] = useState('');
  const [preview, setPreview] = useState(null);
  const [name, setName] = useState('');
  const [saveNote, setSaveNote] = useState('');
  const [live, setLive] = useState([]);
  const load = (at, quiet) => {
    if (!ADDRESS.test(String(at || '').trim())) { setNotice('Enter a 0x… N64 address (0x80…)'); return; }
    code.address = at.trim();
    void run('disassemble', { address: at.trim(), count: 10 }, r => { setView(r); code.view = r; setAddress(r.address); }, quiet);
  };
  const loadLive = () => void run('live_list', {}, r => setLive(r.live?.edits || []), true);
  useEffect(() => { if (!view || view.address !== code.address) load(code.address); loadLive(); }, []);
  const rows = view?.rows || [];
  const row = rows.find(r => r.address === selected) || null;
  const liveAt = at => live.find(e => sameAt(e.address, at));
  const textOf = r => (mode === 'hex' ? r.bytes : r.text || r.mnemonic);
  useEffect(() => { setPreview(null); setSaveNote(''); setText(row ? textOf(row) : ''); setName(row?.patch?.name || ''); },
    [selected, row ? row.address : '']);
  const move = delta => load(hex8(Math.max(0x80000000, parseInt(view?.address || address, 16) + delta * 4)));
  const choose = r => setSelected(r.address === selected ? '' : r.address);
  const follow = target => { setTrail(t => [...t, view.address]); setSelected(''); load(contextAddress(target)); };
  const readRegisters = then => void run('cpu_registers', {}, r => { setRegisters(r); code.registers = r; setNotice(r.note); then?.(r); });
  const goPc = () => readRegisters(r => { if (r.pc) { setTrail([]); setSelected(r.pc); load(contextAddress(r.pc)); } });
  const copy = value => { try { navigator.clipboard.writeText(value).then(() => setNotice('Copied to clipboard'), () => setNotice('Clipboard unavailable')); } catch { setNotice('Clipboard unavailable'); } };
  const typed = () => (mode === 'hex' ? { hex: text } : { text });
  const doPreview = () => void run(mode === 'hex' ? 'decode' : 'assemble', { address: row.address, ...typed() }, result => setPreview({ ...result, draft: text, mode, bytes: row.bytes }));
  const previewHere = preview && preview.draft === text && preview.mode === mode && preview.bytes === row?.bytes && sameAt(preview.address, row?.address);
  const write = args => void run('live_apply', { address: row.address, expected: row.bytes, ...args },
    r => { setNotice(r.note); setPreview(null); setLive(r.live?.edits || []); load(view.address, true); });
  const unlive = at => void run('live_undo', { address: at }, r => { setNotice(r.note); setPreview(null); setLive(r.live?.edits || []); load(view.address, true); });
  const unliveAll = () => void run('live_undo_all', {}, r => { setNotice(r.note); setPreview(null); setLive(r.live?.edits || []); load(view.address, true); });
  const save = args => { setSaveNote(''); void run('patch_save', { address: row.address, name: name.trim() || undefined, ...args }, r => {
    setSaveNote(`✓ Saved "${r.patch?.name || 'patch'}" · ${r.patch ? `${r.patch.before} → ${r.patch.after}` : ''}`);
    setNotice(r.note); load(view.address, true); }); };
  const unsave = p => void run('patch_delete', { id: p.id }, () => { setNotice('Saved patch removed; the original code is back.'); load(view.address, true); });
  const recompiler = view?.mode === 'recompiler';

  const editor = r => {
    const hint = instructionHint(r.mnemonic || r.text, 'mips');
    const kept = r.patch;
    const liveEdit = liveAt(r.address);
    return h(DFL.Focusable, { className: 'rp-arm64-detail rp-disasm-editor', 'flow-children': 'column', noFocusRing: true,
      onCancelButton: e => { e?.stopPropagation?.(); setSelected(''); },
      onSecondaryButton: () => setSelected(''), actionDescriptionMap: { [GamepadButton.SECONDARY]: 'Close menu' } },
      h('div', { className: 'rp-pointer-note rp-mono' }, `Bytes ${spaced(r.bytes)}` + (r.delay ? ' · branch delay slot' : '') +
        (kept ? ` · saved patch "${kept.name}" (${kept.before} → ${kept.after})${kept.enabled ? '' : ', off'}` : '')),
      liveEdit && h(Note, null, `Live edit active · original ${liveEdit.before}` + (liveEdit.state !== 'verified' ? ` (${liveEdit.state})` : '')),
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
        `${preview.address}: ${r.bytes} → ${preview.hex} · ${r.text} → ${preview.rows.map(x => x.text).join('; ')}`),
      recompiler && h(Note, null, RECOMPILER_NOTE),
      h(EditorTools, { onNav },
        h(Grid, { showAll: true },
          h(Btn, { onButtonDown: onNav, onClick: () => goWatch(r.address) }, 'Send to Watch'),
          h(Btn, { onButtonDown: onNav, onClick: () => copy(r.address) }, 'Copy address'),
          h(Btn, { onButtonDown: onNav, onClick: () => copy(r.text) }, 'Copy instruction'),
          r.target && h(Btn, { disabled: busy, onButtonDown: onNav, onClick: () => follow(r.target) }, 'Follow branch'),
          trail.length > 0 && h(Btn, { disabled: busy, onButtonDown: onNav,
            onClick: () => { const back = trail[trail.length - 1]; setTrail(t => t.slice(0, -1)); setSelected(''); load(back); } }, 'Back'),
          h(Btn, { disabled: !canLibraryGo(), onButtonDown: onNav, onClick: () => libraryGo('rmg', r.address, 'memory') }, 'Open in Memory')),
        hint && h('div', { className: 'rp-instruction-hint' }, h('strong', null, `${hint.mnemonic} · MIPS (VR4300)`), ' — ', hint.description),
        hint?.arm64 && h('div', { className: 'rp-pointer-note' },
          'arm64: ', hint.arm64.op, ' — ', hint.arm64.note.replace(/\.$/, ''), ' (idea only, not patchable)'),
        h(Note, null, 'Save as patch keeps the edit for future sessions of this game.')),
      h(PatchFooter, null,
        h(Field, { title: 'Patch name (optional)', value: name, hint: 'e.g. Infinite coins', onChange: setName }),
        h(Btn, { tone: 'primary', disabled: busy || !view?.game_id || (!text.trim() && !liveEdit), onButtonDown: onNav,
          onClick: () => save(liveEdit ? { live: true } : previewHere ? { hex: preview.hex } : typed()) },
        'Save as patch')));
  };

  useEffect(() => { if (registerRequest) { readRegisters(); } }, [registerRequest]);

  return h('div', null,
    h(Label, null, 'Disassembler'),
    h(Field, { title: 'Instruction address', value: address, hint: '0x80000400', onChange: v => setAddress(v.trim()) }),
    h(Grid, { cols: 2 },
      h(Btn, { tone: 'primary', disabled: busy, onButtonDown: onNav, onClick: () => { setTrail([]); setSelected(''); load(address); } }, 'Disassemble'),
      h(Btn, { disabled: busy, onButtonDown: onNav, onClick: goPc }, 'Current PC'),
      h(Btn, { disabled: busy || !hit, onButtonDown: onNav,
        onClick: () => { setTrail([]); setSelected(hit); load(contextAddress(hit)); } },
        hitKind === 'checkpoint' ? 'Go to checkpoint' : hitKind === 'block' ? 'Go to block start'
          : hitKind === 'candidate' ? 'Go to possible writer' : 'Go to watch hit')),
    hit && hitKind === 'checkpoint' && h(Note, null, 'This is where RMG\'s recompiler last saved the CPU (usually where the game ' +
      'turns interrupts back on), not the instruction that wrote the value. The writer is near what the game was doing ' +
      'then; Malory could not name it because it has not found RMG\'s full table of compiled code yet.'),
    view && h(Note, null, `${view.region} · ${view.decoder}` + (view.mode === 'interpreter' ? ' · RMG interpreter: edits written directly'
      : view.mode === 'recompiler' ? ' · RMG Dynamic Recompiler: edits through RMG\'s cheat engine' : '')),
    h(Btn, { tone: 'quiet', disabled: busy, onButtonDown: onNav, onClick: () => readRegisters() },
      registers ? 'Read registers again' : 'Read registers'),
    registers && h(RegisterViewer, { registers: registers.registers, title: 'N64 CPU registers (as last saved by RMG)', scope: 'n64-code', onButtonDown: onNav }),
    live.length > 0 && h('div', { className: 'rp-card' },
      h(Label, null, `Live edits · ${live.length}`),
      ...live.map(e => h('div', { key: e.address, className: 'rp-mono' }, `${e.address}  ${e.before} → ${e.after}` +
        (e.state !== 'verified' ? `  (${e.state})` : ''))),
      h(Btn, { tone: 'danger', disabled: busy, onButtonDown: onNav, onClick: unliveAll }, 'Undo all live edits')),
    rows.length > 0 && h('div', { className: 'rp-card flush' },
      h(CodePager, { busy, onNav, canPrevious: parseInt(view.address, 16) > 0x80000000, onPrevious: () => move(-10), onNext: () => move(10) },
        h(DFL.Focusable, { className: 'rp-disasm-rows', 'flow-children': 'column', noFocusRing: true },
          ...rows.map((r, i) => {
            const isPc = registers?.pc && sameAt(registers.pc, r.address);
            const isHit = sameAt(r.address, hit);
            const arm64Idea = instructionHint(r.mnemonic || r.text, 'mips')?.arm64;
            const marks = [isHit ? (hitKind === 'checkpoint' ? '◀ CHECKPOINT (not the writer)' : hitKind === 'block' ? '◀ BLOCK START'
              : hitKind === 'candidate' ? '◀ POSSIBLE WRITER' : '◀ HIT') : '',
              isPc ? '◀ PC' : '', r.live ? 'LIVE' : '',
              r.patch ? (r.patch.enabled ? 'PATCH' : 'PATCH off') : ''].filter(Boolean).join(' ');
            return h('div', { key: r.address + ':' + i },
              h(DFL.DialogButton, { className: 'rp-disasm-insn' + (r.patch || r.live ? ' patched' : '') + (isHit || isPc ? ' hit' : ''),
                'aria-pressed': r.address === selected, onButtonDown: onNav, onClick: () => choose(r),
                onSecondaryButton: () => choose(r),
                actionDescriptionMap: { [GamepadButton.SECONDARY]: r.address === selected ? 'Close menu' : 'Instruction menu' } },
                h('span', { className: 'rp-disasm-cells' + (arm64Idea ? ' has-idea' : '') },
                  h('span', { className: 'rp-disasm-address' }, r.address),
                  h('span', { className: 'rp-disasm-mnemonic' }, (r.text || r.mnemonic) + (marks ? ` · ${marks}` : '')),
                  arm64Idea && h('span', { className: 'rp-disasm-idea' }, 'arm64: ' + shortIdea(arm64Idea.op)),
                  h('span', { className: 'rp-disasm-bytes' }, spaced(r.bytes)))),
              r.address === selected && editor(r));
          })))),
    recompiler && live.length > 0 && h(Note, null, RECOMPILER_NOTE));
}

function PatchPage({ onNav, run, busy }) {
  const [data, setData] = useState(null);
  const [note, setNote] = useState('');
  const [codes, setCodes] = useState('');
  useEffect(() => { void run('patch_list', {}, setData); }, []);
  const done = r => { setData(r); if (r.note) setNote(r.note); };
  const items = (data?.patches || []).map(p => ({ id: p.id, name: p.name, on: Boolean(p.enabled),
    sub: `${p.address} · ${p.before} → ${p.after}` + (p.text ? ` · ${p.text}` : '') }));
  return h('div', null,
    h(LibraryList, { busy, onNav, items,
      empty: h(Note, null, 'No saved N64 patches for this game. Select an instruction in Code, then Save as patch.'),
      onToggle: x => void run('patch_toggle', { id: x.id }, done),
      onRename: (x, name) => void run('patch_rename', { id: x.id, name }, done),
      menu: x => { const p = (data?.patches || []).find(e => e.id === x.id); return p ? [
        { label: 'Go to address in Code', disabled: !canLibraryGo(), onClick: () => libraryGo('rmg', p.address, 'code') },
        { label: 'Rename', rename: true },
        { label: 'Delete', danger: true, onClick: () => void run('patch_delete', { id: p.id }, done) },
      ] : []; } }),
    items.length > 0 && h(Btn, { disabled: busy, onButtonDown: onNav,
      onClick: () => void run('patch_gameshark', {}, r => setCodes(r.text || '')) }, 'Show as GameShark codes'),
    codes && h('div', { className: 'rp-card rp-mono', style: { whiteSpace: 'pre-wrap' } }, codes),
    note && h(Note, null, note),
    data?.mode === 'recompiler' && h(Note, null, RECOMPILER_NOTE),
    h(Note, null, 'Patches ON are written whenever this game runs in RMG, with the Malory panel closed too, wherever the ' +
      'original code is in RAM. Switching one OFF puts the original code back.'));
}

export function N64Library({ onNav }) {
  const { busy, notice, setNotice, run } = useRunner();
  const [data, setData] = useState(null);
  const [freezes, setFreezes] = useState([]);
  const [codes, setCodes] = useState('');
  useEffect(() => {
    void run('cheats', {}, setData);
    void run('freezes', {}, r => setFreezes(r.freezes || []), true);
  }, []);
  const items = (data?.cheats || []).map(c => ({ id: c.id, name: c.name, on: Boolean(c.enabled),
    sub: `${c.address} · ${TYPE_NAMES[c.type] || ''} = ${c.value}` }));
  return h('div', null,
    h(Status, null, data ? `${data.title || 'N64 game'} · ${items.length} saved value${items.length === 1 ? '' : 's'}`
      : busy ? 'Reading…' : ''),
    h(LibraryList, { busy, onNav, items,
      empty: h(Note, null, 'Nothing saved for this game yet. In Find, press X on a result and choose Save value.'),
      onToggle: x => void run('cheat_toggle', { id: x.id }, setData),
      onRename: (x, name) => void run('cheat_rename', { id: x.id, name }, setData),
      menu: x => { const c = (data?.cheats || []).find(e => e.id === x.id); return c ? [
        { label: 'Go to address in Memory', disabled: !canLibraryGo(), onClick: () => libraryGo('rmg', c.address, 'memory') },
        { label: 'Find what writes', disabled: !canLibraryGo(), onClick: () => libraryGo('rmg', c.address, 'watch', [0, 1, 2, 4, 8, 4, 8][c.type] || 4) },
        { label: 'Rename', rename: true },
        { label: 'Delete', danger: true, onClick: () => void run('cheat_delete', { id: c.id }, setData) },
      ] : []; } }),
    items.length > 0 && h(Btn, { disabled: busy, onButtonDown: onNav,
      onClick: () => void run('gameshark', {}, r => setCodes(r.text || '')) }, 'Show as GameShark codes'),
    codes && h('div', { className: 'rp-card rp-mono', style: { whiteSpace: 'pre-wrap' } }, codes),
    freezes.length > 0 && h('div', { className: 'rp-card' },
      h(Label, null, `Kept now (this session) · ${freezes.length}`),
      ...freezes.map(f => h('div', { key: f.address, className: 'rp-mono' }, `${f.address} = ${f.value}`)),
      h(Btn, { disabled: busy, onButtonDown: onNav,
        onClick: () => void run('unfreeze_all', {}, r => { setFreezes(r.freezes || []); setNotice('All kept values released.'); }) },
      'Release all')),
    notice && h(Note, null, notice),
    h(Note, null, 'Saved values ON are written whenever this game runs in RMG, with the Malory panel closed too. ' +
      'GameShark codes can be pasted into RMG\'s cheat editor if you want RMG to apply them itself.'));
}

/** Address-sheet actions for an N64 Find result. */
const sameAddress = (a, b) => (parseInt(a, 16) & 0x1FFFFFFF) === (parseInt(b, 16) & 0x1FFFFFFF);
export const n64Keep = {
  freeze: (address, type, value) => scanRpc('freeze', { address, type, value }),
  unfreeze: address => scanRpc('unfreeze', { address }),
  isFrozen: async address => {
    const r = await scanRpc('freezes', {});
    return Boolean(r?.ok && (r.result.freezes || []).some(f => sameAddress(f.address, address)));
  },
  save: (address, type, value, name) => scanRpc('cheat_save', { address, type, value, name }),
};

export function N64PatchLibrary({onNav}) {
  const {run,busy,notice}=useRunner();
  const [status,setStatus]=useState(null);

  return h('div',null,notice && h(Note,null,notice),h(PatchPage,{run,busy,status,onNav}));
}
