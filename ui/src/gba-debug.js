import { TraceSummary } from './watch-summary.js';
import { HitCard, HitInstruction, HitValue, TraceSite } from './hit-card.js';
// Shared guest Debug section for GBA, DS and PS1 backends.
// No emulator-specific navigation tabs or direct GDB calls from the frontend.
import { callable, GamepadButton } from './engine.js';
import { QuickActions, PatchStep, EditorTools, PatchFooter, Btn, Grid, Label, Note, Seg, Status, DebugTabs, ActionMenu } from './kit';
import { getUnifiedBinding } from './unified-find.js';
import { RegisterViewer, resetHitVisibility, sameCodeAddress } from './register-viewer.js';
import { instructionHint, shortIdea } from './instruction-hints.js';
import { RunBar, CodePager } from './run-bar.js';
import { LibraryList, libraryGo, canLibraryGo } from './library-list.js';

const h = SP_REACT.createElement;
const { useState, useEffect, useRef } = SP_REACT;
const rpc = callable('malory_target');
const stored = Object.create(null);
/** Tester reset: forget every remembered address, row, register and field. */
/** Read-only guest memory for the Inspect browser, through the same debugger channel as Debug › Read bytes. */
export async function readGuestMemory(target, address, length = 128) {
  const selected = getUnifiedBinding(target);
  if (!selected?.token) return { ok: false, error: 'Bind the running ' + labelOf(target) + ' game in Find first.' };
  const cpu = stored[target]?.cpu || 'arm9';
  const params = { address, length };
  const result = await rpc('request', { target, token: selected.token, channel: 'debug', command: 'memory_read',
    params: target === 'melonds' ? { ...params, cpu } : params });
  if (!result?.ok) return { ok: false, error: String(result?.error || labelOf(target) + ' memory read failed') +
    (target === 'pcsx2' ? ' · Check PINE in PCSX2.' : ' · Connect the debugger in Debug first.') };
  const data = result.result?.backend_result || result.result || {};
  if (!Array.isArray(data.bytes)) return { ok: false, error: 'The debugger returned no bytes.' };
  const ps1 = target === 'duckstation';
  return { ok: true, result: { address: data.address || address, length: data.bytes.length, bytes: data.bytes,
    starttime: '', permissions: 'read-only',
    region: target === 'pcsx2' ? 'PS2 EE memory' : ps1 ? 'PlayStation guest memory' : 'GBA/DS guest memory' } };
}

const KEPT_NOTE = 'Malory keeps this patch while the debugger is connected. Re-applying briefly pauses the game to check the code before writing. Disable patch stops it.';

/** Plain-language result of the PS1 patch check (see Ps1Debugger._do_patch_check). */
export function describePatchCheck(data) {
  if (data.memory === 'original') return 'The game has rewritten this code back to the original (for example an overlay reload).' +
    (data.kept ? ' Malory is keeping this patch and writes it again within a moment while the debugger is connected.' : ' The patch is no longer in memory.');
  if (data.memory === 'changed') return 'This address now holds different code (' + data.now_hex + '). The game replaced the patch.';
  if (data.reached === false) return 'The patch is in memory, but the game did not run this instruction within the wait' +
    (data.stopped_at ? ' (it stopped at ' + data.stopped_at + ' instead)' : '') + '. Trigger the action in the game while waiting.';
  if (data.reached === true) {
    if (data.ran_as_patched === true) return 'The game reached the patched instruction and ran it as a NOP. If the value still changes, another instruction is doing it.';
    if (data.ran_as_patched === false) return 'The game reached the patched instruction but executed something else (changed ' +
      (data.changed_registers || []).join(', ') + '). It is running a stale copy of the old code.';
    return 'The game reached the patched instruction; it is in memory as patched.';
  }
  return 'The patch is still in memory as patched. Use "Wait for it to run" to test that the game executes it.';
}

export function resetGbaDebugState() { for (const key of Object.keys(stored)) delete stored[key]; }
const labelOf = target => target === 'vbam' ? 'VBA-M' : target === 'melonds' ? 'melonDS' : target === 'duckstation' ? 'DuckStation'
  : target === 'pcsx2' ? 'PCSX2' : 'mGBA';
const cleanAddress = value => /^0x[0-9a-f]{1,8}$/i.test(String(value || ''));

function Field({ title, value, onChange, hint }) {
  return h('div', { className: 'rp-field' },
    h('label', { className: 'rp-field-label' }, title),
    h(DFL.TextField, { value, placeholder: hint || '', onChange: e => onChange(e.target.value) }));
}

/** PS1 Confirm writer (alpha.64): each candidate's jump back is pointed at its own tag in unused RAM; the normal
 * watch stays armed, and the stop PC (the tag) names the handler. No breakpoints, so the game keeps its speed. */
function Ps1Confirm({ confirm, hit, busy, navigate, run, showCode, address, length }) {
  const counting = confirm?.state === 'counting';
  const fired = (confirm?.counts || []).filter(c => c.count > 0);
  const message = !confirm ? 'Tags each candidate\'s jump (the game plays normally) and watches again. Do the same ' +
      'in-game action: the hit then names the exact writer. Everything is put back when the watch stops.'
    : counting ? (fired.length ? `Writer found: ${fired.map(c => c.address).join(', ')}. Stop to put the code back.`
      : 'Tagged and watching: do the in-game action now.')
    : confirm.state === 'cancelled' ? 'Cancelled. The code is put back.'
    : fired.length ? `Writer confirmed: ${fired.map(c => c.address).join(', ')}. The code is put back.`
    : 'No tagged candidate wrote it while watching. The code is put back.';
  return h('div', { className: 'rp-card' },
    h(Label, null, 'Confirm writer'),
    h(Note, null, message),
    confirm?.note && h(Note, null, confirm.note),
    confirm?.skipped?.length > 0 && h(Note, null, 'Not tagged: ' + confirm.skipped.map(x => `${x.address} (${x.why})`).join(', ')),
    confirm && (confirm.counts || []).length > 0 && h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column' },
      ...confirm.counts.map(c => h(DFL.Focusable, { key: c.address,
        className: 'rp-unified-result-row' + (c.count ? ' selected' : ''), onButtonDown: navigate,
        onClick: () => showCode(c.address, false, { ...hit, access: { address: c.address, text: c.text, confirmed: c.count > 0 } }),
        onOKButton: () => showCode(c.address, false, { ...hit, access: { address: c.address, text: c.text, confirmed: c.count > 0 } }) },
        h('span', { className: 'rp-unified-result-address' }, c.address),
        h('span', { className: 'rp-unified-result-value' }, c.count ? `wrote it ${c.count}×${c.value ? ' · ' + c.value : ''}` : c.text),
        h('span', { className: 'rp-unified-result-previous' }, c.count ? '✓' : counting ? '…' : '')))),
    counting
      ? h(Btn, { disabled: busy, onButtonDown: navigate, onClick: () => void run('trace_confirm_stop', {}) }, 'Stop and put code back')
      : h(Btn, { tone: 'primary', disabled: busy || !(hit?.candidates?.length > 0), onButtonDown: navigate,
        onClick: () => void run('trace_confirm', { candidates: hit.candidates.map(c => ({ address: c.address, branch: c.branch })),
          address, length, kind: hit.access?.kind || 'store', seconds: 60 }) },
      confirm ? 'Confirm again' : 'Confirm writer'));
}

/** PS1 conditional patch (alpha.67) for a proven delay-slot store shared by the whole game (Crash's script
 * interpreter): skip it, or set the watched value, ONLY when it writes the watched address. */
function Ps1ConditionalPatch({ hit, busy, navigate, run, address, length }) {
  const access = hit.access;
  const [mode, setMode] = useState('set');
  const [value, setValue] = useState('');
  const [name, setName] = useState('');
  const max = 2 ** (8 * (Number(length) || 1)) - 1;
  const number = Number(value);
  const valid = mode === 'skip' || (value.trim() !== '' && Number.isInteger(number) && number >= 0 && number <= max);
  return h('div', { className: 'rp-card' },
    h(Label, null, 'Patch this writer for your address only'),
    h(Note, null, `${access.address} is shared (NOP crashes the game). This changes it only when it writes ${address}; ` +
      'every other object still gets its value. Saved in Patches (A switches it off).'),
    h(Seg, { options: [{ id: 'set', label: 'Keep a value' }, { id: 'skip', label: 'Skip the write' }], value: mode,
      onChange: setMode, onButtonDown: navigate }),
    mode === 'set' && h(Field, { title: `Value for ${address} (0–${max})`, value, onChange: setValue,
      hint: access.watched ? 'Now: ' + access.watched.replace(/^\w+ 0x[0-9A-F]+ = /, '') : '' }),
    h(Field, { title: 'Name (optional)', value: name, onChange: setName, hint: 'e.g. Apples 99' }),
    h(Btn, { tone: 'primary', disabled: busy || !valid, onButtonDown: navigate,
      onClick: () => void run('patch_conditional', { store: access.address, branch: access.branch,
        ea: access.effective_address, address, length: Number(length) || 1, mode, value: mode === 'set' ? String(number) : '0',
        name: name.trim() }) }, 'Apply and save to Patches'));
}

/** One Debug page for GBA, DS and PS1; melonDS selects ARM9/ARM7 inside it. */
/** Saved-patch list with Save / Apply / Export / Delete. Shared by Debug › Code and the Library page. */
function PatchLibraryPanel({ saved: savedIn, livePatches, connected, busy, navigate, run, selected, setSelected,
  canSave = true, open = true, setOpen, target }) {
  const saved = (Array.isArray(savedIn) ? savedIn : []).filter(p => p && typeof p.address === 'string');
  const title = 'Patch library' + (saved.length ? ' · ' + saved.length : '');
  // Under the disassembly the library stays one quiet line until it is opened.
  if (!open) return h(Btn, { tone: 'quiet', onButtonDown: navigate, onClick: () => setOpen?.(true) }, title + ' ▸');
  // Current debugger status wins over an earlier library-list snapshot.
  const isOn = p => livePatches.has(p.address.toLowerCase());
  const byId = id => saved.find(p => p.id === id);
  return h('div', { className: 'rp-card' },
    h(Label, null, title),
    h(Grid, { cols: canSave ? 3 : 2 },
      canSave && h(Btn, { tone: 'primary', disabled: busy || !connected || livePatches.size === 0, onButtonDown: navigate,
        onClick: () => void run('library_save', {}) }, 'Save applied'),
      h(Btn, { disabled: busy || !connected || saved.length === 0, onButtonDown: navigate,
        onClick: () => void run('library_apply', {}) }, 'Apply all'),
      h(Btn, { disabled: busy || saved.length === 0, onButtonDown: navigate,
        onClick: () => void run('library_export', {}) }, 'Export file')),
    h(LibraryList, { busy, onNav: navigate,
      empty: h(Note, null, 'Nothing saved for this game yet. Apply a patch, then Save to library' + (target === 'duckstation' ? ', or use Add to patches on a Find result.' : '.')),
      items: saved.map(p => ({ id: p.id, name: p.name || p.address, on: isOn(p),
        state: isOn(p) ? 'ON' : p.staged ? 'STAGED' : 'OFF', toggleDisabled: !connected && p.kind !== 'value',
        sub: p.address + (p.text ? ' · ' + p.text : p.original ? ' · was ' + p.original : '') })),
      onToggle: x => { const p = byId(x.id); if (!p) return; setSelected?.(p.id);
        if (isOn(p)) void run('patch_restore', { address: p.address }); else void run('library_apply', { id: p.id }); },
      onRename: (x, name) => void run('library_rename', { id: x.id, name }),
      menu: x => { const p = byId(x.id); return p ? [
        p.kind === 'value'
          ? { label: 'Go to address in Memory', disabled: !canLibraryGo(), onClick: () => libraryGo(target, p.address, 'memory') }
          : { label: 'Go to address in Code', disabled: !canLibraryGo(), onClick: () => libraryGo(target, p.address, 'code') },
        { label: 'Rename', rename: true },
        { label: 'Export (cheat file)', onClick: () => void run('library_export', {}) },
        { label: 'Delete', danger: true, onClick: () => { setSelected?.(''); void run('library_delete', { id: p.id }); } },
      ] : []; } }),
    !connected && saved.length > 0 && h(Note, null, 'Connect the debugger in Debug to switch patches on or off.'),
    setOpen && h(Btn, { tone: 'quiet', onButtonDown: navigate, onClick: () => setOpen(false) }, 'Hide library ▴'));
}

/** Library page for GBA / DS / PS1: the bound game's saved patches (apply needs the debugger connected in Debug). */
export function GbaLibrary({ target, onNav }) {
  const token = getUnifiedBinding(target)?.token || '';
  const [library, setLibrary] = useState(null);
  const [state, setState] = useState(null);
  const [selected, setSelected] = useState('');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const cpu = stored[target]?.cpu || 'arm9';
  const ask = async (command, params = {}) => {
    if (!token) throw Error('Bind the running ' + labelOf(target) + ' game in Find first.');
    const result = await rpc('request', { target, token, channel: 'debug', command,
      params: target === 'melonds' ? { ...params, cpu } : params });
    if (!result?.ok) throw Error(String(result?.error || 'Library request failed'));
    return result.result?.backend_result || result.result || {};
  };
  useEffect(() => {
    let stopped = false;
    if (!token) { setLibrary(null); setState(null); return undefined; }
    const load = async () => {
      try {
        const [lib, st] = await Promise.all([ask('library_list'), ask('status').catch(() => null)]);
        if (!stopped) { setLibrary(lib); setState(st); }
      } catch (error) { if (!stopped) { setLibrary(null); setNotice(String(error?.message || error)); } }
    };
    void load();
    const timer = setInterval(() => { void load(); }, 3000);
    return () => { stopped = true; clearInterval(timer); };
  }, [target, token]);
  const run = async (command, params = {}) => {
    if (busy) return;
    setBusy(true); setNotice('');
    try {
      const data = await ask(command, params);
      if (!alive.current) return;
      if (command === 'library_export') setNotice('Library text saved: ' + data.path);
      else if (command === 'patch_restore') {
        setState(data); setNotice(data.released ? 'Value released: the game controls it again.' : 'Patch disabled; original instruction restored.');
        const lib = await ask('library_list').catch(() => null);
        if (lib && alive.current) setLibrary(lib);
      } else {
        setLibrary(data);
        if (command === 'library_apply') {
          if (data.state) setState(data.state);
          const bad = (data.results || []).filter(r => r.status === 'differs' || r.status === 'failed');
          setNotice(`${data.applied} patch${data.applied === 1 ? '' : 'es'} active` +
            (data.staged ? ` · ${data.staged} staged only (not active)` : '') +
            (bad.length ? ` · ${bad.length} skipped: ${bad[0].message || 'code differs'}` : '') + '.');
        } else if (command === 'library_delete') setNotice('Removed from the library.');
        else if (command === 'library_rename') setNotice('Patch renamed.');
      }
    } catch (error) { if (alive.current) setNotice(String(error?.message || error)); }
    finally { if (alive.current) setBusy(false); }
  };
  const connected = Boolean(state?.connected);
  const live = new Set((Array.isArray(state?.patches) ? state.patches : []).map(a => String(a).toLowerCase()));
  if (!token) return h(Note, null, 'Bind the running ' + labelOf(target) + ' game in Find to see its saved patches.');
  return h('div', null,
    h(Status, { tone: connected ? 'ok' : undefined }, (library?.game || labelOf(target)) + ' · ' + (connected ? 'debugger connected' : 'debugger not connected')),
    h(PatchLibraryPanel, { target, saved: Array.isArray(library?.patches) ? library.patches : [], livePatches: live, connected,
      busy, navigate: onNav, run, selected, setSelected, canSave: true }),
    !connected && h(Note, null, 'Connect the debugger in Debug to apply patches. Saving happens in Debug › Code.'),
    notice && h(Note, null, notice));
}

export function GbaDebug({ target, onNav, initialAddress }) {
  const previous = stored[target] || {};
  const sameSession = Boolean(previous.token) && previous.token === (getUnifiedBinding(target)?.token || '');
  const isDs = target === 'melonds';
  // PS1 and PS2 share the MIPS debugger page; isPs2 only changes labels, cheat format and setup text.
  const isPs2 = target === 'pcsx2';
  const isPs1 = target === 'duckstation' || isPs2;
  const mipsName = isPs2 ? 'MIPS R5900 (EE)' : 'MIPS R3000A';
  const cheatName = isPs2 ? 'PCSX2 pnach' : 'GameShark';
  const [probe, setProbe] = useState(null);
  const binding = getUnifiedBinding(target);
  const token = binding?.token || '';
  const [state, setState] = useState(null);
  const [page, setPage] = useState(initialAddress?.page === 'code' ? 'code'
    : initialAddress?.page === 'watch' ? 'watch' : previous.page === 'code' ? 'code' : 'watch');
  const [watchAddress, setWatchAddress] = useState(initialAddress?.address || previous.watchAddress || (isPs2 ? '0x00100000' : isPs1 ? '0x80000000' : '0x02000000'));
  const [watchMode, setWatchMode] = useState(previous.watchMode || 'write');
  const [width, setWidth] = useState(String(initialAddress?.length || previous.width || 4));
  const [pauseAt, setPauseAt] = useState('1');
  const [profile, setProfile] = useState(null);
  const [condition, setCondition] = useState(false);
  const [reg, setReg] = useState('pc');
  const [op, setOp] = useState('eq');
  const [wanted, setWanted] = useState('');
  const [steps, setSteps] = useState('16');
  useEffect(()=>{setProfile(null);setPauseAt('1');setCondition(false);},[token,target]);
  const [afterHit, setAfterHit] = useState(previous.afterHit || 'pause');
  const [codeAddress, setCodeAddress] = useState(initialAddress?.address || previous.codeAddress || 'PC');
  const [thumb, setThumb] = useState(Boolean(previous.thumb));
  const [codeRows, setCodeRows] = useState(sameSession ? previous.codeRows || [] : []);
  const [codePage, setCodePage] = useState(sameSession ? previous.codePage || 0 : 0);
  const [codeHitAddress, setCodeHitAddress] = useState('');
  const [codeHitVerified, setCodeHitVerified] = useState(false);
  const [rawMemory, setRawMemory] = useState(sameSession ? previous.rawMemory || null : null);
  const [selectedAddress, setSelectedAddress] = useState(sameSession ? previous.selectedAddress || '' : '');
  const [rowsAnchor, setRowsAnchor] = useState(sameSession ? previous.rowsAnchor || null : null);
  const [trail, setTrail] = useState(sameSession ? previous.trail || [] : []);
  const [codeText, setCodeText] = useState(previous.codeText || 'nop');
  const [codeMode, setCodeMode] = useState(previous.codeMode || 'assembly');
  const [preview, setPreview] = useState(null);
  const [cheatExport, setCheatExport] = useState(null);
  const [library, setLibrary] = useState(null);
  const [patchName, setPatchName] = useState('');
  const [registers, setRegisters] = useState(sameSession ? previous.registers || null : null);
  const [registerEdit, setRegisterEdit] = useState(null);
  const [pinnedHit, setPinnedHit] = useState(null);
  const [cpu, setCpu] = useState(isDs && previous.cpu === 'arm7' ? 'arm7' : 'arm9');
  const [port, setPort] = useState(String(previous.port || (isDs ? (previous.cpu === 'arm7' ? 3334 : 3333) : target === 'vbam' ? 55555 : 2345)));
  // VBA-M: Native mode never uses its GDB stub (which aborts most packaged builds); GDB is opt-in.
  const [debugMode, setDebugMode] = useState(previous.debugMode || (isDs ? 'auto' : 'native'));
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  useEffect(() => { setPinnedHit(null); setCodeHitAddress(''); }, [target, token, cpu]);
  useEffect(() => {
    stored[target] = { page, watchAddress, watchMode, width, afterHit,
      codeAddress, thumb, codeText, codeMode, port, debugMode, cpu,
      token, codeRows, codePage, rawMemory, selectedAddress, rowsAnchor, trail, registers };
  }, [target, page, watchAddress, watchMode, width, afterHit, codeAddress, thumb, codeText, codeMode, port, debugMode, cpu,
    token, codeRows, codePage, rawMemory, selectedAddress, rowsAnchor, trail, registers]);
  useEffect(() => {
    if (initialAddress?.address && cleanAddress(initialAddress.address)) {
      setWatchAddress(initialAddress.address);
      if ([1, 2, 4, 8].includes(Number(initialAddress.length))) setWidth(String(initialAddress.length));
      setCodeAddress(initialAddress.address);
      setPage(initialAddress?.page === 'code' ? 'code' : 'watch');
      setPreview(null);
    }
  }, [initialAddress?.address, initialAddress?.target, initialAddress?.nonce]);

  const ask = async (command, params = {}) => {
    const selected = getUnifiedBinding(target);
    if (!selected?.token) throw Error('Bind the running ' + labelOf(target) + ' game in Find first.');
    const result = await rpc('request', { target, token: selected.token,
      channel: 'debug', command, params: isDs ? { ...params, cpu } : params });
    if (!result?.ok) throw Error(String(result?.error || labelOf(target) + ' debugger request failed'));
    return result.result?.backend_result || result.result || {};
  };
  const statusEpoch = useRef(0);
  const reading = useRef(false);
  const run = async (command, params = {}, done) => {
    if (busy) return;
    setBusy(true); setNotice('');
    try {
      const data = await ask(command, params);
      if (!alive.current) return;
      statusEpoch.current++;
      if (command === 'status' || command === 'connect' || command === 'disconnect' ||
          command === 'pause' || command === 'continue' || command === 'step' ||
          command === 'trace_start' || command === 'trace_stop' ||
          command === 'break_set' || command === 'break_clear' ||
          command === 'patch_apply' || command === 'patch_restore' ||
          command === 'trace_confirm' || command === 'trace_confirm_stop') setState(data);
      if (command === 'patch_conditional') { if (data.state) setState(data.state); if (data.patches) setLibrary(data); }
      if (command === 'library_apply' && data.state) setState(data.state);
      if (command.startsWith('library_') && command !== 'library_export') setLibrary(data);
      done?.(data);
      if (command === 'patch_apply') setNotice(data.staged
        ? 'STAGED ONLY — not live. ' + (data.note || 'Generate an Action Replay code to apply this change.')
        : data.live ? 'Live instruction patch verified (' + (data.via || 'emulated bus') + ').' +
          (data.note ? ' ' + data.note : '')
          : isPs1 ? KEPT_NOTE : 'Instruction applied and verified. Disable patch undoes it.');
      if (command === 'patch_restore') setNotice(data.released ? 'Value released: the game controls it again.'
        : data.live === false ? 'Staged patch removed; no live instruction was changed.' : 'Original instruction restored and verified.');
      if (command === 'patch_conditional') setNotice(data.save_error
        ? 'Patch applied, but saving it failed: ' + data.save_error : 'Patch applied and saved to Patches: ' + data.text + '.');
      if (command === 'library_save') setNotice(`Saved ${data.saved} patch${data.saved === 1 ? '' : 'es'} to the Malory library.`);
      if (command === 'library_delete') setNotice('Removed from the library.');
      if (command === 'library_rename') setNotice('Patch renamed.');
      if (command === 'library_export') setNotice('Library text saved: ' + data.path);
      if (command === 'library_apply') {
        const bad = (data.results || []).filter(r => r.status === 'differs' || r.status === 'failed');
        setNotice(`${data.applied} patch${data.applied === 1 ? '' : 'es'} active` +
          (data.staged ? ` · ${data.staged} staged only (not active)` : '') +
          (bad.length ? ` · ${bad.length} skipped: ${bad[0].message || 'code differs'}` : '') + '.');
      }
      if (command === 'patch_export') setNotice(isPs2 ? 'pnach saved: ' + data.path + ' · ' + (data.hint || '')
        : isPs1 ? 'GameShark text saved: ' + data.path + ' · Import codes through DuckStation’s cheat editor.'
        : 'IPS saved: ' + data.path + ' · Copy and rename it beside the ROM.');
    } catch (error) {
      if (alive.current) setNotice(String(error?.message || error));
    } finally { if (alive.current) setBusy(false); }
  };
  useEffect(() => {
    if (!token) { setState(null); return; }
    let stopped = false;
    const poll = async () => {
      if (reading.current) return;
      const epoch = statusEpoch.current;
      reading.current = true;
      try {
        const data = await ask('status');
        if (!stopped && epoch === statusEpoch.current) setState(data);
      } catch (error) {
        if (!stopped && epoch === statusEpoch.current) setNotice(String(error?.message || error));
      } finally { reading.current = false; }
    };
    void poll();
    const timer = setInterval(() => { void poll(); },
      state?.trace?.state === 'armed' ? 600 : 1800);
    return () => { stopped = true; clearInterval(timer); };
  }, [target, token, cpu, state?.trace?.state]);

  useEffect(() => {
    if (!token) { setLibrary(null); return; }
    let stopped = false;
    ask('library_list').then(data => { if (!stopped) setLibrary(data); }).catch(() => { if (!stopped) setLibrary(null); });
    return () => { stopped = true; };
  }, [target, token, cpu]);
  const livePatches = new Set((Array.isArray(state?.patches) ? state.patches : []).map(a => String(a).toLowerCase()));
  const saved = Array.isArray(library?.patches) ? library.patches : [];
  const choosePage = id => { setPage(id); setPreview(null); };
  const chooseCpu = id => {
    if (!isDs || !['arm9', 'arm7'].includes(id) || id === cpu) return;
    setProfile(null);setCondition(false);setCpu(id); setPort(id === 'arm7' ? '3334' : '3333'); setState(null);
    setRegisters(null); setRegisterEdit(null); setCodeRows([]); setCodePage(0); setSelectedAddress('');
    setCodeAddress('PC'); setPreview(null); setCheatExport(null); setPinnedHit(null);
  };
  const navigate = event => {
    const button = event?.detail?.button;
    if (button === GamepadButton.TRIGGER_LEFT || button === GamepadButton.TRIGGER_RIGHT) {
      if (event?.detail?.is_repeat) return;
      event.stopPropagation?.();
      choosePage(page === 'watch' ? 'code' : 'watch');
      return;
    }
    onNav?.(event);
  };
  const connected = Boolean(state?.connected);
  const stopped = state?.state === 'stopped';
  const capabilities = state?.capabilities || {};
  const native = Boolean(capabilities.native);
  useEffect(() => {
    if (capabilities.watch_modes && !capabilities.watch_modes.includes(watchMode)) setWatchMode('write');
  }, [capabilities.watch_modes?.join(','), watchMode]);
  const gdbPort = ((!isDs && target !== 'vbam') || debugMode === 'gdb') && !isPs2;
  const trace = state?.trace || {};
  const showCode = (address, isThumb, hit) => {
    setCodeAddress(address);
    setThumb(Boolean(isThumb));
    setCodeRows([]);
    setCodePage(0);
    setCodeHitAddress(hit && (!isPs1 || hit.access?.confirmed) ? String(address || '').toLowerCase() : '');
    setCodeHitVerified(Boolean(hit?.access?.confirmed) && hit?.attribution !== 'unconfirmed');
    setPreview(null);
    setPage('code');
    if (address) void loadRows(address, Boolean(isThumb));
  };
  const changeCodeAddress = address => { setCodeAddress(address); setPreview(null); };
  const changeThumb = next => { setThumb(next); setPreview(null); };
  const patchParams = row => ({
    address: row?.address || codeAddress, thumb: row?.thumb ?? thumb,
    text: codeText, mode: codeMode === 'hex' ? 'hex' : 'assembly',
  });
  const traceHit = trace.hit;
  const inspectedHit = pinnedHit || traceHit;
  const rowsWindow = (data, requested) => {
    const rows = Array.isArray(data.rows) ? data.rows : [];
    setCodeRows(rows);
    setCodePage(0);
    setRowsAnchor(data.start ? { address: data.start, thumb: Boolean(data.thumb), count: rows.length } : null);
    const wanted = requested && rows.find(row => sameCodeAddress(row.address, requested));
    setSelectedAddress((wanted || rows.find(row => row.address === data.address) || {}).address || '');
  };
  const loadRows = (address = codeAddress, isThumb = thumb, remember) => {
    if (remember) setTrail(old => [...old.slice(-9), rowsAnchor].filter(Boolean));
    return run('disassemble', { address, thumb: isThumb, before: 4, count: 24 },
      data => { if (data.thumb !== undefined) setThumb(Boolean(data.thumb)); rowsWindow(data, address); });
  };
  const firstCodeRow = codeRows[0];
  const firstCodeAddress = Number.parseInt(firstCodeRow?.address || '', 16);
  const firstCodeRegion = Number.isFinite(firstCodeAddress) ? (firstCodeAddress >>> 24) : 0;
  const lowerCodeAddress = isPs1 && [0x80, 0xA0].includes(firstCodeRegion) ? 0x80000000
    : [2, 3, 8, 9, 10, 11, 12, 13].includes(firstCodeRegion) ? firstCodeRegion * 0x1000000 : 0;
  const canPageCodeBack = codePage > 0 || (Number.isFinite(firstCodeAddress) && firstCodeAddress > lowerCodeAddress);
  const pageCode = backwards => {
    if (busy || codeRows.length === 0) return;
    if (backwards && codePage >= 10) { setCodePage(old => Math.max(0, old - 10)); return; }
    if (!backwards && codePage + 10 < codeRows.length) { setCodePage(old => old + 10); return; }
    if (backwards) {
      if (!canPageCodeBack) return;
      // The first visible page has no cached predecessors: ask the backend
      // for earlier *guest* instructions (ARM 4 B / Thumb 2 B), preserving mode.
      const first = codeRows[0];
      const cutoff = Number.parseInt(first.address, 16);
      return run('disassemble', { address: first.address, thumb: Boolean(first.thumb),
        before: 10, count: 24 }, data => {
        if (!(data.rows || []).some(row => Number.parseInt(row.address, 16) < cutoff)) {
          setNotice('Reached the beginning of this code region.'); return;
        }
        rowsWindow(data, data.start);
        setSelectedAddress('');
      });
    }
    const last = codeRows[codeRows.length - 1];
    const next = Number.parseInt(last.address, 16) + (Number(last.size) || (last.thumb ? 2 : 4));
    if (!Number.isFinite(next) || next > 0xFFFFFFFF) return;
    const address = '0x' + next.toString(16).padStart(8, '0').toUpperCase();
    return run('disassemble', { address, thumb: Boolean(last.thumb), before: 0, count: 24 },
      data => { rowsWindow(data, address); setSelectedAddress(''); });
  };
  // Acts on one instruction, then re-reads the SAME window so BP / PATCH markers stay truthful.
  const rowAction = async (command, params, message) => {
    if (busy) return;
    setBusy(true); setNotice('');
    try {
      const data = await ask(command, params);
      if (!alive.current) return;
      if (command === 'break_set' || command === 'break_clear' || command === 'patch_apply' ||
          command === 'patch_restore') setState(data);
      if (command === 'patch_apply' || command === 'patch_restore') setCheatExport(null);
      setPreview(null);
      if (rowsAnchor) {
        const fresh = await ask('disassemble', { address: rowsAnchor.address, thumb: rowsAnchor.thumb,
          before: 0, count: rowsAnchor.count || 24 });
        if (alive.current) { setCodeRows(fresh.rows || []); }
      }
      if (command === 'patch_apply' && data.staged) setNotice('STAGED ONLY — not live. ' +
        (data.note || 'Generate an Action Replay code to apply this change.'));
      else if (command === 'patch_apply' && data.live) setNotice('Live instruction patch verified (' +
        (data.via || 'emulated bus') + ').' + (data.note ? ' ' + data.note : ''));
      else if (command === 'patch_restore' && data.restored === false && data.note) setNotice(data.note);
      else if (command === 'patch_restore' && data.live === false)
        setNotice('Staged patch removed; no live instruction was changed.');
      else if (message) setNotice(message);
    } catch (error) {
      if (alive.current) setNotice(String(error?.message || error));
    } finally { if (alive.current) setBusy(false); }
  };
  const selectedRow = codeRows.find(row => row.address === selectedAddress) || null;
  const pick = selectedRow || (cleanAddress(codeAddress)
    ? { address: codeAddress, thumb, size: thumb ? 2 : 4 } : null);
  const isBreak = pick && (pick.breakpoint ||
    (Array.isArray(state?.breakpoints) && state.breakpoints.some(a => String(a).toLowerCase() === String(pick.address).toLowerCase())));
  const byPc = Array.isArray(trace.by_pc) ? trace.by_pc : [];
  const copyText = (value, label = 'Address') => {
    const blocked = () => setNotice('Clipboard is blocked here. Use Save to library or Export file instead.');
    try { if (typeof navigator === 'undefined' || !navigator.clipboard) throw Error('Clipboard unavailable');
      void navigator.clipboard.writeText(value).then(() => setNotice(label + ' copied')).catch(blocked);
    } catch { blocked(); }
  };
  const copyAddress = value => copyText(value);
  const renderEditor = row => {
    const hint = instructionHint(row.text, isPs1 ? 'mips' : 'arm');
    const previewMatches = preview?.address?.toLowerCase() === row.address.toLowerCase() &&
      preview.draft === codeText && preview.mode === codeMode && preview.bytes === row.bytes;
    return h(DFL.Focusable, { className: 'rp-arm64-detail rp-disasm-editor', 'flow-children': 'column', noFocusRing: true,
      onCancelButton: e => { e?.stopPropagation?.(); setSelectedAddress(''); },
      onSecondaryButton: () => setSelectedAddress(''), actionDescriptionMap: { [GamepadButton.SECONDARY]: 'Close menu' } },  // alpha.27: X inside the open menu closes it too
    row.patched && h(Note, null, `Patched · original ${row.original_hex || ''}` + (row.kept
      ? ` · kept: re-applied if the game reloads this code${row.reapplied ? ` (${row.reapplied}× · ${row.reapplied_direct || 0} without pause)` : ''}` : '')),
    row.staged && h(Note, null, 'Staged only; this instruction is not patched in the game.'),
    h(Label, null, isPs1 ? 'Edit MIPS instruction' : 'Edit ARM / Thumb instruction'),
    h(Seg, { options: [{ id: 'assembly', label: 'Assembly' }, { id: 'hex', label: 'Opcode hex' }],
      value: codeMode, onChange: v => { setCodeMode(v); setPreview(null);
        setCodeText(v === 'hex' ? row.bytes || '' : row.text || 'nop'); },
      disabled: busy, onButtonDown: navigate, label: 'Patch input format' }),
    h(Field, { title: 'Replacement instruction', value: codeText, hint: 'nop',
      onChange: v => { setCodeText(v); setPreview(null); } }),
    h(QuickActions, null,
      h(PatchStep, { live: row.patched, ready: previewMatches,
        disabled: busy || !connected || !cleanAddress(row.address), empty: !codeText.trim(), onNav: navigate,
        preview: () => run('patch_preview', patchParams(row), result => setPreview({ ...result, draft: codeText, mode: codeMode, bytes: row.bytes })),
        apply: () => rowAction('patch_apply', { ...patchParams(row), expected_hex: preview.before_hex },
          isPs1 ? KEPT_NOTE : 'Instruction applied and verified. Undo patch restores it.'),
        undo: () => rowAction('patch_restore', { address: row.address }, 'Original instruction restored and verified.') }),
      h(Btn, { disabled: busy || !connected, onButtonDown: navigate,
        onClick: () => void rowAction('patch_apply', { address: row.address, thumb: row.thumb,
          nop: true, size: row.size || (row.thumb ? 2 : 4), text: 'nop',
          ...(row.bytes && !row.patched ? { expected_hex: row.bytes } : {}) },
        isPs1 ? 'NOP applied. ' + KEPT_NOTE : 'NOP applied and verified. Disable patch undoes it.') }, 'Apply NOP'),
      row.staged && h(Btn, { disabled: busy || !connected, onButtonDown: navigate,
        onClick: () => void rowAction('patch_restore', { address: row.address }) }, 'Discard staged patch'),
      capabilities.breakpoints !== false && h(Btn, { disabled: busy || !connected, onButtonDown: navigate,
        onClick: () => void rowAction(isBreak ? 'break_clear' : 'break_set',
          { address: row.address, thumb: row.thumb }, isBreak ? 'Breakpoint cleared.' : 'Breakpoint set.') },
      isBreak ? 'Clear breakpoint' : 'Set breakpoint')),
    previewMatches && h('div', { className: 'rp-pointer-note rp-mono' },
      `${preview.address}: ${preview.before_hex} → ${preview.after_hex} · ${preview.before} → ${preview.after}`),
    h(EditorTools, { onNav: navigate },
      h(Grid, { showAll: true },
        h(Btn, { onButtonDown: navigate, onClick: () => { setWatchAddress(row.address); setPage('watch'); } }, 'Send to Watch'),
        h(Btn, { onButtonDown: navigate, onClick: () => copyAddress(row.address) }, 'Copy address'),
        h(Btn, { onButtonDown: navigate, onClick: () => copyText(row.text, 'Instruction') }, 'Copy instruction'),
        row.target && h(Btn, { disabled: busy || !connected, onButtonDown: navigate,
          onClick: () => { setCodeAddress(row.target); void loadRows(row.target, Boolean(row.thumb), true); } }, 'Follow branch'),
        trail.length > 0 && h(Btn, { disabled: busy || !connected, onButtonDown: navigate,
          onClick: () => { const back = trail[trail.length - 1]; setTrail(old => old.slice(0, -1));
            setCodeAddress(back.address); void run('disassemble', { address: back.address, thumb: back.thumb,
              before: 0, count: back.count || 24 }, data => rowsWindow(data, back.address)); } }, 'Back')),
      h(Grid, { showAll: true },
        isDs || isPs1
          ? h(Btn, { disabled: busy || !connected, onButtonDown: navigate,
            onClick: () => void run('patch_cheat', { address: row.address }, data => setCheatExport(data)) },
          isPs1 ? cheatName + ' code' : 'Action Replay code')
          : h(Btn, { disabled: busy || !connected, onButtonDown: navigate,
            onClick: () => void run('patch_export', { address: row.address }) }, 'Export ROM IPS'),
        isPs1 && row.patched && h(Btn, { disabled: busy || !connected, onButtonDown: navigate,
          onClick: () => void run('patch_check', { address: row.address }, data => setNotice(describePatchCheck(data))) },
        'Check patch'),
        isPs1 && row.patched && h(Btn, { disabled: busy || !connected, onButtonDown: navigate,
          onClick: () => void run('patch_check', { address: row.address, wait: 30 },
            data => setNotice(describePatchCheck(data))) }, 'Test run · 30 s')),
      (isDs || isPs1) && cheatExport?.code && h('div', { className: 'rp-card' },
        h(Label, null, isPs1 ? cheatName : cheatExport.format || 'Action Replay'),
        h('pre', null, cheatExport.code),
        h(Btn, { onButtonDown: navigate,
          onClick: () => copyText(cheatExport.code, isPs1 ? cheatName + ' code' : 'Action Replay code') },
          isPs1 ? 'Copy ' + cheatName + ' code' : 'Copy Action Replay code'),
        isPs2 && cheatExport.pnach_file && h(Note, null, 'PCSX2 cheat file name: ' + cheatExport.pnach_file),
        isPs2 && h(Btn, { onButtonDown: navigate, onClick: () => void run('patch_export', { address: cheatExport.addresses?.[0] }) },
          'Save .pnach file'),
        (cheatExport.warnings || []).map((warning, index) => h(Note, { key: index }, warning))),
      hint && h('div', { className: 'rp-instruction-hint' },
        h('strong', null, `${hint.mnemonic} · ${isPs1 ? mipsName : row.thumb ? 'Thumb' : 'ARM'}`),
        ' — ', hint.description),
      hint?.arm64 && h('div', { className: 'rp-pointer-note' },
        'arm64: ', hint.arm64.op, ' — ', hint.arm64.note.replace(/\.$/, ''),
        ' (idea only, not patchable)'),
      h(Note, null, isPs2
        ? 'PS2 patches change EE main RAM through PCSX2 (PINE), so recompiled code picks them up, with readback verification. The pnach text makes the patch permanent inside PCSX2 once copied into its cheats folder.'
        : isPs1
        ? 'MIPS patches can modify main RAM only, with readback verification. GameShark export creates a text file for manual import; cheat writes may need a game restart to affect JIT code.'
        : isDs
        ? native ? 'Live patching in Native mode requires a safe JIT block boundary and an empty RAM slot. A staged result is NOT applied; generate an Action Replay code instead. Stop any active watch before editing.'
          : 'Nintendo DS RAM code patches are verified through GDB. Generate a guarded Action Replay code after applying; IPS exports are unsupported.'
        : 'IPS exports are stored under Decky settings/gba-patches. RAM patches cannot be exported as IPS.'),
      capabilities.mode_locked_breaks && h(Note, null,
        'VBA-M breakpoints use the CPU’s current ARM/Thumb mode. Step into the matching mode first.')),
    (row.patched || row.staged) && h(PatchFooter, null,
      h(Field, { title: 'Patch name (optional)', value: patchName, onChange: setPatchName, hint: 'e.g. Infinite HP' }),
      h(Btn, { tone: 'primary', disabled: busy || !connected, onButtonDown: navigate,
        onClick: () => void run('library_save', { address: row.address, name: patchName.trim() }) }, 'Save as patch')));
  };

  const runRegisters = () => void run('registers', {}, data => setRegisters(data.registers));
  return h(DFL.Focusable, { className: 'rp-gba-debug', 'flow-children': 'column',
    noFocusRing: true, onButtonDown: navigate },
    h(DebugTabs, { value: page, onChange: choosePage, disabled: busy, onNav: navigate }),
    connected && h(RunBar, { onNav: navigate, items: [
      { label: stopped ? 'Continue' : 'Pause', tone: 'primary',
        disabled: native || busy || (!stopped && !capabilities.interrupt),
        why: native ? 'native mode keeps the game running' : !stopped && !capabilities.interrupt ? 'this emulator cannot pause remotely' : '',
        onClick: () => void run(stopped ? 'continue' : 'pause') },
      { label: 'Step', disabled: native || busy || !stopped || capabilities.step === false,
        why: native ? 'needs GDB mode' : !stopped ? 'pause first' : '', onClick: () => void run('step') },
      { label: isBreak ? 'Unbreak' : 'Break', pressed: Boolean(isBreak),
        disabled: busy || capabilities.breakpoints === false || !pick,
        why: capabilities.breakpoints === false ? 'no breakpoints in this mode' : !pick ? 'choose a code line' : '',
        onClick: () => { choosePage('code'); void rowAction(isBreak ? 'break_clear' : 'break_set',
          { address: pick.address, thumb: pick.thumb }, isBreak ? 'Breakpoint cleared.' : 'Breakpoint set at ' + pick.address + '.'); } },
      { label: 'Watch', pressed: page === 'watch', disabled: busy, onClick: () => choosePage('watch') },
      { label: native ? 'Registers (live)' : 'Regs', disabled: busy || (!native && !stopped),
        why: !native && !stopped ? 'pause first' : '', onClick: runRegisters },
    ] }),
    connected && !native && !isPs2 && capabilities.step !== false &&
      h(ActionMenu,{title:'Step profile & condition', onNav:navigate},
        h(Note,null,'Pause first. Count guest PCs before each step. Stops at the limit, a debugger stop or a matching register.'),
        h(Seg,{label:'Step limit',options:['8','16','32','64'].map(id=>({id,label:id})),value:steps,onChange:setSteps,onButtonDown:navigate}),
        h(Btn,{onButtonDown:navigate,onClick:()=>setCondition(!condition)}, condition?'Remove condition':'Add register condition'),
        condition && h('div',null,
          h(Field,{title:'Register',value:reg,onChange:setReg,hint:'pc or r0'}),
          h(Seg,{label:'Unsigned comparison',options:[{id:'eq',label:'='},{id:'ne',label:'≠'},{id:'lt',label:'<'},{id:'gt',label:'>'}],
            value:op,onChange:setOp,onButtonDown:navigate}),
          h(Field,{title:'Unsigned value · decimal or 0x',value:wanted,onChange:setWanted})),
        h(Btn,{tone:'primary',onButtonDown:navigate,disabled:busy || !stopped || ['armed','stopping'].includes(trace.state) ||
            (condition && (!reg.trim() || !wanted.trim())),
          onClick:()=>{setProfile(null);void run('profile_steps',{limit:Number(steps),...(condition?{register:reg,operator:op,value:wanted}:{})},data=>{
            setState(data);setProfile(data.profile);setRegisters(null);setPreview(null);setSelectedAddress('');setCodeRows([]);
          });}},condition?'Step until condition':'Profile steps'),
        profile && h('div',{className:'rp-card'},h(Label,null,profile.reason+' · '+profile.steps+' steps'),
          ...profile.rows.slice(0,12).map(r=>h('div',{key:r.pc,className:'rp-mono'},r.pc+' · '+r.count+'×')),
          h(Btn,{onButtonDown:navigate,onClick:()=>copyText(JSON.stringify(profile),'Profile')},'Copy step profile'))),
      isPs2 && connected && state?.note && h(Note, null, state.note),
      isPs2 && connected && state?.trace_detail && h(Note, null, state.trace_detail),
      isPs2 && connected && state?.self_test?.note && h(Note, null, 'Self-test: ' + state.self_test.note),
      isPs2 && connected && Array.isArray(state?.loops) && state.loops.length > 0 && h(Note, null,
        'Breakpoint loops: ' + state.loops.map(l => l.address + (l.in_memory ? ' ✓' : ' ✗ missing')).join(' · ')),
      connected && native && state?.locating && h(Note, null,
        `Locating the CPU registers… ${state.locating.percent}% (once per melonDS session). Watches, live patches and register edits wait for it; memory reads and scans do not.`),
    h(connected ? ActionMenu : 'div', { className: 'rp-card', title: 'Connection & setup', onNav: navigate },
      h('div', { className: 'rp-debug-titlebar' },
        h('div', { className: 'rp-context-title' },
          labelOf(target) + ' · ' + (isPs1 ? mipsName : isDs ? (cpu === 'arm9' ? 'ARM9 · ARM946E-S' : 'ARM7 · ARM7TDMI') : 'ARM7TDMI') +
          ' · ' + (state?.state || 'not connected')),
        connected && h(DFL.Focusable, { className: 'rp-debug-refresh', 'flow-children': 'row', noFocusRing: true },
          h(Btn, { disabled: busy, tone: 'quiet', onButtonDown: navigate, onClick: () => void run('status') }, 'Refresh'),
          h(Btn, { disabled: busy || !token, tone: 'quiet', onButtonDown: navigate, onClick: () => void run('disconnect', {}) }, 'Disconnect'))),
      // Connected: the title, the game strip and the port field already say all of this.
      !connected && h(Note, null, target === 'vbam' && debugMode === 'native'
          ? 'Native mode: no GDB setup. Malory reads and patches the running game and finds writes with a hardware watch.'
          : target === 'vbam'
            ? 'In VBA-M choose Debug > GDB > Break into GDB, port 55555, then Connect.'
            : isDs
              ? 'Native mode works with JIT ON (watchpoints, live registers and patches); GDB needs JIT OFF and the stub (ARM9 3333, ARM7 3334) for pause, step and breakpoints. Native live edits are experimental; save first.'
            : isPs2
              ? 'No GDB setup and no speed cost. In PCSX2 turn on PINE (Tools › Show Advanced Settings, then Settings › Advanced › PINE). Keep the recompiler on: breakpoints, Pause and Step briefly park the game on a tiny code loop that Malory removes again.'
            : isPs1
              ? 'Enable GDB Server in DuckStation Settings > Advanced > Debugging (default port 2345). Watches and breakpoints switch CPU execution to the interpreter while active.'
            : state?.enable || 'In mGBA choose Tools > Start GDB server, port 2345, then Connect.'),
      isDs && h(Seg, { options: [{ id: 'arm9', label: 'ARM9' }, { id: 'arm7', label: 'ARM7' }],
        value: cpu, onChange: chooseCpu,
        disabled: busy || state?.trace?.state === 'armed', onButtonDown: navigate,
        label: 'Nintendo DS debugger CPU' }),
      target === 'vbam' && !connected && h(Seg, { options: [{ id: 'native', label: 'Native (experimental)' },
        { id: 'gdb', label: 'GDB (advanced)' }], value: debugMode, onChange: setDebugMode,
      disabled: busy, onButtonDown: navigate, label: 'VBA-M debug mode' }),
      isDs && !connected && h(Seg, { options: [{ id: 'auto', label: 'Auto' },
        { id: 'native', label: 'Native · JIT on' }, { id: 'gdb', label: 'GDB · JIT off' }],
      value: debugMode, onChange: setDebugMode, disabled: busy, onButtonDown: navigate,
      label: 'melonDS debug mode' }),
      gdbPort && !native && h(Field, { title: 'GDB port', value: port, onChange: setPort }),
      !connected && h(Btn, { disabled: busy || !token, tone: 'primary', onButtonDown: navigate,
        onClick: () => void run('connect', { port: Number(port), resume: true,
          ...((target === 'vbam' || isDs) ? { mode: debugMode } : {}) }) }, 'Connect debugger'),
      connected && native && h(Note, null,
        isDs
          ? 'melonDS Native runs with JIT on. Live edits use a temporary guest-code stub at a CPU block boundary; save first. Stop watches before patching or editing registers. No pause, step or breakpoints; some game builds may refuse live edits.'
          : 'Native mode cannot pause, step or set breakpoints. Watches use Linux tracing: save first, stop the watch when done, and confirm the game still responds. Use Code / patches to edit a traced ARM instruction.'),
      isPs2 && h(Btn, { disabled: busy || !token, onButtonDown: navigate,
        onClick: () => void run('probe', {}, data => setProbe(data.steps || [])) }, 'Check PCSX2 setup'),
      isPs2 && Array.isArray(probe) && h('div', { className: 'rp-card' },
        probe.map((step, index) => h(Note, { key: index }, (step.ok ? '✓ ' : '✗ ') + step.step + ': ' + step.detail))),
      connected && !native && !capabilities.interrupt && !stopped &&
        h(Note, null, 'VBA-M cannot pause a running game remotely. Use its GDB Break command first.'),
      target === 'vbam' && debugMode === 'gdb' && !native && h(Note, null,
        'Advanced: VBA-M’s GDB stub aborts the whole emulator on builds compiled with _FORTIFY_SOURCE (most Linux packages). Malory checks the executable first and refuses to connect when it is fortified or cannot be verified. Save the game before connecting anyway.'),
      isDs && h(Note, null, 'melonDS: one CPU at a time for memory watches. Read/Any watches can also hit on writes; a hit marked unconfirmed may be from the other CPU or DMA.')),

    page === 'watch'
      ? h('div', { key: 'watch', className: 'rp-fade' },
        h(Field, { title: 'Guest address', value: watchAddress, onChange: setWatchAddress, hint: isPs2 ? '0x00200000' : isPs1 ? '0x80001000' : '0x02000100' }),
        h(QuickActions, null,
          h(Btn, { tone: 'primary', disabled: busy || !connected || trace.state === 'armed' || !cleanAddress(watchAddress),
            onButtonDown: navigate,
            onClick: () => { setPinnedHit(null); resetHitVisibility('hit:' + target + ':' + cpu);
              void run('trace_start', { address: watchAddress, length: Number(width),
                mode: watchMode, after_hit: afterHit, seconds: 60,
                ...(!native && !isDs && !isPs2 && afterHit === 'pause' && pauseAt !== '1' ? {pause_at:Number(pauseAt)} : {}) }); } }, 'Start watch'),
          h(Btn, { disabled: busy || !connected || !['armed','stopping'].includes(trace.state),
            onButtonDown: navigate, onClick: () => void run('trace_stop') }, 'Stop')),
        h(Seg, { options: [{ id: 'write', label: 'Writes' }, { id: 'read', label: 'Reads' },
          { id: 'access', label: 'Any' }].filter(o => !capabilities.watch_modes || capabilities.watch_modes.includes(o.id)),
        value: watchMode, onChange: setWatchMode,
          disabled: busy || trace.state === 'armed', onButtonDown: navigate, label: 'Watch type' }),
        h(Seg, { options: [{ id: '1', label: '1 B' }, { id: '2', label: '2 B' },
          { id: '4', label: '4 B' }, { id: '8', label: '8 B' }],
        value: width, onChange: setWidth, disabled: busy || trace.state === 'armed',
        onButtonDown: navigate, label: 'Watch width' }),
        h(Seg, { options: [{ id: 'pause', label: native ? 'Stop on first hit' : 'Pause on hit' },
          { id: 'continue', label: 'Log and continue' }],
        value: afterHit, onChange: setAfterHit, disabled: busy || trace.state === 'armed',
        onButtonDown: navigate, label: 'After hit' }),
        !native && !isDs && !isPs2 && afterHit === 'pause' && h('div',null,
          h(Label,null,'Pause on watch hit'),
          h(Seg,{label:'Hit number',options:['1','5','10','50','100'].map(id=>({id,label:id})),
            value:pauseAt,disabled:busy || trace.state==='armed',onChange:setPauseAt,onButtonDown:navigate})),
        trace.pause_at > 1 && h(Note,null,'Watch hits · '+trace.total+' / '+trace.pause_at),
        trace.state && trace.state !== 'idle' && trace.state !== 'hit' && h(Note, null,
          `Trace: ${trace.state} · ${trace.total || 0} hit(s)` +
          (trace.remaining == null ? '' : ` · ${trace.remaining}s left`) +
          (trace.covers ? ` · ${trace.covers}` : '') +
          (Array.isArray(trace.aliases) && trace.aliases.length
            ? ` · ${trace.aliases.map(v => v.toUpperCase()).join('/')}` : '') +
          (Array.isArray(trace.alias_omitted) && trace.alias_omitted.length
            ? ` · ${trace.alias_omitted.length} mirror not covered` : '') +
          (Array.isArray(trace.alias_details) && trace.alias_details.some(v => v.mapped_now === false)
            ? ' · JIT page pending' : '') +
          (trace.skipped > 0 ? ` · ${trace.sampled || 0} snapshots sampled` : '')),
        (byPc.length > 1 || (byPc.length === 1 && trace.state !== 'hit')) && h('div', { className: 'rp-card flush rp-hit-list' },
          h(Label, null, 'Instructions accessing this address'),
          h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column' },
            h(TraceSummary,{trace,onNav:navigate,onPick:item=>setPinnedHit(item.last || item)}),
            ...byPc.slice(0,32).map((item,i)=>h(TraceSite,{key:item.pc+':'+i,item,onNav:navigate,
              open:()=>showCode(item.access?.address||item.pc,item.thumb,item.last||item),selected:pinnedHit?.pc===item.pc,onPick:()=>setPinnedHit(pinnedHit?.pc===item.pc ? null : item.last || item)})))),
        inspectedHit && h(HitCard, { onNav:navigate, onClose:pinnedHit?()=>setPinnedHit(null):undefined },
          h(Label, null, pinnedHit ? 'Pinned watchpoint hit' : 'Latest watchpoint hit'),
          h(HitInstruction,{pc:inspectedHit.access?.address || inspectedHit.pc,onNav:navigate,
            text:inspectedHit.access ? inspectedHit.access.text+(inspectedHit.access.confirmed?' ✓':' ≈') : 'PC only',
            open:()=>showCode(inspectedHit.access?.address || inspectedHit.pc, inspectedHit.thumb, inspectedHit)}),
          h(Note, null, `Data ${inspectedHit.data_address || watchAddress} · ${isDs ? (inspectedHit.cpu === 'arm7' ? 'ARM7' : 'ARM9') + ' · ' : ''}${isPs1 ? 'MIPS' : inspectedHit.thumb ? 'Thumb' : 'ARM'}`),
          isPs1 && inspectedHit.access && !inspectedHit.access.confirmed &&
            h(Note, null, isPs2 && inspectedHit.approximate
              ? 'PCSX2 recompiler: Malory is still proving which instruction of this block made the access. It updates to confirmed within a few seconds while the game runs.'
              : 'Several instructions fit this hit exactly; they are listed below (A opens one in Code).'),
          isPs1 && !isPs2 && inspectedHit.access?.note && h(Note, null,
            (inspectedHit.access.confirmed ? 'Writer proven: ' : 'Possible writer: ') + inspectedHit.access.note +
            (inspectedHit.access.stored ? `; it stored ${inspectedHit.access.stored}` : '') +
            (inspectedHit.access.watched ? ` → your ${inspectedHit.access.watched}` : '') +
            (inspectedHit.access.value_checked ? ', which is what memory holds now' : '') + '.'),
          isPs1 && !isPs2 && !inspectedHit.access && h(Note, null,
            `DuckStation stopped at ${inspectedHit.stop_pc || inspectedHit.pc}, but no load/store that reaches the watched bytes was found before it or in a branch delay slot jumping to it` +
            (inspectedHit.attribution_error ? ` (${inspectedHit.attribution_error})` : '') + '.'),
          isPs1 && !isPs2 && Array.isArray(inspectedHit.candidates) && inspectedHit.candidates.length > 1 &&
            h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column' },
              ...inspectedHit.candidates.map((c, i) => h(DFL.Focusable, { key: c.address + ':' + i,
                className: 'rp-unified-result-row', onButtonDown: navigate,
                onClick: () => showCode(c.address, false, { ...inspectedHit, access: c }),
                onOKButton: () => showCode(c.address, false, { ...inspectedHit, access: c }) },
                h('span', { className: 'rp-unified-result-address' }, c.address),
                h('span', { className: 'rp-unified-result-value' }, c.text),
                h('span', { className: 'rp-unified-result-previous' }, 'after ' + (c.branch_text || ''))))),
          isPs1 && !isPs2 && ((inspectedHit.candidates?.length > 1 && !inspectedHit.access?.confirmed) || state?.confirm) &&
            h(Ps1Confirm, { confirm: state?.confirm, hit: inspectedHit, busy, navigate, run, showCode,
              address: inspectedHit.requested_address || watchAddress, length: Number(width) || 1 }),
          isPs1 && !isPs2 && inspectedHit.access?.confirmed && inspectedHit.access.branch && inspectedHit.access.kind === 'store' &&
            inspectedHit.access.effective_address && h(Ps1ConditionalPatch, { key: inspectedHit.access.address, hit: inspectedHit,
              busy, navigate, run, address: inspectedHit.requested_address || watchAddress, length: Number(width) || 1 }),
          inspectedHit.registers_note && h(Note, null, inspectedHit.registers_note),
          isPs1 && !isPs2 && inspectedHit.search && !inspectedHit.access?.confirmed && h(Note, null,
            `Search: RAM ${inspectedHit.search.ram || '?'}${inspectedHit.search.ms != null ? `, ${inspectedHit.search.ms} ms` : ''}; ` +
            `${inspectedHit.search.transfers} jump/branch${inspectedHit.search.transfers === 1 ? '' : 'es'} reach ${inspectedHit.stop_pc || inspectedHit.pc}` +
            ` (${inspectedHit.search.direct} direct)` +
            (inspectedHit.search.sample?.length ? ': ' + inspectedHit.search.sample.join(' · ') : '')),
          isPs2 && inspectedHit.value_now && h(Note, null, 'Value at the watched address now: ' + inspectedHit.value_now),
          isPs2 && Array.isArray(inspectedHit.candidates) && inspectedHit.candidates.length > 1 &&
            h(Note, null, 'Other candidates in this block: ' + inspectedHit.candidates.slice(1).map(c => c.address + ' ' + c.text).join(' · ')),
          isDs && inspectedHit.attribution === 'unconfirmed' &&
            h(Note, null, 'Memory access detected; the writer is not proven (other CPU, DMA, or a multi-register store).'),
          h(HitValue,{before:inspectedHit.value_before,after:inspectedHit.value_after ?? inspectedHit.access?.stored}),
          pinnedHit && !inspectedHit.registers && h(Btn,{onClick:()=>setPinnedHit(null),onButtonDown:navigate},'Follow latest'),
          Array.isArray(inspectedHit?.registers) && inspectedHit.registers.length > 0 &&
          h('div', { className: 'rp-hit-reg-controls' },
            h('div', null,
              h('div', { className: 'rp-pointer-note' },
                `${pinnedHit ? 'Pinned' : 'Latest'} ${isPs1 ? 'MIPS' : isDs ? inspectedHit.cpu?.toUpperCase() || cpu.toUpperCase() : 'ARM7'} snapshot · ${inspectedHit.time || 'hit'} · ` +
                `${isPs1 ? 'MIPS' : inspectedHit.thumb ? 'Thumb' : 'ARM'} · ${inspectedHit.pc || 'PC unknown'} · Captured when the watchpoint fired`),
              h(RegisterViewer, { registers: inspectedHit.registers, sampleKey: JSON.stringify([target,cpu,trace.address,inspectedHit.pc]), revision: inspectedHit.time,
                title: 'Registers at watchpoint hit (hex · decimal)', scope: 'hit:' + target + ':' + cpu,
                onButtonDown: navigate })),
            h('div', { className: 'rp-register-actions' },
              h(Btn, { onButtonDown: navigate, onClick: () => copyText(inspectedHit.registers
                .map(r => Array.isArray(r) ? r[0] + '=' + r[1] : (r.name || r.register) + '=' + (r.value ?? r.hex)).join(' '), 'Registers') },
                'Copy registers'),
              h(Btn, { onButtonDown: navigate,
                onClick: () => setPinnedHit(pinnedHit ? null : traceHit) },
                pinnedHit ? 'Follow latest' : 'Pin this hit')))))
      : page === 'code' && h('div', { key: 'code', className: 'rp-fade' },
        h(Field, { title: 'Instruction address', value: codeAddress,
          onChange: changeCodeAddress, hint: isPs2 ? '0x00100000' : isPs1 ? '0x80000000' : '0x08000000' }),
        !isPs1 && h(Seg, { options: [{ id: 'arm', label: 'ARM · 32-bit' },
          { id: 'thumb', label: 'Thumb · 16-bit' }],
        value: thumb ? 'thumb' : 'arm', onChange: v => changeThumb(v === 'thumb'),
        disabled: busy, onButtonDown: navigate, label: 'Instruction mode' }),
        h(Grid, { cols: 3 },
          h(Btn, { tone: 'primary', disabled: busy || !connected, onButtonDown: navigate,
            onClick: () => { setTrail([]); setCodeHitAddress(''); void loadRows(codeAddress, thumb, false); } }, 'Disassemble'),
          h(Btn, { disabled: busy || !connected, onButtonDown: navigate,
            onClick: () => { setCodeAddress('PC'); setTrail([]); setCodeHitAddress(''); void loadRows('PC', thumb, false); } }, 'Current PC'),
          h(Btn, { disabled: busy || !connected || !cleanAddress(codeAddress), onButtonDown: navigate,
            onClick: () => void run('memory_read', { address: codeAddress, length: 64 },
              data => setRawMemory(data)) }, 'Read bytes')),
        rawMemory?.bytes && h('div', { className: 'rp-card' },
          h(Label, null, 'Guest memory · ' + rawMemory.address),
          h('div', { className: 'rp-mono', style: { overflowWrap: 'anywhere', whiteSpace: 'pre-wrap' } },
            rawMemory.bytes.map((byte, index) => Number(byte).toString(16).padStart(2, '0').toUpperCase() +
              (index % 16 === 15 ? '\n' : ' ')).join(''))),

        Array.isArray(codeRows) && codeRows.length > 0 &&
          h('div', { className: 'rp-card flush' },
            h(CodePager, { busy, onNav: navigate, canPrevious: canPageCodeBack,
              onPrevious: () => pageCode(true), onNext: () => pageCode(false) },
            h(DFL.Focusable, { className: 'rp-disasm-rows', 'flow-children': 'column', noFocusRing: true },
              ...codeRows.slice(codePage, codePage + 10).map((row, i) => {
                // Put the PS1-to-ARM64 opcode reference in the focusable row
                // itself, so it remains readable without expanding the editor.
                const arm64Idea = isPs1 ? instructionHint(row.text, 'mips')?.arm64 : null;
                const choose = () => { const closing = selectedAddress === row.address;
                  setSelectedAddress(closing ? '' : row.address); setCodeAddress(row.address);
                  setThumb(Boolean(row.thumb)); setCodeMode('assembly'); setCodeText(row.text || 'nop'); setPreview(null);
                  setPatchName((saved.find(p => String(p.address).toLowerCase() === String(row.address).toLowerCase()) || {}).name || ''); };
                const isHit = sameCodeAddress(row.address, codeHitAddress);
                const marks = [isHit ? '◀ HIT ' + (codeHitVerified ? '✓' : '≈') : row.address === state?.pc ? '▶' : '', row.breakpoint ? 'BP' : '',
                  row.staged ? 'STAGED' : row.patched ? 'PATCH' : ''].filter(Boolean).join(' ');
                return h('div', { key: row.address + ':' + i },
                  h(DFL.DialogButton, { className: 'rp-disasm-insn' +
                    (row.address === state?.pc ? ' here' : '') + (row.patched ? ' patched' : '') + (isHit ? ' hit' : ''),
                    'aria-pressed': row.address === selectedAddress,
                    onButtonDown: navigate, onClick: choose, onSecondaryButton: choose,   // X: instruction menu
                    actionDescriptionMap: { [GamepadButton.SECONDARY]: row.address === selectedAddress ? 'Close menu' : 'Instruction menu' } },
                    h('span', { className: 'rp-disasm-cells' + (arm64Idea ? ' has-idea' : '') },
                      h('span', { className: 'rp-disasm-address' }, row.address),
                      h('span', { className: 'rp-disasm-mnemonic' }, (row.text || '?') + (marks ? ` · ${marks}` : '')),
                      arm64Idea && h('span', { className: 'rp-disasm-idea' }, 'arm64: ' + shortIdea(arm64Idea.op)),
                      h('span', { className: 'rp-disasm-bytes' },
                        (String(row.bytes || '').replace(/\s/g, '').match(/.{1,2}/g) || []).join(' ').toUpperCase() || '—'))),
                  row.address === selectedAddress && renderEditor(row));
              }))))),
    h(RegisterViewer, { registers, title: native && isDs ? 'Registers · last JIT block boundary' : 'Registers (manual read)',
      scope: 'manual:' + target + ':' + cpu, onButtonDown: navigate,
      onEdit: isDs && connected && native && capabilities.register_edit
        ? (name, hex) => setRegisterEdit({ name, value: hex }) : undefined }),
    registerEdit && isDs && native && h('div', { className: 'rp-card' },
      h(Label, null, 'Edit ' + registerEdit.name + ' · live ARM register'),
      h(Field, { title: 'New register value (hex)', value: registerEdit.value,
        onChange: value => setRegisterEdit(old => old ? { ...old, value } : null), hint: '0x1234' }),
      h(Grid, { cols: 2 },
        h(Btn, { tone: 'primary', onButtonDown: navigate,
          disabled: busy || !connected || ['armed', 'stopping'].includes(trace.state) ||
            !/^0x[0-9a-fA-F]{1,8}$/.test(registerEdit.value),
          onClick: () => void run('registers_set', { register: registerEdit.name,
            value: registerEdit.value }, data => {
            setRegisters(data.registers); setRegisterEdit(null);
            setNotice(data.note || 'Register changed at a JIT block boundary.');
          }) }, 'Apply live'),
        h(Btn, { onButtonDown: navigate, onClick: () => setRegisterEdit(null) }, 'Cancel')),
      h(Note, null, 'Stop watches first. Editing PC changes execution; CPSR edits affect flags/interrupt bits only. Save the game beforehand.')),
    h(Status, { tone: busy ? 'busy' : notice ? 'bad' : undefined },
      busy ? 'Talking to ' + labelOf(target) + ' debugger…' : notice),
    !token && h(Note, null, 'Open Find, choose ' + labelOf(target) + ' and Bind its process. No debugger attaches automatically.'),
  );
}
