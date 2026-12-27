import { HitCard, HitInstruction, HitValue } from './hit-card.js';
// RetroArch Debug (0.9.5-alpha.42): Watch (verified writer + registers), Code (live edits) and Patches, on the
// shared Debug layout. One core per system: Mesen, Snes9x, SameBoy, mGBA, Genesis Plus GX (MD and SMS).
import { callable, GamepadButton } from './engine.js';
import { ConsoleEditor } from './console-editor.js';
import { QuickActions, PatchFooter, Btn, DEBUG_PAGES, DebugTabs, Grid, Label, Note, Seg, Status } from './kit';
import { CodePager } from './run-bar.js';
import { instructionHint, shortIdea } from './instruction-hints.js';
import { RegisterViewer } from './register-viewer.js';
import { getUnifiedBinding } from './unified-find.js';

const h = SP_REACT.createElement;
const { useEffect, useRef, useState } = SP_REACT;
const rpc = callable('malory_target');
const target = 'retroarch';
const activeWatch = watch => ['armed', 'observed'].includes(watch?.state);
const HEX = /^(?:0x)?[0-9a-f]{1,8}$/i;
// ARM64 idea tables exist for the 6502 family, ARM and MIPS; Z80 / SM83 / 68000 rows show none
const HINT_ARCH = { '6502': 'nes', '65816': 'nes', arm: 'arm', thumb: 'arm', arm9: 'arm', thumb9: 'arm', mips: 'mips', allegrex: 'mips', r3000: 'mips' };
const PLACEHOLDER = { NES: '0x0010', SNES: '0x7E0010', GB: '0xC010', GBA: '0x03000000', MD: '0xFF0010', SMS: '0xC010',
  N64: '0x80000300', DS: '0x02100000', PSP: '0x08900000', DC: '0x8C100100', PS1: '0x80100000', SATURN: '0x06080000' };
const CODE_PLACEHOLDER = { GBA: '0x08000000', N64: '0x80000400', DS: '0x02000000', PSP: '0x08804000', DC: '0x8C010000', PS1: '0x80010000', SATURN: '0x06004000' };

let queued;
let previous;
/** Find / Library "Find what writes" hands the address to Debug › Watch. */
export function queueRetroWatch(address, token, length = 1, page = 'watch') { queued = { address, token, length, page }; }
export function resetRetroDebug() { queued = undefined; previous = undefined; }

export function RetroDebug({ onNav, libraryOnly=false }) {
  const token = getUnifiedBinding(target)?.token;
  const selected = token && queued?.token === token ? queued : null;
  const saved = token && previous?.token === token ? previous : null;
  const [info, setInfo] = useState(null);
  const [address, setAddress] = useState(selected?.address || saved?.address || '');
  const [length, setLength] = useState(String(selected?.length || saved?.length || 1));
  const [watch, setWatch] = useState(saved?.watch || null);
  const [page, setPage] = useState(libraryOnly ? 'patches' : saved?.page==='code' ? 'code' : 'watch');
  const [busy, setBusy] = useState(Boolean(token));
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [codeAddress, setCodeAddress] = useState(saved?.codeAddress || '');
  const [code, setCode] = useState(null);
  const [history, setHistory] = useState([]);
  const [instruction, setInstruction] = useState(null);
  const [editMode, setEditMode] = useState('asm');
  const [replacement, setReplacement] = useState('');
  const [patches, setPatches] = useState(null);
  const [names, setNames] = useState({});
  const [preview, setPreview] = useState(null);
  const [cpuMode, setCpuMode] = useState('');            // GBA: '' (from CPSR), 'arm', 'thumb'
  const mounted = useRef(false);
  const inFlight = useRef(false);

  async function request(command, params = {}) {
    const reply = await rpc('request', { target, token, channel: 'debug', command, params });
    if (!reply?.ok) throw Error(reply?.error || 'RetroArch Debug did not respond');
    return reply.result.backend_result;
  }
  async function act(task) {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true); setError(''); setNotice('');
    try { if (mounted.current) await task(); }
    catch (e) { if (mounted.current) setError(String(e?.message || e)); }
    finally { inFlight.current = false; if (mounted.current) setBusy(false); }
  }

  useEffect(() => {
    mounted.current = true;
    if (!libraryOnly && selected === queued) queued = undefined;
    if (token) void act(async () => {
      const status = await request('status');
      if (!mounted.current) return;
      setInfo(status);
      if(libraryOnly) {
        if(status.connected) {const data=await request('patches'); if(mounted.current) setPatches(data);}
        return;
      }
      if (status.connected && selected?.page === 'code') {
        const data = await request('code', { address: selected.address });
        if (mounted.current) { setCode(data); setCodeAddress(selected.address); setPage('code'); }
      } else if (status.connected && selected) {
        const next = await request('arm', { address: selected.address, length: selected.length || 1 });
        if (mounted.current) { setWatch(next); setPage('watch'); }
      }
    });
    else setBusy(false);
    return () => { mounted.current = false; };
  }, [token]);

  useEffect(() => { if (token && !libraryOnly) previous = { token, address, length, watch, page, codeAddress }; },
    [token, address, length, watch, page, codeAddress]);

  const watching = !libraryOnly && activeWatch(watch);
  useEffect(() => {
    if (!watching || busy) return;
    let cancelled = false;
    const timer = setTimeout(async () => {
      if (inFlight.current) return;
      try { const next = await request('poll'); if (!cancelled && mounted.current) setWatch(next); }
      catch (e) { if (!cancelled && mounted.current) { setError(String(e?.message || e)); setWatch(null); } }
    }, 600);
    return () => { cancelled = true; clearTimeout(timer); };
  }, [watching, watch, busy, token]);

  const connected = Boolean(info?.connected);
  const system = info?.system || '';
  const isGba = system === 'GBA';
  const armPair = info?.cpu === 'arm9' ? ['arm9', 'thumb9'] : info?.cpu === 'arm' ? ['arm', 'thumb'] : null;
  const nav = event => {
    const { button, is_repeat: repeat } = event?.detail || {};
    if (!libraryOnly && [GamepadButton.TRIGGER_LEFT, GamepadButton.TRIGGER_RIGHT].includes(button)) {
      event.stopPropagation?.();
      if (!repeat && !busy) {
        const index = DEBUG_PAGES.findIndex(item => item.id === page);
        const step = button === GamepadButton.TRIGGER_RIGHT ? 1 : -1;
        changePage(DEBUG_PAGES[(index + step + DEBUG_PAGES.length) % DEBUG_PAGES.length].id);
      }
    } else onNav?.(event);
  };
  const flags = () => (cpuMode ? { cpu: cpuMode } : code?.flags || {});
  const arm = () => act(async () => setWatch(await request('arm', { address, length: Number(length) })));
  const stop = () => act(async () => setWatch(await request('stop')));
  function patchAction(command, params) {
    return act(async () => {
      const result = await request(command, params);
      if (!mounted.current) return;
      setPatches(result);
      if (['apply', 'restore'].includes(command)) { setCode(null); setInstruction(null); }
      if (command === 'save') setNames(old => ({ ...old, [params.address]: '' }));
    });
  }
  function changePage(next) {
    setPage(next);
    if (next === 'patches' && connected) void patchAction('patches');
  }
  function readCode(where, back = [], mode = cpuMode) {
    return act(async () => {
      const data = await request('code', { address: where, flags: mode ? { cpu: mode } : undefined });
      if (!mounted.current) return;
      setCode(data); setCodeAddress(where); setHistory(back); setInstruction(null);
    });
  }
  function openHit() {
    setCode(watch.code); setCodeAddress(watch.pc); setHistory([]); setInstruction(null);
    setCpuMode(watch.code?.flags?.cpu || ''); setPage('code');
  }
  function selectInstruction(row, mode = editMode) {
    setPreview(null); setInstruction(row); setEditMode(mode);
    setReplacement(mode === 'asm' ? row.text : row.bytes);
  }
  function editInstruction(command, value, mode = editMode) {
    return act(async () => {
      const updated = await request(command, { address: instruction.address, flags: flags(),
        expected: instruction.bytes, mode, value });
      if (!mounted.current) return;
      if (command === 'preview') { setPreview({ ...updated, instruction, editMode, replacement }); return; }
      // Keep the selected editor mounted while the button changes to Undo.
      let live;
      try { live = await request('live'); }
      catch (e) {
        if (mounted.current) { setCode(updated); setInstruction(null); setPreview(null); }
        throw Error('Edit applied. Reopen the row to refresh Undo. ' + e.message);
      }
      if (!mounted.current) return;
      setCode(updated); setCodeAddress(instruction.address);
      setPatches(old => ({ saved: old?.saved || [], live }));
      const row = updated.rows.find(r => r.address === instruction.address);
      if (row) selectInstruction(row); else setInstruction(null);
      setNotice('Live edit verified.');
    });
  }
  function toggleInstruction(row) {
    if (instruction === row) { setInstruction(null); return; }
    return act(async () => {
      const live = await request('live');
      if (mounted.current) { setPatches(old => ({ saved: old?.saved || [], live })); selectInstruction(row); }
    });
  }
  function saveFooter(item) {
    const key = item.address;
    return h(PatchFooter, null,
      h(DFL.TextField, { value: names[key] || '', placeholder: 'Patch name (optional)',
        onChange: event => { const name = event.target.value; setNames(old => ({ ...old, [key]: name })); } }),
      h(Btn, { disabled: busy || !connected, onClick: () => patchAction('save', { address: key, name: names[key] || '' }) }, 'Save as patch'));
  }
  function undo(item, inline = false) {
    if (!inline) return patchAction('restore', { address: item.address });
    return act(async () => {
      const list = await request('restore', { address: item.address });
      if (!mounted.current) return;
      setPatches(list); setPreview(null);
      let data;
      try { data = await request('code', { address: instruction.address, flags: flags() }); }
      catch (e) {
        if (mounted.current) { setInstruction(null); setCode(null); }
        throw Error('Restored. Reload Code to refresh the instructions. ' + e.message);
      }
      if (!mounted.current) return;
      setCode(data); setCodeAddress(instruction.address);
      if (data.rows.length) selectInstruction(data.rows[0]); else setInstruction(null);
      setNotice('Original code restored.');
    });
  }
  async function copy(value) {
    try { await navigator.clipboard.writeText(value); setNotice('Copied'); }
    catch { setError('Clipboard unavailable'); }
  }
  const instructionIdea = () => {
    const arch = HINT_ARCH[code?.flags?.cpu || info?.cpu];
    return arch && instruction ? instructionHint(instruction.text, arch)?.arm64 : null;
  };
  const renderCode = () => h(SP_REACT.Fragment, null,
    h(Label, null, `${system || 'Console'} CPU address`),
    h(DFL.TextField, { value: codeAddress, placeholder: CODE_PLACEHOLDER[system] || '0x8000',
      onChange: event => setCodeAddress(event.target.value.trim()) }),
    armPair && h(Seg, { value: cpuMode || (code?.flags?.cpu || armPair[0]), disabled: busy, onButtonDown: nav,
      options: [{ id: armPair[0], label: 'ARM' }, { id: armPair[1], label: 'Thumb' }],
      onChange: mode => { setCpuMode(mode); if (code) readCode(codeAddress, history, mode); } }),
    h(Btn, { tone: 'primary', disabled: !connected || busy || !HEX.test(codeAddress), onClick: () => readCode(codeAddress) },
      'Go to address'),
    code && h(CodePager, { busy, canPrevious: history.length > 0, canNext: Boolean(code.next),
      onPrevious: () => readCode(history.at(-1), history.slice(0, -1)),
      onNext: () => readCode(code.next, [...history, code.rows[0].address]), onNav: nav },
      h(DFL.Focusable, { className: 'rp-disasm-rows', 'flow-children': 'column', noFocusRing: true },
        ...code.rows.map(row => {
          const hit = watch?.state === 'hit' && row.address === watch.pc;
          const arch = HINT_ARCH[code.flags?.cpu || info?.cpu];
          const idea = arch && instructionHint(row.text, arch)?.arm64;
          const selected = instruction === row;
          const toggle = () => toggleInstruction(row);
          return h('div', { key: row.address, className: 'rp-debug-instruction' },
            h(DFL.DialogButton, { 'aria-pressed': selected, onSecondaryButton: toggle,
            actionDescriptionMap: { [GamepadButton.SECONDARY]: selected ? 'Close menu' : 'Instruction menu' },
            className: 'rp-disasm-insn' + (hit ? ' hit' : ''),
            disabled: busy, onClick: toggle, onButtonDown: nav },
            h('span', { className: 'rp-disasm-cells' + (idea ? ' has-idea' : '') },
              h('span', { className: 'rp-disasm-address' }, row.address),
              h('span', { className: 'rp-disasm-mnemonic' }, row.text + (hit ? ' · ◂ HIT' : '') + (row.edited ? ' · edited' : '')),
              idea && h('span', { className: 'rp-disasm-idea' }, 'arm64: ' + shortIdea(idea.op)),
              h('span', { className: 'rp-disasm-bytes' }, row.bytes))),
            selected && renderEditor());
        }))));
  function renderEditor() {
    const live = patches?.live.find(item => {
      const delta = Number(instruction.address) - Number(item.address);
      return delta >= 0 && delta < (item.length || item.original.length / 2);
    });
    const cpu = code?.flags?.cpu || info?.cpu || system, issue = instructionIdea();
    return h(ConsoleEditor, { instruction, cpu, issue, live, preview, editMode, replacement, nav,
      setInstruction, selectInstruction, setPreview, setReplacement, connected, busy, error,
      editInstruction, undo, copy, saveFooter });
  }
  const renderPatches = () => h(SP_REACT.Fragment, null,
    h(Label, null, 'Saved patches'),
    patches && !patches.saved.length && h(Note, null, 'No saved patches for this game'),
    ...((patches?.saved || []).map(item => h('div', { key: item.id, className: 'rp-card' },
      h('div', null, item.name),
      h('div', { className: 'rp-mono' }, `${item.address} · ${item.original_hex} → ${item.patched_hex}`),
      h(Grid, null,
        h(Btn, { disabled: busy, onClick: () => patchAction('apply', { id: item.id }) }, 'Apply patch'),
        h(Btn, { disabled: busy, onClick: () => patchAction('delete', { id: item.id }) }, 'Delete patch'))))),
    h(Note, null, 'Saved patches belong to this game. Applying checks the original bytes first, so a different version is never patched.'),
    h(Label, null, 'Live edits'),
    patches && !patches.live.length && h(Note, null, 'No live edits'),
    ...((patches?.live || []).map(item => h('div', { key: item.address, className: 'rp-card' },
      h('div', { className: 'rp-mono' }, `${item.address} · ${item.original} → ${item.patched}`),
      h(Btn, { disabled: busy || !connected, onClick: () => undo(item) }, 'Undo patch'),
      saveFooter(item)))));

  if (!token) return h(Note, null, 'Select the running RetroArch game in Find.');
  if (info && !connected) return h(DFL.Focusable, { 'flow-children': 'column', noFocusRing: true, onButtonDown: nav },
    h(Status, { tone: 'bad' }, info.reason || 'Debug is not available for this core'));
  const wrote = watch?.value && `${watch.address}: ${watch.before ? `0x${watch.before} → ` : ''}0x${watch.value}`;
  const status = error || notice || (busy ? 'Working…' : {
    armed: 'Watching for writes…',
    observed: `${wrote}. Checking the writer…`,
    unattributed: `${wrote}. Written, but not by an instruction Malory could verify (DMA or hardware?).${watch?.hint ? ' ' + watch.hint : ''}`,
    expired: 'No writes before the watch expired (60 s).',
    stopped: 'Watch stopped.',
    hit: `${wrote} by ${watch?.text}`,
  }[watch?.state]);
  return h(DFL.Focusable, { 'flow-children': 'column', noFocusRing: true, onButtonDown: nav },
    !libraryOnly && h(DebugTabs, { value: page, onChange: changePage, disabled: busy, onNav: nav }),
    page === 'watch' ? h(SP_REACT.Fragment, null,
      h(Label, null, 'Watch address'),
      h(DFL.TextField, { value: address, placeholder: PLACEHOLDER[system] || '0x0000', disabled: busy || watching,
        onChange: event => setAddress(event.target.value.trim()) }),
      h(QuickActions, null,
        h(Btn, { tone: 'primary', disabled: !connected || busy || watching || !HEX.test(address), onClick: arm }, 'Start watch'),
        h(Btn, { disabled: busy || !watching, onClick: stop }, 'Stop')),
      h(Seg, { value: length, disabled: busy || watching, onButtonDown: nav, onChange: setLength,
        options: [{ id: '1', label: '1 B' }, { id: '2', label: '2 B' }, { id: '4', label: '4 B' }] }),
      h(Note, null, `${system} RAM · writes · 60 s · ${info?.core || ''}. The game keeps running; the writer is checked against the address it stored to.`),
      info?.note && h(Note, null, info.note),
      h(Status, { tone: error ? 'bad' : busy || watching ? 'busy' : watch?.state === 'hit' ? 'ok' : undefined }, status),
      watch?.state !== 'hit' && watch?.candidates?.length > 0 && h(SP_REACT.Fragment, null,
        h(Label, null, 'Possible writers (not verified)'),
        h(Note, null, 'More than one instruction fits this write, so none is claimed. Check each in Code.'),
        ...watch.candidates.map(item => h('div', { key: item.pc, className: 'rp-mono' }, `${item.pc} · ${item.text}`))),
      watch?.state === 'hit' && h(HitCard,{onNav:nav},
        h(Label,null,system+' · Writer (verified)'+' · 1 hit'),
        watch.code?.rows?.length > 0
          ? h(HitInstruction,{pc:watch.pc,text:watch.text,onNav:nav,open:openHit})
          : h('div',{className:'rp-mono'},watch.pc+' · '+watch.text),
        h(HitValue,{before:watch.before,after:watch.value}),
        h(RegisterViewer,{scope:target+'-hit',title:'Registers at this hit (hex · decimal)',onButtonDown:nav,
          registers:watch.registers})),
      watch?.state!=='hit' && watch?.registers && h(RegisterViewer,{scope:target,title:'Registers at the write',registers:watch.registers,onButtonDown:nav}))
      : h(SP_REACT.Fragment, null,
        h(Status, { tone: error ? 'bad' : busy ? 'busy' : undefined }, error || notice || (busy ? 'Working…' : '')),
        page === 'code' ? renderCode() : renderPatches()));
}
