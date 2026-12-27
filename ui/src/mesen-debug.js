import { HitCard, HitInstruction, HitValue } from './hit-card.js';
import { callable, GamepadButton } from './engine.js';
import { ConsoleEditor } from './console-editor.js';
import { QuickActions, PatchFooter, Btn, DEBUG_PAGES, DebugTabs, Grid, Label, Note, Seg, Status } from './kit';
import { instructionHint, shortIdea } from './instruction-hints.js';
import { CodePager } from './run-bar.js';
import { RegisterViewer } from './register-viewer.js';
import { clearUnifiedScan, getUnifiedBinding } from './unified-find.js';

const h = SP_REACT.createElement;
const { useEffect, useRef, useState } = SP_REACT;
const rpc = callable('malory_target');
const target = 'mesen-nes';
const validAddress = value => /^(?:0x)?[0-9a-f]{1,4}$/i.test(value) && parseInt(value, 16) < 0x800;
const activeWatch = watch => ['armed', 'waiting', 'observed'].includes(watch?.state);

let queued;
let previous;
export function queueMesenWatch(address, token) {
  queued = { address, token };
}
export function resetMesenDebug() {
  queued = undefined;
  previous = undefined;
}

export function MesenDebug({ onNav, libraryOnly = false }) {
  const token = getUnifiedBinding(target)?.token;
  const selected = !libraryOnly && token && queued?.token === token ? queued : null;
  const saved = token && previous?.token === token ? previous : null;
  const [address, setAddress] = useState(selected?.address || saved?.address || '');
  const [watch, setWatch] = useState(saved?.watch || null);
  const [page, setPage] = useState(libraryOnly ? 'patches' : 'watch');
  const [connected, setConnected] = useState(false);
  const [busy, setBusy] = useState(Boolean(token));
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [codeAddress, setCodeAddress] = useState('');
  const [code, setCode] = useState(null);
  const [history, setHistory] = useState([]);
  const [instruction, setInstruction] = useState(null);
  const [editMode, setEditMode] = useState('asm');
  const [replacement, setReplacement] = useState('');
  const [patches, setPatches] = useState(null);
  const [names, setNames] = useState({});
  const [preview, setPreview] = useState(null);
  const mounted = useRef(false);
  const inFlight = useRef(false);
  const polling = useRef(null);

  async function request(command, params = {}) {
    const reply = await rpc('request', { target, token, channel: 'debug', command, params });
    if (!reply?.ok) {
      if (reply?.scan_reset) clearUnifiedScan(target, token);
      if (reply?.disconnected && mounted.current) {
        setConnected(false);
        setWatch(null);
        setCode(null);
        setInstruction(null);
        setPatches(null);
      }
      throw Error(reply?.error || 'Mesen did not respond');
    }
    return reply.result.backend_result;
  }
  async function act(task) {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await polling.current;
      if (mounted.current) await task();
    }
    catch (e) { if (mounted.current) setError(String(e?.message || e)); }
    finally {
      inFlight.current = false;
      if (mounted.current) setBusy(false);
    }
  }

  useEffect(() => {
    mounted.current = true;
    if (selected === queued) queued = undefined;
    if (token) void act(async () => {
      const status = await request('status');
      if (!mounted.current) return;
      setConnected(status.connected);
      if (status.connected && selected) {
        const next = await request('arm', { address: selected.address });
        if (mounted.current) setWatch(next);
      } else if (status.connected && libraryOnly) {
        const data = await request('patches');
        if (mounted.current) setPatches(data);
      } else if (!status.connected) {
        setWatch(null);
      }
    });
    return () => { mounted.current = false; };
  }, [token]);

  useEffect(() => {
    if (token) previous = { token, address, watch };
  }, [token, address, watch]);

  const watching = activeWatch(watch);
  useEffect(() => {
    if (!connected || busy) return;
    let cancelled = false;
    let timer;
    const command = watching ? 'poll' : 'status';
    const schedule = () => { timer = setTimeout(check, watching ? 700 : 3000); };
    async function check() {
      if (inFlight.current) return;
      try {
        polling.current = request(command).catch(e => {
          if (!cancelled && !inFlight.current) {
            setWatch(null);
            setConnected(false);
            setError(String(e?.message || e));
          }
        });
        const next = await polling.current;
        if (cancelled || !next || inFlight.current) return;
        if (watching) setWatch(next);
        else if (!next.connected) {
          setConnected(false);
          setWatch(null);
          setCode(null);
          setInstruction(null);
          setPatches(null);
          setNotice('Mesen script disconnected. Start Debug to reconnect.');
        }
        schedule();
      } finally { polling.current = null; }
    }
    schedule();
    return () => { cancelled = true; clearTimeout(timer); };
  }, [connected, watching, busy, token]);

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
  const arm = () => act(async () => {
    const result = await request('arm', { address });
    if (mounted.current) setWatch(result);
  });
  const connect = () => act(async () => {
    const result = await request('start');
    if (result.reloaded) clearUnifiedScan(target, token);
    if (!mounted.current) return;
    setConnected(result.connected);
    if (result.reloaded) {
      setAddress('');
      setWatch(null);
      setNotice('Mesen reloaded the game. Scan again in Find to choose a fresh result.');
    }
    if (page === 'patches') {
      const data = await request('patches');
      if (mounted.current) setPatches(data);
    }
  });
  const stop = () => act(async () => {
    const result = await request('stop');
    if (mounted.current) setWatch(result);
  });

  function patchAction(command, params) {
    return act(async () => {
      const result = await request(command, params);
      if (mounted.current) {
        setPatches(result);
        if (['apply', 'restore'].includes(command)) {
          setCode(null);
          setInstruction(null);
        }
        if (command === 'save') setNames(old => ({ ...old, [params.offset]: '' }));
      }
    });
  }
  function changePage(next) {
    setPage(next);
    if (next === 'patches' && connected) void patchAction('patches');
  }
  function readCode(address, back = []) {
    return act(async () => {
      const data = await request('code', { address });
      if (!mounted.current) return;
      setCode(data);
      setCodeAddress(address);
      setHistory(back);
      setInstruction(null);
    });
  }
  function openHit() {
    setCode(watch.code);
    setCodeAddress('0x' + watch.pc);
    setHistory([]);
    setInstruction(null);
    setPage('code');
  }
  function selectInstruction(row, mode = editMode) {
    setPreview(null); setInstruction(row);
    setEditMode(mode);
    setReplacement(mode === 'asm' ? row.text : row.bytes);
  }
  function editInstruction(command, value, mode = editMode) {
    return act(async () => {
      const updated = await request(command, { address: instruction.address, offset: instruction.offset,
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
    const key = item.offset;
    return h(PatchFooter, null,
      h(DFL.TextField, { value: names[key] || '', placeholder: 'Patch name (optional)',
        onChange: event => { const name = event.target.value; setNames(old => ({ ...old, [key]: name })); } }),
      h(Btn, { disabled: busy || !connected, onClick: () => patchAction('save', { offset: key, name: names[key] || '' }) }, 'Save as patch'));
  }
  function undo(item, inline = false) {
    if (!inline) return patchAction('restore', { offset: item.offset });
    return act(async () => {
      const list = await request('restore', { offset: item.offset });
      if (!mounted.current) return;
      setPatches(list); setPreview(null);
      let data;
      try { data = await request('code', { address: instruction.address }); }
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
  const validCodeAddress = /^(?:0x)?[0-9a-f]{1,4}$/i.test(codeAddress);
  const instructionIdea = instructionHint(instruction?.text, 'nes')?.arm64;
  const renderCode = () => h(SP_REACT.Fragment, null,
    h(Label, null, 'NES CPU address'),
    h(DFL.TextField, { value: codeAddress, placeholder: '0x8000', onChange: event => setCodeAddress(event.target.value.trim()) }),
    h(Btn, { tone: 'primary', disabled: !connected || busy || !validCodeAddress, onClick: () => readCode(codeAddress) }, 'Go to address'),
    code && h(CodePager, { busy, canPrevious: connected && history.length > 0, canNext: connected && Boolean(code.next),
      onPrevious: () => readCode(history.at(-1), history.slice(0, -1)),
      onNext: () => readCode(code.next, [...history, code.rows[0].address]), onNav: nav },
      h(DFL.Focusable, { className: 'rp-disasm-rows', 'flow-children': 'column', noFocusRing: true },
        ...code.rows.map(row => {
          const idea = instructionHint(row.text, 'nes')?.arm64;
          const hit = watch?.pc && row.address === '0x' + watch.pc && row.bytes === watch.code?.rows[0]?.bytes && row.offset === watch.code?.rows[0]?.offset;
          const selected = instruction === row;
          const toggle = () => toggleInstruction(row);
          return h('div', { key: row.address, className: 'rp-debug-instruction' },
            h(DFL.DialogButton, { 'aria-pressed': selected, onSecondaryButton: toggle,
            actionDescriptionMap: { [GamepadButton.SECONDARY]: selected ? 'Close menu' : 'Instruction menu' },
            className: 'rp-disasm-insn' + (hit ? ' hit' : ''),
            disabled: busy, onClick: toggle, onButtonDown: nav },
            h('span', { className: 'rp-disasm-cells' + (idea ? ' has-idea' : '') },
              h('span', { className: 'rp-disasm-address' }, row.address),
              h('span', { className: 'rp-disasm-mnemonic' }, row.text + (hit ? ' · ◂ HIT' : '')),
              idea && h('span', { className: 'rp-disasm-idea' }, 'arm64: ' + shortIdea(idea.op)),
              h('span', { className: 'rp-disasm-bytes' }, row.bytes))),
            selected && renderEditor());
        }))));
  function renderEditor() {
    const live = patches?.live.find(item => instruction.offset >= item.offset &&
      instruction.offset < item.offset + item.original.replace(/ /g, '').length / 2);
    if (instruction.offset == null) return h(Note, null, 'Live code edits require cartridge PRG ROM.');
    const cpu = 'NES', issue = instructionIdea;
    return h(ConsoleEditor, { instruction, cpu, issue, live, preview, editMode, replacement, nav,
      setInstruction, selectInstruction, setPreview, setReplacement, connected, busy, error,
      editInstruction, undo, copy, saveFooter });
  }
  const renderPatches = () => h(SP_REACT.Fragment, null,
    h(Label, null, 'Saved patches'),
    patches && !patches.saved.length && h(Note, null, 'No saved patches for this ROM'),
    ...((patches?.saved || []).map(item => h('div', { key: item.id, className: 'rp-card' },
      h('div', null, item.name),
      h('div', { className: 'rp-mono' }, `PRG +${item.address} · ${item.original_hex} → ${item.patched_hex}`),
      h(Grid, null,
        h(Btn, { disabled: busy || !connected, onClick: () => patchAction('apply', { id: item.id }) }, 'Apply patch'),
        h(Btn, { disabled: busy || !connected, onClick: () => patchAction('delete', { id: item.id }) }, 'Delete patch'))))),
    connected && h(Label, null, 'Live edits'),
    connected && patches && !patches.live.length && h(Note, null, 'No live edits'),
    ...((patches?.live || []).map(item => h('div', { key: item.offset, className: 'rp-card' },
      h('div', { className: 'rp-mono' }, `PRG +0x${item.offset.toString(16).toUpperCase()} · ${item.original} → ${item.patched}`),
      h(Btn, { disabled: busy || !connected, onClick: () => undo(item) }, 'Undo patch'),
      saveFooter(item)))));

  if (!token) return h(Note, null, 'Select the running NES game in Find.');
  const wrote = watch?.address && (watch.before != null
    ? `0x${watch.address} · 0x${watch.before} → 0x${watch.value} (${parseInt(watch.before, 16)} → ${parseInt(watch.value, 16)})`
    : `0x${watch.value} written to 0x${watch.address}.`);
  const status = error || notice || (busy ? 'Working with Mesen…' : {
    armed: 'Watching for NES writes…',
    waiting: 'Watching for NES writes…',
    observed: `${wrote} Waiting for a verified instruction…`,
    unattributed: `${wrote} Writer instruction unavailable.`,
    expired: 'No writes observed before the watch expired.',
    stopped: 'Watch stopped.',
    hit: wrote,
  }[watch?.state]);
  return h(DFL.Focusable, { 'flow-children': 'column', noFocusRing: true, onButtonDown: nav },
    !libraryOnly && h(DebugTabs, { value: page, onChange: changePage, disabled: busy, onNav: nav }),
    page === 'watch' ? h(SP_REACT.Fragment, null,
      h(Label, null, 'Watch address'),
      h(DFL.TextField, { value: address, placeholder: '0x0736', disabled: busy || activeWatch(watch),
        onChange: event => setAddress(event.target.value.trim()) }),
      connected ? h(QuickActions, null,
        h(Btn, { tone: 'primary', disabled: busy || activeWatch(watch) || !validAddress(address),
          onClick: arm }, 'Start watch'),
        h(Btn, { disabled: busy || !activeWatch(watch), onClick: stop }, 'Stop'))
        : h(SP_REACT.Fragment, null,
          h(Btn, { tone: 'primary', disabled: busy, onClick: connect }, 'Start Debug'),
          h(Note, null, 'Save your progress first. Connecting can reload the game.')),
      h(Note, null, 'NES internal RAM · Writes · 1 B · 60 s'),
      h(Status, { tone: error ? 'bad' : busy || activeWatch(watch) ? 'busy' : watch?.state === 'hit' ? 'ok' : undefined }, status),
      watch?.state === 'hit' && h(HitCard,{onNav:nav},
        h(Label,null,'NES'+' · 1 hit'),
        watch.code?.rows?.length > 0
          ? h(HitInstruction,{pc:'0x'+watch.pc,text:(watch.code?.rows?.[0]?.text || 'Opcode 0x'+watch.opcode),onNav:nav,open:openHit})
          : h('div',{className:'rp-mono'},'0x'+watch.pc+' · '+(watch.code?.rows?.[0]?.text || 'Opcode 0x'+watch.opcode)),
        h(HitValue,{before:watch.before,after:watch.value}),
        h(RegisterViewer,{scope:target+'-hit',title:'Registers at this hit (hex · decimal)',onButtonDown:nav,
          registers:['a','x','y','sp','ps'].filter(k=>watch[k]!=null).map(k=>[k.toUpperCase(),'0x'+watch[k]])})))
      : h(SP_REACT.Fragment, null,
        !connected && h(Btn, { tone: 'primary', disabled: busy, onClick: connect }, 'Start Debug'),
        h(Status, { tone: error ? 'bad' : busy ? 'busy' : undefined }, error || notice || (busy ? 'Working with Mesen…' : '')),
        page === 'code' ? renderCode() : renderPatches()));
}
