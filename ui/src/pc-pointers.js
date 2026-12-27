// Library > Pointers for PC games (0.9.4-alpha.72), on the shared layout, over pointer engine v3 (RegLatch):
// find chains for a value, narrow them with restarts, keep the ones that work.
import { callable, GamepadButton } from './engine.js';
import { Btn, Grid, Label, Note, Seg, Status } from './kit';
import { libraryGo, canLibraryGo } from './library-list.js';

const h = SP_REACT.createElement;
const { useState, useEffect, useRef } = SP_REACT;
const rpc = callable('malory_pc_pointers');

const ADDRESS = /^(0x)?[0-9a-f]{1,16}$/i;
const DEPTHS = ['3', '4', '5', '6'].map(id => ({ id, label: id }));
const OFFSETS = [0x400, 0x1000, 0x2000, 0x4000].map(n => ({ id: String(n), label: '0x' + n.toString(16).toUpperCase() }));
const COVERAGE = [4096, 8192, 16384, 32768].map(n => ({ id: String(n), label: n / 1024 + ' GiB' }));
const WIDTHS = [{ id: '0', label: 'Auto' }, { id: '8', label: '64-bit' }, { id: '4', label: '32-bit' }];
const mib = n => ((n || 0) / 1048576).toFixed(0);
const key = c => `${c.module_path}|${c.module_offset}|${(c.offsets || []).join(',')}`;
export const chainText = c => `${c.module}+${c.module_offset}` + ((c.offsets || []).length ? ' → ' + c.offsets.join(' → ') : ' (static)');

const cache = { awaiting: false, address: '', depth: '4', offset: '4096', coverage: '8192', width: '0', job: null, results: null, filter: '', filtered: null, pick: '' };
let queued = '';
export const queuePcPointer = address => { queued = String(address || ''); };
export function resetPcPointers() { queued = ''; Object.assign(cache, { address: '', job: null, results: null, filter: '', filtered: null, pick: '' }); }

function useRpc() {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  const run = async (action, args = {}, quiet) => {
    if (!quiet) setBusy(true);
    try {
      const reply = await rpc(action, args);
      if (!alive.current) return null;
      if (!reply?.ok) { setNotice(String(reply?.error || 'Pointer engine did not answer')); return null; }
      return reply.result ?? reply;
    } catch (e) { if (alive.current) setNotice(String(e?.message || e)); return null; }
    finally { if (alive.current && !quiet) setBusy(false); }
  };
  return { busy, notice, setNotice, run };
}

function ChainRow({ chain, check, selected, onPick, onNav, mark }) {
  return h(DFL.Focusable, { className: 'rp-unified-result-row' + (selected ? ' selected' : ''), onButtonDown: onNav,
    onClick: onPick, onOKButton: onPick, actionDescriptionMap: { [GamepadButton.OK]: 'Chain menu' } },
    h('span', { className: 'rp-unified-result-address rp-mono' }, (mark || '') + chainText(chain)),
    h('span', { className: 'rp-unified-result-previous' },
      check ? (check.ok ? '→ ' + check.resolved : '✕ ' + (check.error || 'unresolved')) : `${chain.depth} level${chain.depth === 1 ? '' : 's'}`));
}

export function PcPointers({ onNav }) {
  const { busy, notice, setNotice, run } = useRpc();
  const [address, setAddressState] = useState(() => { if (queued) { cache.address = queued; cache.results = null; cache.filtered = null; queued = ''; } return cache.address; });
  const [opts, setOpts] = useState({ depth: cache.depth, offset: cache.offset, coverage: cache.coverage, width: cache.width });
  const [job, setJob] = useState(cache.job);
  const [results, setResults] = useState(cache.results);           // last scan / candidates on disk
  const [filterAt, setFilterAtState] = useState(cache.filter);
  const [filtered, setFiltered] = useState(cache.filtered);
  const [saved, setSaved] = useState([]);
  const [checks, setChecks] = useState({});
  const [pick, setPickState] = useState(cache.pick);
  const [more, setMore] = useState(false);
  const setAddress = v => { cache.address = v; setAddressState(v); };
  const setFilterAt = v => { cache.filter = v; setFilterAtState(v); };
  const setPick = v => { cache.pick = v; setPickState(v); };
  const setOpt = (k, v) => { cache[k] = v; setOpts(o => ({ ...o, [k]: v })); };
  const scanning = job?.state === 'scanning';

  const loadSaved = async () => { const r = await run('saved', {}, true); if (r) setSaved(r.chains || []); };
  const loadCandidates = async () => {
    const r = await run('candidates', {}, true);
    if (r && r.total) { const v = { chains: r.chains || [], total: r.total, filters: r.filters || 0, target: r.target, fromDisk: true };
      if (!cache.results) { cache.results = v; setResults(v); } else setResults(old => ({ ...old, total: r.total, filters: r.filters || 0 })); }
  };
  useEffect(() => { void loadSaved(); void loadCandidates(); void poll(); }, []);
  const timer = useRef(null);
  const poll = async () => {
    const status = await run('status', {}, true);
    if (!status) return;
    cache.job = status; setJob(status);
    if (status.state === 'scanning') { clearTimeout(timer.current); timer.current = setTimeout(() => void poll(), 500); return; }
    if (!cache.awaiting) return;
    cache.awaiting = false;
    if (status.state === 'done' && status.result) {
      const r = status.result;
      const v = { chains: r.chains || [], total: r.total || 0, filters: 0, target: address, truncated: r.truncated, reason: r.reason,
        bytes: r.bytes_scanned, eligible: r.eligible_bytes, width: r.pointer_size, depth: r.depth_scanned };
      cache.results = v; setResults(v); cache.filtered = null; setFiltered(null);
      setNotice(v.total ? '' : 'No chains found. Try a larger max offset or depth, and make sure the address is the live value.');
    } else if (status.state === 'error') setNotice('Pointer scan: ' + (status.error || 'failed'));
  };
  useEffect(() => () => clearTimeout(timer.current), []);

  const start = async () => {
    setNotice(''); setChecks({}); setPick('');
    const r = await run('scan', { address: address.trim(), max_depth: +opts.depth, max_offset: +opts.offset,
      budget_mb: +opts.coverage, pointer_size: +opts.width });
    if (r) { cache.awaiting = true; cache.job = r; setJob(r); setTimeout(() => void poll(), 400); }
  };
  const doFilter = async () => {
    const r = await run('filter', { address: filterAt.trim() });
    if (!r) return;
    const v = { before: r.before, kept: r.kept, chains: r.chains || [], filters: r.filters, target: r.target };
    cache.filtered = v; setFiltered(v); setChecks({}); setPick('');
    setResults(old => old ? { ...old, total: r.kept || old.total, filters: r.filters } : old);
    setNotice(r.kept ? '' : 'None of the chains reach that address. Is it the same value, found again after the restart?');
  };
  const verify = async (chains, expect) => {
    const r = await run('verify', { chains: chains.slice(0, 256), expect: expect || '' });
    if (!Array.isArray(r)) return null;
    const next = {};
    r.forEach(c => { next[key(c.chain)] = c; });
    setChecks(old => ({ ...old, ...next }));
    return r;
  };
  const saveChain = async chain => {
    if (saved.some(c => key(c) === key(chain))) { setNotice('Already in your chains.'); return; }
    const list = [...saved, chain].slice(-80);
    const r = await run('save', { chains: list });
    if (r) { setSaved(list); setNotice('Saved to this game\'s chains.'); }
  };
  const removeChain = async chain => {
    const list = saved.filter(c => key(c) !== key(chain));
    const r = await run('save', { chains: list });
    if (r) { setSaved(list); setPick(''); }
  };
  const openMemory = async chain => {
    const r = await verify([chain]);
    const c = r?.[0];
    if (!c?.ok) { setNotice('This chain does not resolve right now: ' + (c?.error || 'unknown')); return; }
    if (canLibraryGo()) libraryGo('native', c.resolved, 'memory');
  };
  const copy = text => { try { navigator.clipboard.writeText(text).then(() => setNotice('Copied'), () => setNotice('Clipboard unavailable')); } catch { setNotice('Clipboard unavailable'); } };

  const shown = filtered ? filtered.chains : results?.chains || [];
  const menu = (chain, isSaved) => h('div', { className: 'rp-card rp-find-selected' },
    h(Label, null, chainText(chain)),
    h(Note, null, `${chain.module_path} · ${chain.pointer_size === 4 ? '32' : '64'}-bit pointers`),
    h(Grid, { cols: 2 },
      !isSaved && h(Btn, { tone: 'primary', disabled: busy, onButtonDown: onNav, onClick: () => void saveChain(chain) }, 'Save chain'),
      h(Btn, { disabled: busy || !canLibraryGo(), onButtonDown: onNav, onClick: () => void openMemory(chain) }, 'Value in Memory'),
      h(Btn, { disabled: busy, onButtonDown: onNav, onClick: () => void verify([chain]) }, 'Resolve now'),
      h(Btn, { onButtonDown: onNav, onClick: () => copy(`"${chain.module}"+${chain.module_offset}` + (chain.offsets || []).map(o => ` [${o}]`).join('')) }, 'Copy'),
      isSaved && h(Btn, { tone: 'danger', disabled: busy, onButtonDown: onNav, onClick: () => void removeChain(chain) }, 'Remove'),
      h(Btn, { tone: 'quiet', onButtonDown: onNav, onClick: () => setPick('') }, 'Close')));

  return h('div', null,
    h(Label, null, 'Value address'),
    h(DFL.TextField, { value: address, placeholder: '0x7F12A3B4018C (from Find or Memory)', onChange: e => setAddress(e.target.value.trim()) }),
    h(Seg, { options: DEPTHS, value: opts.depth, onChange: v => setOpt('depth', v), onButtonDown: onNav, label: 'Levels', disabled: scanning }),
    h(Seg, { options: OFFSETS, value: opts.offset, onChange: v => setOpt('offset', v), onButtonDown: onNav, label: 'Max offset', disabled: scanning }),
    h(Btn, { tone: 'quiet', onButtonDown: onNav, onClick: () => setMore(m => !m) }, more ? 'Fewer options' : 'More options'),
    more && h(Seg, { options: COVERAGE, value: opts.coverage, onChange: v => setOpt('coverage', v), onButtonDown: onNav, label: 'Coverage per level', disabled: scanning }),
    more && h(Seg, { options: WIDTHS, value: opts.width, onChange: v => setOpt('width', v), onButtonDown: onNav, label: 'Pointer size', disabled: scanning }),
    h(Grid, { cols: 2 },
      h(Btn, { tone: 'primary', disabled: busy || scanning || !ADDRESS.test(address), onButtonDown: onNav, onClick: () => void start() },
        scanning ? 'Scanning…' : 'Find chains'),
      scanning && h(Btn, { tone: 'danger', onButtonDown: onNav, onClick: () => void run('cancel', {}).then(r => r && setJob(r)) }, 'Cancel')),
    scanning && h(Status, { tone: 'busy' },
      `Level ${job.level || 1}/${opts.depth} · ${mib(job.bytes_scanned)}/${mib(job.eligible_bytes)} MiB · ` +
      `${(job.candidate_paths || 0).toLocaleString()} addresses · ${(job.roots || 0).toLocaleString()} chains`),
    notice && h(Note, null, notice),

    results && !scanning && h('div', { className: 'rp-card' },
      h(Label, null, filtered ? `Restart filter: ${filtered.before.toLocaleString()} → ${filtered.kept.toLocaleString()} chains`
        : `${results.total.toLocaleString()} chain${results.total === 1 ? '' : 's'}` + (results.filters ? ` · after ${results.filters} restart filter${results.filters === 1 ? '' : 's'}` : '') +
          (results.fromDisk ? ' (from your last scan)' : '')),
      results.reason && !filtered && h(Note, null, 'Limited: ' + results.reason + '.'),
      results.bytes != null && !filtered && h(Note, null, `${mib(results.bytes)} of ${mib(results.eligible)} MiB per level · ${results.width === 4 ? '32' : '64'}-bit pointers · ${results.depth} levels`),
      h(Label, null, 'Restart filter'),
      h(Note, null, 'Restart the game, find the same value again in Find, and enter its new address: only chains that ' +
        'still reach it are kept. Two or three restarts usually leave the real ones.'),
      h(DFL.TextField, { value: filterAt, placeholder: 'New address after a restart', onChange: e => setFilterAt(e.target.value.trim()) }),
      h(Btn, { tone: 'primary', disabled: busy || scanning || !ADDRESS.test(filterAt) || !results.total, onButtonDown: onNav, onClick: () => void doFilter() },
        'Keep chains that reach it')),

    shown.length > 0 && h('div', { className: 'rp-card flush' },
      h(Label, null, `Best chains${shown.length < (filtered ? filtered.kept : results?.total || 0) ? ` · first ${shown.length}` : ''}`),
      h(DFL.Focusable, { 'flow-children': 'column', noFocusRing: true },
        ...shown.slice(0, 80).map(c => h(SP_REACT.Fragment, { key: 'r' + key(c) },
          h(ChainRow, { chain: c, check: checks[key(c)], selected: pick === 'r' + key(c), onNav,
            onPick: () => setPick(pick === 'r' + key(c) ? '' : 'r' + key(c)) }),
          pick === 'r' + key(c) && menu(c, false))))),

    h('div', { className: 'rp-card flush' },
      h(Label, null, `My chains · ${saved.length}`),
      !saved.length && h(Note, null, 'Chains you save are kept for this game and resolved again in every run (module + offset, so they survive ASLR).'),
      saved.length > 0 && h(Btn, { disabled: busy, onButtonDown: onNav, onClick: () => void verify(saved, ADDRESS.test(address) ? address : '') }, 'Resolve all now'),
      h(DFL.Focusable, { 'flow-children': 'column', noFocusRing: true },
        ...saved.map(c => { const ch = checks[key(c)]; return h(SP_REACT.Fragment, { key: 's' + key(c) },
          h(ChainRow, { chain: c, check: ch, selected: pick === 's' + key(c), onNav, mark: ch?.matches ? '✓ ' : '',
            onPick: () => setPick(pick === 's' + key(c) ? '' : 's' + key(c)) }),
          pick === 's' + key(c) && menu(c, true)); }))),
    h(Note, null, 'Reads the game\'s memory without pausing it. A chain starts at a fixed place in a game module ' +
      '(Game.exe+0x…) and follows pointers to the value; after a restart the module moves, the chain still works.'));
}
