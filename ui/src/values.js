// Freeze + saved values, the same on every target (0.9.4-alpha.73).
// PS3 / PSP / N64 / 3DS keep values in their own backends; PC, GBA, DS, PS1, PS2 and Switch use the shared keeper
// (malory_values.py). valueKeep() gives the Find / Memory menus one adapter for all of them, ValueLibrary is
// Library › Values for the shared-keeper targets (the same list as the PS3 / PSP / N64 pages).
import { callable } from './engine.js';
import { Label, Note, Status, Btn } from './kit';
import { LibraryList, libraryGo, canLibraryGo } from './library-list.js';
import { ps3Keep } from './ps3.js';
import { pspKeep } from './psp.js';
import { n64Keep } from './n64.js';
import { wiiuKeep } from './wiiu.js';
import { gcKeep } from './gc.js';

const h = SP_REACT.createElement;
const { useState, useEffect } = SP_REACT;
const values = callable('malory_values');
const az = callable('malory_azahar');

export const SHARED_KEEPER = ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'eden', 'xemu', 'retroarch'];
export const KEEP_TARGETS = [...SHARED_KEEPER, 'rpcs3', 'ppsspp', 'rmg', 'cemu', 'dolphin', 'azahar'];
const TYPE_NAMES = ['u8', 'u8', 'u16', 'u32', 'u64', 'f32', 'f64'];
const WIDTH = [1, 1, 2, 4, 8, 4, 8];
const same = (a, b) => { try { return BigInt(String(a).replace('+', '')) === BigInt(String(b).replace('+', '')); } catch { return a === b; } };

/** The game a saved value belongs to: Steam AppID on PC, the game's code (or name) on an emulator. */
export const gameKey = (target, game, appid) => target === 'native' ? (appid ? String(appid) : '')
  : String(game?.product_code || game?.title_id || game?.code || game?.serial || game?.name || '');

const ok = r => { if (!r?.ok) throw Error(r?.error || 'Failed'); return r.result; };

/** { freeze(address, type, value), unfreeze(address), isFrozen(address), save(address, type, value, name) } */
export function valueKeep(target, game) {
  if (target === 'rpcs3') return ps3Keep;
  if (target === 'ppsspp') return pspKeep;
  if (target === 'rmg') return n64Keep;
  if (target === 'cemu') return wiiuKeep;
  if (target === 'dolphin') return gcKeep;
  if (target === 'azahar') return {
    freeze: (address, type, value) => az('freeze', { address, type, value }),
    unfreeze: address => az('unfreeze', { address }),
    isFrozen: async address => { const r = await az('freezes', {}); return Boolean(r?.ok && (r.result.freezes || []).some(f => same(f.vaddr || f.address, address))); },
    save: (address, type, value, name) => az('cheat-from-address', { address, type, value, name, enabled: true }),
  };
  if (!SHARED_KEEPER.includes(target)) return null;
  return {
    freeze: (address, type, value) => values(target, 'freeze', { address, type, value }),
    unfreeze: address => values(target, 'unfreeze', { address }),
    isFrozen: async address => { const r = await values(target, 'freezes', {}); return Boolean(r?.ok && (r.result.freezes || []).some(f => same(f.address, address))); },
    save: (address, type, value, name) => values(target, 'cheat_save', { address, type, value, name, game }),
  };
}

/** Tell the keeper which game is bound, so its saved ON values are kept (called when Find binds a game). */
export const syncValues = (target, game) => SHARED_KEEPER.includes(target) && game ? values(target, 'sync', { game }) : null;

export function ValueLibrary({ target, game, onNav }) {
  const [data, setData] = useState(null);
  const [freezes, setFreezes] = useState([]);
  const [dropped, setDropped] = useState([]);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const [profiles, setProfiles] = useState(false);
  const [paste, setPaste] = useState('');
  const [changing, setChanging] = useState(null);
  const [newValue, setNewValue] = useState('');
  const run = async (action, args, done) => {
    setBusy(true);
    try { const r = ok(await values(target, action, { ...args, game })); done?.(r); return r; }
    catch (e) { setNotice(String(e?.message || e)); return null; }
    finally { setBusy(false); }
  };
  const loadFreezes = () => void values(target, 'freezes', {}).then(r => { if (r?.ok) { setFreezes(r.result.freezes || []); setDropped(r.result.dropped || []); } });
  useEffect(() => { setData(null); setPaste(''); setChanging(null); setProfiles(false); setNotice(''); if (game) { void run('cheats', {}, setData); void run('sync', {}); } loadFreezes(); }, [target, game]);
  if (!game) return h(Note, null, 'Bind a game in Find first: saved values belong to a game.');
  const cheats = data?.game && data.game !== game ? [] : data?.cheats || [];
  const items = cheats.map(c => ({ id: c.id, name: c.name, on: Boolean(c.enabled), sub: `${c.address} · ${TYPE_NAMES[c.type] || ''} = ${c.value}` }));
  const memoryTarget = target;
  return h('div', null,
    h(Status, null, `${game} · ${items.length} saved value${items.length === 1 ? '' : 's'}`),
    h(Btn,{tone:'quiet',onButtonDown:onNav,onClick:()=>setProfiles(!profiles)}, profiles?'Close collection':'Manage collection'),
    profiles && h('div',{className:'rp-card rp-extra'},
      h(Btn,{disabled:busy || !items.length,onButtonDown:onNav,onClick:async()=>{
        const profile=await run('export_profile',{});
        if (!profile) return;
        try { await navigator.clipboard.writeText(profile.text); setNotice('Collection copied'); }
        catch { setNotice('Clipboard unavailable. Select the text to copy.'); setPaste(profile.text); }
      }},'Copy collection'),
      h(DFL.TextField,{value:paste,placeholder:'Paste collection JSON',onChange:e=>setPaste(e.target.value)}),
      h(Btn,{disabled:busy || !paste.trim(),onButtonDown:onNav,onClick:()=>run('import_profile',{text:paste},r=>{
        setData(r);setPaste('');setNotice('Merged collection. New entries are off.');
      })},'Import as off'),
      h(Btn,{disabled:busy || !items.some(x=>x.on),onButtonDown:onNav,onClick:()=>run('disable_all',{},setData)},'Switch all saved values off'),
      h(Note,null,'Same game only. Duplicates are skipped. The previous file is backed up on each save.')),
    h(LibraryList, { busy, onNav, items,
      empty: h(Note, null, 'Nothing saved for this game yet. In Find, press X on a result and choose Save to Library.'),
      onToggle: x => void run('cheat_toggle', { id: x.id }, setData),
      onRename: (x, name) => void run('cheat_rename', { id: x.id, name }, setData),
      menu: x => { const c = cheats.find(e => e.id === x.id); return c ? [
        { label: 'Change value', onClick: () => { setChanging(c); setNewValue(String(c.value)); } },
        { label: 'Go to address in Memory', disabled: !canLibraryGo(), onClick: () => libraryGo(memoryTarget, c.address, 'memory') },
        { label: 'Find what writes', disabled: !canLibraryGo() || target === 'eden', why: target === 'eden' ? 'Switch values are watched from Find' : '',
          onClick: () => libraryGo(memoryTarget, c.address, 'watch', WIDTH[c.type] || 4) },
        { label: 'Rename', rename: true },
        { label: 'Delete', danger: true, onClick: () => void run('cheat_delete', { id: c.id }, setData) },
      ] : []; } }),
    changing && h('div', { className: 'rp-card' },
      h(Label, null, `New value for ${changing.name}`),
      h(DFL.TextField, { value: newValue, onChange: e => setNewValue(e.target.value) }),
      h(Btn, { tone: 'primary', disabled: busy, onButtonDown: onNav,
        onClick: () => void run('cheat_value', { id: changing.id, value: newValue.trim() }, r => { setData(r); setChanging(null); }) }, 'Save value'),
      h(Btn, { tone: 'quiet', onButtonDown: onNav, onClick: () => setChanging(null) }, 'Cancel')),
    freezes.length > 0 && h('div', { className: 'rp-card' },
      h(Label, null, `Frozen now (until the game closes) · ${freezes.length}`),
      ...freezes.map(f => h('div', { key: f.address, className: 'rp-mono' }, `${f.address} = ${f.value}`)),
      h(Btn, { disabled: busy, onButtonDown: onNav, onClick: async () => { for (const f of freezes) await values(target, 'unfreeze', { address: f.address }); loadFreezes(); } }, 'Unfreeze all')),
    dropped.length > 0 && h(Note, null, 'Stopped keeping: ' + dropped.map(d => `${d.address} (${d.error})`).join('; ')),
    notice && h(Note, null, notice),
    h(Note, null, 'ON values are kept at their value whenever this game runs and is bound in Find (written 10× a ' +
      'second). OFF leaves the game alone. A switches, X opens the menu.'));
}
