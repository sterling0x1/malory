// Library › All: everything Malory has saved, on every platform, in one list.
import { callable } from './engine.js';
import { Btn, Grid, Label, Note, Status } from './kit';

const h = SP_REACT.createElement;
const { useState, useEffect, useRef } = SP_REACT;
const rpc = callable('malory_library');
const HOW = {
  gba: 'Bind the game in Find, then Debug › Code › Patch library (or Library › Patches) to apply.',
  ds: 'Bind the game in Find, then Debug › Code › Patch library (or Library › Patches) to apply.',
  ps1: 'Bind the game in Find, then Debug › Code › Patch library (or Library › Patches) to apply.',
  ps2: 'With PCSX2 running: PCSX2 patches are switched in Debug › Patches (PCSX2 applies them at every boot); saved values in Library.',
  switch: 'Switch ARM64 patches are applied from Library › Patches with Eden bound.',
  '3ds': '3DS cheats are managed in Library › 3DS. Renaming or deleting here changes Malory’s copy; export the cheats again to update Azahar’s file.',
  pc: 'PC pointer chains are used from Library › Pointers.',
  ps3: 'With RPCS3 bound: saved values are switched in Library › PS3 values, RPCS3 patches in Debug › Patches.',
  psp: 'With PPSSPP bound: saved values are switched in Library › PSP values, CWCheat patches in Debug › Patches.',
  n64: 'With RMG bound: saved values are switched in Library › N64 values.',
  gc: 'With Dolphin running: saved values are switched in Library › GC / Wii, Dolphin patches in Debug › Patches.',
  wiiu: 'With Cemu running: saved values are switched in Library › Wii U, Cemu patches in Debug › Patches.',
};

export function AllLibrary({ onNav }) {
  const [data, setData] = useState(null);
  const [open, setOpen] = useState('');
  const [picked, setPicked] = useState('');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const call = async (action, args = {}, done) => {
    setBusy(true);
    try {
      const reply = await rpc(action, args);
      if (!alive.current) return;
      if (!reply?.ok) throw Error(String(reply?.error || 'Library request failed'));
      done?.(reply.result);
    } catch (error) { if (alive.current) setNotice(String(error?.message || error)); }
    finally { if (alive.current) setBusy(false); }
  };
  useEffect(() => { void call('overview', {}, setData); }, []);
  const [query, setQuery] = useState('');
  const groups = (Array.isArray(data?.groups) ? data.groups : []).filter(g =>
    [g.game,g.platform_name,...g.items.map(i=>i.name)].join(' ').toLowerCase().includes(query.toLowerCase().trim()));
  const groupId = g => g.platform + ':' + g.key;
  const group = groups.find(g => groupId(g) === open) || null;
  const item = group?.items.find((x, i) => (x.id || String(i)) === picked) || null;
  const [nameText, setNameText] = useState('');
  useEffect(() => { setNameText(item ? item.name : ''); }, [picked, open, item?.name]);
  return h('div', null,
    h(DFL.TextField,{value:query,placeholder:'Search games, systems and entries',onChange:e=>{setQuery(e.target.value);setOpen('');setPicked('');}}),
    h(Status, null, groups.length
      ? `${data.total} saved item${data.total === 1 ? '' : 's'} · ${groups.length} game${groups.length === 1 ? '' : 's'}`
      : busy ? 'Reading the library…' : query ? 'No matching games' : 'Nothing saved yet'),
    h(Grid, { cols: 2 },
      h(Btn, { disabled: busy, onButtonDown: onNav, onClick: () => void call('overview', {}, setData) }, 'Refresh'),
      h(Btn, { disabled: busy || !groups.length, onButtonDown: onNav,
        onClick: () => void call('export', {}, r => setNotice(`Exported ${r.items} item${r.items === 1 ? '' : 's'} to ${r.path}`)) },
      'Export all')),
    groups.length > 0 && h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column' },
      ...groups.map(g => h(DFL.Focusable, { key: groupId(g),
        className: 'rp-unified-result-row' + (groupId(g) === open ? ' selected' : ''), onButtonDown: onNav,
        onClick: () => { setOpen(groupId(g) === open ? '' : groupId(g)); setPicked(''); },
        onOKButton: () => { setOpen(groupId(g) === open ? '' : groupId(g)); setPicked(''); } },
      h('span', { className: 'rp-unified-result-address' }, g.platform_name),
      h('span', { className: 'rp-unified-result-value' }, g.game + (g.version ? ' · ' + g.version : '')),
      h('span', { className: 'rp-unified-result-previous' }, String(g.count))))),
    group && h('div', { className: 'rp-card' },
      h(Label, null, group.game + (group.version ? ' · ' + group.version : '') + ' · ' + group.kind),
      h(DFL.Focusable, { noFocusRing: true, 'flow-children': 'column' },
        ...group.items.map((x, i) => h(DFL.Focusable, { key: (x.id || '') + ':' + i,
          className: 'rp-unified-result-row' + ((x.id || String(i)) === picked ? ' selected' : ''), onButtonDown: onNav,
          onClick: () => setPicked((x.id || String(i)) === picked ? '' : (x.id || String(i))),
          onOKButton: () => setPicked((x.id || String(i)) === picked ? '' : (x.id || String(i))) },
        h('span', { className: 'rp-unified-result-address' }, x.address || '—'),
        h('span', { className: 'rp-unified-result-value' }, x.name),
        h('span', { className: 'rp-unified-result-previous' },
          x.detail + (x.version && x.version !== group.version ? ' · saved on ' + x.version : ''))))),
      item?.renamable && h('div', null,
        h('label', { className: 'rp-field-label' }, 'Name'),
        h(DFL.TextField, { value: nameText, placeholder: 'e.g. Infinite HP', onChange: e => setNameText(e.target.value) }),
        h(Btn, { tone: 'primary', disabled: busy || !nameText.trim() || nameText.trim() === item.name, onButtonDown: onNav,
          onClick: () => void call('rename', { platform: group.platform, key: group.key, kind: group.kind, id: item.id, name: nameText.trim() },
            r => { setData(r); setNotice('Renamed.'); }) }, 'Rename')),
      item?.deletable && h(Btn, { tone: 'danger', disabled: busy, onButtonDown: onNav,
        onClick: () => { const id = item.id; setPicked('');
          void call('delete', { platform: group.platform, key: group.key, kind: group.kind, id }, r => { setData(r); setNotice(r?.note || 'Removed.'); }); } },
      'Delete this item'),
      h(Note, null, HOW[group.platform] || '')),
    data?.note && h(Note, null, data.note),
    notice && h(Note, null, notice));
}
