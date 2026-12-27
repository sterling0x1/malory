declare const SP_REACT: any;
declare const DFL: any;
import { callable } from './engine.js';
import { Btn, Grid, Label, Note, Seg, SheetHead } from './kit';
const rpc = callable('malory_unity');

export function AssemblyWindow({ binding, onClose }: any) {
  const { useState } = SP_REACT;
  const [game, setGame] = useState(null);
  const [mode, setMode] = useState('live');
  const [query, setQuery] = useState('');
  const [result, setResult] = useState(null);
  const [method, setMethod] = useState(null);
  const [selected, select] = useState(null);
  const [value, setValue] = useState('');
  const [preview, setPreview] = useState('');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const live = mode === 'live';
  const code = mode === 'code';
  const [voidOnly, setVoidOnly] = useState(false);
  const returning = selected?.operation === 'return';
  const detail = code ? 'code' : 'constants';
  function reset() {
    setMethod(null); setResult(null); select(null); setPreview(''); setMessage('');
  }
  async function send(action: string, row?: any, skip = 0) {
    if (busy) return;
    setBusy(true); setMessage('');
    const detecting = action === 'detect' || action === 'last';
    if (detecting) { reset(); setGame(null); }
    try {
      const r = await rpc(action, { token: binding?.token, key: game?.key, query, skip,
        method: row?.id ?? method?.id, sha: result?.sha, id: selected?.id, value, preview,
        operation: selected?.operation, voidOnly: code && voidOnly });
      if (!r?.ok) { setMessage(r?.error || 'No reply'); return; }
      if (detecting) {
        setGame(r); if (action === 'last') setMode('file');
      } else if (action === 'install' || action === 'setup') {
        reset(); setGame({ ...game, companion: r.companion });
      } else if (action === 'preview') {
        setPreview(r.preview);
      } else {
        reset();
        if (r.rows && action !== 'write') {
          setResult({ ...r, skip });
          if (action === detail) setMethod(row ? { ...row, page: result.skip } : method);
        }
      }
      setMessage(r.message || '');
    } catch (e) { setMessage(String(e)); }
    finally { setBusy(false); }
  }
  const companion = game?.companion;
  const canSearch = !live || companion?.state === 'installed';
  const launch = 'WINEDLLOVERRIDES="winhttp.dll=n,b" %command%';
  const list = method ? detail : 'methods';
  const back = () => {
    if (busy) return;
    if (selected || preview) { select(null); setPreview(''); setMessage(''); }
    else if (method) void send('methods', null, method.page || 0);
    else onClose();
  };
  return <DFL.Focusable className="rp-shell" flow-children="column" noFocusRing onCancelButton={back}>
    <SheetHead title="Assembly-CSharp" sub="PC · Unity Mono" onBack={back} />
    {!game && <Note>Bind the running game in Find, then detect its DLL. After quitting, reopen the last file to apply or restore an edit.</Note>}
    <Grid cols={2}>
      <Btn disabled={busy || !binding} onClick={() => send('detect')}>Detect game</Btn>
      <Btn disabled={busy} onClick={() => send('last')}>Last file</Btn>
    </Grid>
    {game && <div style={{overflowWrap:'anywhere'}}><Note>{game.path}</Note></div>}
    {game && <Seg value={mode} disabled={busy} options={[{id:'live',label:'Live'},{id:'code',label:'Code'},{id:'file',label:'File'}]}
      onChange={m => { setMode(m); reset(); if (!(live && m === 'code')) setQuery(''); }} />}
    {game && <div className="rp-card rp-unity" style={{overflowWrap:'anywhere'}}>
      {live && companion && <Note>{companion.note}</Note>}
      {live && companion?.state === 'setup' && <Btn tone="primary" disabled={busy}
        onClick={() => send('setup')}>Install BepInEx + companion</Btn>}
      {live && (companion?.state === 'setup' || companion?.proton) && <>
        <Note>Proton · Steam → Properties → Launch Options. Keep existing options.</Note>
        <code style={{fontSize:11,userSelect:'text'}}>{launch}</code>
        <Btn disabled={busy} onClick={async () => {
          try { await navigator.clipboard.writeText(launch); setMessage('Launch option copied.'); }
          catch { setMessage('Clipboard unavailable. Enter the line above in Steam.'); }
        }}>Copy launch option</Btn>
      </>}
      {live && companion?.state === 'available' && <Btn tone="primary" disabled={busy}
        onClick={() => send('install')}>Install companion</Btn>}
      {canSearch && <Note>{live ? 'Search active components by class or field name.'
        : code ? 'Compiled IL · Browse while running. Quit before applying or restoring a DLL edit.'
        : 'Search methods by class or name. Quit before Apply or Restore. One edit at a time. Back up your save first.'}</Note>}
      {canSearch && !selected && !method && preview !== 'restore' && <>
        <DFL.TextField value={query} disabled={busy} placeholder={live ? 'e.g. caps' : code ? 'Part of a method or class name' : 'e.g. Vault'}
          onChange={(e:any) => { setQuery(e.target.value); reset(); }} />
        {code && <Btn pressed={voidOnly} disabled={busy} onClick={() => { reset(); setVoidOnly(!voidOnly); }}>
          {voidOnly ? 'Void only · On' : 'Void only · Off'}</Btn>}
        <Btn disabled={busy} onClick={() => send(live ? 'live' : 'methods')}>{live ? 'Find live fields' : 'Find methods'}</Btn>
      </>}
      {method && <Label>{code ? method.ret+' ' : ''}{method.name} · #{method.id}</Label>}
      {method && code && !selected && preview !== 'restore' && <>
        <Note>{result.total} instructions · Select a numeric load to edit its value.</Note>
        {result.canReturn && !result.backup && <Btn disabled={busy} onClick={() => {
          select({operation:'return', name:'Entire method', value:'original body'});
          setValue('ret'); setMessage('');
        }}>Edit method · Return only</Btn>}
      </>}
      {selected && <>
        <Label>{selected.name} · {selected.value}</Label>
        {returning && <Note>ret skips everything in this method, including rewards, saving or cleanup. Void only means no value is returned.</Note>}
        <DFL.TextField value={value} disabled={busy} placeholder={returning ? "ret" : "New number"} onChange={(e:any) => {
          setValue(e.target.value); setPreview(''); setMessage('');
        }} />
        <Btn disabled={busy || !value.trim() || value === selected.value || (returning && value !== 'ret')} onClick={() => send(live ? 'write' : preview ? 'apply' : 'preview')}>
          {live ? 'Apply live' : preview ? 'Back up & apply file' : code ? 'Preview code edit' : 'Preview file edit'}</Btn>
      </>}
      {busy ? <Note>Working…</Note> : message && <Note>{message}</Note>}
      {!live && result?.backup && <Btn disabled={busy} onClick={() => {
        if (preview === 'restore') void send('restore'); else { setPreview('restore'); setMessage('Replace the edited DLL with its original backup?'); }
      }}>{preview === 'restore' ? 'Confirm restore' : 'Restore backup'}</Btn>}
      {result && !selected && preview !== 'restore' && <>
        {!result.rows.length && !live && <Note>{method ? 'No editable numeric constants here.' : 'No matching methods.'}</Note>}
        {result.rows.map((item:any) => code && method && item.value == null ?
          <div key={item.id} style={{fontFamily:'monospace',fontSize:12,padding:'5px 2px',borderBottom:'1px solid var(--line-2)'}}>
            {item.kind && <strong style={{color:item.kind === 'Write' ? '#ffac95' : 'var(--accent)'}}>{item.kind} · </strong>}{item.name}
          </div> : <Btn key={item.id} disabled={busy || (!!method && result.backup)}
          onClick={() => {
            if (!live && !method) return send(detail, item);
            select(item); setValue(item.value); setMessage('');
          }}>{code && !method ? item.ret+' ' : ''}{item.name}{code && !method ? ' ('+item.argc+' args)' : ''}{live ? ' · '+item.type : ''}{item.value != null ? ' = '+item.value : ' · #'+item.id}</Btn>)}
        {!!result.skip && <Btn disabled={busy} onClick={() => send(list, null, result.skip-16)}>Previous</Btn>}
        {result.more && <Btn disabled={busy} onClick={() => send(list, null, result.skip+16)}>Next</Btn>}
      </>}
      {(method || selected || preview) && <Btn disabled={busy} onClick={back}>Back</Btn>}
    </div>}
    {!game && <Note>{busy ? 'Detecting…' : message}</Note>}
  </DFL.Focusable>;
}
