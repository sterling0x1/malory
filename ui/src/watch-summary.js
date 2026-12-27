// Counters supplied by the emulator. A site can represent a block or unverified instruction.
import { Btn, Grid, Note } from './kit';
const h = SP_REACT.createElement;
export function WatchSummary({ watch, onNav, onPick }) {
  const [expanded, setExpanded] = SP_REACT.useState(false);
  const [minimum, setMinimum] = SP_REACT.useState('1');
  const [message, setMessage] = SP_REACT.useState('');
  const close = event => { event?.stopPropagation?.(); setExpanded(false); setMessage(''); };
  const hits = Number(watch.hits) || 0;
  const sites = (watch.sites || []).filter(s => Number(s.count) >= Number(minimum))
    .sort((a,b) => b.count - a.count);
  const rate = Number(watch.elapsed) > 0 ? (hits / watch.elapsed).toFixed(hits && hits / watch.elapsed < 0.1 ? 2 : 1) + ' hits/s' : hits+' hits';
  const label = s => s.verified === false ? (s.pc ? '≈ '+s.pc : 'Site '+s.id) : String(s.pc || s.address || s.id);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify({ address:watch.address, mode:watch.mode, hits,
        seconds:watch.elapsed, minimum:Number(minimum), sites:sites.map(s=>({
          site:label(s), count:s.count, verified:s.verified === true, instruction:s.instruction })) }, null, 2));
      setMessage('Site summary copied');
    } catch { setMessage('Clipboard unavailable'); }
  };
  return h('div', {className:'rp-watch-stats'},
    h(Btn,{tone:'quiet', onButtonDown:onNav, expanded, onCancelButton:expanded?close:undefined, onClick:()=>{setExpanded(!expanded);setMessage('');}},
      expanded ? 'Hide site profile' : 'Site profile · ' + rate),
    expanded && h(DFL.Focusable,{'flow-children':'column',noFocusRing:true,onCancelButton:close},
      h(Note,null,rate+' · Share of reported hits. Select a site for details.'),
      h(Grid,{cols:3}, ...['1','5','25'].map(n=>h(Btn,{key:n,pressed:n===minimum,onButtonDown:onNav,
        onClick:()=>setMinimum(n)},n==='1'?'All sites':n+'+ hits'))),
      ...sites.slice(0,10).map(s=>{
        const percent = Math.min(100, hits ? 100 * s.count / hits : 0);
        return h(DFL.DialogButton,{className:'rp-btn rp-site',key:s.id,onButtonDown:onNav,onClick:()=>onPick(s.id)},
          h('span',{className:'rp-site-meter',style:{width:percent+'%'}}),
          h('span',null,label(s)),h('span',null,s.count+'× · '+percent.toFixed(1)+'%'));
      }),
      !sites.length && h(Note,null,'No sites meet this threshold.'),
      h(Btn,{disabled:!sites.length,onButtonDown:onNav,onClick:copy},'Copy filtered summary'),
      message && h(Note,null,message)));
}

export function TraceSummary({trace,onNav,onPick}) {
  const rows=trace.by_pc || [];
  if (!rows.length) return null;
  const elapsed=trace.elapsed ?? (trace.remaining!=null && trace.seconds!=null ? trace.seconds-trace.remaining : null);
  return h(WatchSummary,{key:trace.address, onNav, onPick:id=>onPick(rows[id]),
    watch:{address:trace.address, mode:trace.mode, hits:trace.total ?? rows.reduce((n,r)=>n+r.count,0), elapsed,
      sites:rows.map((row,id)=>({id,pc:row.access?.address || row.pc,count:row.count,
        instruction:row.access?.text,verified:row.access?.confirmed}))}});
}
