// Shared watch detail surface. The adapter owns attribution and navigation.
import { GamepadButton } from './vendor/decky-ui-enums.js';
const h = SP_REACT.createElement;
// One outstanding poll per mounted watch. Successful start/stop replies supersede older reads.
export function useWatchPoll(read, delay) {
  const [watch, setWatch] = SP_REACT.useState(null);
  const generation = SP_REACT.useRef(0);
  const publish = value => {
    generation.current++;
    setWatch(value);
  };
  const active = watch?.running;
  SP_REACT.useEffect(() => {
    let disposed = false, pending = false, idle = false;
    const poll = async () => {
      if (disposed || pending || idle) return;
      const request = generation.current;
      pending = true;
      try {
        await read(result => {
          if (disposed || request !== generation.current) return;
          idle = !result.watch?.running;
          setWatch(result.watch || null);
        });
      } finally { pending = false; }
    };
    if (active === false) return;
    if (active == null) void poll();
    const timer = setInterval(poll, delay);
    return () => { disposed = true; clearInterval(timer); };
  }, [active]);
  return [watch, publish];
}
export function useHitSelection(watch,pick){
  const [pin,setPin]=SP_REACT.useState(null);
  const current=watch?.sites?.find(x=>x.id===pick);
  const pinned=!!pin && pin.address===watch?.address && pin.site.id===pick;
  SP_REACT.useEffect(()=>{if(!pinned)setPin(null);},[pick,watch?.address]);
  return {site:pinned?pin.site:current,pinned,toggle:(e,chosen=current)=>{
    e?.stopPropagation?.();
    setPin((pinned&&chosen?.id===current?.id)||!chosen?null:{address:watch.address,site:chosen});
  }};
}
export function siteLabel(watch,site) {
  const index=watch.sites.findIndex(s=>s.id===site.id);
  return index<0 ? 'Pinned site' : 'Site '+(index+1);
}
export function HitCard({children,onClose,onNav,site,watch,pinned,toggle}) {
  const [more,setMore]=SP_REACT.useState(false);
  const [feedback,setFeedback]=SP_REACT.useState('');
  const cancel = event => {
    event?.stopPropagation?.();
    if(more)setMore(false);else onClose?.();
  };
  return h(DFL.Focusable, {className:'rp-card rp-find-selected rp-hit-card', noFocusRing:true,
    'flow-children':'column', onButtonDown:onNav, onCancelButton:onClose||more ? cancel : undefined,onOptionsButton:toggle,
    role:'group','aria-label':'Watchpoint hit'},
    site?.sample_hit && site.sample_hit < site.count &&
      h('div',{className:'rp-pointer-note'},'Captured on site hit '+site.sample_hit+' of '+site.count),
    children,
    site && h('div',null,
      h('div',{className:'rp-compare-actions'},
        h(DFL.DialogButton,{className:'rp-btn quiet',onButtonDown:onNav,onClick:toggle},pinned?'Follow latest':'Y · Pin hit'),
        h(DFL.DialogButton,{className:'rp-btn quiet',onButtonDown:onNav,'aria-expanded':more,onClick:()=>setMore(!more)},more?'Access ▴':'Access ▾')),
      more && h('div',{className:'rp-action-menu-body'},
        h('div',{className:'rp-mono'},[watch.address,watch.mode,watch.length?watch.length+' B':'',site.thread,site.time || site.last,
          site.verified===true?'Verified':site.verified===false?'Unverified':'',site.block?'Block '+site.block:''].filter(Boolean).join(' · ')),
        h(DFL.DialogButton,{className:'rp-btn quiet',onButtonDown:onNav,onClick:async()=>{
          try{await navigator.clipboard.writeText(JSON.stringify({address:watch.address,mode:watch.mode,site},null,2));setFeedback('Copied');}
          catch{setFeedback('Clipboard unavailable');}
        }},'Copy hit details'),feedback && h('div',{role:'status'},feedback))));

}
export function HitInstruction({pc,text,open,onNav}) {
  if (pc == null || pc === '') return null;
  return h(DFL.Focusable, {className:'rp-unified-result-row rp-hit-instruction',onButtonDown:onNav,
    onClick:open,onOKButton:open,actionDescriptionMap:{[GamepadButton.OK]:'Edit in Code'},
    'aria-label':pc+' '+(text || 'PC only')+' · Edit in Code'},
    h('span',{className:'rp-unified-result-address'},pc),
    h('span',{className:'rp-unified-result-value rp-mono'},text || 'PC only'),
    h('span',{className:'rp-unified-result-previous'},'Edit ›'));
}
export function HitValue({before,after,changes}) {
  if (after == null || after === '') return null;
  return h('div',{className:'rp-mono rp-hit-value'},'Value '+(before!=null && before!=='' ? before+' → ' : '')+after+
    (changes>1?' (changed '+changes+'×)':''));
}

// Trace-based emulators expose a stop PC and, sometimes, an attributed access.
export function TraceSite({item,selected,onPick,onNav,open}) {
  const access=item.access;
  const address=access?.address || item.pc;
  const text=access ? (access.confirmed?'✓ ':'≈ ')+access.text : 'PC only';
  return h(DFL.Focusable,{className:'rp-unified-result-row'+(selected?' selected':''),
    'aria-selected':!!selected,onButtonDown:onNav,onClick:onPick,onOKButton:onPick,onSecondaryButton:open,onOptionsButton:onPick,
    actionDescriptionMap:{[GamepadButton.OK]:'Details',[GamepadButton.SECONDARY]:'Edit in Code',[GamepadButton.OPTIONS]:selected?'Follow latest':'Select site'}},
    h('span',{className:'rp-unified-result-address'},address+(item.thumb?' · T':'')),
    h('span',{className:'rp-unified-result-value rp-mono'},text),
    h('span',{className:'rp-unified-result-previous'},item.count+'×'+(item.verified===0?' ≠':'')));
}
