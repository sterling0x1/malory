/** Shared primary navigation; retain Reroll native controls underneath. */
import React from 'react'
import { DialogButton, Focusable } from '@decky/ui'
import { GamepadButton, GamepadEventDetail } from '@decky/ui/src/components/FooterLegend'

export type MainTab = 'tools'|'search'|'emulator'
const mainTabs:MainTab[]=['tools','search','emulator']
const handledBumpers = new WeakSet<object>()
const handledTriggers = new WeakSet<object>()
export function dispatchSubTabTrigger(event:CustomEvent<GamepadEventDetail>,change:(move:number)=>void,disabled:boolean) {
  const key=event.detail?.button
  if(key!==GamepadButton.TRIGGER_LEFT && key!==GamepadButton.TRIGGER_RIGHT) return false
  if(event.detail?.is_repeat || handledTriggers.has(event)) return true
  handledTriggers.add(event)
  event.stopPropagation?.()
  if(!disabled) change(key===GamepadButton.TRIGGER_RIGHT?1:-1)
  return true
}
const navigationStyles = `
.rp-top-navigation { display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:4px;width:100%;min-width:0;max-width:100%; }
.rp-top-navigation button,.rp-top-navigation [role='button'] { box-sizing:border-box; width:100%!important;max-width:100%;min-width:0!important;min-height:31px!important; padding:5px 1px!important;font-size:11px!important;line-height:18px!important;overflow:hidden;text-overflow:ellipsis; }
.rp-top-navigation button[aria-pressed='true'],.rp-top-navigation [aria-pressed='true'] { background:#238f83!important;color:#fff!important; }
.rp-top-shell { min-width:0;width:100%;max-width:100%;box-sizing:border-box;overflow-x:hidden; }
.rp-top-shell * {box-sizing:border-box;}
.rp-sub-navigation {display:grid;grid-template-columns:30px minmax(0,1fr) 30px;gap:5px;align-items:center;margin:5px 0 6px;width:100%;min-width:0}
.rp-sub-navigation button {min-width:0!important;width:30px!important;height:28px!important;min-height:28px!important;max-height:28px!important;padding:0!important;font-size:19px!important;}
.rp-sub-current {min-width:0;text-align:center;}
.rp-sub-current strong {display:block;font-size:12px;line-height:15px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
.rp-sub-current span {display:block;font-size:10px;opacity:.72;line-height:12px;}
`
export function dispatchMainTabBumper(event:CustomEvent<GamepadEventDetail>,selected:MainTab,onSelect:(tab:MainTab)=>void,disabled:boolean){
    const key=event.detail?.button
    if (key!==GamepadButton.BUMPER_LEFT && key!==GamepadButton.BUMPER_RIGHT) return
    if (event.detail?.is_repeat) return
    if (handledBumpers.has(event)) return
    handledBumpers.add(event)
    event.stopPropagation?.()
    if (disabled) return
    const at=mainTabs.indexOf(selected)
    onSelect(mainTabs[(at+(key===GamepadButton.BUMPER_RIGHT?1:2))%3])
}
export function SubTabs({choices,selected,onSelect,disabled,onNavigationButton}:{choices:readonly string[];selected:number;onSelect:(index:number)=>void;disabled:boolean;onNavigationButton?:(event:CustomEvent<GamepadEventDetail>)=>void}) {
  const count=choices.length
  const change=(move:number)=>onSelect((selected+move+count)%count)
  return <Focusable className="rp-sub-navigation" noFocusRing role="group" aria-label="Search sub-tabs" flow-children="row" navEntryPreferPosition={2} onButtonDown={onNavigationButton}>
    <DialogButton disabled={disabled} aria-label="Previous sub-tab" onButtonDown={onNavigationButton} onClick={()=>change(-1)}>‹</DialogButton>
    <div className="rp-sub-current" aria-live="polite"><strong>{choices[selected]}</strong><span>L2 / R2 · {selected+1}/{count}</span></div>
    <DialogButton disabled={disabled} aria-label="Next sub-tab" onButtonDown={onNavigationButton} onClick={()=>change(1)}>›</DialogButton>
  </Focusable>
}
export function TopTabs({selected,onSelect,disabled,onToolsTrigger,children}:{selected:MainTab;onSelect:(tab:MainTab)=>void;disabled:boolean;onToolsTrigger?:(event:CustomEvent<GamepadEventDetail>)=>boolean;children:React.ReactNode}) {
  const onButtonDown=(event:CustomEvent<GamepadEventDetail>)=>{
    const key=event.detail?.button
    // When focus sits on Tools / Exact / Fuzzy buttons in the Tools view,
    // the nested Tools Focusable never sees L2/R2. Route from the header.
    if(key===GamepadButton.TRIGGER_LEFT || key===GamepadButton.TRIGGER_RIGHT) {
      onToolsTrigger?.(event)
      return
    }
    dispatchMainTabBumper(event,selected,onSelect,disabled)
  }
  return <Focusable className="rp-top-shell" noFocusRing onButtonDown={onButtonDown} flow-children="column">
    <style>{navigationStyles}</style>
    <Focusable className="rp-top-navigation" role="group" aria-label="Malory main tabs" flow-children="row" navEntryPreferPosition={2} noFocusRing>
      {mainTabs.map(tab=><DialogButton key={tab} disabled={disabled} aria-pressed={selected===tab}
        onButtonDown={onButtonDown} onClick={()=>{if(!disabled && selected!==tab)onSelect(tab)}}>
        {tab==='tools'?'Tools':tab==='search'?'Search':'Emulator Search'}
      </DialogButton>)}
    </Focusable>
    {children}
  </Focusable>
}
