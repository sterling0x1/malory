/** Malory reusable compact controller switcher, saved from Eden v0.6.5.
 *
 * Designed for future Tools subviews. L1/R1 and L2/R2 routing is intentionally
 * not intercepted; caller supplies its existing navigation callback.
 */
import React from 'react'
import {DialogButton, Focusable} from '@decky/ui'
import type {GamepadEventDetail} from '@decky/ui/src/components/FooterLegend'

export type QuickSwitchChoice<T extends string> = {id:T;label:string}

export default function QuickSwitch<T extends string>({choices,selected,onSelect,onNavigationButton,disabled=false}:{
  choices:readonly QuickSwitchChoice<T>[];selected:T;onSelect:(id:T)=>void;
  onNavigationButton?:(event:CustomEvent<GamepadEventDetail>)=>void;disabled?:boolean
}) {
  return <Focusable noFocusRing flow-children="row" navEntryPreferPosition={2}
    onButtonDown={onNavigationButton}
    style={{display:'grid',gridTemplateColumns:`repeat(${choices.length},minmax(0,1fr))`,gap:5,margin:'3px 0'}}>
    {choices.map(choice=><DialogButton key={choice.id} disabled={disabled} onButtonDown={onNavigationButton}
      onClick={()=>{if(!disabled&&choice.id!==selected)onSelect(choice.id)}}
      aria-pressed={selected===choice.id}
      style={{width:'100%',boxSizing:'border-box',minWidth:0,height:24,minHeight:24,maxHeight:24,
        padding:'0 5px',fontSize:11,lineHeight:'18px'}}>
      {choice.label} {selected===choice.id?'●':'○'}
    </DialogButton>)}
  </Focusable>
}
