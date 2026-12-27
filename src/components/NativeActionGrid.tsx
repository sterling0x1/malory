/** Controller-native two-column action groups for Malory Tools.
 *
 * A flat CSS grid is NOT a Steam focus layout: its focus engine does not
 * necessarily follow the visual rows. A Focusable row for each pair tells
 * Steam to move horizontally inside a row, while the parent column handles
 * moving vertically between rows (and out to the next form control).
 * No synthetic document focus(), keyboard emulation or controller-hint footer.
 * The original scanner's DigitRoller remains completely independent.
 */
import React from 'react'
import { Focusable } from '@decky/ui'
import { GamepadButton } from '@decky/ui/src/components/FooterLegend'

/** Pure geometry helper for unit tests and hosts without Steam focus. */
export function nextGridIndex(index:number, count:number, columns:number, button:number) {
  if (count < 1) return 0
  const current=Math.max(0,Math.min(index,count-1))
  const width=Math.max(1,columns)
  const col=current%width
  if (button===GamepadButton.DIR_LEFT && col>0) return current-1
  if (button===GamepadButton.DIR_RIGHT && col<width-1 && current+1<count) return current+1
  if (button===GamepadButton.DIR_UP && current>=width) return current-width
  if (button===GamepadButton.DIR_DOWN && current+width<count) return current+width
  // When a 2-column group's final row is incomplete, move to the existing
  // final item rather than trapping the right-column focus on the prior row.
  if (button===GamepadButton.DIR_DOWN && current+width>=count &&
      Math.floor(current/width)<Math.floor((count-1)/width))
    return count-1
  return current
}

export function NativeActionGrid({children,className,label}:{children:React.ReactNode;className:string;label:string}) {
  const entries=React.Children.toArray(children)
  const rows:React.ReactNode[][]=[]
  for (let i=0;i<entries.length;i+=2) rows.push(entries.slice(i,i+2))

  // Fuzzy v0.3.7 painted a flat two-column CSS grid. Retain its exact
  // 2x2 visual arrangement despite the nested native-focus rows. Inline
  // row geometry also serves as a safe fallback if Steam changes its CSS.
  const fuzzy=className==='rp-fuzzy-actions'
  return <Focusable className={className} role="group" aria-label={label} flow-children="column" navEntryPreferPosition={2} noFocusRing
    style={fuzzy?{display:'flex',flexDirection:'column',gap:8,minWidth:0,width:'100%'}:undefined}>
    {rows.map((cells,row)=>
      <Focusable key={row} className="rp-nav-row" flow-children="row" navEntryPreferPosition={2} noFocusRing
        style={{display:'grid',gridTemplateColumns:'repeat(2,minmax(0,1fr))',gap:fuzzy?8:9,width:'100%',minWidth:0}}>
        {cells.map((child,col)=><div key={col} className="rp-nav-slot" style={cells.length===1?{gridColumn:'1 / -1'}:undefined}>{child}</div>)}
      </Focusable>
    )}
  </Focusable>
}
