import { Focusable } from '@decky/ui'
import { JSX, memo, useEffect, useMemo, useRef, useState } from 'react'
import { GamepadButton } from '@decky/ui/dist/components/FooterLegend'
import Trans from '@/lib/i18n'
import SharedDpad from '@/components/SharedDpad'
import SharedButtons from '@/components/SharedButtons'
import { GamepadEventDetail } from '@decky/ui/src/components/FooterLegend'
import { RiArrowDropRightLine, RiArrowDropLeftLine } from 'react-icons/ri'
import { ActionSoundEffects, PlaySound } from '@/lib/utils'
import { Snapshot } from 'valtio'
import { NUMBER_RESULTS_PRE_PAGE } from '@/stores/global'

interface AddressListProps {
  data: Snapshot<string[][]>
  page: number
  maxPage: number
  setPage: (page:number) => boolean
  onSelectItem: (index: number) => void
  onRefresh: () => void
  onActions?: (index: number, item: Readonly<string[]>) => void
  previewView: string
  isFullscreen?: boolean
}

const AddressItem = memo(
  ({
    item,
    index,
    isActive,
    onFocus,
    onBlur,
    onSelect,
    onActions,
    previewNumValue,
    isAutoFocus,
  }: {
    item: Readonly<string[]>
    index: number
    isActive: boolean
    onFocus: () => void
    onBlur: () => void
    onSelect: () => void
    onActions: () => void
    previewNumValue: number
    isAutoFocus: boolean
  }) => {
    const address = item[0]
    const value = item[1]
    const itemNumValue = Number(value)

    return (
      <Focusable
        autoFocus={isAutoFocus}
        className="address-item-wrap"
        onGamepadFocus={onFocus}
        onGamepadBlur={onBlur}
        onOKButton={onSelect}
        onSecondaryButton={onActions}
        actionDescriptionMap={{
          [GamepadButton.DIR_UP]: Trans('ACTION_MOVE', 'Move'),
          [GamepadButton.DIR_DOWN]: Trans('ACTION_MOVE', 'Move'),
          [GamepadButton.DIR_LEFT]: Trans('ACTION_PREV_PAGE', 'Prev'),
          [GamepadButton.DIR_RIGHT]: Trans('ACTION_NEXT_PAGE', 'Next'),
          // OK = A
          [GamepadButton.OK]: Trans('ACTION_CHANGE_VALUE', 'Change'),
          [GamepadButton.SECONDARY]: 'Address actions',
        }}
      >
        <div className={`address-item ${isActive ? 'active' : ''}`} style={isActive ? {
          backgroundColor: 'rgba(66, 155, 207, 0.28)',
          boxShadow: 'inset 0 0 0 1px rgba(110, 206, 255, 0.9)',
        } : undefined}>
          <div className="cursor left">
            <RiArrowDropRightLine />
          </div>
          <div className="cursor right">
            <RiArrowDropLeftLine />
          </div>
          <div className="serial">{index}</div>
          <div className="address">{address}</div>
          <div className={`value ${itemNumValue !== previewNumValue ? 'difference' : ''}`}>
            {value}
          </div>
          <span role="button" aria-label="Address actions" title="X · Address actions" onClick={(e)=>{
            e.stopPropagation(); onActions()
          }} style={{fontSize:15,padding:'0 2px',cursor:'pointer',color:'#ddd'}}>⋯</span>
        </div>
      </Focusable>
    )
  }
)

AddressItem.displayName = 'AddressItem'

const AddressList = (props: AddressListProps): JSX.Element => {
  const previewNumValue = Number(props.previewView)
  const [activeIndex, setActiveIndex] = useState<number>(-1)
  const [isHover, setIsHover] = useState(false)
  const { data, onRefresh } = props
  const onRefreshRef = useRef(onRefresh)
  const hasData = Boolean(data && data.length > 0)

  const Data = useMemo(() => {
    if (!data || data.length === 0) {
      return []
    }

    const currentPage = props.page || 1
    const startIndex = (currentPage - 1) * NUMBER_RESULTS_PRE_PAGE
    const endIndex = startIndex + NUMBER_RESULTS_PRE_PAGE

    return data.slice(startIndex, endIndex)
  }, [data, props.page])

  const ActiveIndex = useMemo(() => {
    if (!Data || activeIndex < 0 || activeIndex >= Data.length) {
      return -1
    }
    return activeIndex
  }, [Data, activeIndex])

  useEffect(() => {
    let timerId: number | undefined
    if (hasData) {
      timerId = window.setInterval(() => {
        onRefreshRef.current()
      }, 1e3)
    }
    return () => {
      if (timerId) {
        window.clearInterval(timerId)
      }
    }
  }, [hasData])

  const handleDirection = (event: CustomEvent<GamepadEventDetail>) => {
    const button = event.detail.button
    if (button === GamepadButton.DIR_LEFT || button === GamepadButton.DIR_RIGHT) {
      const candidate = props.page + (button === GamepadButton.DIR_RIGHT ? 1 : -1)
      if (candidate < 1 || candidate > props.maxPage) return false
      if (props.setPage(candidate)) {
        PlaySound(ActionSoundEffects.DigitRollerTyping)
        return true
      }
      return false
    }
    if (button === GamepadButton.DIR_UP) {
      if (ActiveIndex > 0) {
        PlaySound(ActionSoundEffects.DigitRollerTyping)
      }
    } else if (ActiveIndex !== Data.length - 1) {
      PlaySound(ActionSoundEffects.DigitRollerTyping)
    }
    return false
  }

  const renderGuide = () => {
    return (
      <div className="address-list-guide">
        <div className="pagination">
          <div>
            {props.page}/{props.maxPage}
          </div>
        </div>
        <div className="guide">
          {props.maxPage > 1 && (
            <SharedDpad left={true} right={true}>
              <div>{Trans('ACTION_PREV_PAGE', 'Prev')}</div>
              <div>{Trans('ACTION_NEXT_PAGE', 'Next')}</div>
            </SharedDpad>
          )}
          <SharedDpad up={true} down={true}>
            <div>{Trans('ACTION_MOVE', 'Move')}</div>
          </SharedDpad>
          <SharedButtons a={true} x={true}>
            <div>A: Change · X: Actions</div>
          </SharedButtons>
        </div>
      </div>
    )
  }

  return (
    <Focusable
      noFocusRing
      flow-children="column"
      onGamepadDirection={handleDirection}
      onGamepadFocus={() => {
        setIsHover(true)
      }}
      onGamepadBlur={() => {
        setIsHover(false)
      }}
    >
      <style>{`
        .address-list {
          padding: 0;
          display: flex;
          flex-direction: column;
          
          > .address-list-guide {
            display: none;
            gap: 10px;
            position: fixed;
            height: 26px;
            width: 292px;
            right: 0;
            bottom: 0;
            padding: 0 4px;
            background-color: #32373d;
            color: white;
            z-index: 5;
            overflow: hidden;
            > .pagination {
              flex-shrink: 0;
              display: flex;
              align-items: center;
              > div {
                height: 20px;
                width: 32px;
                display: flex;
                justify-content: center;
                align-items: center;
                border-radius: 2px;
                color: #23262e;
                background-color: white;
                font-size: 12px;
              }
            }
            > .guide {
              flex: 1;
              display: flex;
              align-items: center;
              justify-content: center;
              gap: 16px;
            }
          }
          
          > .address-list-content {
            display: flex;
            flex-direction: column;
          
            > .address-item-wrap {
              padding: 0;
              display: flex;
              flex-direction: column;
              gap: 2px;
              scroll-margin: 0;
  
              > .address-item {
                margin: 0 -16px;
                padding: 0 16px;
                height: 18px;
                overflow: hidden;
                display: flex;
                align-items: center;
                gap: 4px;
                background-color: rgba(255, 255, 255, 0);
                border-radius: 3px;
                position: relative;
                font-size: 12px;
                font-family: monospace;
                transition: background-color .14s ease, box-shadow .14s ease;
                
                > .cursor {
                  display: flex;
                  height: 18px;
                  width: 16px;
                  font-size: 16px;
                  align-items: center;
                  justify-content: center;
                  position: absolute;
                  color: white;
                  z-index: 1;
                  transition: all .175s cubic-bezier(0.17, 0.45, 0.14, 0.83);
                  opacity: 0;
                  
                  &.left {
                    left: 0;
                    transform: translateX(-8px);
                  }
                  &.right {
                    right: 0;
                    transform: translateX(8px);
                  }
                }
             
                > .serial {
                  height: 15px;
                  width: 15px;
                  display: flex;
                  justify-content: center;
                  align-items: center;
                  font-size: 10px;
                  overflow: hidden;
                  background-color: rgba(255, 255, 255, 0.15);
                  border-radius: 2px;
                  color: #777;
                }
                > .address {
                  flex-shrink: 0;
                }
                > .value {
                  flex: 1;
                  text-align: right;
                  color: #6bcc62;
                  white-space: nowrap;
                  overflow: hidden;
                  text-overflow: ellipsis;
    
                  &.difference {
                    color: #f0ad4e;
                  }
                }
                
                &.active {
                  background-color: rgba(107, 204, 98, 0.16);
                  box-shadow: inset 0 0 0 1px rgba(107, 204, 98, 0.5);

                  > .serial {
                    color: #23262e;
                    background-color: white;
                  }
                  > .address {
                    color: white;
                    font-weight: 600;
                  }
                  > .value {
                    color: #c9f5c1;
                    font-weight: 600;
                  }
                  > .value.difference {
                    color: #ffd08a;
                  }
                  > .cursor {
                    opacity: 1;
                    transform: translateX(0);
                  }
                }
              }
            }
          }
          &.focused {
            > .address-list-guide {
              display: flex;
            }
          }
        }

        /* Native Steam focus can be represented by .gpfocus rather than browser :focus. */
        .address-list .address-item-wrap.gpfocus > .address-item,
        .address-list .address-item-wrap:focus-within > .address-item {
          background-color: rgba(66, 155, 207, 0.28);
          box-shadow: inset 0 0 0 1px rgba(110, 206, 255, 0.9);
        }
        .address-list .address-item-wrap.gpfocus > .address-item > .serial,
        .address-list .address-item-wrap:focus-within > .address-item > .serial {
          color: #23262e;
          background-color: white;
        }
      `}</style>
      <div className={`address-list ${props.data.length > 0 ? 'focused' : ''}`}>
        {props.isFullscreen && renderGuide()}
        <div className="address-list-content">
          {Data.map((item, index) => {
            const absoluteIndex = index + (props.page - 1) * NUMBER_RESULTS_PRE_PAGE
            return (
              <AddressItem
                key={item[0]}
                item={item}
                index={absoluteIndex + 1}
                isActive={ActiveIndex === index}
                previewNumValue={previewNumValue}
                onFocus={() => setActiveIndex(index)}
                onBlur={() => setActiveIndex(current => current === index ? -1 : current)}
                onSelect={() => props.onSelectItem(absoluteIndex)}
                onActions={() => props.onActions?.(absoluteIndex, item)}
                isAutoFocus={isHover && index === ActiveIndex}
              />
            )
          })}

          <div
            style={{
              height: '48px',
              marginBottom: '-48px',
              pointerEvents: 'none',
              flexShrink: 0,
            }}
          />
        </div>
      </div>
    </Focusable>
  )
}

export default AddressList
