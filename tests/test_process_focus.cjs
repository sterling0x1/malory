const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const path = require('path').join(__dirname, '..', 'ui', 'src', 'engine.js');
const dist = require('./ui_source.cjs')();
const cut = dist.slice(dist.indexOf('const ProcessItem = memo('), dist.indexOf('const DEFAULT_RESULTS_THRESHOLD'));
assert(cut.includes('rgba(74, 149, 214, .32)'));
assert(cut.includes('.processes .process-item:focus-within'));
let state = [[{PID:333,Comm:'Xodus Nexus',Command:'launcher',RSS:2560}, {PID:222,Comm:'ActualGame.exe',Command:'game',RSS:524288}], null, 'steam', '', 0, false, '', undefined];
let hookIndex = 0;
const calls = [];
const el = (type, props, ...children) => ({type, props: props||{}, children: children.flat()});
const ctx = {
  SP_REACT: {createElement: el}, memo: fn=>fn,
  Focusable:'Focusable',DialogButton:'DialogButton', TextField:'TextField', Marquee:'Marquee',
  RiArrowDropRightLine:'RightIcon', RiArrowDropLeftLine:'LeftIcon',
  useState: initial => { const index = hookIndex++; return [state[index] === undefined ? initial : state[index], update => {state[index] = typeof update === 'function' ? update(state[index]) : update;calls.push(index);}];},
  useMemo: fn=>fn(), useEffect: ()=>{},
  $globalState: {selectGameProcess: pid=>{ctx.selectedPid = pid}, navigation:()=>{}},
  InternalRouting:{Main:0}, Backend:{}, Trans:()=> 'Report', showQRCodeModal:()=>{},
  console
};
const script = vm.createScript(cut+'\nthis.Exports={ProcessItem,GameProcess};');
script.runInNewContext(ctx);
const {ProcessItem,GameProcess} = ctx.Exports;
const fake = {PID:222,Comm:'ActualGame.exe'};
const focused = ProcessItem({item:fake,index:1,isActive:true,isSelected:false,onFocus:()=>{},onBlur:()=>{},onSelect:()=>{},onCancel:()=>{}});
assert(focused.props.style.backgroundColor.includes('74, 149, 214'));
const selected = ProcessItem({item:fake,index:1,isActive:false,isSelected:true,onFocus:()=>{},onBlur:()=>{},onSelect:()=>{},onCancel:()=>{}});
assert(selected.props.style.backgroundColor.includes('107, 204, 98'));
const findItems = node => {if(!node || typeof node !== 'object') return []; if(node.type===ProcessItem) return findItems(ProcessItem(node.props)); return [...(node.props?.className?.startsWith('process-item ') ? [node] : []), ...((node.children||[]).flatMap(findItems))];};
function render(){ hookIndex=0;return findItems(GameProcess({game:{appid:80},process:{PID:222},isFullscreen:false})); }
let items=render();
assert.equal(items.length,2);
assert(!items[0].props.className.includes('active'));
assert(items[1].props.className.includes('selected'));
// Steam focus changes row, selected PID remains green and the focus is blue.
items[0].props.onGamepadFocus();
items=render();
assert(items[0].props.className.includes('active'));
assert(items[0].props.style.backgroundColor.includes('74, 149, 214'));
assert(items[1].props.className.includes('selected'));
items[1].props.onGamepadFocus();
// A delayed blur from the old row must not cancel the newly focused row.
items[0].props.onGamepadBlur();
items=render();
assert(items[1].props.className.includes('active'));
assert(!items[0].props.className.includes('active'));
items[1].props.onOKButton();
assert.equal(ctx.selectedPid,222,'Still uses original global PID selection');
// Sorting: PID (newest first) by default, then memory and name; memory shown per row.
const names = () => render().map(i => i.children.find(c => c.props?.className === 'process-item-name').children[0].children[0]);
state[7] = undefined; assert.deepEqual(names(), ['Xodus Nexus', 'ActualGame.exe'], 'PID, high on top');
state[7] = 'memory'; assert.deepEqual(names(), ['ActualGame.exe', 'Xodus Nexus'], 'memory, largest first');
state[7] = 'name'; assert.deepEqual(names(), ['ActualGame.exe', 'Xodus Nexus'], 'name A-Z');
const mem = render()[0].children.find(c => c.props?.className === 'process-item-mem').children[0];
assert.equal(mem, '2.0 GB');
console.log('PASS: distinct selected/focused rows; focus moves; delayed blur preserved; PID selection kept; PID/memory/name sort');
