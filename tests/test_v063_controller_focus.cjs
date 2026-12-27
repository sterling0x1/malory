/** Compiled-bundle interaction checks for native DigitRoller focus and shoulder routing. */
const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs'),path=require('node:path');
const code=require('./ui_source.cjs')();
const from=code.indexOf('const defaultTheme = {'),to=code.indexOf('\nconst log = (',from);
assert(from>0&&to>from,'DigitRoller compiled component found');
const B={OK:1,CANCEL:2,SECONDARY:3,OPTIONS:4,BUMPER_LEFT:5,BUMPER_RIGHT:6,TRIGGER_LEFT:7,TRIGGER_RIGHT:8,DIR_UP:9,DIR_DOWN:10,DIR_LEFT:11,DIR_RIGHT:12};
const elem=(type,props,...children)=>({type,props:props||{},children});
function makeRoller(value='012',disabled=false){
 let idx=0,states=[],renders=0,sounds=0,changed=[];
 const hooks={
  useState(initial){const i=idx++;if(!(i in states))states[i]=initial;return [states[i],value=>{states[i]=typeof value==='function'?value(states[i]):value}]},
  useMemo(fn){return fn()},useRef(value){const i=idx++;if(!(i in states))states[i]={current:value};return states[i]},
  useEffect(){}
 };
 const ctx={SP_REACT:hooks,SP_JSX:{jsx:elem,jsxs:elem,Fragment:'fragment'},DFL:{Focusable:'Focusable'},
  GamepadButton$1:B,ValueTypes:{Int64:4,Float64:6},ValueTypeMap:new Map([[2,'Int16']]),
  DigitRollerMetadata:(_t,v)=>({initialDigits:v.split(''),length:v.length,charset:'0123456789'}),
  Trans:(_key,text)=>text,PlaySound:()=>sounds++,ActionSoundEffects:{DigitRollerTyping:1},
  SharedDpad:'SharedDpad',SharedButtons:'SharedButtons',FaCaretUp:'Up',FaCaretDown:'Down',Date};
 vm.runInNewContext(code.slice(from,to)+'\nthis.DigitRoller=DigitRoller',ctx);
 const onNav=()=>{};
 const props={value,type:2,onChange:v=>changed.push(v),disabled,showType:false,onNavigationButton:onNav};
 function render(){idx=0;renders++;return ctx.DigitRoller(props)};
 return {render,changed,getSounds:()=>sounds,getRenders:()=>renders,onNav};
}
let target=makeRoller('012'),tree=target.render();
let synthetic=0;
tree.props.onOKButton({currentTarget:{click(){synthetic++}}});
assert.equal(synthetic,0,'A must not synthesize click/focus movement');
tree=target.render();
assert.equal(tree.props.actionDescriptionMap[B.OK],'Min','one A enters wheel edit mode');
assert(!code.includes('}, [isHover, isEditing]);'),'stale hover-state exit removed from shipped DigitRoller');
assert.equal(tree.props.onButtonDown,target.onNav,'native shoulder events are routed from wheel');
let stopped=0,prevented=0;
const dir=button=>({detail:{button},stopPropagation(){stopped++},preventDefault(){prevented++}});
tree.props.onGamepadDirection(dir(B.DIR_LEFT)); // cursor left
assert.equal(stopped,1);assert.equal(prevented,1);
tree=target.render();tree.props.onGamepadDirection(dir(B.DIR_UP));
assert.equal(target.changed.at(-1),'022','Up edits the digit while focus stays on wheel');
assert.equal(stopped,2);assert.equal(prevented,2);
tree=target.render();tree.props.onGamepadBlur();
tree=target.render();assert.equal(tree.props.actionDescriptionMap[B.OK],'Edit','leaving actual native focus exits editing');
tree.props.onOKButton({currentTarget:{click(){synthetic++}}});
tree=target.render();tree.props.onCancel();
tree=target.render();assert.equal(tree.props.actionDescriptionMap[B.OK],'Edit','B exits digit editing');
let disabled=makeRoller('012',true),dt=disabled.render();dt.props.onOKButton({currentTarget:{click(){synthetic++}}});
dt=disabled.render();assert.equal(dt.props.actionDescriptionMap[B.OK],'Edit','disabled wheel cannot enter edit mode');

// Check native shoulder wiring in the shipped main/subtab controls.
const navSrc=code.slice(code.indexOf("const mainTabs = ['tools', 'search', 'emulator'];"),code.indexOf('\n  return { useSession: useMalorySession'));
const ctx={SP_REACT:{createElement:elem},GamepadButton:B,WeakSet,Focusable:'Focusable',DialogButton:'DialogButton',callable:()=>()=>Promise.resolve({ok:false})};
vm.runInNewContext(navSrc+'\nthis.N={SubTabs,dispatchSubTabTrigger,dispatchMainTabBumper}',ctx);
let selected=0,main='search';
function route(e){ctx.N.dispatchSubTabTrigger(e,n=>selected=(selected+n+2)%2,false);ctx.N.dispatchMainTabBumper(e,main,t=>main=t,false)}
const sub=ctx.N.SubTabs({choices:['Exact','Fuzzy'],selected:0,onSelect:i=>selected=i,disabled:false,onNavigationButton:route});
const event=b=>({detail:{button:b},stopPropagation(){}});
let e=event(B.TRIGGER_RIGHT);sub.children[0].props.onButtonDown(e);sub.props.onButtonDown(e); // duplicate same native event
assert.equal(selected,1,'R2 moves one sub-tab, not twice');
e=event(B.BUMPER_RIGHT);sub.children[2].props.onButtonDown(e);sub.props.onButtonDown(e);
assert.equal(main,'emulator','R1 directly on sub-tab arrow switches main tab');

// The *installed* scan/edit rollers and tab arrows must have this wiring.
const app=fs.readFileSync(path.join(__dirname,'../ui/src/app.tsx'),'utf8');
assert(app.includes('<DigitRoller onNavigationButton={props.onNav} value={snap.scanValue}'));
assert(code.includes('SP_JSX.jsx(DigitRoller, { onNavigationButton: props.onNavigationButton, value: globalStateSnap.changeValue'));
assert(code.includes("autoFocus: label === 'Value', onNavigationButton"));
assert(app.includes('hint={[\'L2\', \'R2\']} onButtonDown={props.onNav} label="Find mode"'));
assert(app.includes('<RX.Emulator key={props.mode} emulator={props.mode} onNavigationButton={props.onNav} />'));
assert(!code.includes('event.currentTarget.click()'),'legacy synthetic click absent from bundle');
console.log('PASS v0.6.3: single-press DigitRoller edit, isolated directions, native shoulder routing, no double tabs, emulator initial focus, compiled integration');
