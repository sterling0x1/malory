/** Actual shipped v0.6.6 UI: Reroll layout, no visible signature mode. */
const fs=require('node:fs'),assert=require('node:assert/strict'),vm=require('node:vm'),path=require('node:path');
const code=require('./ui_source.cjs')();
const from=code.indexOf('// v0.6.6 native Reroll-style Eden result panel.');
const to=code.indexOf('\n  return { useSession: useMalorySession',from);
assert(from>0&&to>from,'compiled Eden view embedded before extension export');
let index=0,states=[];
const el=(type,props,...children)=>({type,props:props||{},children:children.flat().filter(v=>v!=null&&v!==false)});
const ctx={
  rpEdenRequest:async()=>({ok:true,result:{processes:[],selected:0}}),
  SP_REACT:{createElement:el,useState(initial){const at=index++;if(!(at in states))states[at]=initial;
    return [states[at],update=>{states[at]=typeof update==='function'?update(states[at]):update}]},useEffect(){},useRef:v=>({current:v})},
  DFL:{PanelSectionRow:'PanelSectionRow'},Focusable:'Focusable',DialogButton:'DialogButton',TextField:'TextField',
  DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3,Int64:4},GamepadButton:{OK:'A',SECONDARY:'X'}
};
vm.runInNewContext(code.slice(from,to)+'\nthis.Eden=RPEdenNativeView',ctx);
function render(){index=0;return ctx.Eden({onNavigationButton:()=>{}})}
function descendants(node){if(node==null||typeof node!=='object')return [];
  return [node,...(node.children||[]).flatMap(descendants)]}
function button(tree,label){return descendants(tree).find(n=>n.type==='DialogButton'&&n.children[0]===label)}
let tree=render();
assert(button(tree,'Connect'));
assert(button(tree,'Test RAM'));
assert(button(tree,'First scan'));
assert(button(tree,'Type: U32 ▸'));
assert(descendants(tree).some(n=>n.type==='DigitRoller'));
assert.equal(typeof button(tree,'First scan').props.onButtonDown,'function');
button(tree,'Type: U32 ▸').props.onClick();
tree=render();assert(button(tree,'Type: U64 ▸'));
assert(!button(tree,'Search: TEXT ▸'),'no visible text search');
assert(!button(tree,'Strings/headers ○'),'no signature tab');
assert(button(tree,'Scope: Full ▸'),'normal exact search defaults to full backing');
button(tree,'Scope: Full ▸').props.onClick();
tree=render();
assert(descendants(tree).some(n=>n.type==='TextField'),'targeted window remains available');
assert.equal(typeof button(tree,'Connect').props.onButtonDown,'function');
assert(code.includes('QuickSwitch: RPQuickSwitch'),'smooth quick switch saved for Tools');
// v0.8 Bench shell: emulators are Find modes (L2/R2) instead of an Emulator tab.
const app=fs.readFileSync(path.join(__dirname,'../ui/src/app.tsx'),'utf8');
assert(app.includes('<RX.Eden key="eden" onNavigationButton={props.onNav}'));
for(const id of ['mgba','vbam','eden'])assert(app.includes(`{ id: '${id}', label:`),'Find mode '+id);
assert(code.includes("['mgba', 'vbam', 'eden', 'azahar', 'exact', 'unknown'].includes(saved.emulatorTab)"));
console.log('PASS v0.6.6: native Reroll Eden layout, numeric controls, no signature tab, reusable QuickSwitch, three emulator subtabs');
