const fs=require('fs'),vm=require('vm'),assert=require('assert');
const js=require('./ui_source.cjs')();
// v0.8 Bench shell: VBA-M is a Find mode that mounts the emulator scanner.
const app=fs.readFileSync(__dirname+'/../ui/src/app.tsx','utf8');
assert(app.includes("{ id: 'vbam', label: 'VBA-M' }"), 'VBA-M Find mode absent');
assert(app.includes('<RX.Emulator key={props.mode} emulator={props.mode}'), 'VBA-M component not mounted in Find');
assert(js.includes("const rpVbamRequest = callable('malory_vbam')"), 'VBA-M Decky RPC missing');
const a=js.indexOf('// mGBA emulator adapter:');
const b=js.indexOf('// One native trigger event',a);
assert(a>=0&&b>a);
let callableArgs=[],initState=[];
let state=[];
const context={
  callable:(n)=>{callableArgs.push(n);return async()=>({ok:true,result:{processes:[],selected:0}})},
  SP_REACT:{useState(x){const k=state.length;state.push(x);return [x,()=>{}]},useEffect() {},createElement(type,props,...children){return {type,props:props||{},children}},Fragment:'fragment'},
  DialogButton:'DialogButton',Focusable:'Focusable',PanelSectionRow:'PanelSectionRow',DigitRoller:'DigitRoller',ValueTypes:{Int8:1,Int16:2,Int32:3}
};
vm.createContext(context);
vm.runInContext(js.slice(a,b)+'\nthis.RPMgbaView=RPMgbaView;',context);
assert(callableArgs.includes('malory_mgba'));
assert(callableArgs.includes('malory_vbam'));
function render(e){state=[];const tree=context.RPMgbaView({emulator:e});const str=JSON.stringify(tree,(k,v)=>typeof v==='function'?'[fn]':v);return str}
assert(render('mgba').includes('mGBA'));
assert(render('vbam').includes('VBA-M'));
assert(render('vbam').includes('native VBA-M RAM'));
console.log('PASS: compiled VBA-M tab/RPC, shared GBA scanner and distinct emulator layout');
