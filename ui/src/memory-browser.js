// Malory Memory browser 2.0 (Inspect). Moved unchanged from engine.js (0.9.4-alpha.21). GPL-3.0-or-later.
import { DialogButton, Focusable, TextField, error } from './reroll-core.js';
import { callable } from './vendor/decky-api.js';
import { snapshot } from './vendor/valtio.js';

// Bounded PC-process memory viewer/editor. Preserve the last viewed page across
// Steam Quick Access remounts, but never preserve a pending edit/confirmation.
const rpMemoryBrowserRequest = callable('malory_memory_browser');
// Memory Browser 2.0: distinct host / guest / backing address spaces.
const rpMemoryGuestAsk=callable('malory_eden_guest');
const rpMemoryEdenAsk=callable('malory_eden');
const rpMemoryBookmarkAsk=callable('malory_memory_bookmarks');
const rpMemoryV2Cache={appid:0,pid:0,space:'host',addresses:{host:'',guest:'',backing:'',gba:'',ps1:'',ps3:'',psp:'',n64:'',wiiu:'',gc:''},snapshot:null,history:[],historyIndex:-1};
const rpMemoryParseAddr=value=>BigInt(value.startsWith('+')?value.slice(1):value);
const rpMemoryModes=['host','guest','backing','3ds','gba','ps1','ps3','psp','n64','retro','wiiu','gc'];
const rpMemoryModeNames={host:'PC host',guest:'Eden guest ARM64',backing:'Eden physical backing','3ds':'Azahar 3DS guest',gba:'GBA/DS guest',ps1:'PlayStation guest',ps3:'RPCS3 PS3 guest',psp:'PPSSPP PSP',n64:'RMG N64',wiiu:'Cemu Wii U',gc:'Dolphin GameCube / Wii'};
// v0.9: Azahar guest memory is read through the 3DS page table (no pause needed).
const rpMemoryAzaharAsk=callable('malory_azahar');
const rpMemoryRpcs3Ask=callable('malory_rpcs3');
const rpMemoryCemuAsk=callable('malory_cemu');
const rpMemoryDolphinAsk=callable('malory_dolphin');
const rpMemoryPpssppAsk=callable('malory_ppsspp');
const rpMemoryRmgAsk=callable('malory_rmg');
const rpMemoryRetroAsk=callable('malory_retroarch');
const rpMemoryTypes=['U8','I8','U16','I16','U32','I32','U64','I64','F32','F64'];
const rpMemoryWidth=type=>Number(type.slice(1))===8?1:Number(type.slice(1))===16?2:Number(type.slice(1))===32?4:8;
const rpMemoryPair=v=>v.toString(16).toUpperCase().padStart(2,'0');
const rpMemoryHex=bytes=>bytes.map(rpMemoryPair).join(' ');
const rpMemoryAscii=bytes=>bytes.map(v=>v>=32&&v<127?String.fromCharCode(v):'.').join('');
const rpMemoryValid=(space,value)=>new RegExp(space==='backing'?'^\\+0x[0-9a-f]{1,16}$':'^0x[0-9a-f]{1,16}$','i').test(value);
const rpMemoryAddr=(space,value)=>(space==='backing'?'+':'')+'0x'+value.toString(16).toUpperCase();
const rpMemoryParse=value=>/^([\da-f]{2}){1,8}$/i.test(value.replace(/\s/g,''))?value.replace(/\s/g,'').toUpperCase():null;
function rpMemoryValue(bytes,type,little){
    const width=rpMemoryWidth(type);
    if(bytes.length<width)return '—';
    const view=new DataView(Uint8Array.from(bytes.slice(0,width)).buffer);
    try{
        if(type==='F32')return String(view.getFloat32(0,little));
        if(type==='F64')return String(view.getFloat64(0,little));
        const bits=BigInt(width*8);let result=0n;
        for(let i=0;i<width;i++)result=(result<<8n)|BigInt(bytes[little?width-1-i:i]);
        if(type.startsWith('I')&&(result&(1n<<(bits-1n))))result-=1n<<bits;
        return result.toString();
    }catch{return '—';}
}
function rpMemoryEncode(raw,type,little){
    const width=rpMemoryWidth(type);
    try{
        const bytes=new Uint8Array(width),view=new DataView(bytes.buffer);
        if(type==='F32'||type==='F64'){
            const n=Number(raw);if(!raw.trim()||!Number.isFinite(n))return null;
            if(type==='F32')view.setFloat32(0,n,little);else view.setFloat64(0,n,little);
        }else{
            const n=BigInt(raw.trim()),bits=BigInt(width*8),signed=type.startsWith('I');
            if(n<(signed?-(1n<<(bits-1n)):0n)||n>(signed?(1n<<(bits-1n))-1n:(1n<<bits)-1n))return null;
            let encoded=BigInt.asUintN(width*8,n);
            for(let i=0;i<width;i++){bytes[little?i:width-1-i]=Number(encoded&255n);encoded>>=8n;}
        }
        return rpMemoryHex(Array.from(bytes));
    }catch{return null;}
}
// keep(space) -> Freeze / Save to Library adapter for that space's target (values.js valueKeep), or null (0.9.4-alpha.73)
const rpKeepType={U8:1,I8:1,U16:2,I16:2,U32:3,I32:3,U64:4,I64:4,F32:5,F64:6};
function RPMemoryBrowserV2({appid,pid,onPickProcess,onNavigationButton,onOpenTools,controlledSpace,spaceHelp,readGuest,keep,guestSystem}){
    const ps2=guestSystem==='pcsx2';
    const [space,setSpace]=SP_REACT.useState(rpMemoryV2Cache.space);
    const [address,setAddress]=SP_REACT.useState(rpMemoryV2Cache.addresses[rpMemoryV2Cache.space]);
    const [snapshot,setSnapshot]=SP_REACT.useState(rpMemoryV2Cache.snapshot);
    const view=rpMemoryV2Cache.view;
    const savedView=view && view.appid===appid && view.pid===pid && view.space===space ? view : null;
    const [selected,setSelected]=SP_REACT.useState(savedView?.selected || '');
    const [format,setFormat]=SP_REACT.useState(savedView?.format || 'Values');
    const [moreOpen,setMoreOpen]=SP_REACT.useState(false);
    const [toolsTab,setToolsTab]=SP_REACT.useState('Display');
    const [changedOnly,setChangedOnly]=SP_REACT.useState(false);
    const generation=SP_REACT.useRef(0);
    SP_REACT.useEffect(()=>()=>{generation.current++;},[space,pid,appid,guestSystem]);
    const [numericType,setNumericType]=SP_REACT.useState(savedView?.numericType || 'U32');
    const [frozenAt,setFrozenAt]=SP_REACT.useState('');
    const [little,setLittle]=SP_REACT.useState(()=>savedView?.little ?? (rpMemoryV2Cache.space!=='ps3'&&rpMemoryV2Cache.space!=='n64'&&rpMemoryV2Cache.space!=='wiiu'&&rpMemoryV2Cache.space!=='gc'));
    SP_REACT.useEffect(()=>{
        rpMemoryV2Cache.view={appid,pid,space,selected,format,numericType,little};
    },[appid,pid,space,selected,format,numericType,little]);
    const [live,setLive]=SP_REACT.useState(false);
    const [changed,setChanged]=SP_REACT.useState([]);
    const [actionMenuAddress,setActionMenuAddress]=SP_REACT.useState('');
    const [editOpen,setEditOpen]=SP_REACT.useState(false);
    const [editFormat,setEditFormat]=SP_REACT.useState('Value');
    const [original,setOriginal]=SP_REACT.useState('');
    const [replacement,setReplacement]=SP_REACT.useState('');
    const [numberInput,setNumberInput]=SP_REACT.useState('');
    const [armed,setArmed]=SP_REACT.useState(false);
    const [bookmarks,setBookmarks]=SP_REACT.useState([]);

    const [bookmarkName,setBookmarkName]=SP_REACT.useState('');
    const [history,setHistory]=SP_REACT.useState(rpMemoryV2Cache.history);
    const [historyIndex,setHistoryIndex]=SP_REACT.useState(rpMemoryV2Cache.historyIndex);
    const [guestState,setGuestState]=SP_REACT.useState('disconnected');
    const [busy,setBusy]=SP_REACT.useState(false);
    const [notice,setNotice]=SP_REACT.useState('Enter an address and press Go, or open a saved bookmark.');
    const latest=SP_REACT.useRef(snapshot),inFlight=SP_REACT.useRef(false);
    SP_REACT.useEffect(()=>{
        if(rpMemoryV2Cache.appid!==appid||rpMemoryV2Cache.pid!==pid){
            Object.assign(rpMemoryV2Cache,{appid,pid,snapshot:null,history:[],historyIndex:-1,addresses:{host:'',guest:'',backing:''}});
            setSnapshot(null);latest.current=null;setSelected('');setActionMenuAddress('');setEditOpen(false);
            setHistory([]);setHistoryIndex(-1);setAddress('');
        }
        let active=true;setBookmarks([]);setLive(false);setChangedOnly(false);
        if(appid)void rpMemoryBookmarkAsk('load',appid).then(reply=>{if(active&&reply.ok)setBookmarks(reply.bookmarks||[])}).catch(()=>{});
        return ()=>{active=false;};
    },[appid,pid]);
    const discardEdit=()=>{setEditOpen(false);setArmed(false);setOriginal('');setReplacement('');setNumberInput('');};
    const switchSpace=next=>{
        if(next===space)return;
        rpMemoryV2Cache.addresses[space]=address;rpMemoryV2Cache.space=next;rpMemoryV2Cache.snapshot=null;
        setSpace(next);setAddress(rpMemoryV2Cache.addresses[next] || '');setLittle(next!=='ps3'&&next!=='n64'&&next!=='wiiu'&&next!=='gc');setSnapshot(null);latest.current=null;
        setSelected('');setActionMenuAddress('');setChanged([]);setLive(false);setChangedOnly(false);setMoreOpen(false);discardEdit();
        setNotice(next==='gba'?'Enter a guest address such as 0x02000000. The debugger pauses the game for a moment per read.':next==='ps1'&&ps2?'Enter a PS2 EE address such as 0x00100000.':next==='ps1'?'Enter a PlayStation address such as 0x80000000. The debugger pauses the game for a moment per read.':next==='3ds'?'Enter a 3DS address such as 0x08000000. Azahar keeps running while you browse.':next==='ps3'?'Enter a PS3 address such as 0x10000000. Values are big-endian; RPCS3 keeps running.':next==='n64'?'Enter an N64 address such as 0x80100000. Values are big-endian; RMG keeps running.':next==='psp'?'Enter a PSP address such as 0x08800000. PPSSPP keeps running while you browse.':next==='wiiu'?'Enter a Wii U address such as 0x10000000. Cemu keeps running while you browse.':next==='gc'?'Enter a GameCube / Wii address such as 0x80000000. Dolphin keeps running while you browse.':next==='retro'?'Enter a console address as Find shows it (for example 0x7E0000 on SNES). RetroArch keeps running while you browse.':
          next==='guest'?'Connect and pause Eden GDB before reading guest memory.':
          next==='backing'?'Backing offsets start with +0x; these are not ARM64 guest addresses.':'Select the game process and enter a host address.');
    };
    // v0.8: the Bench Inspect section owns the address-space selector.
    SP_REACT.useEffect(()=>{if(controlledSpace&&controlledSpace!==space)switchSpace(controlledSpace);},[controlledSpace]);
    // v0.9.1: a "go to" handoff (saved cheat, address sheet) lands on the address already read.
    SP_REACT.useEffect(()=>{
        if(!rpMemoryV2Cache.autoGo)return;
        const want=rpMemoryV2Cache.autoGo;
        if(want.space!==space)return;
        rpMemoryV2Cache.autoGo=null;setAddress(want.address);void fetchPage(want.address);
    },[rpMemoryV2Cache.goSeq,space]);
    const rpc=async(action,data)=>(space==='gba'||space==='ps1')?(action==='read'&&readGuest?readGuest(data.address,data.length):
      {ok:false,error:'Read-only here. Edit values from Find; patch code from Debug.'}):space==='guest'?rpMemoryGuestAsk(action==='read'?'memory_read':'memory_write',data):
      space==='backing'?rpMemoryEdenAsk(action==='read'?'browser-read':'browser-write',data):
      space==='3ds'?rpMemoryAzaharAsk(action==='read'?'browser-read':'browser-write',data):
      space==='ps3'?rpMemoryRpcs3Ask(action==='read'?'browser-read':'browser-write',data):
      space==='psp'?rpMemoryPpssppAsk(action==='read'?'browser-read':'browser-write',data):
      space==='n64'?rpMemoryRmgAsk(action==='read'?'browser-read':'browser-write',data):
      space==='wiiu'?rpMemoryCemuAsk(action==='read'?'browser-read':'browser-write',data):
      space==='gc'?rpMemoryDolphinAsk(action==='read'?'browser-read':'browser-write',data):
      space==='retro'?rpMemoryRetroAsk(action==='read'?'browser-read':'browser-write',data):
      rpMemoryBrowserRequest(action,{appid,pid,...data});
    const fetchPage=async(raw=address,silent=false,push=true)=>{
        const epoch=generation.current;
        if(inFlight.current===epoch)return;
        if(space==='host'&&(!appid||!pid)){setNotice('Select a running Steam game process first.');return;}
        if(!rpMemoryValid(space,raw)){setNotice(space==='backing'?'Enter a +0x backing offset.':'Enter a 0x hexadecimal address.');return;}
        inFlight.current=epoch;if(!silent)setBusy(true);
        try{
            const reply=await rpc('read',{address:raw,length:128});
            if(epoch!==generation.current)return;
            if(!reply.ok||!reply.result){setNotice(reply.error||'Memory read failed');if(silent)setLive(false);return;}
            const page=reply.result;
            if(latest.current?.address===page.address&&latest.current?.starttime===page.starttime)
                setChanged(page.bytes.flatMap((byte,index)=>byte!==latest.current?.bytes[index]?[index]:[]));
            else setChanged([]);
            latest.current=page;setSnapshot(page);if(!silent)setAddress(page.address);
            rpMemoryV2Cache.space=space;rpMemoryV2Cache.snapshot=page;rpMemoryV2Cache.addresses[space]=page.address;
            if(!silent){
              if(push){setSelected('');setChangedOnly(false);}
              setActionMenuAddress('');discardEdit();setMoreOpen(false);
              setNotice(page.bytes.length<128?'End of readable memory.':'');
            }
            if(push){
                const entries=[...rpMemoryV2Cache.history.slice(0,rpMemoryV2Cache.historyIndex+1),{space,address:page.address}].slice(-24);
                const at=entries.length-1;Object.assign(rpMemoryV2Cache,{history:entries,historyIndex:at});
                setHistory(entries);setHistoryIndex(at);
            }
        }catch(error){if(epoch===generation.current){setNotice(String(error));if(silent)setLive(false);}}
        finally{if(inFlight.current===epoch)inFlight.current=false;if(!silent)setBusy(false);}
    };
    SP_REACT.useEffect(()=>{
        if(!live||!snapshot||editOpen||space==='guest'||space==='gba'||space==='ps1')return;
        const timer=setInterval(()=>{if(inFlight.current===false&&typeof document!=='undefined'&&!document.hidden)
            void fetchPage(snapshot.address,true,false);},1200);
        return()=>clearInterval(timer);
    },[live,snapshot?.address,snapshot?.starttime,space,appid,pid,editOpen]);
    const movePage=delta=>{
        try{const next=rpMemoryParseAddr(snapshot?.address||address)+BigInt(delta);
            if(next<0n||next>0xFFFFFFFFFFFFFFFFn)throw Error('out of range');
            void fetchPage(rpMemoryAddr(space,next));
        }catch{setNotice('Enter an address before paging.');}
    };
    const goHistory=index=>{
        const entry=history[index];if(!entry)return;
        if(controlledSpace&&entry.space!==space)return;
        if(entry.space!==space)switchSpace(entry.space);
        rpMemoryV2Cache.historyIndex=index;setHistoryIndex(index);setAddress(entry.address);
        setNotice('History address selected. Press Go to refresh its bytes.');
    };
    const rows=snapshot?Array.from({length:Math.ceil(snapshot.bytes.length/8)},(_,index)=>{
        const bytes=snapshot.bytes.slice(index*8,index*8+8);
        return {addr:rpMemoryAddr(space,rpMemoryParseAddr(snapshot.address)+BigInt(index*8)),bytes,index};
    }):[];
    const width=rpMemoryWidth(numericType);
    const valueRows=snapshot?Array.from({length:Math.floor(snapshot.bytes.length/width)},(_,index)=>{
        const at=index*width,bytes=snapshot.bytes.slice(at,at+width);
        return {addr:rpMemoryAddr(space,rpMemoryParseAddr(snapshot.address)+BigInt(at)),bytes,at};
    }):[];
    const selectedIndex=snapshot&&selected?Number(rpMemoryParseAddr(selected)-rpMemoryParseAddr(snapshot.address)):-1;
    const selectedAddress=snapshot&&selectedIndex>=0&&selectedIndex<snapshot.bytes.length?selected:'';
    const selectedBytes=snapshot&&selectedAddress?snapshot.bytes.slice(selectedIndex,selectedIndex+8):[];
    const selectAddress=(addr,openActions=false)=>{
        setSelected(addr);setActionMenuAddress(openActions?addr:'');discardEdit();
        setNotice('');
    };
    const beginEdit=()=>{
        if(!selectedAddress)return;
        const size=rpMemoryWidth(numericType),bytes=selectedBytes.slice(0,size);
        if(bytes.length!==size){setNotice('Not enough bytes for selected value type.');return;}
        setOriginal(rpMemoryHex(bytes));setReplacement(rpMemoryHex(bytes));
        setNumberInput(rpMemoryValue(bytes,numericType,little));setEditOpen(true);setEditFormat('Value');setArmed(false);
    };
    const write=async()=>{
        if(!selectedAddress||!snapshot)return;
        const next=editFormat==='Hex'?rpMemoryParse(replacement):rpMemoryParse(rpMemoryEncode(numberInput,numericType,little)||'');
        const before=rpMemoryParse(original);
        if(!next||!before||next.length!==before.length){setNotice('Replacement must match original width, up to 8 bytes.');return;}
        if(next===before){setNotice('No changes to apply.');return;}
        if(!armed){setArmed(true);setNotice(`Confirm ${selectedAddress}: ${before} → ${next}.`);return;}
        setBusy(true);
        try{
            const reply=await rpc('write',{address:selectedAddress,starttime:snapshot.starttime,game:snapshot.game,expected_hex:before,new_hex:next});
            setArmed(false);
            if(!reply.ok){setNotice(reply.error||'Memory write rejected');return;}
            discardEdit();await fetchPage(snapshot.address,false,false);
            setNotice(`Verified ${next.length/2}-byte ${space} memory write at ${selectedAddress}.`);
        }catch(error){setNotice(String(error));}finally{setBusy(false);}
    };
    const follow=()=>{
        if(!selectedAddress||space==='backing'){setNotice('Backing pointers require guest address translation.');return;}
        const width=space==='3ds'||space==='gba'||space==='ps1'||space==='ps3'||space==='psp'||space==='n64'||space==='retro'||space==='wiiu'||space==='gc'?4:8,bytes=selectedBytes.slice(0,width);
        if(bytes.length<width){setNotice(`Need ${width} bytes for a pointer.`);return;}
        const value=BigInt('0x'+(little?[...bytes].reverse():bytes).map(rpMemoryPair).join(''));
        if(value===0n){setNotice('Null pointer.');return;}
        void fetchPage(rpMemoryAddr(space,value));
    };
    const saveBookmarks=async(entries)=>{
        if(!appid){setNotice('Select a Steam game before saving bookmarks.');return;}
        const reply=await rpMemoryBookmarkAsk('save',appid,entries);
        if(!reply.ok){setNotice(reply.error||'Could not save bookmarks');return;}
        setBookmarks(reply.bookmarks||entries);
        setNotice('Bookmark saved. Addresses may change when games restart.');
    };
    const saveSelected=()=>{
        if(!selectedAddress)return;
        const name=bookmarkName.trim()||`${space} ${selectedAddress}`;
        void saveBookmarks([...bookmarks.filter(item=>!(item.space===space&&item.address===selectedAddress)),
            {space,address:selectedAddress,name}].slice(-100));
        setBookmarkName('');
    };
    const guestControl=async(action)=>{
        setBusy(true);
        try{const reply=await rpMemoryGuestAsk(action,{});
            if(!reply.ok){setNotice(reply.error||'Guest debugger unavailable');return;}
            const state=reply.result?.state||'disconnected';setGuestState(state);
            setNotice(`Eden GDB: ${state}. ${state==='stopped'?'Guest execution paused.':'Guest RAM reads require a paused game.'}`);
        }catch(error){setNotice(String(error));}finally{setBusy(false);}
    };
    SP_REACT.useEffect(()=>{if(space==='guest')void guestControl('status');},[space]);
    const compact={boxSizing:'border-box',width:'100%',minWidth:0,height:30,minHeight:30,maxHeight:30,
        padding:'0 4px',fontSize:11,lineHeight:'18px'};
    const keeper=keep?keep(space):null;
    const currentValue=()=>rpMemoryValue(selectedBytes,numericType,little);
    SP_REACT.useEffect(()=>{setFrozenAt('');if(keeper&&selectedAddress)void keeper.isFrozen(selectedAddress).then(on=>on&&setFrozenAt(selectedAddress),()=>{});},[selectedAddress,space]);
    const toggleFreeze=async()=>{
        if(!keeper||!selectedAddress)return;
        const on=frozenAt===selectedAddress;
        const r=on?await keeper.unfreeze(selectedAddress):await keeper.freeze(selectedAddress,rpKeepType[numericType]||3,currentValue());
        if(!r?.ok){setNotice(r?.error||'Freeze failed');return;}
        setFrozenAt(on?'':selectedAddress);setNotice(on?'Unfrozen: the game controls this value again.':`Frozen at ${currentValue()} until you unfreeze it or the game closes.`);
    };
    const saveValue=async()=>{
        if(!keeper||!selectedAddress)return;
        const r=await keeper.save(selectedAddress,rpKeepType[numericType]||3,currentValue(),'');
        setNotice(r?.ok?`Saved to Library: kept at ${currentValue()} whenever it is ON and this game runs.`:(r?.error||'Save failed'));
    };
    const button=(label,fn,disabled=false)=>SP_REACT.createElement(DialogButton,{style:compact,disabled:busy||disabled,
        onButtonDown:onNavigationButton,onClick:fn},label);
    const grid=(...items)=>SP_REACT.createElement(Focusable,{noFocusRing:true,'flow-children':'row',
        style:{display:'grid',gridTemplateColumns:`repeat(${items.length},minmax(0,1fr))`,gap:6,minWidth:0,margin:'0 0 6px'}},...items);
    const field=(value,set,hint)=>SP_REACT.createElement(TextField,{value,onChange:e=>{set(e.target.value);setArmed(false);},placeholder:hint});
    if(actionMenuAddress&&selectedAddress)return SP_REACT.createElement(Focusable,{className:'rp-memory-browser rp-memory-sheet',autoFocus:true,
        noFocusRing:true,'flow-children':'column',navEntryPreferPosition:2,onButtonDown:onNavigationButton,
        onCancelButton:e=>{e?.stopPropagation?.();if(editOpen)discardEdit();else setActionMenuAddress('');},
        style:{width:'100%',minWidth:0,maxHeight:'64vh',overflowY:'auto',overflowX:'hidden'}},
        SP_REACT.createElement('style',null,`.rp-memory-browser input{box-sizing:border-box!important;width:100%!important;min-width:0!important;min-height:29px!important;height:29px!important;font-size:11px!important}`),
        SP_REACT.createElement('div',{style:{fontSize:13,fontWeight:700,marginBottom:4}},editOpen?'Edit memory':'Address actions · X'),
        SP_REACT.createElement('div',{style:{fontFamily:'monospace',fontSize:11,overflowWrap:'anywhere'}},selectedAddress),
        SP_REACT.createElement('div',{style:{fontSize:11,margin:'3px 0 8px'}},`${numericType}: `,
            SP_REACT.createElement('strong',null,rpMemoryValue(selectedBytes,numericType,little)),
            SP_REACT.createElement('span',{style:{opacity:.7}},` · ${rpMemoryHex(selectedBytes.slice(0,rpMemoryWidth(numericType)))}`)),
        editOpen?SP_REACT.createElement(SP_REACT.Fragment,null,
            SP_REACT.createElement('div',{style:{fontSize:10,opacity:.75}},`Original: ${original}`),
            grid(button(`Input: ${editFormat} ▸`,()=>{setEditFormat(value=>value==='Value'?'Hex':'Value');setArmed(false);}),
                button('Back to actions',discardEdit)),
            editFormat==='Hex'?field(replacement,setReplacement,'FF 00 00 00'):
                field(numberInput,setNumberInput,'New decimal / float value'),
            grid(button(armed?'CONFIRM WRITE':'Review write',()=>void write()),button('Cancel edit',discardEdit)))
        :SP_REACT.createElement(SP_REACT.Fragment,null,
            space!=='backing'&&onOpenTools&&grid(button('Set watchpoint',()=>onOpenTools(space,selectedAddress,'Watch')),
              button('Disassemble',()=>onOpenTools(space,selectedAddress,'Disassemble'))),
            grid(button(space==='gba'||space==='ps1'?'Read-only':'Edit value',beginEdit,space==='gba'||space==='ps1'),button('Bookmark',saveSelected)),
            keeper&&grid(button(frozenAt===selectedAddress?'Unfreeze':'Freeze',()=>void toggleFreeze()),button('Save to Library',()=>void saveValue())),
            grid(button('Copy address',async()=>{try{await navigator.clipboard.writeText(selectedAddress);setNotice('Address copied');}catch{setNotice('Clipboard unavailable');}}),
              space!=='backing'?button('Follow pointer',follow):button('Copy bytes',async()=>{try{await navigator.clipboard.writeText(rpMemoryHex(selectedBytes.slice(0,width)));setNotice('Bytes copied');}catch{setNotice('Clipboard unavailable');}})),
            space==='backing'&&SP_REACT.createElement(SP_REACT.Fragment,null,
                SP_REACT.createElement('div',{style:{fontSize:10,opacity:.7,marginTop:4}},
                    'This is Switch physical RAM. ARM64 GDB watchpoints need a verified guest virtual address; backing offsets are not guest addresses.'))),
        SP_REACT.createElement('div',{role:'status',style:{fontSize:10,opacity:.85,marginTop:8,overflowWrap:'anywhere'}},
            `${busy?'Working… ':''}${notice}`),
        button('← Back',()=>editOpen?discardEdit():setActionMenuAddress('')));
    const h=SP_REACT.createElement;
    const changedAt=at=>changed.some(i=>i>=at&&i<at+width);
    const visibleRows=changedOnly?valueRows.filter(item=>changedAt(item.at)):valueRows;
    const readOnly=space==='gba'||space==='ps1';
    const liveAllowed=!readOnly&&space!=='guest';
    const previousIndex=history.map((item,i)=>i<historyIndex&&(!controlledSpace||item.space===space)?i:-1).filter(i=>i>=0).pop()??-1;
    const nextIndex=history.findIndex((item,i)=>i>historyIndex&&(!controlledSpace||item.space===space));
    const closeMenu=e=>{e?.stopPropagation?.();setMoreOpen(false);};
    const chip=(label,on,fn)=>SP_REACT.createElement(DialogButton,{key:label,className:'rp-mem-chip','aria-pressed':on,disabled:busy,
        onButtonDown:onNavigationButton,onClick:fn},label);
    const regionLabel=space==='gba'?'GBA/DS':space==='ps1'?(ps2?'PS2 · EE RAM':'PS1 RAM'):space==='3ds'?'3DS':space==='ps3'?'PS3':space==='psp'?'PSP':space==='n64'?'N64':space==='wiiu'?'Wii U':space==='gc'?'GC/Wii':space==='retro'?'RetroArch':space==='guest'?'Switch guest':space==='backing'?'Switch RAM':'PC host';
    const listed=bookmarks.filter(b=>!controlledSpace||b.space===space);
    return SP_REACT.createElement(Focusable,{className:'rp-memory-browser rp-mem2',onCancelButton:moreOpen?closeMenu:undefined,noFocusRing:true,'flow-children':'column',navEntryPreferPosition:2,
        onButtonDown:onNavigationButton,style:{width:'100%',minWidth:0,overflowX:'hidden'}},
        SP_REACT.createElement('style',null,`.rp-memory-browser input{box-sizing:border-box!important;width:100%!important;min-width:0!important;min-height:29px!important;height:29px!important;font-size:11px!important}
          .rp-memory-browser .rp-memory-row.gpfocus,.rp-memory-browser .rp-memory-row:focus-within{box-shadow:inset 0 0 0 1px #8ed8ff!important;background:rgba(66,155,207,.3)!important}`),
        !controlledSpace&&grid(button(`Space: ${rpMemoryModeNames[space]} ▸`,()=>switchSpace(rpMemoryModes[(rpMemoryModes.indexOf(space)+1)%rpMemoryModes.length]))),
        space==='guest'&&grid(button(`GDB: ${guestState} · refresh`,()=>void guestControl('status')),
          button(guestState==='disconnected'?'Connect GDB':guestState==='stopped'?'Continue game':'Pause game',
            ()=>void guestControl(guestState==='disconnected'?'connect':guestState==='stopped'?'continue':'pause'))),
        h('div',{className:'mem-title'},h('strong',null,regionLabel),
          h('span',null,readOnly?(snapshot?.region||'Read only'):live?'● Live':snapshot?.region||'Memory'),
          h('span',null,little?'LE':'BE')),
        h(Focusable,{noFocusRing:true,'flow-children':'row',className:'mem-jump'},
          field(address,setAddress,space==='backing'?'+0x0':'0x...'),button('Go',()=>void fetchPage(address.trim()))),
        space==='host'&&!pid&&button('Choose game process',onPickProcess),
        h(Focusable,{noFocusRing:true,'flow-children':'row',className:'mem-tabs'},
          ...['Values','Hex'].map(mode=>chip(mode,format===mode,()=>setFormat(mode))),
          chip(numericType.toLowerCase()+(moreOpen?' ▴':' ▾'),moreOpen,()=>{setToolsTab('Display');setMoreOpen(!moreOpen);}),
          chip('Tools',moreOpen&&toolsTab!=='Display',()=>{setToolsTab('Saved');setMoreOpen(!moreOpen||toolsTab==='Display');})),
        moreOpen&&h(Focusable,{className:'rp-mem-more',noFocusRing:true,'flow-children':'column',onCancelButton:closeMenu},
          h('div',{className:'mem-sub'},...['Display','Saved','History'].map(t=>chip(t,t===toolsTab,()=>setToolsTab(t)))),
          toolsTab==='Display'&&h('div',null,
            h('div',{className:'mem-types'},...rpMemoryTypes.map(t=>chip(t.toLowerCase(),numericType===t,()=>{setNumericType(t);setArmed(false);setMoreOpen(false);}))),
            grid(button(little?'Little-endian':'Big-endian',()=>{setLittle(v=>!v);setArmed(false);}),
              button(`Live: ${live?'ON':'OFF'}`,()=>setLive(v=>!v),!liveAllowed||!snapshot)),
            button(changedOnly?'Show all values':'Changed values only',()=>{setChangedOnly(!changedOnly);setFormat('Values');setMoreOpen(false);},!snapshot)),
          toolsTab==='Saved'&&h('div',null,field(bookmarkName,setBookmarkName,'Bookmark name (optional)'),
            button('Save selected',saveSelected,!selectedAddress),
            ...listed.map(item=>h('div',{className:'mem-bookmark',key:item.space+item.address},
              button(item.name+' · '+item.address,()=>{if(space!==item.space)switchSpace(item.space);setAddress(item.address);setMoreOpen(false);setNotice('Press Go to read the bookmark.');}),
              button('×',()=>void saveBookmarks(bookmarks.filter(b=>b!==item)))))),
          toolsTab==='History'&&h('div',null,
            grid(button('← History',()=>goHistory(previousIndex),previousIndex<0),button('History →',()=>goHistory(nextIndex),nextIndex<0)),
            ...history.map((entry,i)=>controlledSpace&&entry.space!==space?null:h('div',{key:i},button(entry.address,()=>{goHistory(i);setMoreOpen(false);}))).reverse()),
          button('Close (B)',closeMenu)),
        !snapshot && h('div',{className:'mem-empty'},h('strong',null,'Jump to an address'),h('div',null,spaceHelp||'Enter a hex address above or choose a bookmark in Tools.')),
        format==='Values'&&changedOnly&&snapshot&&button('Changed only · '+visibleRows.length+'   × Clear',()=>setChangedOnly(false)),
        format==='Values'&&rows.length>0&&SP_REACT.createElement('div',{className:'rp-mem-head'},
          SP_REACT.createElement('span',null,'Address'),SP_REACT.createElement('span',null,'Value'),SP_REACT.createElement('span',null,'Hex')),
        rows.length>0&&SP_REACT.createElement(Focusable,{noFocusRing:true,'flow-children':'column',
          className:'mem-scroll'},
          ...(format==='Values'?visibleRows.map(item=>SP_REACT.createElement(DialogButton,{key:item.addr,className:'rp-memory-row','data-changed':changedAt(item.at),
            disabled:busy,autoFocus:selected===item.addr,'aria-pressed':selected===item.addr,onButtonDown:onNavigationButton,
            onSecondaryButton:()=>selectAddress(item.addr,true),onClick:()=>selectAddress(item.addr),
            style:{...compact,height:22,minHeight:22,maxHeight:22,textAlign:'left',fontFamily:'monospace',fontSize:10,
              background:selected===item.addr?'rgba(48,159,136,.28)':undefined}},
            SP_REACT.createElement('span',{className:'mem-cells',style:{display:'grid',gap:4,
              alignItems:'center',whiteSpace:'nowrap',overflow:'hidden'}},
              SP_REACT.createElement('span',{style:{overflow:'hidden',textOverflow:'ellipsis'}},item.addr),
              SP_REACT.createElement('span',{style:{color:changed.some(at=>at>=item.at&&at<item.at+width)?'#ffcb71':'#a6e5b3',
                fontWeight:selected===item.addr?700:400,overflow:'hidden',textOverflow:'ellipsis'}},rpMemoryValue(item.bytes,numericType,little)),
              SP_REACT.createElement('span',{style:{opacity:.65,overflow:'hidden',textOverflow:'ellipsis',textAlign:'right'}},rpMemoryHex(item.bytes)))))
          :rows.map(row=>SP_REACT.createElement(Focusable,{key:row.addr,noFocusRing:true,'flow-children':'row',
            style:{display:'grid',gridTemplateColumns:'minmax(0,1fr) repeat(8,22px)',gap:1,alignItems:'center',minWidth:0}},
            SP_REACT.createElement('span',{style:{fontFamily:'monospace',fontSize:10,overflow:'hidden',textOverflow:'ellipsis'}},row.addr),
            ...row.bytes.map((byte,index)=>{
              const addr=rpMemoryAddr(space,rpMemoryParseAddr(row.addr)+BigInt(index));
              return SP_REACT.createElement(DialogButton,{key:addr,className:'rp-memory-byte','data-changed':changed.includes(row.index*8+index),disabled:busy,
                autoFocus:selected===addr,'aria-pressed':selected===addr,onButtonDown:onNavigationButton,
                onSecondaryButton:()=>selectAddress(addr,true),onClick:()=>selectAddress(addr),
                style:{boxSizing:'border-box',minWidth:0,width:'100%',height:22,minHeight:22,maxHeight:22,padding:0,
                  lineHeight:'18px',fontFamily:'monospace',fontSize:10,
                  background:selected===addr?'rgba(48,159,136,.55)':undefined,
                  color:changed.includes(row.index*8+index)?'#ffcb71':undefined}},rpMemoryPair(byte));
            }),
            SP_REACT.createElement('span',{className:'mem-ascii'},
              rpMemoryAscii(row.bytes)))))),
        snapshot&&h(Focusable,{className:'mem-page',noFocusRing:true,'flow-children':'row'},
          button('‹ 128',()=>movePage(-128)),button('↻ Refresh',()=>void fetchPage(snapshot.address,false,false)),button('128 ›',()=>movePage(128))),
        selectedAddress?h('div',{className:'rp-mem-selected'},
          h('div',{className:'rp-mem-selected-title'},'Selected '+selectedAddress),
          h('div',{className:'mem-reading'},h('strong',null,currentValue()),h('span',null,rpMemoryHex(selectedBytes.slice(0,width)))),
          button('X · Address actions',()=>selectAddress(selectedAddress,true))):
          snapshot&&h('div',{className:'mem-hint'},'A  Select     X  Actions'+(changed.length?'     • '+changed.length+' bytes changed':'')),
        SP_REACT.createElement('div',{role:'status',style:{fontSize:10,lineHeight:'13px',maxHeight:39,overflowY:'auto',overflowWrap:'anywhere',opacity:.85,marginTop:4}},
          busy?'Reading…':notice.startsWith('Enter an address and press Go')?'':notice));
}
export { RPMemoryBrowserV2, rpMemoryV2Cache };
