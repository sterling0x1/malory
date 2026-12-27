// Preview harness: renders the real dist/index.js in a browser with stubbed Decky
// globals and a mock backend, at Steam Deck Quick Access width. Dev-only.
import * as React from 'react';
import * as JSX from 'react/jsx-runtime';
import { createRoot } from 'react-dom/client';

const w = window as any;
if (location.protocol !== 'http:' || !['localhost','127.0.0.1','[::1]'].includes(location.hostname)) {
  throw new Error('Run the preview from localhost. No console connection is available.');
}
if (w.__DECKY_SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED_deckyLoaderAPIInit) {
  throw new Error('The source preview must not be loaded into Decky Loader.');
}
const scenario = new URLSearchParams(location.search);
w.SP_REACT = React; w.SP_JSX = JSX;

const strip = (p: any) => {
  const out: any = {};
  for (const [k, v] of Object.entries(p || {})) {
    if (/^(flow-children|navEntryPreferPosition|noFocusRing|onGamepadFocus|onGamepadBlur|onOKButton|onCancelButton|onButtonDown|onSecondaryButton|onOptionsButton|focusable|autoFocus|layout|bottomSeparator|onActivate|focusClassName|onMenuButton|onSecondaryActionDescription|onOKActionDescription|onCancelActionDescription|onOptionsActionDescription|actionDescriptionMap|focusWithinClassName|fnCanTakeFocus|navRef|retainFocus|onGamepadDirection)$/.test(k)) continue;
    out[k] = v;
  }
  return out;
};
const Focusable = React.forwardRef((p: any, ref: any) => {
  const props = strip(p);
  if (p.onSecondaryButton) props.onContextMenu = (e: any) => { e.preventDefault(); p.onSecondaryButton(e); };
  if (p.onOKButton && !p.onClick) props.onClick = p.onOKButton;
  return React.createElement('div', { ...props, ref, className: ((p.className || '') + ' Focusable').trim() }, p.children);
});
const DialogButton = React.forwardRef((p: any, ref: any) => {
  const props = strip(p);
  return React.createElement('button', { ...props, ref, className: ((p.className || '') + ' DialogButton _DialogLayout Secondary').trim(), disabled: p.disabled }, p.children);
});
w.DFL = {
  Focusable, DialogButton,
  PanelSection: (p: any) => React.createElement('div', { className: 'PanelSection' }, p.children),
  PanelSectionRow: (p: any) => React.createElement('div', { className: 'PanelSectionRow' }, p.children),
  ButtonItem: (p: any) => React.createElement('div', { className: 'ButtonItem' }, React.createElement(DialogButton, { onClick: p.onClick, disabled: p.disabled }, p.children)),
  TextField: (p: any) => React.createElement('div', null, React.createElement('input', { value: p.value, disabled: p.disabled, onChange: p.onChange })),
  Field: (p: any) => React.createElement('div', { className: 'Field' }, p.label, p.children),
  Marquee: (p: any) => React.createElement('div', { style: p.style }, p.children),
  SliderField: (p: any) => React.createElement('div', { className: 'SliderField' }, p.label, ' ', String(p.value)),
  ToggleField: (p: any) => React.createElement('div', null, p.label),
  Dropdown: (p: any) => React.createElement('div', null, 'dropdown'),
  ModalRoot: (p: any) => React.createElement('div', null, p.children),
  showModal: () => ({ Close() { } }),
  quickAccessMenuClasses: { TabGroupPanel: 'TabGroupPanel' },
  libraryAssetImageClasses: { Image: 'img', Visibility: 'vis' },
  mainMenuAppRunningClasses: { Visible: 'vis' },
};

// ---- mock backend ----
const results = {
  Count: 1284, Round: 2, CanUndo: true,
  List: Array.from({ length: 10 }, (_, i) => [`7f3a${(0x1c4210 + i * 0x38).toString(16)}`, String([999, 999, 1000, 999, 64, 999, 999, 12, 999, 999][i])]),
};
const backend: Record<string, (...a: any[]) => any> = {
  malory_pc_debug: (action:string) => {
    if (action==='status') return {ok:true,result:{title:'Preview',pid:48211}};
    if (action==='watch_hits' && scenario.has('watch')) {
      w.polls=(w.polls||0)+1;
      const site={id:'A',pc:'0x140010011',count:3,verified:true,instruction:'mov dword ptr [rax + rbx + 0x58], edx',
        registers:[['rax','0x0000000110000058'],['rdx','0x80000100']]};
      return {ok:true,result:{watch:{address:'0x110000058',mode:'write',length:4,hits:3,running:false,sites:[site]}}};
    }
    return {ok:true,result:{watch:null}};
  },
  malory_memory_browser: (_action,args)=>({ok:true,result:{address:args.address,bytes:Array.from({length:128},(_,i)=>i*13%256),length:128,region:"Game RAM",starttime:"1"}}),
  version: () => '0.9.6',
  get_setting: (k: string, d: any) => k === 'HasAcceptedDisclaimer' ? scenario.get('disclaimer') !== '1' : d,
  first_scan: () => results, next_scan: () => results, refresh_values: () => results, undo_scan: () => results,
  get_game_processes: () => [{ PID: 48211, Name: 'MockGame.exe', Cmdline: 'Z:/MockGame.exe' }, { PID: 48190, Name: 'steam.exe' }],
  get_running_executables: () => [],
  malory_load_ui: () => scenario.get('results') ? ({ ok: true, state: { pid: 48211, scanValue: '999', scanType: 3, mainTab: 'find', emulatorTab: 'exact' }, live_results: results }) : ({ ok: true, state: null }),
  select_game_process: () => ({ PID: 48211, Name: 'MockGame.exe' }),
  malory_resolve_address: () => ({ ok: true, pid: 48211, candidates: [], message: 'MockGame.exe owns this address' }),
  malory_address_action: () => ({ ok: true, frozen: false, saved: true }),
  malory_load_pointer_chains: () => ({ ok: true, chains: [] }),
  malory_mgba: (a: string) => a === 'processes' ? { ok: true, result: { processes: [], selected: 0 } } : { ok: false, error: 'mGBA not running' },
  malory_vbam: () => ({ ok: false, error: 'VBA-M not running' }),
  malory_azahar: () => ({ok:false,error:'Not connected: browser preview'}),
};
let routerHook;
if (scenario.has('route')) {
  const main=createRoot(document.body.appendChild(document.createElement('div')));
  const routes=new Map();
  routerHook={addRoute:(path,view)=>routes.set(path,view),removeRoute:path=>routes.delete(path)};
  w.DFL.Router={WindowStore:{GamepadUIMainWindowInstance:{
    Navigate(path){w.routePath=path;main.render(React.createElement(routes.get(path)));},
    NavigateBack(){w.routePath='';main.render(null);}
  }}};
}
w.__DECKY_SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED_deckyLoaderAPIInit = {
  connect: () => ({ _version: 2, routerHook, callable: (name: string) => async (...args: any[]) => {
    const fn = backend[name];
    return fn ? fn(...args) : (name.startsWith('malory') || name.startsWith('fuzzy') ? {ok:false,error:'Not connected: browser preview'} : null);
  } }),
};
w.LocalizationManager = { m_rgLocalesToUse: ['en'] };
w.SteamClient = { GameSessions: { RegisterForAppLifetimeNotifications: () => ({ unregister() { } }) },
  Apps: { RegisterForGameActionUserRequest: () => ({ unregister() { } }) } };
w.SteamUIStore = { MainRunningApp: scenario.get('nogame') ? null : { appid: 1000, gameid: '1000', display_name: 'Mock Game', icon_hash: '' } };

(async () => {
  const mod = await import(/* @vite-ignore */ ('../../dist/' + 'index.js'));
  const plugin = mod.default();
  w.__plugin = plugin;
  createRoot(document.getElementById('title')!).render(plugin.titleView);
  createRoot(document.getElementById('panel')!).render(plugin.content);
})();
