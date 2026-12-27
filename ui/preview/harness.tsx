// Preview harness: renders the real dist/index.js in a browser with stubbed Decky
// globals and a mock backend, at Steam Deck Quick Access width. Dev-only.
import * as React from 'react';
import * as JSX from 'react/jsx-runtime';
import { createRoot } from 'react-dom/client';

const w = window as any;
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
  version: () => '0.8.0',
  get_setting: (k: string, d: any) => k === 'HasAcceptedDisclaimer' ? scenario.get('disclaimer') !== '1' : d,
  first_scan: () => results, next_scan: () => results, refresh_values: () => results, undo_scan: () => results,
  get_game_processes: () => [{ PID: 48211, Name: 'Hades2.exe', Cmdline: 'Z:/Hades2.exe' }, { PID: 48190, Name: 'steam.exe' }],
  get_running_executables: () => [],
  malory_load_ui: () => scenario.get('results') ? ({ ok: true, state: { pid: 48211, scanValue: '999', scanType: 3, mainTab: 'find', emulatorTab: 'exact' }, live_results: results }) : ({ ok: true, state: null }),
  select_game_process: () => ({ PID: 48211, Name: 'Hades2.exe' }),
  malory_resolve_address: () => ({ ok: true, pid: 48211, candidates: [], message: 'Hades2.exe owns this address' }),
  malory_address_action: () => ({ ok: true, frozen: false, saved: true }),
  malory_load_pointer_chains: () => ({ ok: true, chains: [] }),
  malory_mgba: (a: string) => a === 'processes' ? { ok: true, result: { processes: [], selected: 0 } } : { ok: false, error: 'mGBA not running' },
  malory_vbam: () => ({ ok: false, error: 'VBA-M not running' }),
  malory_azahar: (action: string, args: any) => {
    const game = { title_id: '0004000000055D00', name: 'Pocket Monster Adventure X', short_name: 'Monster X', publisher: 'Example Games', product_code: 'CTR-P-EKJA', icon: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAIAAADYYG7QAAAAo0lEQVR42u3YsQ2AMAwEQI+TITIJ0zEYNRukp40EIo79DkZ66/tcF79l249UEYII+gxURrMOVGYmFtS/dNb6HhtLDJoh5ZEFBtk0BpNEa2ZNskAzZdKCnJre5AIBNUrTr0BwjcZEEEHxoIYegggiKNSE+VwTgbAm5ILmN8E2RogJuVP7TfjW4TFF9bJ7c9VTopprxm6f9PrBgxVBBBFEEEGZcgHUXUwnkVsoSwAAAABJRU5ErkJggg==', file: 'monster-x.zcci', encrypted: false, compressed: true };
    if (action === 'cheats') return { ok: true, result: { title_id: game.title_id, game, running: true, azahar_file: '/x', azahar_count: 6,
      cheats: [{ id: 'a', kind: 'value', name: 'Money 999,999', address: '0x0832A1C4', type: 3, value: '999999', enabled: true, runtime: { ok: true } },
        { id: 'b', kind: 'gateway', name: 'Rare candy x99', code: '08000200 00000063', lines: 1, enabled: true, runtime: { ok: true } },
        { id: 'c', kind: 'gateway', name: 'Walk through walls (L+R)', code: 'DD000000 00000300', lines: 4, joker: true, enabled: false },
        { id: 'd', kind: 'gateway', name: 'Patch 0x0010A2C4: nop', code: '0010A2C4 E320F000', lines: 1, code_patch: true, enabled: false }],
      others: [{ title_id: '0004000000033500', name: 'Legend Quest 3D', count: 3, enabled: 1 }] } };
    const rows = [['0x0832A1C4', '9999', '9999'], ['0x0832A2F0', '9999', '9984'], ['0x14082A10', '9999', '9999'], ['0x08401B3C', '9999', '9999']]
      .map(([a, v, p], i) => ({ offset: '+0x' + (0x4000000 + i * 0x2c).toString(16).toUpperCase(), address: a, vaddr: parseInt(a, 16), value: v, previous: p, changed: v !== p, frozen: i === 2 }));
    const page = { rows, count: 4, page: 1, pages: 1, round: 3, type: 3, mode: 'exact', scope: 'game pages', ms: 4.2, mib: 1.3, mib_s: 310 };
    if (action === 'status') return { ok: true, result: { pid: 4242, starttime: '1', process: 'azahar', kind: 'azahar', fcram: '0x7F12C0000010', page_table: '0x5581A0C4D2E0', mapped_mib: 96.4, game, round: scenario.get('az') ? 3 : 0, count: 4 } };
    if (action === 'page' || action === 'first' || action === 'next') return { ok: true, result: page };
    if (action === 'gateway') return { ok: true, result: { code: '[Malory 0x0832A1C4]\n0832A1C4 0000270F' } };
    if (action === 'browser-read') return { ok: true, result: { pid: 4242, starttime: '1', address: args.address, length: 128, bytes: Array.from({ length: 128 }, (_, i) => (i * 37) & 255), region: '3DS heap', permissions: 'rw-' } };
    return { ok: true, result: { frozen: true, message: 'Frozen at 9999 (100 ms refresh)', value: '9999' } };
  },
  malory_azahar_debug: (action: string) => {
    const regs = [['r0', '0x0832A1C4 · 137531844'], ['r1', '0x0000270F · 9999'], ['r2', '0x00000001 · 1'], ['sp', '0x0FFFFE80 · 268435072'], ['lr', '0x0010A2B8 · 1090232'], ['pc', '0x0010A2C4 · 1090244'], ['cpsr', '0x60000010 · -ZC- ARM USR']];
    const hit = { mode: 'watch', data_address: '0x0832A1C4', pc: '0x0010A2C4', lr: '0x0010A2B8', thumb: false, registers: regs, time: '08:41:07' };
    if (action === 'disassemble') return { ok: true, result: { address: '0x0010A2C4', start: '0x0010A2B8', thumb: false, decoder: 'Capstone', rows: [
      ['0x0010A2B8', 'ldr r1, [r4, #0x10]'], ['0x0010A2BC', 'sub r1, r1, r5'], ['0x0010A2C0', 'cmp r1, #0'], ['0x0010A2C4', 'str r1, [r0]'], ['0x0010A2C8', 'movlt r1, #0'], ['0x0010A2CC', 'bl #0x10C440'], ['0x0010A2D0', 'pop {r4, r5, pc}']]
      .map(([a, t]) => ({ address: a, text: t, bytes: '001091E5', size: 4, target: t.startsWith('bl') ? '0x0010C440' : null })) } };
    return { ok: true, result: { connected: true, state: 'stopped', port: 24689, pc: '0x0010A2C4', patches: [], hits: [hit], jit_note: 'With CPU JIT on, a hit PC can be a few instructions after the access.',
      trace: scenario.get('cont') ? { state: 'armed', after_hit: 'continue', mode: 'write', address: '0x0832A1C4', total: 37, remaining: 41, hit,
        by_pc: [{ pc: '0x0010A2C4', count: 31, thumb: false }, { pc: '0x00134A10', count: 5, thumb: false }, { pc: '0x0020B3F2', count: 1, thumb: true }] }
        : scenario.get('hit') ? { state: 'hit', mode: 'write', address: '0x0832A1C4', hit } : { state: 'idle' } } };
  },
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
    return fn ? fn(...args) : (name.startsWith('malory') || name.startsWith('fuzzy') ? { ok: true, result: {} } : null);
  } }),
};
w.LocalizationManager = { m_rgLocalesToUse: ['en'] };
w.SteamClient = { GameSessions: { RegisterForAppLifetimeNotifications: () => ({ unregister() { } }) },
  Apps: { RegisterForGameActionUserRequest: () => ({ unregister() { } }) } };
w.SteamUIStore = { MainRunningApp: scenario.get('nogame') ? null : { appid: 1145350, gameid: '1145350', display_name: 'Hades II', icon_hash: '' } };

(async () => {
  const mod = await import(/* @vite-ignore */ (w.__BUNDLE__ || '../../dist/index.js'));
  const plugin = mod.default();
  w.__plugin = plugin;
  createRoot(document.getElementById('title')!).render(plugin.titleView);
  createRoot(document.getElementById('panel')!).render(plugin.content);
})();
