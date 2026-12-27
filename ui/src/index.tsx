// Malory Decky entry point (0.8 Bench shell).
declare const SP_REACT: any;
import { definePlugin, $settings, settings, $globalState, globalState, Logger } from './engine.js';
import { Content, TitleContent, Recovery } from './app';
import { Mark } from './kit';
import { installClipboardFallback } from './clipboard.js';
import { pinMaloryFirst } from './pin-top.js';

import {routerHook} from './vendor/decky-api.js';
import {installWorkspace,listenWorkspace,isWorkspaceOpen,workspaceMounted} from './fullscreen';

function Panel(){
  const [open,setOpen]=SP_REACT.useState(isWorkspaceOpen);
  SP_REACT.useEffect(()=>listenWorkspace(setOpen),[]);
  return open ? null : <Content/>;
}
function Workspace(){
  SP_REACT.useEffect(()=>{ workspaceMounted(true); return ()=>workspaceMounted(false); },[]);
  return <Content standalone/>;
}
export default definePlugin(() => {
  Logger.debug('Loaded');
  const removeWorkspace=installWorkspace(routerHook,Workspace);
  installClipboardFallback();
  // Malory first in the Quick Access list (again a little later: Decky adds newly installed plugins at the end)
  void pinMaloryFirst();
  const pinAgain = setTimeout(() => void pinMaloryFirst(), 5000);
  $settings.init().then(() => Logger.log('Settings', settings));
  const w = window as any;
  const registry: any[] = [];
  registry.push(w.SteamClient.GameSessions.RegisterForAppLifetimeNotifications((n: any) => {
    Logger.debug('AppLifetimeNotification', n);
    // Only the game Malory is on: Steam also reports other apps and launcher instances ending, and clearing on
    // those dropped a live binding (0.9.5-alpha.20).
    const current = Number(globalState.game?.appid || 0);
    if (!n.bRunning) {
      if (!current || Number(n.unAppID) === current) $globalState.setGame(undefined);
    }
    else if ($globalState.ensureAttached) $globalState.ensureAttached();   // (re)started: attach its PID
  }));
  registry.push(w.SteamClient.Apps.RegisterForGameActionUserRequest((_id: any, _appId: any, action: any, requested: any) => {
    Logger.debug('GameActionUserRequest', action, requested);
    // Set the game on CreatingProcess (not on lifetime start) so the process picker
    // does not latch onto the launcher before the game executable exists.
    if (requested === 'CreatingProcess') $globalState.setGame(w.SteamUIStore.MainRunningApp);
  }));
  return {
    name: 'Malory',
    alwaysRender: true,
    titleView: <TitleContent />,
    content: Recovery ? <Recovery><Panel /></Recovery> : <Panel />,
    icon: <Mark size={20} />,
    onDismount() {
      Logger.debug('Dismount');
      clearTimeout(pinAgain);
      removeWorkspace();
      for (const reg of registry) reg.unregister();
    },
  };
});
