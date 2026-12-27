// Decky's route is owned by Steam's main window, independent of Quick Access.
declare const DFL: any;
const path = '/malory/workspace';
let registered=false;
let owner:any;
let mounted=false;
let pending=false;
let timer:any;
const listeners=new Set<(active:boolean)=>void>();
export const isWorkspaceOpen=()=>mounted;
export function listenWorkspace(fn:(v:boolean)=>void){
  listeners.add(fn);
  return ()=>{listeners.delete(fn);};
}
export function workspaceMounted(active:boolean){
  clearTimeout(timer);
  pending=false;
  mounted=active;
  if(!active) owner=null;
  listeners.forEach(fn=>fn(active));
}
export function installWorkspace(hook:any,component:any){
  if(!hook?.addRoute || !hook?.removeRoute) return ()=>{};
  try { hook.addRoute(path,component,{exact:true});registered=true; }
  catch {return ()=>{};}
  return ()=>{
    registered=false;
    workspaceMounted(false);
    hook.removeRoute(path);
  };
}
export function openWorkspace(failed:()=>void){
  if(!registered)return false;
  if(pending||mounted)return true;
  try{
  const store=(window as any).SteamUIStore;
  const focused=store?.GetFocusedWindowInstance?.();
  const win=DFL.Router?.WindowStore?.GamepadUIMainWindowInstance || store?.WindowStore?.GamepadUIMainWindowInstance ||
    (focused?.Navigate && focused?.NavigateBack ? focused : DFL.Navigation);
  if(!win?.Navigate||!win?.NavigateBack)return false;
  pending=true;
  owner=win;
    const menu=focused?.MenuStore || win.MenuStore || DFL.Navigation;
    menu?.CloseSideMenus?.();
    timer=setTimeout(()=>{if(!mounted){pending=false;owner=null;failed();}},3000);
    win.Navigate(path);
    return true;
  }catch{
    clearTimeout(timer);pending=false;owner=null;
    return false;
  }
}
export function leaveWorkspace(){
  const win=owner || DFL.Navigation || (window as any).SteamUIStore?.GetFocusedWindowInstance?.();
  if(win?.NavigateBack)win.NavigateBack();
  else window.history.back();
}
