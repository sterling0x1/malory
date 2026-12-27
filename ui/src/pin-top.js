// 0.9.5-alpha.66: keep Malory first in Decky's Quick Access plugin list. Decky orders the list by its own
// "pluginOrder" setting (Decky settings > Plugins), so Malory moves its name to the front of that setting and
// of Decky's live state each time it loads. Decky's "sort alphabetically" option, when on, overrides any order.
const NAME = 'Malory';

export function orderWithFirst(order, installed, name = NAME) {
  const rest = (Array.isArray(order) ? order : []).filter(n => typeof n === 'string' && n !== name);
  for (const n of installed || []) if (n !== name && !rest.includes(n)) rest.push(n);
  return [name, ...rest];
}

export async function pinMaloryFirst(win = window) {
  try {
    const backend = win.DeckyBackend;
    const loader = win.DeckyPluginLoader;
    if (!backend?.call) return false;
    const order = await backend.call('utilities/settings/get', 'pluginOrder', []);
    const installed = (loader?.plugins || []).map(p => p?.name).filter(Boolean);
    const next = orderWithFirst(order, installed);
    const same = Array.isArray(order) && order.length === next.length && order.every((n, i) => n === next[i]);
    if (!same) await backend.call('utilities/settings/set', 'pluginOrder', next);
    loader?.deckyState?.setPluginOrder?.(next);      // the open Quick Access list follows straight away
    return !same;
  } catch (_error) {
    return false;                                     // never get in the way of loading Malory
  }
}
