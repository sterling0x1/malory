// Simple Find: one list of everything Malory can attach to right now.
// Emulator processes come from their own targets; PC games are a short, de-noised suggestion list
// (the original PC process picker stays available as the fallback).
const NOISE = /^(steam|steamwebhelper|steamerrorreporter|gamescope|gamescopereaper|reaper|plugin_loader|pluginloader|decky|python[\d.]*|node|chrome|chromium|firefox|code|kwin\w*|plasma\w*|xwayland|pipewire|wireplumber|dbus[\w-]*|systemd[\w-]*|bash|sh|zsh|crashpad\w*|wineserver|winedevice|services|svchost|explorer|conhost|rpcss|plugplay|tabtip|start|pressure-vessel\w*|srt-bwrap|proton|wine|wine64|wine-preloader|wine64-preloader)(\.exe)?$/i;
const HELPER = /helper|crash(handler|report)|webhelper|unitycrash/i;
const MAX_PC = 3;

const pidOf = p => Number(p?.pid ?? p?.PID ?? 0);
const nameOf = p => String(p?.name || p?.Name || p?.Comm || p?.exe || 'Executable');

/** results: [{ target, processes: [...] }] -> ordered entries { key, target, pid, label, title, sub, pc }. */
export function buildRunning(results, labelOf, last = '') {
  const out = [], emulatorPids = new Set();
  for (const r of results || []) {
    if (!r || r.target === 'native') continue;
    for (const p of Array.isArray(r.processes) ? r.processes : []) {
      const pid = pidOf(p);
      if (pid <= 1 || p.kind === 'helper') continue;
      emulatorPids.add(pid);
      out.push({ key: r.target + ':' + pid, target: r.target, pid, label: labelOf(r.target) || r.target,
        title: p.game?.name || p.game?.title_id || nameOf(p), sub: 'PID ' + pid, pc: false });
    }
  }
  const native = (results || []).find(r => r?.target === 'native');
  const seen = new Set();
  const pcs = (Array.isArray(native?.processes) ? native.processes : [])
    .map(p => ({ pid: pidOf(p), name: nameOf(p) }))
    .filter(p => p.pid > 1 && !emulatorPids.has(p.pid) && !NOISE.test(p.name) && !HELPER.test(p.name))
    .filter(p => !seen.has(p.name) && seen.add(p.name));
  pcs.sort((a, b) => (b.name === last) - (a.name === last));      // stable: the backend ranking is kept otherwise
  for (const p of pcs.slice(0, MAX_PC)) out.push({ key: 'native:' + p.pid, target: 'native', pid: p.pid, label: 'PC',
    title: p.name, sub: 'PID ' + p.pid + (p.name === last ? ' · last used' : ''), pc: true });
  return out;
}
