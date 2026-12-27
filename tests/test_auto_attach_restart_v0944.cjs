const assert = require('node:assert/strict');
const { createShell } = require('./bench_harness.cjs');
// The game's PID attaches in the background (process picker closed), and again after the game quits and restarts.
let pid = null;            // the running game's PID (null while it is starting)
const alive = new Set();
const backend = {
  auto_select_game_process: async () => (pid ? { PID: pid, Comm: 'Game.exe', Command: 'Game.exe' } : null),
  process_alive: async p => alive.has(p),
};
const wait = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, ms = 6000) { const end = Date.now() + ms; while (Date.now() < end) { if (fn()) return true; await wait(50); } return fn(); }
(async () => {
  const s = createShell({ backend });
  await s.settle();
  const g = s.engine.globalState;
  assert.equal(g.game?.appid, 70);
  assert.equal(g.process, null, 'game still starting: no PID yet');
  pid = 1001; alive.add(1001);                     // the game executable appears a moment later
  assert(await until(() => g.process?.PID === 1001), 'PID attached without opening the process picker');

  // Quit: Steam reports not running → game cleared. Restart: CreatingProcess → same game, new process.
  alive.delete(1001); pid = null;
  s.ctx.__lifetime({ unAppID: 70, bRunning: false });
  assert.equal(g.game, undefined);
  s.ctx.__gameAction(1, '70', 'LaunchApp', 'CreatingProcess');
  assert.equal(g.game?.appid, 70, 'game name back');
  assert.equal(g.process, null);
  pid = 2002; alive.add(2002);
  assert(await until(() => g.process?.PID === 2002), 'new PID attached after the restart');

  // Restart without Steam telling us it stopped (e.g. the game relaunched itself): the dead PID is dropped.
  alive.delete(2002); pid = 3003; alive.add(3003);
  s.ctx.__lifetime({ unAppID: 70, bRunning: true });
  assert(await until(() => g.process?.PID === 3003), 'stale PID replaced');
  console.log('PASS: background attach, re-attach after quit/restart, stale PID dropped');
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
