/** The compiled shared GBA debugger exposes immutable guest registers captured with watchpoint hits. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { createShell, PAD } = require('./bench_harness.cjs');

const targets = ['native', 'mgba', 'vbam', 'eden', 'azahar'];
let connected = false;
let trace = { state: 'idle' };
const hit = value => ({
  mode: 'write', data_address: '0x02010460', pc: '0x08000104', lr: '0x080000E0',
  thumb: false, time: '19:50:00',
  access: { address: '0x08000100', text: 'str r8, [r0]', confirmed: true },
  registers: [['r0', '0x02010460 · 33621088'],
    ['r2', `0xD5CFD9BB · ${0xD5CFD9BB} (${0xD5CFD9BB - 0x100000000})`],
    ['r8', `0x${value.toString(16).padStart(8, '0').toUpperCase()} · ${value}`],
    ['sp', '0x03007F00 · 50364160'], ['lr', '0x080000E0 · 134217952'],
    ['pc', '0x08000104 · 134217988'], ['cpsr', '0x0000001F · ---- ARM SYS']],
});
const backend = {
  malory_target: async (action, args) => {
    if (action === 'catalog') return { ok: true, result: { targets: targets.map((id) => ({
      id, name: id, scan_modes: ['exact', 'unknown', 'xor'] })) } };
    if (action === 'discover') return { ok: true, result: { processes: [{ pid: 42, name: 'VBA-M game' }] } };
    if (action === 'bind') return { ok: true, result: { token: `bound-${args.target}` } };
    if (action === 'request' && args.channel === 'debug') {
      if (args.command === 'connect') connected = true;
      if (args.command === 'trace_start') trace = { state: 'hit', hit: hit(300) };
      if (args.command === 'disassemble') {
        const rows = Array.from({ length: 12 }, (_, i) => ({
          address: '0x' + (0x080000F0 + i * 4).toString(16).toUpperCase(),
          bytes: '0000A0E1', text: 'mov r0, r0', thumb: false, size: 4 }));
        return { ok: true, result: { backend_result: { rows, start: rows[0].address,
          address: args.params.address, thumb: false } } };
      }
      return { ok: true, result: { backend_result: {
        connected, state: connected ? 'running' : 'disconnected',
        emulator: 'vbam', mode: 'native', trace,
        capabilities: { native: true, interrupt: false, watch_modes: ['write', 'access'] },
      } } };
    }
    return { ok: true, result: {} };
  },
};

(async () => {
  const s = createShell({ unified: true, backend });
  await s.settle();
  s.pad(PAD.R2); s.pad(PAD.R2); await s.settle();
  assert(s.text(s.tree).includes('VBA-M'), 'VBA-M selected in the common Find section');
  const bind = s.button('Bind VBA-M game (42)');
  assert(bind, 'VBA-M game is available to bind');
  await bind.props.onClick(); await s.settle();
  s.pad(PAD.R1); await s.settle();
  assert(s.button('Connect debugger'), 'VBA-M native debugger is present');
  await s.button('Connect debugger').props.onClick(); await s.settle();
  await s.button('Start watch').props.onClick(); await s.settle();

  assert(s.text(s.tree).includes('Registers at watchpoint hit (hex · decimal)'),
    'captured registers are displayed automatically with the hit');
  const registerRow = name => s.nodes().find(n => n.props?.className === 'rp-register-line' &&
    n.children?.some(child => child.type === 'strong' && s.text(child) === name));
  const r8 = registerRow('r8');
  assert(r8 && r8.children[1]?.props?.className === 'rp-reg-hex' &&
    r8.children[2]?.props?.className === 'rp-reg-dec', 'one register is one full-width, three-column row');
  assert(s.text(r8.children[1]) === '0x0000012C' && s.text(r8.children[2]) === '300',
    'hit r8 shows its complete hex and decimal in separate columns');
  assert(s.text(registerRow('r2')).includes(String(0xD5CFD9BB - 0x100000000)),
    'signed decimal is retained when a register exceeds 0x7FFFFFFF');
  assert(s.button('↑ Prev')?.props.disabled && !s.button('Next ↓')?.props.disabled,
    'the small controller-accessible Prev button starts disabled and Next enabled');
  const panel = s.nodes().find(n => n.props?.className === 'rp-hit-reg-panel');
  const listAt = panel.children.findIndex(n => n.props?.className === 'rp-register-list');
  const pagerAt = panel.children.findIndex(n => n.props?.className === 'rp-hit-reg-pager');
  assert(listAt >= 0 && pagerAt > listAt, 'register paging controls sit BELOW the register table');
  assert(s.button('↑ Prev').props.className === 'rp-hit-page-btn',
    'the paging controls use the discrete compact styling, not full-width action buttons');
  assert(s.text(s.tree).includes('1–6 / 7'), 'six registers fit on the first page');
  assert(!registerRow('cpsr'), 'off-screen register row is not rendered before scrolling');
  s.button('Next ↓').props.onClick(); s.update();
  assert(s.text(s.tree).includes('7–7 / 7') && !registerRow('r8'),
    'pressing Down pages forward without a touch or trackpad scroll');
  assert(s.text(registerRow('cpsr')).includes(String(0x1F)) && s.text(registerRow('cpsr')).includes('ARM SYS'),
    'CPSR shows its numeric value and flags on the second page');
  assert(s.button('Next ↓')?.props.disabled && !s.button('↑ Prev')?.props.disabled,
    'Down is disabled at the last register page');
  s.button('↑ Prev').props.onClick(); s.update();
  assert(s.text(s.tree).includes('1–6 / 7') && registerRow('r8'),
    'pressing Up returns to the first page');
  const theme = fs.readFileSync(__dirname + '/../ui/src/theme.ts', 'utf8');
  assert(/\.rp-hit-reg-panel \.rp-register-line span \{[^}]*overflow: visible;[^}]*text-overflow: clip;/.test(theme),
    'hit register values must wrap rather than disappear behind ellipses');
  assert(/\.rp-hit-reg-panel \.rp-register-list \{[^}]*overflow: visible;/.test(theme),
    'registers use button paging, not an independently scrollable touch region');
  assert(/\.rp-hit-reg-pager \.rp-hit-page-btn \{[^}]*height: 22px !important;/.test(theme),
    'page controls are discreet 22px buttons rather than full-size action buttons');
  assert(s.text(s.tree).includes('Captured when the watchpoint fired'), 'UI identifies snapshot timing');
  console.log('PASS guest ARM registers appear automatically from the watchpoint snapshot');

  s.button('Pin this hit').props.onClick(); s.update();
  trace = { state: 'armed', hit: hit(900), total: 2, seconds: 60, remaining: 30 };
  s.button('Connection & setup ▾').props.onClick(); await s.settle();
  await s.button('Refresh').props.onClick(); await s.settle();
  assert(s.text(registerRow('r8')).includes('0x0000012C') && s.text(registerRow('r8')).includes('300'),
    'pinning preserves selected hit values');
  assert(!s.text(registerRow('r8')).includes('900'), 'pinned panel is not overwritten by next hit');
  s.button('Follow latest').props.onClick(); s.update();
  assert(s.text(registerRow('r8')).includes('0x00000384') && s.text(registerRow('r8')).includes('900'),
    'follow latest switches to current hit');
  console.log('PASS hit snapshot can be pinned and released independently of ongoing trace');

  const registerPanel=()=>s.nodes().find(n=>n.props?.className==='rp-hit-reg-panel');
  registerPanel().props.onCancelButton({stopPropagation(){}}); s.update();
  assert(!registerRow('r8'));
  const toggle=s.nodes().find(n=>n.props?.['aria-expanded']===false && s.text(n).includes('Registers at watchpoint hit'));
  toggle.props.onClick(); s.update();
  assert(registerRow('r8'));
  console.log('PASS compact register panel can collapse and expand using Deck controls');
  await s.nodes().find(n=>n.props?.className?.includes?.('rp-hit-instruction')).props.onClick(); await s.settle();
  const codeRows = s.nodes().filter(n => typeof n.props?.className === 'string' && n.props.className.includes('rp-disasm-insn'));
  assert(codeRows.length >= 5 && s.text(codeRows[4]).includes('0x8000100') &&
    codeRows[4].props.className.includes(' hit'),
  'confirmed watchpoint instruction is the fifth row and visibly highlighted: ' +
    JSON.stringify(codeRows.slice(0, 7).map(n => [n.props.className, s.text(n).slice(0, 48)])));
})().catch(error => { console.error(error); process.exitCode = 1; });
