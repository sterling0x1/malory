/** PS1 debug actions run in the common shell, with MIPS-only controls and hit highlighting. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

const commands = [];
let connected = false;
let trace = { state: 'idle' };
const fmt = n => '0x' + n.toString(16).toUpperCase().padStart(8, '0');
const backend = {
  malory_target: async (action, args) => {
    if (action === 'catalog') return { ok: true, result: { targets: ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'eden', 'azahar'].map(id => ({
      id, name: id === 'duckstation' ? 'DuckStation' : id,
      system: id === 'duckstation' ? 'PS1' : 'GBA', architecture: 'MIPS R3000A',
      scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'debug'],
    })) } };
    if (action === 'discover') return { ok: true, result: { processes: [{ pid: 2112, name: 'DuckStation.AppImage', game: {
      name: 'Crash Bandicoot 2', product_code: 'SCUS_941.54', source: 'duckstation',
    } }] } };
    if (action === 'bind') return { ok: true, result: { token: 'ps1-validated', pid: 2112 } };
    if (action !== 'request') return { ok: true, result: {} };
    commands.push({ target: args.target, channel: args.channel, command: args.command, params: args.params });
    if (args.channel === 'scan') return { ok: true, result: { game: { name: 'Crash Bandicoot 2', product_code: 'SCUS_941.54' } } };
    if (args.command === 'connect') connected = true;
    if (args.command === 'trace_start') trace = { state: 'hit', total: 1,
      hit: { pc: '0x80001014', data_address: '0x80002000', thumb: false, time: '10:11:12',
        access: { address: '0x80001010', text: 'sw v0, (a0)', confirmed: true },
        registers: [['a0 (r4)', '0x80002000 · 2147491840'], ['v0 (r2)', '0x0000007B · 123']],
      },
      by_pc: [{ pc: '0x80001014', count: 1, thumb: false,
        access: { address: '0x80001010', text: 'sw v0, (a0)', confirmed: true } }],
    };
    if (args.command === 'disassemble') {
      const anchor = args.params.address === 'PC' ? 0x80001014 : Number.parseInt(args.params.address, 16);
      const before = args.params.before || 0;
      const start = anchor - before * 4;
      return { ok: true, result: { backend_result: {
        address: fmt(anchor), start: fmt(start), thumb: false,
        rows: Array.from({ length: before + (args.params.count || 10) }, (_, i) => ({
          address: fmt(start + i * 4), bytes: '00000000', size: 4, thumb: false,
          text: start + i * 4 === 0x80001010 ? 'sw v0, 0xD4(s1)' :
            start + i * 4 === 0x80001018 ? 'jal 0x80036720' :
            start + i * 4 === 0x8000101C ? 'bnez v0, 0x80001030' : 'nop',
        })),
      } } };
    }
    if (args.command === 'memory_read') return { ok: true, result: { backend_result: { address: args.params.address,
      length: args.params.length, bytes: Array.from({ length: args.params.length }, (_, i) => (i * 3) & 255) } } };
    if (args.command === 'library_list' || args.command === 'library_save' || args.command === 'library_delete') {
      const patches = args.command === 'library_delete' ? [] : [{ id: 'a'.repeat(32), name: 'No store', address: '0x80001010',
        thumb: false, original_hex: '000082AC', patched_hex: '00000000', keep: true, applied: false }];
      return { ok: true, result: { backend_result: { game: 'Crash Bandicoot 2', patches, saved: 1 } } };
    }
    if (args.command === 'library_apply') return { ok: true, result: { backend_result: {
      game: 'Crash Bandicoot 2', applied: 1, results: [{ id: 'a'.repeat(32), address: '0x80001010', status: 'applied' }],
      patches: [{ id: 'a'.repeat(32), name: 'No store', address: '0x80001010', thumb: false, original_hex: '000082AC',
        patched_hex: '00000000', keep: true, applied: true }],
      state: { connected, state: 'stopped', patches: ['0x80001010'], trace, capabilities: {} } } } };
    if (args.command === 'patch_cheat') return { ok: true, result: { backend_result: {
      code: '80001010 0000\n80001012 0000', warnings: [],
    } } };
    return { ok: true, result: { backend_result: {
      connected, emulator: 'duckstation', state: connected ? 'stopped' : 'disconnected', port: 2345, trace,
      capabilities: { interrupt: true, architecture: 'MIPS R3000A', exact_hits: true },
    } } };
  },
};

(async () => {
  const s = createShell({ unified: true, backend });
  await s.settle();
  for (let i = 0; i < 4; i++) s.pad(PAD.R2);
  await s.settle();
  await s.button('Bind DuckStation.AppImage (2112)').props.onClick(); await s.settle();
  s.pad(PAD.R1); await s.settle();
  assert(s.text(s.tree).includes('MIPS R3000A'));
  assert(!s.text(s.tree).includes('ARM7TDMI'), 'PS1 never inherits ARM architecture labels');
  assert(!s.button('Thumb · 16-bit'), 'PS1 has no ARM/Thumb toggle');
  assert(s.text(s.tree).includes('GDB Server'));
  await s.button('Connect debugger').props.onClick(); await s.settle();
  assert(commands.some(c => c.channel === 'debug' && c.command === 'connect' && c.params.port === 2345));
  await s.button('Start watch').props.onClick(); await s.settle();
  assert(commands.some(c => c.command === 'trace_start' && c.params.address.startsWith('0x800')),
    'default PS1 watch uses KSEG0 guest address');
  assert(s.text(s.tree).includes('MIPS snapshot'));
  assert(s.nodes().find(n=>n.props?.className?.includes?.('rp-hit-instruction')));
  await s.nodes().find(n=>n.props?.className?.includes?.('rp-hit-instruction')).props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('Instruction address'));
  const rows = s.nodes().filter(n => n.props?.className?.includes?.('rp-disasm-insn'));
  assert(rows.length >= 10);
  const hitIndex = rows.findIndex(r => r.props.className.includes(' hit'));
  assert.equal(hitIndex, 4, 'hit is highlighted in the fifth disassembly row');
  assert(s.text(rows[4]).includes('HIT ✓'), 'confirmed MIPS store is visibly highlighted');
  assert(s.text(rows[4]).includes('sw v0, 0xD4(s1)'), 'long MIPS store operand is not truncated');
  assert(s.text(rows[4]).includes('arm64: str') && !s.text(rows[4]).includes('Wt'),
    'PS1 store has a one-word inline ARM64 hint on the focusable disassembly row');
  assert(s.text(rows[5]).includes('arm64: nop'),
    'PS1 instruction equivalents are visible in rows without opening their editor');
  assert(s.text(rows[6]).includes('arm64: bl'), 'PS1 call maps to inline ARM64 BL');
  assert(s.text(rows[7]).includes('arm64: cbnz'),
    'PS1 bnez pseudo instruction maps to ARM64 CBNZ on the row');
  assert(rows.every(row => s.nodes(row).filter(n => n.props?.className === 'rp-disasm-idea').length === 1),
    'every supported PS1 instruction has one inline ARM64 reference');
  // A row is at most two lines: address+bytes, then instruction+hint. No third hint element.
  assert(rows.every(row => s.nodes(row).filter(n => /rp-disasm-(address|mnemonic|bytes|idea)$/.test(n.props?.className || '')).length <= 4));
  await s.button('Instruction tools ▾').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('Store a 32-bit register value into memory'),
    'selected MIPS store should explain its instruction semantics');
  assert(s.text(s.tree).includes('arm64: STR Wt, [Xbase, #off]'),
    'PS1 selected instruction still explains the full ARM64 idea');
  assert(s.text(s.tree).includes('Edit MIPS instruction'));
  assert(s.button('GameShark code'));
  assert(!s.button('Save as text') && !s.button('Use NOP'), 'no duplicate NOP or text-export buttons');
  assert(s.button('Apply NOP'));
  assert(!s.button('Export ROM IPS'));
  await s.button('GameShark code').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('80001010 0000'));
  assert(s.button('Copy GameShark code'));
  assert(!s.button('Patches')); s.pad(PAD.R1); await s.settle(); s.pad(PAD.R1); await s.settle(); await s.button('Patches').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('No store'), 'saved patches are listed once opened');
  assert(s.button('Save applied') && s.button('Apply all') && s.button('Export file'));
  await s.button('Apply all').props.onClick(); await s.settle();
  assert(commands.some(c => c.command === 'library_apply'), 'Apply all runs the library apply action');
  assert(s.text(s.tree).includes('No store'), 'the saved list survives a library apply (its result nests the debugger state)');
  s.pad(PAD.L1); await s.settle(); s.pad(PAD.L1); await s.settle();
  s.pad(PAD.R1); await s.settle(); // Debug → Inspect
  assert(s.text(s.tree).includes('PlayStation addresses (0x80'), 'PS1 Inspect offers the PlayStation space');
  assert(!s.text(s.tree).includes('planned for a later phase'));
  const field = s.nodes().find(n => n.type === 'TextField' && n.props.placeholder === '0x...');
  field.props.onChange({ target: { value: '0x80010000' } }); s.update();
  await s.button('Go').props.onClick(); await s.settle();
  const read = commands.filter(c => c.command === 'memory_read').at(-1);
  assert(read && read.target === 'duckstation' && read.params.address === '0x80010000' && read.params.length === 128);
  assert(s.text(s.tree).includes('PlayStation guest memory'), 'PS1 bytes are shown');
  console.log('PASS PS1 Inspect reads guest memory through the debugger');
  console.log('PASS PS1 MIPS debugger, verified watch hit on row 5, and GameShark controls');
})().catch(error => { console.error(error); process.exitCode = 1; });
