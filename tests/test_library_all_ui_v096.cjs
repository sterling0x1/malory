/** PS1 debug actions run in the common shell, with MIPS-only controls and hit highlighting. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

const commands = [];
const libCalls = [];
let connected = false;
let trace = { state: 'idle' };
const fmt = n => '0x' + n.toString(16).toUpperCase().padStart(8, '0');
const backend = {
  malory_library: async (action, args) => {
    libCalls.push({ action, args });
    if (action === 'export') return { ok: true, result: { path: '/x/bundle.json', items: 2, groups: 2 } };
    const groups = [
      { platform: 'ps1', platform_name: 'PS1', key: 'SCUS_941.54', game: 'Crash Bandicoot 2', kind: 'patches', count: 1,
        items: [{ id: 'a'.repeat(32), name: 'No store', address: '0x80001010', detail: '000082AC → 00000000', deletable: true, renamable: true }] },
      { platform: '3ds', platform_name: '3DS', key: '1', game: 'Zelda', kind: 'cheats', count: 1,
        items: [{ id: 'c', name: 'Inf hearts', address: '', detail: 'on', deletable: true, renamable: true }] }];
    return { ok: true, result: { groups: action === 'delete' ? [groups[1]] : groups, total: 2, note: 'PC note' } };
  },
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
  for (let i = 0; i < 3; i++) s.pad(PAD.R1);          // Find → Debug → Inspect → Library
  await s.settle();
  assert(!s.text(s.tree).includes('not integrated'), 'PS1 Library is no longer a placeholder');
  assert(s.button('All') && s.button('Patches'), 'Library offers Patches and All');
  await s.button('Patches').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('Patch library · 1') && s.text(s.tree).includes('No store'), 'bound game patches are listed');
  assert(s.text(s.tree).includes('debugger not connected'));
  assert(s.button('Apply all').props.disabled, 'apply needs a connected debugger');
  assert(s.button('Save applied')?.props.disabled, 'saving applied changes needs a connection');
  await s.button('All').props.onClick(); await s.settle();
  assert(libCalls.some(c => c.action === 'overview'));
  assert(s.text(s.tree).includes('2 saved items') && s.text(s.tree).includes('Crash Bandicoot 2') && s.text(s.tree).includes('Zelda'),
    'all platforms appear in one list');
  const groupRow = s.nodes().filter(n => n.props?.className?.includes?.('rp-unified-result-row'))[0];
  groupRow.props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('000082AC → 00000000'));
  const itemRow = s.nodes().filter(n => n.props?.className?.includes?.('rp-unified-result-row'))[2];
  itemRow.props.onClick(); await s.settle();
  const nameField = s.nodes().find(n => n.type === 'TextField' && n.props.placeholder === 'e.g. Infinite HP');
  assert(nameField && nameField.props.value === 'No store', 'the picked item shows its current name');
  assert(s.button('Rename').props.disabled, 'Rename waits for a changed name');
  nameField.props.onChange({ target: { value: 'Infinite HP' } }); s.update();
  await s.button('Rename').props.onClick(); await s.settle();
  const ren = libCalls.find(c => c.action === 'rename');
  assert(ren && ren.args.platform === 'ps1' && ren.args.key === 'SCUS_941.54' && ren.args.id === 'a'.repeat(32) && ren.args.name === 'Infinite HP');
  await s.button('Delete this item').props.onClick(); await s.settle();
  const del = libCalls.find(c => c.action === 'delete');
  assert(del && del.args.platform === 'ps1' && del.args.key === 'SCUS_941.54' && del.args.id === 'a'.repeat(32));
  await s.button('Export all').props.onClick(); await s.settle();
  assert(s.text(s.tree).includes('/x/bundle.json'));
  console.log('PASS Library: PS1 Patches page and the all-platform overview (list, delete, export)');
})().catch(error => { console.error(error); process.exitCode = 1; });
