/** RetroArch Debug (0.9.5-alpha.42): watch → verified writer + registers → Code → live NOP edit → Patches. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

const calls = [];
let polls = 0;
const code = { flags: {}, next: '0x00025E', rows: [
  { address: '0x000258', bytes: '52 79 00 FF 00 10', text: 'addq.w #$1, $ff0010.l', length: 6, edited: false },
  { address: '0x00025E', bytes: '60 F8', text: 'bra.b $258', length: 2, edited: false }] };
const backend = {
  malory_target: async (action, args) => {
    if (action === 'catalog') return { ok: true, result: { targets: ['native', 'retroarch'].map(id => ({
      id, name: id, system: 'X', scan_modes: ['exact', 'unknown'], unified_channels: ['scan'] })) } };
    if (action === 'discover') return { ok: true, result: { processes: args.target === 'retroarch'
      ? [{ pid: 77, name: 'RetroArch · genesis_plus_gx', game: { name: 'Sonic' } }] : [] } };
    if (action === 'bind') return { ok: true, result: { token: 'tok', pid: 77 } };
    if (action === 'request' && args.channel === 'debug') {
      calls.push(args.command);
      const r = {
        status: { connected: true, system: 'MD', cpu: '68000', core: 'genesis_plus_gx' },
        arm: { state: 'armed', address: '0xFF0010' },
        poll: polls++ ? { state: 'hit', address: '0xFF0010', before: '05', value: '06', pc: '0x000258',
          text: 'addq.w #$1, $ff0010.l', code, registers: { D0: '0x1', A0: '0xFF0000', PC: '0x00025E' } }
          : { state: 'armed', address: '0xFF0010' },
        code, restore: { live: [], saved: [] },
        preview: { hex: "4E714E714E71", text: "nop" },
        edit: { ...code, rows: [{ ...code.rows[0], bytes: '4E 71 4E 71 4E 71', text: 'nop', edited: true }, code.rows[1]] },
        live: calls.includes('edit') ? [{ address: '0x000258', original: '527900FF0010', patched: '4E714E714E71' }] : [],
        patches: { live: [{ address: '0x000258', original: '527900FF0010', patched: '4E714E714E71' }], saved: [] },
      }[args.command] || {};
      return { ok: true, result: { backend_result: r } };
    }
    if (action === 'request') return { ok: true, result: { backend_result: { game: { name: 'Sonic', system: 'MD', core: 'genesis_plus_gx' } } } };
    return { ok: true, result: {} };
  },
};

(async () => {
  const s = createShell({ unified: true, simple: true, backend });
  await s.settle();
  const row = s.nodes().find(n => n.type === 'DialogButton' && n.props.className === 'rp-find-process-option' && s.text(n).includes('Sonic'));
  await row.props.onClick(); await s.settle();
  s.pad(PAD.R1); await s.settle();                       // Find -> Debug
  assert(calls.includes('status'), 'Debug asks the backend for the profile: ' + s.text(s.tree).slice(0, 200));
  const field = s.nodes().find(n => n.type === 'TextField' && n.props.placeholder === '0xFF0010');
  assert(field, 'the watch field suggests a Mega Drive RAM address');
  field.props.onChange({ target: { value: '0xFF0010' } }); await s.settle();
  await s.button('Start watch').props.onClick(); await s.settle();
  await new Promise(r => setTimeout(r, 1400)); await s.settle();
  assert(s.text(s.tree).includes('Writer (verified)') && s.text(s.tree).includes('addq.w #$1, $ff0010.l'), 'verified writer shown');
  assert(s.text(s.tree).includes('0x05 → 0x06'), 'before → after value');
  assert(s.text(s.tree).includes('Registers at this hit'), 'registers captured at the write');
  await s.nodes().find(n=>n.props?.className?.includes?.('rp-hit-instruction')).props.onClick(); await s.settle();
  const insn = s.nodes().find(n => n.type === 'DialogButton' && n.props.className?.includes('rp-disasm-insn hit'));
  assert(insn, 'the writer row is marked HIT');
  await insn.props.onClick(); await s.settle();
  assert(s.button('Apply NOP'));
  await s.button('Preview code').props.onClick(); await s.settle();
  assert(!calls.includes('edit') && s.text(s.tree).includes('4E714E714E71'));
  await s.button('Apply patch').props.onClick(); await s.settle();
  assert(s.button('Undo patch') && s.button('Save as patch'));
  assert(calls.includes('edit') && s.text(s.tree).includes('Live edit verified'), 'NOP live edit');
  await s.button('Undo patch').props.onClick(); await s.settle();
  assert(calls.includes('restore') && s.button('Preview code') && !s.button('Save as patch'), 'Undo returns to the same inline editor');
  await s.button('Apply NOP').props.onClick(); await s.settle();
  assert(s.button('Undo patch'), 'direct NOP reaches the same undo action');
  assert(!s.button('Patches')); s.pad(PAD.R1); await s.settle(); s.pad(PAD.R1); await s.settle(); await s.button('Patches').props.onClick(); await s.settle();
  assert(calls.includes('patches') && s.button('Save as patch') && s.button('Undo patch'), 'Patches page lists the live edit');
  console.log('PASS RetroArch Debug: watch, verified writer, registers, code, live edit, patches');
})().catch(e => { console.error(e); process.exitCode = 1; });
