/** Regression for Steam's actual AddressSheet-style focus graph.
 * X must route outside Find to a Grid/Btn sheet; B must restore Find; writes
 * must leave the edit screen open for a second write without rescanning. */
const assert = require('node:assert/strict');
const { createShell, PAD } = require('./bench_harness.cjs');

const targets = ['native', 'mgba', 'vbam', 'melonds', 'duckstation', 'eden', 'azahar', 'mesen-nes'];
const pid = 2112;
const address = '0x80002000';
const initialRows = () => [{ address, value: '77' }, { address: '0x80002004', value: '77' }];

function createCase() {
  const edits = [];
  const debugCalls = [];
  let mesenConnected = true;
  const code = { rows: [{ address: '0x8009', text: 'DEC $0736,X', bytes: 'DE 36 07', offset: 9 }], next: '0x800C' };
  const live = [{ offset: 9, original: 'DE 36 07', patched: 'EA EA EA' }];
  let rows = initialRows();
  const backend = {
    malory_target: async (action, args) => {
      if (action === 'catalog') return { ok: true, result: { targets: targets.map(id => ({
        id, name: id, system: id === 'duckstation' ? 'PS1' : 'Console',
        architecture: id === 'duckstation' ? 'MIPS R3000A' : 'ARM',
        scan_modes: ['exact', 'unknown', 'xor'], unified_channels: ['scan', 'debug'],
      })) } };
      if (action === 'discover') return { ok: true, result: { processes: [{ pid, name: 'Game' }] } };
      if (action === 'bind') return { ok: true, result: { token: 'bound-' + args.target, pid } };
      if (action === 'release') return { ok: true, result: {} };
      if (action === 'request') {
        if (args.target === 'mesen-nes' && args.channel === 'debug') {
          debugCalls.push(args);
          if (args.command === 'start') mesenConnected = true;
          const result = { status: { connected: mesenConnected }, start: { connected: true, reloaded: false },
            arm: { state: 'armed' },
            poll: { state: 'hit', pc: '8009', address: '0736', opcode: 'DE', code,
              before: '16', value: '15', a: '49', x: '00', y: '00', sp: 'FD', ps: '04' },
            edit: { rows: [{ ...code.rows[0], text: 'NOP', bytes: 'EA' }] },
            live: debugCalls.some(c => c.command === 'edit') ? live : [],
            patches: { live, saved: [] },
            save: { live, saved: [{ id: 'p1', name: 'Patch', address: '0x00000009', original_hex: 'DE3607', patched_hex: 'EAEAEA' }] } };
          return { ok: true, result: { backend_result: result[args.command] } };
        }
        if (args.channel === 'debug') return { ok: true, result: { backend_result: {
          connected: false, emulator: args.target, state: 'disconnected',
        } } };
        if (args.command === 'status') return { ok: true, result: { game: null } };
        if (args.command === 'first' || args.command === 'page') return {
          ok: true, result: { count: rows.length, page: 1, pages: 1, rows: args.target === 'mesen-nes' ? [{ address: '0x0736', value: '77', bits: 8 }] : rows,
            backend_result: {} },
        };
        if (args.command === 'edit') {
          edits.push({ target: args.target, ...args.params });
          const index = args.target === 'native' ? args.params.indexes[0]
            : rows.findIndex(r => r.address === args.params.address);
          rows = rows.map((r, i) => i === index ? { ...r, value: args.params.value } : r);
          return { ok: true, result: { count: rows.length, page: 1, pages: 1, rows, backend_result: {} } };
        }
        if (args.command === 'resolve') return { ok: true, result: { backend_result: {
          target: { address: '0xABCD2000', pid, width: 4, value: '77' },
        } } };
      }
      return { ok: true, result: {} };
    },
  };
  return { s: createShell({ unified: true, backend }), edits, debugCalls, stopMesenScript: () => { mesenConnected = false; } };
}

const searchHit = s => s.nodes().find(n => n.props?.className === 'rp-unified-result-row');
const sheetRoot = s => s.nodes().find(n => n.type === 'Focusable' && n.props?.onCancelButton &&
  !n.props?.className);
const digitRoller = s => s.nodes().filter(n => n.component && n.type?.name === 'DigitRoller').at(-1);

async function openHits(s, target) {
  await s.settle();
  for (let i = 0; i < targets.indexOf(target); i++) s.pad(PAD.R2);
  await s.settle();
  await s.button('Bind Game (2112)').props.onClick();
  await s.settle();
  digitRoller(s).props.onChange('77'); s.update();
  await s.button('First scan').props.onClick();
  await s.settle();
  assert(searchHit(s), 'scan results are visible for ' + target);
}

(async () => {
  for (const target of targets.filter(id => id !== 'mesen-nes')) {
    const { s, edits } = createCase();
    await openHits(s, target);
    // A remains the existing inline editor, never the X action sheet.
    searchHit(s).props.onOKButton(); s.update();
    assert(s.button('Apply value'), target + ': A selects for editing');
    digitRoller(s).props.onChange('79'); s.update();
    await s.button('Apply value').props.onClick(); await s.settle();
    assert(s.button('Apply value'), target + ': A editor stays open after first write');
    assert(s.text(s.tree).includes('79'), target + ': edited value remains visible');

    searchHit(s).props.onSecondaryButton(); await s.settle();
    assert(!s.nodes().some(n => n.props?.className === 'rp-shell'),
      target + ': X uses the same top-level sheet route as native ARM address actions');
    assert(sheetRoot(s)?.props.onCancelButton, target + ': B has a sheet-level back action');
    assert(s.button('Edit value')?.props.autoFocus, target + ': first action receives Steam focus');
  await s.button('Address tools ▾').props.onClick(); await s.settle();
    assert(s.button('Find what writes') && s.button('Copy address') && s.button('Freeze') && s.button('Save to Library'),
      target + ': the unified menu (alpha.73): Edit / Freeze / Copy, Save to Library, Find what writes');
    assert(!s.button('Disassemble') && !s.button('Cheat library') && !s.button('Copy GameShark code'),
      target + ': no code or dead-end buttons on a value');
    assert(s.nodes().filter(n => n.props?.className === 'rp-grid-row').length >= 2,
      target + ': menu uses established two-column controller focus rows');
    assert(!sheetRoot(s).props.onButtonDown,
      target + ': no root-level button interceptor swallowing A/D-pad input');
    await s.button('Copy address').props.onClick(); await s.settle();
    assert(s.text(s.tree).includes('Address copied'), target + ': button activates');

    await s.button('Edit value').props.onClick(); s.update();
    assert(s.button('Write value'), target + ': edit page opens');
    digitRoller(s).props.onChange('88'); s.update();
    await s.button('Write value').props.onClick(); await s.settle();
    assert(s.button('Write value'), target + ': sheet editor remains after write');
    digitRoller(s).props.onChange('99'); s.update();
    await s.button('Write value').props.onClick(); await s.settle();
    assert.equal(edits.at(-1).value, '99', target + ': second edit writes the new amount');
    assert(s.text(s.tree).includes('99'), target + ': sheet displays updated amount');
    sheetRoot(s).props.onCancelButton(); s.update();
    assert(s.button('Edit value'), target + ': first B exits edit mode');
    sheetRoot(s).props.onCancelButton(); await s.settle();
    assert(searchHit(s), target + ': second B restores original two-result scan');
  }
  console.log('PASS seven platforms: A inline editing persists; X native sheet; D-pad Grid/Btn; two writes; B/B return');

  // alpha.73: a Find result is a value, so its menu has no Disassemble; code opens from a watch hit or Memory › Code.

  for (const target of ['mgba', 'vbam', 'melonds', 'duckstation']) {
    const { s } = createCase();
    await openHits(s, target);
    searchHit(s).props.onSecondaryButton(); s.update();
    await s.button('Find what writes').props.onClick(); await s.settle();
    assert(s.button('Start watch'), target + ': X→Find what writes opens guest Watch controls');
  }
  console.log('PASS PS1, DS, VBA-M, mGBA: X→Find what writes opens guest watchpoints');

  const { s, debugCalls, stopMesenScript } = createCase();
  await openHits(s, 'mesen-nes');
  assert(!s.button('Start Debug') && !s.button('Start watch'), 'NES Find has no debug controls');
  assert.equal(debugCalls.length, 0, 'NES Find does not call the debugger');
  searchHit(s).props.onSecondaryButton(); s.update();
  await s.button('Find what writes').props.onClick(); await s.settle();
  assert(s.button('Watch') && s.button('Code') && !s.button('Patches'), 'NES opens shared Debug pages');
  assert.deepEqual(debugCalls.map(call => call.command), ['status', 'arm']);
  assert.equal(debugCalls[1].params.address, '0x0736');
  await new Promise(resolve => setTimeout(resolve, 800));
  await s.settle();
  assert(s.text(s.tree).includes('0x8009'), 'Debug automatically displays the writer PC');
  assert(s.text(s.tree).includes('0x16 → 0x15 (22 → 21)'));
  s.nodes().find(n=>n.props?.className?.includes?.('rp-hit-instruction')).props.onClick();
  await s.settle();
  const hit = s.nodes().find(n => n.props?.className === 'rp-disasm-insn hit');
  assert(hit && s.text(hit).includes('DEC $0736,X'));
  hit.props.onClick();
  await s.settle();
  await s.button('Apply NOP').props.onClick();
  await s.settle();
  assert.equal(debugCalls.find(call => call.command === 'edit').params.offset, 9);
  assert(!s.button('Patches')); s.pad(PAD.R1); await s.settle(); s.pad(PAD.R1); await s.settle(); await s.button('Patches').props.onClick();
  await s.settle();
  await s.button('Save as patch').props.onClick();
  await s.settle();
  assert(s.button('Apply patch'));
  s.pad(PAD.L1); await s.settle(); s.pad(PAD.L1); await s.settle();
  s.button('Watch').props.onClick();
  await s.settle();
  stopMesenScript();
  await new Promise(resolve => setTimeout(resolve, 3200));
  await s.settle();
  assert(s.button('Start Debug'), 'Stopped script exposes reconnect from the same Watch page');
  assert(!s.text(s.tree).includes('0x8009'), 'Disconnected watch clears the previous hit');
  await s.button('Start Debug').props.onClick();
  await s.settle();
  assert(s.button('Start watch') && !s.button('Start watch').props.disabled, 'Watch is usable again after reconnect');
  console.log('PASS NES: Find routes to Debug, shows the hit and can reconnect after script exit');
})().catch(error => { console.error(error); process.exitCode = 1; });
