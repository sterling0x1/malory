// Mesen and RetroArch use the same inline editor. Only the address mapping differs.
import { GamepadButton } from './engine.js';
import { QuickActions, PatchStep, EditorTools, Btn, Grid, Label, Note, Seg, Status } from './kit';
const h = SP_REACT.createElement;

export function ConsoleEditor({ instruction, cpu, issue: hint, live, preview, editMode, replacement, nav,
  setInstruction, selectInstruction, setPreview, setReplacement, connected, busy, error, editInstruction,
  undo, copy, saveFooter }) {
  const ready = preview?.instruction === instruction && preview.editMode === editMode && preview.replacement === replacement;
  return h(DFL.Focusable, { className: 'rp-arm64-detail rp-disasm-editor', 'flow-children': 'column',
    noFocusRing: true, onCancelButton: e => { e?.stopPropagation?.(); setInstruction(null); },
      onSecondaryButton: () => setInstruction(null),
    actionDescriptionMap: { [GamepadButton.SECONDARY]: 'Close menu' } },
    h('div', { className: 'rp-pointer-note rp-mono' }, 'Bytes ' + instruction.bytes),
    h(Label, null, 'Edit ' + cpu + ' instruction'),
    h(Seg, { label: 'Patch input format', options: [{ id: 'asm', label: 'Assembly' }, { id: 'hex', label: 'Opcode hex' }], value: editMode,
      onChange: mode => selectInstruction(instruction, mode), disabled: busy, onButtonDown: nav }),
    h(DFL.TextField, { value: replacement, disabled: busy, onChange: event => { setPreview(null); setReplacement(event.target.value); } }),
    h(QuickActions, null,
      h(PatchStep, { live, ready, disabled: !connected || busy, empty: !replacement.trim(), onNav: nav,
        preview: () => editInstruction('preview', replacement), apply: () => editInstruction('edit', preview.hex, 'hex'),
        undo: () => undo(live, true) }),
      h(Btn, { disabled: !connected || busy || !!live, onClick: () => editInstruction('edit', 'nop', 'asm') }, 'Apply NOP')),
    error && h(Status, { tone: 'bad' }, error),
    ready && h(Note, null, instruction.bytes + ' → ' + preview.hex + ' · ' + preview.text),
    live && h(Note, null, 'Undo restores this entire edit · ' + live.original + ' → ' + live.patched),
    h(EditorTools, { onNav: nav },
      h(Grid, { showAll: true },
        h(Btn, { onClick: () => copy(instruction.address) }, 'Copy address'),
        h(Btn, { onClick: () => copy(instruction.text) }, 'Copy instruction')),
      hint && h(Note, null, 'arm64: ' + hint.op + ' — ' + hint.note + ' (idea only, not patchable)')),
    live && saveFooter(live));
}
