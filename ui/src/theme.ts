// Malory 0.8 "Bench" design system. One stylesheet, scoped to .rp8, injected once
// by the shell. It also re-dresses the legacy feature panels (rp-* classes) so the
// whole plugin shares one visual language.
//
// Signature idea: the three address spaces Malory keeps strictly separate are
// colour-coded everywhere they appear — host (sky), guest (violet), backing (amber).

export const THEME_CSS = `
.rp8 .rp-watch-stats { margin:5px 0; }
.rp8 .rp-watch-stats .rp-site { display:flex !important; align-items:center; justify-content:space-between;
  position:relative; overflow:hidden; margin:3px 0; font:11px var(--mono) !important; }
.rp8 .rp-site span { position:relative; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.rp8 .rp-site .rp-site-meter { position:absolute; inset:0 auto 0 0; background:var(--accent-soft);
  border-bottom:2px solid var(--accent); pointer-events:none; }

dialog.rp8:not(.malory-wide) {
  display:block; position:static; margin:0; padding:0; border:0; background:transparent;
  height:auto; max-height:none; overflow-y:visible;
}
/* Inset sizing fills the containing viewport even with Steam's inherited CSS zoom. */
.rp8.malory-wide {
  position:fixed !important; inset:0 !important; z-index:2147483646; margin:0; padding:16px 24px; border:0;
  width:auto !important; max-width:none !important; height:auto !important; max-height:none !important;
  min-height:0; box-sizing:border-box; background:var(--bg); color:var(--text);
  overflow:auto; overscroll-behavior:contain;
}
.rp8.malory-wide > .rp-shell { display:flex; flex-direction:column; height:100%; min-width:0; }
.rp8.malory-wide > .rp-shell > * { flex:none; }
.rp8.malory-wide > .rp-shell > .malory-columns { flex:1 0 180px; min-height:180px; grid-template-rows:minmax(0,1fr); }
.rp8.malory-wide .rp-find-summary { background:var(--raised); }
.rp8.malory-wide .malory-side > .rp-group-label { color:var(--accent); font-size:13px; margin-bottom:10px; }
.rp8.malory-wide .rp-shell > .rp-grid-row { gap:8px; }
.rp8 .malory-columns { display:grid; grid-template-columns:minmax(0,1.25fr) minmax(0,1fr); gap:18px; }
.rp8 .malory-columns > div { min-width:0; padding:14px; border:1px solid var(--line-2);
  border-radius:10px; background:var(--surface); min-height:0; overflow:auto; scroll-padding:12px; }
.rp8 .rp-extra { display:grid; gap:5px; margin-block:6px; }
.rp8 .rp-extra input { box-sizing:border-box; width:100%; min-width:0; padding:6px; }
.rp8 .rp-register-line[data-changed='true'] { background:var(--accent-soft); box-shadow:inset 3px 0 var(--accent); }
.rp8 .rp-register-line[data-changed='true'] .rp-reg-hex { color:var(--accent); }
.rp8.malory-wide .rp-unified-results { max-height:40vh; }
.rp8.malory-wide .rp-unified-result-row { min-height:29px; }
.rp8.malory-wide .rp-disasm-insn { min-height:28px !important; }
@media (max-width:760px) {
  .rp8.malory-wide > .rp-shell { height:auto; }
  .rp8.malory-wide > .rp-shell > .malory-columns { flex:none; grid-template-columns:100%; grid-template-rows:auto; }
  .rp8 .malory-columns > div { max-height:none; }
  .rp8.malory-wide { padding:8px; }
}

.rp8 {
  --bg: #11141c; --surface: #191e2b; --raised: #222839; --raised-2: #2b3247;
  --line: rgba(255,255,255,.07); --line-2: rgba(255,255,255,.13);
  --text: #e9ecf3; --muted: #97a0b4; --faint: #677089;
  --accent: #46c9b9; --accent-ink: #052824; --accent-soft: rgba(70,201,185,.14);
  --focus: #f1f4fa;
  --host: #7cc4ff; --host-soft: rgba(124,196,255,.13);
  --guest: #b9a4ff; --guest-soft: rgba(185,164,255,.14);
  --backing: #f0b860; --backing-soft: rgba(240,184,96,.14);
  --n3ds: #ff94b8; --n3ds-soft: rgba(255,148,184,.13);
  --ok: #7fe0a3; --warn: #f0c46a; --bad: #ff8070; --bad-soft: rgba(255,128,112,.12);
  --mono: "Fira Mono","DejaVu Sans Mono",ui-monospace,monospace;
  --r: 8px; --r-sm: 6px;
  color: var(--text); width: 100%; min-width: 0; max-width: 100%;
  box-sizing: border-box; overflow-x: hidden; font-size: 12px; line-height: 16px;
}
.rp8 *, .rp8 *::before, .rp8 *::after { box-sizing: border-box; }
.rp8 .PanelSectionRow, .rp8 .rp-row { min-width: 0 !important; max-width: 100% !important; }

/* ---------- Section bar (L1 / R1) ---------- */
.rp8 .rp-sections { display: grid; grid-template-columns: 22px repeat(4, minmax(0,1fr)) 22px; align-items: stretch;
  gap: 3px; margin: 0 0 8px; padding: 3px; background: var(--surface); border-radius: 10px; border: 1px solid var(--line); }
.rp8 .rp-bumper { display: flex; align-items: center; justify-content: center; font: 600 8px/1 var(--mono);
  color: var(--faint); letter-spacing: .02em; }
.rp8 .rp-sections .rp-section-btn,
.rp8 .rp-sections .rp-section-btn {
  display: flex !important; flex-direction: column !important; align-items: center !important; justify-content: center !important;
  gap: 2px; min-width: 0 !important; width: 100% !important; height: 42px !important; min-height: 42px !important;
  padding: 3px 1px !important; margin: 0 !important; border-radius: 7px !important; border: 0 !important;
  background: transparent !important; color: var(--muted) !important; font-size: 10px !important; line-height: 12px !important;
  box-shadow: none !important; }
.rp8 .rp-sections .rp-section-btn svg { width: 17px; height: 17px; }
.rp8 .rp-sections .rp-section-btn[aria-current='true'] { background: var(--raised) !important; color: var(--text) !important; }
.rp8 .rp-sections .rp-section-btn[aria-current='true'] svg { color: var(--accent); }
.rp8 .rp-sections .rp-section-btn.gpfocus { background: var(--focus) !important; color: var(--bg) !important; }
.rp8 .rp-sections .rp-section-btn.gpfocus svg { color: var(--bg) !important; }

/* ---------- Context strip ---------- */
.rp8 .rp-context { display: grid; grid-template-columns: 26px minmax(0,1fr) auto; align-items: center; gap: 8px;
  padding: 6px 8px; margin: 0 0 8px; border-radius: var(--r); background: var(--surface); border: 1px solid var(--line); }
.rp8 .rp-context.gpfocus, .rp8 .rp-context:focus-within { border-color: var(--focus); background: var(--raised); }
.rp8 .rp-context-icon { width: 26px; height: 26px; border-radius: 6px; overflow: hidden; background: var(--bg);
  display: flex; align-items: center; justify-content: center; color: var(--bad); }
.rp8 .rp-context-icon img { width: 26px; height: 26px; }
.rp8 .rp-context-title { min-width: 0; font-weight: 600; font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.rp8 .rp-context-sub { font-size: 10px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.rp8 .rp-context-sub.off { color: var(--bad); }
.rp8 .rp-pid { font: 600 10px/1 var(--mono); padding: 4px 6px; border-radius: 5px; background: var(--host-soft); color: var(--host); white-space: nowrap; }
.rp8 .rp-pid.none { background: var(--raised); color: var(--faint); }

/* ---------- Segmented control (L2 / R2) ---------- */
.rp8 .rp-seg { display: grid; align-items: center; gap: 3px; margin: 0 0 5px; min-width: 0; }
.rp8 .rp-seg-track { display: grid; gap: 2px; padding: 2px; border-radius: 8px; background: var(--bg); border: 1px solid var(--line); min-width: 0; }
.rp8 .rp-seg.dense .rp-seg-btn { font-size: 10.5px !important; padding: 0 1px !important; }
.rp8 .rp-seg-hint { font: 600 8px/1 var(--mono); color: var(--faint); text-align: center; }
.rp8 .rp-seg .rp-seg-btn, .rp8 .rp-seg .rp-seg-btn {
  min-width: 0 !important; width: 100% !important; height: 24px !important; min-height: 24px !important; max-height: 24px !important;
  padding: 0 3px !important; margin: 0 !important; border: 0 !important; border-radius: 6px !important; box-shadow: none !important;
  background: transparent !important; color: var(--muted) !important; font-size: 10.5px !important; line-height: 24px !important;
  white-space: nowrap !important; overflow: hidden !important; text-overflow: ellipsis !important; }
.rp8 .rp-seg .rp-seg-btn[aria-pressed='true'] { background: var(--raised-2) !important; color: var(--text) !important; font-weight: 600; }
.rp8 .rp-seg .rp-seg-btn.space-host[aria-pressed='true'] { background: var(--host-soft) !important; color: var(--host) !important; }
.rp8 .rp-seg .rp-seg-btn.space-guest[aria-pressed='true'] { background: var(--guest-soft) !important; color: var(--guest) !important; }
.rp8 .rp-seg .rp-seg-btn.space-backing[aria-pressed='true'] { background: var(--backing-soft) !important; color: var(--backing) !important; }
.rp8 .rp-seg .rp-seg-btn.space-3ds[aria-pressed='true'] { background: var(--n3ds-soft) !important; color: var(--n3ds) !important; }
.rp8 .rp-seg .rp-seg-btn.gpfocus { background: var(--focus) !important; color: var(--bg) !important; }

/* ---------- Buttons ---------- */
.rp8 .rp-btn, .rp8 .rp-btn {
  display: flex !important; align-items: center !important; justify-content: center !important; gap: 5px;
  min-width: 0 !important; width: 100% !important; height: 26px !important; min-height: 26px !important; max-height: none !important;
  margin: 0 !important; padding: 0 6px !important; border-radius: 6px !important; border: 1px solid var(--line-2) !important;
  background: var(--raised) !important; color: var(--text) !important; box-shadow: none !important;
  font-size: 10.5px !important; line-height: 13px !important; font-weight: 500;
  white-space: nowrap !important; overflow: hidden !important; text-overflow: ellipsis !important; }
.rp8 .rp-plan-box { margin:6px 0; padding:7px; border-radius:6px; background:var(--surface); border:1px solid var(--line-2); }
.rp8 .rp-plan-line { font-size:11px; line-height:1.4; overflow-wrap:anywhere; white-space:normal; padding:2px 0; }
.rp8 .rp-plan-new { color:var(--accent); }
.rp8 .rp-plan-warning { border-left:2px solid #efb575; padding-left:6px; font-size:11px; color:#ffce94; }
.rp8 .rp-cave-flow { display:grid; gap:4px; min-width:0; }
.rp8 .rp-unity .rp-btn {
  white-space: normal !important; height: auto !important; padding: 6px !important;
  overflow-wrap: anywhere; word-break: break-word; }
.rp8 .rp-btn.primary { background: var(--accent) !important; color: var(--accent-ink) !important; border-color: transparent !important; font-weight: 700; }
.rp8 .rp-btn.quiet { background: transparent !important; color: var(--muted) !important; }
.rp8 .rp-btn.danger { background: var(--bad-soft) !important; color: var(--bad) !important; border-color: rgba(255,128,112,.35) !important; }
.rp8 .rp-btn.tall { height: 32px !important; min-height: 32px !important; font-size: 11.5px !important; }
.rp8 .rp-btn[aria-pressed='true'] { background: var(--accent-soft) !important; color: var(--accent) !important; border-color: rgba(70,201,185,.45) !important; }
.rp8 .rp-btn.gpfocus { background: var(--focus) !important; color: var(--bg) !important; border-color: var(--focus) !important; }
.rp8 .rp-btn[disabled], .rp8 .rp-btn.Disabled, .rp8 .rp-btn[aria-disabled='true'] { opacity: .38 !important; }
.rp8 .rp-grid { display: flex; flex-direction: column; gap: 4px; min-width: 0; width: 100%; margin: 0 0 5px; }
.rp8 .rp-grid-row { display: grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap: 4px; min-width: 0; }
.rp8 .rp-grid-row.three { grid-template-columns: repeat(3, minmax(0,1fr)); }
.rp8 .rp-grid-row.four { grid-template-columns: repeat(4, minmax(0,1fr)); }
.rp8 .rp-grid-row > .rp-cell:only-child { grid-column: 1 / -1; }
.rp8 .rp-cell { min-width: 0; }

/* ---------- Surfaces & text ---------- */
.rp8 .rp-card > .rp-grid:last-child, .rp8 .rp-card > .rp-note:last-child { margin-bottom: 0; }
.rp8 .rp-card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--r); padding: 7px; margin: 0 0 6px; min-width: 0; }
.rp8 .rp-card.flush { padding: 0; overflow: hidden; }
.rp8 .rp-group-label { display: flex; align-items: center; gap: 6px; font-size: 10.5px; font-weight: 600; color: var(--muted); margin: 7px 2px 4px; }
.rp8 .rp-group-label::after { content: ''; flex: 1; height: 1px; background: var(--line); }
.rp8 .rp-note { font-size: 10px; line-height: 13px; color: var(--muted); overflow-wrap: anywhere; margin: 3px 2px 5px; }
.rp8 .rp-status { display: flex; gap: 7px; align-items: flex-start; font-size: 10.5px; line-height: 14px; padding: 5px 8px; border-radius: var(--r-sm);
  background: var(--raised); color: var(--text); margin: 0 0 6px; overflow-wrap: anywhere; }
.rp8 .rp-status::before { content: ''; flex: 0 0 6px; height: 6px; margin-top: 5px; border-radius: 50%; background: var(--muted); }
.rp8 .rp-status.busy::before { background: var(--accent); animation: rp8pulse 1s ease-in-out infinite; }
.rp8 .rp-status.ok::before { background: var(--ok); }
.rp8 .rp-status.bad { background: var(--bad-soft); } .rp8 .rp-status.bad::before { background: var(--bad); }
@keyframes rp8pulse { 50% { opacity: .25; } }
@keyframes rpMarkPulse { 50% { opacity: .45; } }
@media (prefers-reduced-motion: reduce) { .rp8 .rp-status.busy::before { animation: none; } }
.rp8 .rp-mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
.rp8 .rp-kv { display: grid; grid-template-columns: auto minmax(0,1fr); gap: 3px 10px; font-size: 11px; }
.rp8 .rp-kv dt { color: var(--muted); } .rp8 .rp-kv dd { margin: 0; font-family: var(--mono); text-align: right; overflow-wrap: anywhere; }

/* ---------- Address-space chips ---------- */
.rp8 .rp-as { display: inline-flex; align-items: center; gap: 4px; padding: 2px 6px; border-radius: 5px; font: 600 10px/14px var(--mono); white-space: nowrap; }
.rp8 .rp-as::before { content: ''; width: 6px; height: 6px; border-radius: 2px; background: currentColor; }
.rp8 .rp-as.host { color: var(--host); background: var(--host-soft); }
.rp8 .rp-as.guest { color: var(--guest); background: var(--guest-soft); }
.rp8 .rp-as.backing { color: var(--backing); background: var(--backing-soft); }
.rp8 .rp-as.n3ds { color: var(--n3ds); background: var(--n3ds-soft); }
.rp8 .rp-legend { display: flex; flex-wrap: wrap; gap: 4px; margin: 0 0 8px; }

/* ---------- Screen header (sheets) ---------- */
.rp8 .rp-sheet-head { display: grid; grid-template-columns: 58px minmax(0,1fr); gap: 8px; align-items: center; margin: 0 0 8px; }
.rp8 .rp-sheet-title { font-size: 14px; font-weight: 700; line-height: 18px; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.rp8 .rp-sheet-sub { font-size: 10px; color: var(--muted); }
.rp8 .rp-hero { padding: 10px; border-radius: var(--r); margin: 0 0 8px; border: 1px solid var(--line);
  background: linear-gradient(160deg, var(--raised) 0%, var(--surface) 70%); }
.rp8 .rp-hero-value { font: 700 22px/26px var(--mono); font-variant-numeric: tabular-nums; margin: 6px 0 2px; overflow-wrap: anywhere; }
.rp8 .rp-hero-meta { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; font-size: 10px; color: var(--muted); }
.rp8 .rp-flag { display: inline-block; padding: 1px 6px; border-radius: 4px; font-size: 10px; font-weight: 600; background: var(--accent-soft); color: var(--accent); }
.rp8 .rp-flag.off { background: var(--raised); color: var(--faint); }

/* ---------- Scroll regions ---------- */
.rp8 .rp-scroll { max-height: clamp(240px, calc(100dvh - 300px), 470px); overflow-y: auto; overflow-x: hidden;
  overscroll-behavior: contain; scrollbar-width: thin; min-width: 0; padding-bottom: 10px; }

/* =====================================================================
   Legacy feature panels re-dressed in the Bench language
   ===================================================================== */

/* Upstream type selector (SwitchButtons) → compact chips */
.rp8 .switch-buttons { margin: 0 0 8px !important; padding: 2px !important; gap: 2px; background: var(--bg) !important;
  border: 1px solid var(--line); border-radius: 8px; }
.rp8 .switch-buttons :is(.DialogButton,button,[role='button']) { height: 26px !important; border: 0 !important; border-radius: 6px !important;
  font: 600 10px/26px var(--mono) !important; color: var(--muted) !important; background: transparent !important; }
.rp8 .switch-buttons :is(.DialogButton,button,[role='button'])[disabled], .rp8 .switch-buttons :is(.DialogButton,button,[role='button']).Disabled { opacity: 1 !important; background: var(--raised-2) !important; color: var(--text) !important; }
.rp8 .switch-buttons :is(.DialogButton,button,[role='button']).gpfocus { background: var(--focus) !important; color: var(--bg) !important; }

/* Upstream scan results */
.rp8 .scan-results-header { color: var(--muted); }
.rp8 .pagination { color: var(--muted); }

/* Tools (debugger / library) */
.rp8 .rp-tools { max-height: none !important; overflow: visible !important; padding-bottom: 4px !important; }
.rp8 .rp-tools .PanelSectionRow { margin: 0 0 6px !important; padding: 0 !important; }
.rp8 .rp-sync-row { display: grid; grid-template-columns: minmax(0,1fr) minmax(0,1fr); gap: 6px; }
.rp8 .rp-tools-pid { font: 10px/14px var(--mono); color: var(--faint); margin: 4px 2px 0; }
.rp8 .rp-tools-status { font-size: 11px; line-height: 15px; padding: 7px 9px; border-radius: var(--r-sm); background: var(--raised); overflow-wrap: anywhere; margin: 0 0 8px; }
.rp8 .rp-tools-status:empty { display: none; }
.rp8 .rp-debug-menu { display: grid; gap: 6px; margin: 0 0 8px; padding: 0 0 8px; border-bottom: 1px solid var(--line); }
.rp8 .rp-debug-title { display: none; }
.rp8 .rp-debug-titlebar { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin: 0 0 6px; }
.rp8 .rp-debug-titlebar .rp-context-title { min-width: 0; flex: 1; overflow-wrap: anywhere; margin: 0; }
.rp8 .rp-debug-refresh { flex: none; }
.rp8 .rp-disasm-mnemonic, .rp8 .rp-disasm-idea, .rp8 .rp-disasm-address, .rp8 .rp-disasm-bytes { min-width: 0; overflow-wrap: anywhere; word-break: break-word; }
.rp8 .rp-disasm-insn { padding: 6px 8px; box-sizing: border-box; overflow: hidden; max-width: 100%; }
.rp8 .rp-debug-pane { min-width: 0; }
.rp8 .rp-debug-pane-head { display: flex; align-items: center; gap: 6px; font-size: 11px; font-weight: 600; color: var(--muted); margin: 10px 2px 6px; }
.rp8 .rp-debug-pane-head::after { content: ''; flex: 1; height: 1px; background: var(--line); }
.rp8 .rp-debug-muted { font-size: 10.5px; line-height: 14px; color: var(--muted); margin: 4px 2px 6px; overflow-wrap: anywhere; }
.rp8 .rp-pointer-card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--r); padding: 8px; margin: 0 0 8px; min-width: 0; }
.rp8 .rp-pointer-header { display: flex; justify-content: space-between; gap: 6px; font-size: 11.5px; line-height: 15px; overflow-wrap: anywhere; }
.rp8 .rp-pointer-header span { font-size: 10px; color: var(--muted); flex-shrink: 0; }
.rp8 .rp-pointer-code { font: 10.5px/15px var(--mono); color: var(--host); overflow-wrap: anywhere; margin: 4px 0; }
.rp8 .rp-pointer-note { font-size: 10.5px; line-height: 14px; color: var(--muted); overflow-wrap: anywhere; }
.rp8 .rp-pointer-advanced { margin-top: 10px; padding-top: 8px; border-top: 1px solid var(--line); }
.rp8 .rp-tools pre, .rp8 pre { font: 10px/14px var(--mono) !important; color: var(--muted); background: var(--bg); border-radius: var(--r-sm);
  padding: 7px; white-space: pre-wrap; overflow-wrap: anywhere; overflow-x: hidden; max-width: 100%; }
.rp8 .rp-register-list { font: 9.5px/15px var(--mono); font-variant-numeric: tabular-nums; max-height: 220px; overflow-y: auto; overflow-x: hidden; }
.rp8 .rp-register-line { display: flex; flex-wrap: nowrap; gap: 6px; padding: 2px 0; border-bottom: 1px solid var(--line); white-space: nowrap; overflow: hidden; }
.rp8 .rp-register-line strong { flex: 0 0 34px; color: var(--guest); }
.rp8 .rp-register-line span { flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; }
.rp8 .rp-hit-reg-controls { margin-top: 6px; }
.rp8 .rp-hit-reg-panel { margin-top: 5px; padding: 5px 7px; border: 1px solid var(--line); border-radius: var(--r-sm); background: var(--bg); }
.rp8 .rp-hit-reg-pager { display: flex; justify-content: center; gap: 8px; align-items: center;
  margin: 7px 0 0; padding-top: 5px; border-top: 1px solid var(--line); }
.rp8 .rp-hit-reg-count { flex: 0 0 auto; color: var(--faint); text-align: center; font: 9px/14px var(--mono); white-space: nowrap; }
.rp8 .rp-hit-reg-pager .rp-hit-page-btn { display: inline-flex !important; align-items: center !important;
  justify-content: center !important; width: 68px !important; height: 22px !important;
  min-width: 0 !important; min-height: 22px !important; max-height: 22px !important;
  margin: 0 !important; padding: 0 5px !important; border: 1px solid var(--line) !important;
  border-radius: 5px !important; background: transparent !important; color: var(--muted) !important;
  box-shadow: none !important; font: 10px/20px var(--mono) !important; }
.rp8 .rp-hit-reg-pager .rp-hit-page-btn.gpfocus { background: var(--focus) !important;
  color: var(--bg) !important; border-color: var(--focus) !important; }
.rp8 .rp-hit-reg-pager .rp-hit-page-btn[disabled], .rp8 .rp-hit-reg-pager .rp-hit-page-btn.Disabled {
  opacity: .3 !important; }
.rp8 .rp-hit-reg-panel .rp-register-list { display: block; max-height: none; overflow: visible; }
.rp8 .rp-hit-reg-panel .rp-hit-reg-head, .rp8 .rp-hit-reg-panel .rp-register-line { display: grid; grid-template-columns: 34px minmax(84px, 0.95fr) minmax(0, 1.05fr); gap: 5px; align-items: start; }
.rp8 .rp-hit-reg-panel .rp-hit-reg-head { color: var(--muted); font: 9px/14px var(--mono); border-bottom: 1px solid var(--line); padding: 0 0 3px; }
.rp8 .rp-hit-reg-panel .rp-register-line { padding: 3px 0; white-space: normal; }
.rp8 .rp-hit-reg-panel .rp-register-line strong { flex: none; }
.rp8 .rp-hit-reg-panel .rp-register-line span { flex: none; overflow: visible; white-space: normal; text-overflow: clip; overflow-wrap: anywhere; }
.rp8 .rp-hit-reg-panel.rp-register-editable .rp-register-line { grid-template-columns: 30px minmax(75px,.9fr) minmax(0,1fr) 41px; }
.rp8 .rp-hit-reg-panel.rp-register-editable .rp-hit-reg-head { grid-template-columns: 30px minmax(75px,.9fr) minmax(0,1fr) 41px; }
.rp8 .rp-hit-reg-panel .rp-reg-edit-btn { width: 40px !important; min-width: 0 !important;
  height: 22px !important; min-height: 22px !important; max-height: 22px !important;
  padding: 0 2px !important; border: 1px solid var(--line) !important; border-radius: 4px !important;
  background: transparent !important; color: var(--muted) !important; font: 10px/20px var(--mono) !important; }
.rp8 .rp-register-actions { display: flex; justify-content: flex-end; gap: 6px; margin-top: 6px; }
.rp8 .rp-register-actions button { width: auto !important; min-width: 0 !important; height: 23px !important;
  min-height: 23px !important; padding: 2px 8px !important; font-size: 10px !important; background: transparent !important; }
.rp8 .rp-x86-a64-hint { font: 10px/13px var(--mono); color: var(--guest); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin: 0 2px 6px; padding-left: 6px; border-left: 2px solid var(--guest-soft); }
.rp8 .rp-arm64-instructions { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.rp8 .rp-arm64-row { min-width: 0; padding: 2px 0; border-bottom: 1px solid var(--line); }
.rp8 .rp-arm64-detail, .rp8 .rp-debug-instruction .rp-debug-muted { background: var(--guest-soft); border-radius: var(--r-sm); padding: 7px; box-sizing: border-box; min-width: 0; overflow: hidden; }
.rp8 .rp-debug-instruction { padding: 3px 0; border-bottom: 1px solid var(--line); }
.rp8 .rp-debug-hit { padding: 3px 0; border-top: 1px solid var(--line); }
.rp8 .rp-arm64-row .rp-action :is(.DialogButton,button,[role='button']), .rp8 .rp-debug-instruction .rp-action :is(.DialogButton,button,[role='button']) {
  font-family: var(--mono) !important; justify-content: flex-start !important; text-align: left !important; }

/* Legacy action buttons (Act / ActionGrid / NativeActionGrid) */
.rp8 .rp-action-grid { display: flex; flex-direction: column; gap: 6px; width: 100%; min-width: 0; margin: 0 0 6px; }
.rp8 .rp-nav-row { display: grid; grid-template-columns: repeat(2,minmax(0,1fr)); gap: 6px; min-width: 0; }
.rp8 .rp-nav-slot { min-width: 0; }
.rp8 .rp-nav-row > .rp-nav-slot:only-child { grid-column: 1 / -1; }
.rp8 .rp-action { width: 100%; min-width: 0; margin: 0 0 6px; }
.rp8 .rp-nav-slot .rp-action, .rp8 .rp-action-grid .rp-action { margin: 0; }
.rp8 .rp-action :is(.DialogButton,button,[role='button']) {
  display: flex !important; align-items: center !important; justify-content: center !important;
  min-width: 0 !important; width: 100% !important; height: auto !important; min-height: 32px !important; max-height: none !important;
  margin: 0 !important; padding: 5px 8px !important; border-radius: 7px !important; border: 1px solid var(--line-2) !important;
  background: var(--raised) !important; color: var(--text) !important; box-shadow: none !important;
  font-size: 11px !important; line-height: 14px !important; white-space: normal !important; overflow-wrap: anywhere !important; text-align: center !important; }
.rp8 .rp-action [aria-pressed='true'] { background: var(--accent-soft) !important; color: var(--accent) !important; border-color: rgba(70,201,185,.45) !important; }
.rp8 .rp-action :is(.DialogButton,button,[role='button']).gpfocus { background: var(--focus) !important; color: var(--bg) !important; border-color: var(--focus) !important; }
.rp8 .rp-action :is(.DialogButton,button,[role='button'])[disabled], .rp8 .rp-action .Disabled { opacity: .38 !important; }

/* Legacy text fields */
.rp8 .rp-field { margin: 0 0 5px !important; padding: 0 !important; min-width: 0; width: 100%; }
.rp8 .rp-field-label { display: block; font-size: 10.5px; line-height: 14px; margin: 0 2px 3px; color: var(--muted); overflow-wrap: anywhere; }
.rp8 .rp-field > div, .rp8 .rp-field > div > div { min-width: 0 !important; max-width: 100% !important; }
.rp8 .rp-field input, .rp8 .rp-field textarea, .rp8 .rp-memory-browser input, .rp8 .rp-eden-panel input {
  box-sizing: border-box !important; width: 100% !important; min-width: 0 !important; height: 28px !important; min-height: 28px !important;
  padding: 3px 8px !important; border-radius: 6px !important; background: var(--bg) !important; border: 1px solid var(--line-2) !important;
  color: var(--text) !important; font: 12px/18px var(--mono) !important; }
.rp8 .rp-field textarea { height: auto !important; }

/* Legacy compact switches (RPQuickSwitch) and sub-tab arrows */
.rp8 .rp-quick { display: grid; gap: 2px; padding: 2px; border-radius: 8px; background: var(--bg); border: 1px solid var(--line); margin: 0; }
.rp8 .rp-quick :is(.DialogButton,button,[role='button']) { height: 26px !important; min-height: 26px !important; max-height: 26px !important; border: 0 !important; border-radius: 6px !important;
  background: transparent !important; color: var(--muted) !important; font-size: 11px !important; line-height: 26px !important; padding: 0 3px !important; box-shadow: none !important; }
.rp8 .rp-quick :is(.DialogButton,button,[role='button'])[aria-pressed='true'] { background: var(--raised-2) !important; color: var(--text) !important; font-weight: 600; }
.rp8 .rp-quick :is(.DialogButton,button,[role='button']).gpfocus { background: var(--focus) !important; color: var(--bg) !important; }

/* Emulator scanners (mGBA / VBA-M / Eden) */
.rp8 .rp-mgba-panel, .rp8 .rp-eden-panel { font-size: 11px; }
.rp8 .rp-mgba-panel :is(.DialogButton,button,[role='button']), .rp8 .rp-eden-panel :is(.DialogButton,button,[role='button']) {
  border-radius: 7px !important; border: 1px solid var(--line-2) !important; background: var(--raised) !important; color: var(--text) !important; box-shadow: none !important; }
.rp8 .rp-mgba-panel :is(.DialogButton,button,[role='button']).gpfocus, .rp8 .rp-eden-panel :is(.DialogButton,button,[role='button']).gpfocus { background: var(--focus) !important; color: var(--bg) !important; }
.rp8 .rp-mgba-results, .rp8 .rp-eden-results { border-radius: var(--r); background: var(--surface); border: 1px solid var(--line) !important; }
.rp8 .rp-mgba-result, .rp8 .rp-eden-result { border-bottom: 1px solid var(--line) !important; font-family: var(--mono) !important; }
.rp8 .rp-mgba-result.gpfocus, .rp8 .rp-eden-result.gpfocus { background: var(--focus) !important; box-shadow: none !important; }
.rp8 .rp-mgba-result.gpfocus *, .rp8 .rp-eden-result.gpfocus * { color: var(--bg) !important; }

/* Memory browser */
.rp8 .rp-memory-browser { font-size: 11px; }
.rp8 .rp-memory-browser :is(.DialogButton,button,[role='button']) { border-radius: 7px !important; border: 1px solid var(--line-2) !important; background: var(--raised) !important; color: var(--text) !important; box-shadow: none !important; }
.rp8 .rp-memory-browser :is(.DialogButton,button,[role='button']).gpfocus { background: var(--focus) !important; color: var(--bg) !important; }
.rp8 .rp-memory-row { font-family: var(--mono) !important; }
.rp8 .rp-memory-byte.gpfocus { background: var(--focus) !important; color: var(--bg) !important; }

/* Shared scanner: same compact value-row presentation as Memory Browser.
   Each row is a controller-focusable item, not a full-width DialogButton. */
.rp8 .rp-find-platform { margin: -3px 3px 8px; color: var(--muted); font: 10px/14px var(--mono); overflow-wrap: anywhere; }
.rp8 .rp-find-process-box { margin: 0 0 9px; padding: 7px; background: var(--surface);
  border: 1px solid var(--line); border-radius: var(--r); min-width: 0; }
.rp8 .rp-find-process-head { display: flex; align-items: center; gap: 8px; margin: 0 1px 6px; }
.rp8 .rp-find-process-head .rp-group-label { flex: 1; margin: 0; }
.rp8 .rp-find-process-total { color: var(--faint); font: 9px/14px var(--mono); white-space: nowrap; }
.rp8 .rp-find-process-selector { display: grid !important;
  grid-template-columns: 25px minmax(0,1fr) auto 12px; align-items: center; gap: 7px;
  width: 100% !important; min-width: 0 !important; min-height: 42px !important; height: auto !important;
  margin: 0 !important; padding: 5px 7px !important; border: 1px solid var(--line-2) !important;
  border-radius: 7px !important; background: var(--raised) !important; color: var(--text) !important;
  text-align: left !important; box-shadow: none !important; }
.rp8 .rp-find-process-selector.gpfocus { background: var(--focus) !important; color: var(--bg) !important; }
.rp8 .rp-find-process-icon { display: flex; align-items: center; justify-content: center; width: 25px; height: 25px;
  border-radius: 6px; background: var(--guest-soft); color: var(--guest); font-size: 16px; }
.rp8 .rp-find-process-detail { display: flex; flex-direction: column; min-width: 0; gap: 2px; }
.rp8 .rp-find-process-name { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  font-size: 11.5px; font-weight: 600; line-height: 15px; }
.rp8 .rp-find-process-sub { color: var(--muted); font: 9.5px/12px var(--mono); min-width: 0;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.rp8 .rp-find-process-selector.gpfocus .rp-find-process-sub,
.rp8 .rp-find-process-selector.gpfocus .rp-find-process-icon { color: var(--bg) !important; }
.rp8 .rp-find-process-caret { grid-column: 4; color: var(--muted); font-size: 12px; }
.rp8 .rp-find-process-bound { padding: 3px 5px; border-radius: 4px; color: var(--ok);
  background: rgba(127,224,163,.12); font: 600 9px/1 var(--mono); white-space: nowrap; }
.rp8 .rp-find-process-list { display: flex; flex-direction: column; gap: 2px; max-height: 144px;
  overflow-y: auto; overflow-x: hidden; scrollbar-width: thin; margin: 5px 0 2px; padding: 3px;
  border: 1px solid var(--line); border-radius: 6px; background: var(--bg); }
.rp8 .rp-find-process-option { display: flex !important; align-items: center !important; gap: 6px;
  min-width: 0 !important; min-height: 29px !important; margin: 0 !important; padding: 3px 6px !important;
  border: 1px solid transparent !important; border-radius: 5px !important; background: transparent !important;
  color: var(--text) !important; font-size: 10.5px !important; text-align: left !important; box-shadow: none !important; }
.rp8 .rp-find-process-option[aria-selected='true'] { background: var(--accent-soft) !important; border-color: var(--line-2) !important; }
.rp8 .rp-find-process-option.gpfocus { background: var(--focus) !important; color: var(--bg) !important; }
.rp8 .rp-find-process-option-name { flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.rp8 .rp-find-process-option-pid { color: var(--muted); font: 9px/1 var(--mono); white-space: nowrap; }
.rp8 .rp-find-process-warning { color: var(--warn); font: 10px/13px var(--mono); margin: 5px 2px; }
.rp8 .rp-find-process-actions { display: grid; grid-template-columns: minmax(0,1fr) 80px; align-items: center;
  gap: 6px; min-width: 0; margin-top: 6px; }
.rp8 .rp-picker-actions { grid-template-columns: 72px minmax(0,1fr); margin-bottom: 4px; }
.rp8 .rp-unified-find .rp-seg-btn[aria-pressed='true']:not(.gpfocus):not(:focus-visible) {
  box-shadow: inset 0 -2px var(--accent) !important; color: var(--text) !important;
}
.rp8 .rp-find-process-actions .rp-btn.quiet { background: var(--raised) !important; }
.rp8 .rp-compact .rp-btn { height: 26px !important; min-height: 26px !important; font-size: 11px !important; padding: 0 4px !important; border-radius: 6px !important; }
.rp8 .rp-compact .rp-btn.primary { height: 28px !important; min-height: 28px !important; }
.rp8 .rp-compact .rp-seg .rp-seg-btn { height: 22px !important; min-height: 22px !important; max-height: 22px !important; line-height: 22px !important; }
.rp8 .rp-compact .rp-grid { gap: 3px; margin-bottom: 4px; }
.rp8 .rp-compact .rp-grid-row { gap: 3px; }
.rp8 .rp-compact .rp-group-label { margin-top: 3px; margin-bottom: 2px; }
.rp8 .rp-compact .rp-card { padding: 5px; margin-bottom: 4px; }
.rp8 .rp-find-head { display: flex; align-items: center; gap: 7px; padding: 0 0 5px 2px; margin: 0 0 6px; border-bottom: 1px solid var(--line); min-width: 0; }
.rp8 .rp-find-chip { flex: 0 0 auto; padding: 2px 6px; border-radius: 4px; background: var(--raised); color: var(--accent); font: 600 10px/14px var(--sans, inherit); }
.rp8 .rp-find-head-text { flex: 1 1 auto; min-width: 0; }
.rp8 .rp-find-head-title { font-weight: 600; font-size: 12px; line-height: 15px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.rp8 .rp-find-head-sub { color: var(--muted); font-size: 10px; line-height: 13px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.rp8 .rp-find-head .rp-btn { width: auto !important; flex: 0 0 auto; padding: 0 9px !important; height: 22px !important; min-height: 22px !important; }
.rp8 .rp-find-summary { display: flex; flex: 1 1 auto; min-width: 0; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 4px; font-size: 11px; line-height: 15px; color: var(--text); background: var(--surface); border-radius: var(--r-sm); padding: 4px 6px; margin: 0; }
.rp8 .rp-find-summary strong { color: var(--accent); font-variant-numeric: tabular-nums; font-weight: 600; }
.rp8 .rp-find-hint { font-size: 9.5px; color: var(--faint); text-align: right; padding: 3px 7px 4px; }
.rp8 .rp-find-selected-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; margin: 0 0 4px; font-size: 11px; font-weight: 600; min-width: 0; }
.rp8 .rp-find-selected-head > span { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.rp8 .rp-find-selected-head .rp-btn { width: auto !important; flex: 0 0 auto; height: 22px !important; min-height: 22px !important; }
.rp8 .rp-unified-result-bits { margin-left: 5px; padding: 0 3px; border-radius: 3px; background: var(--raised); color: var(--muted); font-size: 8.5px; vertical-align: 1px; }
.rp8 .rp-runbar-wrap, .rp-runbar-wrap { position: sticky; top: 0; z-index: 6; margin: 0 0 6px; padding: 4px 0; background: var(--bg, #0b1016); }
.rp8 .rp-runbar, .rp-runbar { display: grid; gap: 3px; min-width: 0; }
.rp8 .rp-runbar .rp-btn, .rp-runbar .rp-btn { height: 26px !important; min-height: 26px !important; font-size: 10.5px !important; padding: 0 2px !important; }
.rp8 .rp-runbar-note, .rp-runbar-note { font-size: 9.5px; color: var(--muted); margin-top: 3px; }
.rp8 .rp-code-pager-edge, .rp-code-pager-edge { margin: 3px 0; }
.rp8 .rp-code-pager-edge .rp-btn, .rp-code-pager-edge .rp-btn { height: 24px !important; min-height: 24px !important; }
.rp-mem2 .rp-mem-addr { display: grid; grid-template-columns: 46px minmax(0,1fr) 46px 40px; gap: 4px; margin: 0 0 6px; min-width: 0; }
.rp-mem2 .rp-mem-addr input { text-align: center; font-family: var(--mono, monospace) !important; font-weight: 600; }
.rp-mem2 .rp-mem-chips { display: grid; grid-template-columns: repeat(5, minmax(0,1fr)); gap: 3px; margin: 0 0 6px; }
.rp-mem2 .rp-mem-chip { min-width: 0 !important; height: 24px !important; min-height: 24px !important; padding: 0 !important; border-radius: 12px !important;
  font-size: 10.5px !important; background: transparent !important; border: 1px solid var(--line-2, #2a3644) !important; color: var(--muted, #9aa8b6) !important; }
.rp-mem2 .rp-mem-chip[aria-pressed='true'] { background: var(--accent-soft, #10283d) !important; border-color: var(--accent, #1a9fff) !important; color: var(--text, #e6edf3) !important; font-weight: 600; }
.rp-mem2 .rp-mem-chip.gpfocus { background: var(--focus, #fff) !important; color: var(--bg, #000) !important; }
.rp-mem2 .rp-mem-more { padding: 5px; margin: 0 0 6px; border: 1px solid var(--line, #1d2733); border-radius: 8px; }
.rp-mem2 .rp-mem-info { display: flex; align-items: center; gap: 6px; font-size: 10px; color: var(--muted, #9aa8b6); margin: 0 0 4px; min-width: 0; }
.rp-mem2 .rp-mem-region { padding: 1px 6px; border-radius: 4px; background: var(--raised, #1d2733); color: var(--accent, #7cc4ff); font-weight: 600; }
.rp-mem2 .rp-mem-head { display: grid; grid-template-columns: 108px minmax(0,1fr) minmax(0,100px); gap: 4px; padding: 0 6px 2px; font-size: 9px;
  text-transform: uppercase; letter-spacing: .04em; color: var(--muted, #9aa8b6); }
.rp-mem2 .rp-mem-head > :nth-child(n+2) { text-align: right; }
.rp-mem2 .rp-mem-selected { margin: 6px 0 0; padding: 6px; border-radius: 8px; background: var(--surface, #141c26); }
.rp-mem2 .rp-mem-selected-title { font: 600 11px var(--mono, monospace); margin: 0 0 5px; overflow-wrap: anywhere; }
.rp-lib .rp-lib-hint { display: flex; justify-content: space-between; font-size: 10px; color: var(--muted, #9aa8b6); margin: 2px 2px 4px; }
.rp-lib .rp-lib-rows { display: flex; flex-direction: column; min-width: 0; }
.rp-lib .rp-lib-row { display: grid; grid-template-columns: minmax(0,1fr) 50px; align-items: center; gap: 8px; padding: 7px 9px;
  border-left: 3px solid transparent; border-bottom: 1px solid var(--line, #1d2733); cursor: pointer; min-width: 0; }
.rp-lib .rp-lib-row.on { border-left-color: var(--accent, #1a9fff); }
.rp-lib .rp-lib-row.gpfocus { background: var(--accent-soft, #10283d); }
.rp-lib .rp-lib-text { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
.rp-lib .rp-lib-name { font-weight: 600; font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.rp-lib .rp-lib-sub { font: 400 10px var(--mono, monospace); color: var(--muted, #9aa8b6); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.rp-lib-pill { justify-self: end; width: 44px; padding: 2px 0; text-align: center; border-radius: 10px; background: var(--raised, #1d2733);
  color: var(--muted, #9aa8b6); font: 700 9.5px var(--sans, inherit); }
.rp-lib-pill.on { background: #1f4d33; color: #3ddc84; }
.rp-lib-pill.staged { background: #4a3a14; color: #f5c451; }
.rp-lib .rp-lib-menu { margin: 6px 0; padding: 7px; border: 1px solid var(--line-2, #2a3644); border-radius: 10px; background: var(--raised-2, #182230);
  display: flex; flex-direction: column; gap: 4px; }
.rp-lib .rp-lib-menu-title { font-size: 11px; color: var(--muted, #9aa8b6); padding: 0 2px 3px; }
.rp-lib .rp-lib-menu .rp-btn { justify-content: flex-start !important; padding: 0 10px !important; height: 28px !important; min-height: 28px !important; }
.rp-lib .rp-lib-menu-row { display: grid; grid-template-columns: 1fr 1fr; gap: 4px; margin-top: 4px; }
.rp8 .rp-unified-results-head,
.rp8 .rp-unified-result-row {
  display: grid !important;
  grid-template-columns: minmax(95px, 44%) minmax(0, 1fr) minmax(0, 78px);
  align-items: center; gap: 5px; min-width: 0;
  font: 10.5px/20px var(--mono) !important;
}
.rp8 .rp-unified-results-head { height: 20px; padding: 0 7px; color: var(--muted); font-size: 9px !important; }
.rp8 .rp-unified-results-head > :nth-child(n+2) { text-align: right; }
.rp8 .rp-unified-results { display: flex; flex-direction: column; min-width: 0;
  max-height: 193px; overflow-y: auto; padding: 2px;
  border: 1px solid var(--line); border-radius: 4px; }
.rp8 .rp-unified-result-row { height: 22px; min-height: 22px; max-height: 22px;
  padding: 0 7px; border-bottom: 1px solid var(--line);
  background: transparent; border-radius: 0; cursor: default; }
.rp8 .rp-unified-result-row[aria-selected='true'] { background: var(--accent-soft); }
.rp8 .rp-unified-result-address,
.rp8 .rp-unified-result-value,
.rp8 .rp-unified-result-previous { overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }
.rp8 .rp-unified-result-address { color: var(--n3ds); }
.rp8 .rp-unified-result-value { color: #a6e5b3; font-weight: 600; text-align: right; font-variant-numeric: tabular-nums; }
.rp8 .rp-unified-result-value.changed { color: var(--warn); }
.rp8 .rp-unified-result-previous { color: var(--muted); text-align: right; font-variant-numeric: tabular-nums; }
.rp8 .rp-unified-result-row.gpfocus { background: var(--focus) !important; }
.rp8 .rp-unified-result-row.gpfocus > * { color: var(--bg) !important; }

/* Fuzzy (Unknown) scanner */
.rp8 .rp-fuzzy-scroll { max-height: none !important; overflow: visible !important; }
.rp8 .rp-fuzzy :is(.DialogButton,button,[role='button']) { border-radius: 7px !important; border: 1px solid var(--line-2) !important; background: var(--raised) !important; color: var(--text) !important; box-shadow: none !important; }
.rp8 .rp-fuzzy :is(.DialogButton,button,[role='button'])[aria-pressed='true'] { background: var(--accent-soft) !important; color: var(--accent) !important; }
.rp8 .rp-fuzzy :is(.DialogButton,button,[role='button']).gpfocus { background: var(--focus) !important; color: var(--bg) !important; }
.rp8 .rp-fuzzy .rp-fuzzy-head { font-size: 11px; font-weight: 600; color: var(--muted); }
.rp8 .rp-fuzzy .rp-fuzzy-note { font-size: 10.5px; color: var(--muted); }
.rp8 .rp-fuzzy .PanelSectionRow { margin: 0 0 6px !important; }
.rp8 .rp-fuzzy-actions { display: grid; grid-template-columns: repeat(2,minmax(0,1fr)); gap: 6px; min-width: 0; width: 100%; }
.rp8 .rp-fuzzy .rp-fuzzy-init { grid-template-columns: minmax(0,1fr) 100px !important; gap: 6px !important; align-items: stretch; margin: 0 !important; }
.rp8 .rp-fuzzy :is(.rp-fuzzy-init, .rp-fuzzy-coverage, .rp-fuzzy-reset, .rp-fuzzy-actions) :is(.DialogButton,button,[role='button']) {
  min-width: 0 !important; width: 100% !important; max-width: 100% !important; height: 32px !important; min-height: 32px !important; max-height: 32px !important;
  margin: 0 !important; padding: 0 6px !important; font-size: 11px !important; line-height: 14px !important;
  white-space: nowrap !important; overflow: hidden !important; text-overflow: ellipsis !important; }
.rp8 .rp-fuzzy .rp-fuzzy-init > div, .rp8 .rp-fuzzy .rp-fuzzy-init > div > div { min-width: 0 !important; max-width: 100% !important; margin: 0 !important; padding: 0 !important; }
.rp8 .rp-fuzzy .rp-nav-slot[data-rp-selected='true'] { outline: 1px solid var(--accent); outline-offset: -1px; border-radius: 7px; }
.rp8 .rp-fuzzy { overflow-wrap: anywhere; }
.rp8 .address-list > .address-list-content { gap: 0; background: var(--surface); border: 1px solid var(--line); border-radius: var(--r); overflow: hidden; }
.rp8 .address-list > .address-list-content > .address-item-wrap > .address-item {
  margin: 0 !important; padding: 0 8px !important; height: 27px !important; gap: 8px !important; font: 11.5px/27px var(--mono) !important;
  border-bottom: 1px solid var(--line); background: transparent !important; box-shadow: none !important; }
.rp8 .address-list .address-item > .serial { width: 18px !important; height: 16px !important; border-radius: 4px !important; font: 600 9px/16px var(--mono) !important;
  background: var(--raised) !important; color: var(--faint) !important; }
.rp8 .address-list .address-item > .address { color: var(--host); }
.rp8 .address-list .address-item > .value { color: var(--text) !important; font-variant-numeric: tabular-nums; }
.rp8 .address-list .address-item > .value.difference { color: var(--warn) !important; }
.rp8 .address-list .address-item.active { background: var(--raised-2) !important; box-shadow: inset 3px 0 0 var(--accent) !important; }
.rp8 .address-list .address-item.active > .serial { background: var(--accent) !important; color: var(--accent-ink) !important; }
.rp8 .address-list .address-item.active > .address { color: var(--text) !important; }
.rp8 .address-list .address-item .cursor { display: none !important; }
.rp8 .scan-results-header { margin: 4px 0 6px !important; font-size: 11px; color: var(--muted) !important; }
.rp8 .scan-results-header :is(.DialogButton,button,[role='button']) { height: 28px !important; min-height: 28px !important; border-radius: 7px !important;
  background: var(--raised) !important; color: var(--text) !important; border: 1px solid var(--line-2) !important; font-size: 11px !important; }
.rp8 .scan-results-header :is(.DialogButton,button,[role='button']).gpfocus { background: var(--focus) !important; color: var(--bg) !important; }
.rp8 .PanelSectionRow > :is(.DialogButton,button) { border-radius: 7px !important; background: var(--raised) !important; color: var(--muted) !important;
  border: 1px solid var(--line-2) !important; box-shadow: none !important; margin: 0 0 6px !important; }
.rp8 .PanelSectionRow > :is(.DialogButton,button).gpfocus { background: var(--focus) !important; color: var(--bg) !important; }
/* Azahar (3DS) */
.rp8 .rp-az-results { display: flex; flex-direction: column; }
.rp8 .rp-az-row {
  display: grid !important; grid-template-columns: minmax(0,1fr) auto 14px; align-items: center !important; gap: 8px;
  width: 100% !important; min-width: 0 !important; height: 28px !important; min-height: 28px !important; margin: 0 !important;
  padding: 0 9px !important; border: 0 !important; border-bottom: 1px solid var(--line) !important; border-radius: 0 !important;
  background: transparent !important; box-shadow: none !important; font: 11.5px/28px var(--mono) !important; text-align: left !important; }
.rp8 .rp-az-addr { color: var(--n3ds); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.rp8 .rp-az-val { color: var(--text); text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.rp8 .rp-az-val.changed { color: var(--warn); }
.rp8 .rp-az-flag { color: var(--faint); text-align: center; }
.rp8 .rp-az-text { color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.rp8 .rp-az-row.gpfocus { background: var(--focus) !important; }
.rp8 .rp-az-row.gpfocus * { color: var(--bg) !important; }
/* Smooth page / sub-page changes: a short fade-and-rise whenever a pane mounts (new tab, sub-tab or system).
   Nothing is hidden or delayed: content is interactive from the first frame. */
@keyframes rp-fade-in { from { opacity: 0; transform: translateY(5px); } to { opacity: 1; transform: none; } }
.rp8 .rp-fade { animation: rp-fade-in .18s ease-out both; }
.rp8 .rp-section-btn, .rp8 .rp-seg-btn, .rp8 .rp-btn, .rp8 .rp-disasm-insn {
  transition: background-color .14s ease, color .14s ease, box-shadow .14s ease, border-color .14s ease; }
@media (prefers-reduced-motion: reduce) {
  .rp8 .rp-fade { animation: none; }
  .rp8 .rp-section-btn, .rp8 .rp-seg-btn, .rp8 .rp-btn, .rp8 .rp-disasm-insn { transition: none; }
}
.rp8 .rp-tester { margin-top: 14px; padding-top: 8px; border-top: 1px solid var(--line); }
/* One disassembler interface across x86, ARM64, MIPS, ARM/Thumb and ARM11.
   The old 22px three-column rows ellipsized real instructions on the Deck.
   Keep address/opcode on the first line and use the *entire* second line for
   assembly, wrapping long operands instead of hiding them. A short
   "arm64: ret" / "x86: mov" hint sits at the right of that second line, so a
   row is never more than two lines tall. */
.rp8 .rp-disasm-rows { display: flex; flex-direction: column; gap: 3px; min-width: 0;
  max-height: none; overflow: visible; padding: 2px;   /* 10 rows show in full; Next 10 sits right under them */
  border: 1px solid var(--line); border-radius: 4px; }
.rp8 .rp-disasm-rows .rp-debug-instruction { padding: 0; border: 0; }
.rp8 .rp-disasm-insn { display: block !important; width: 100% !important; min-width: 0 !important;
  height: auto !important; min-height: 34px !important; max-height: none !important;
  margin: 0 !important; padding: 3px 6px !important; border: 1px solid var(--line-2) !important;
  border-radius: 4px !important; background: var(--raised) !important; box-shadow: none !important;
  text-align: left !important; color: var(--text) !important; font: 10px/14px var(--mono) !important;
  overflow: visible !important; white-space: normal !important; }
.rp8 .rp-disasm-cells { display: grid; grid-template-columns: minmax(0,1fr) auto;
  grid-template-areas: 'address bytes' 'mnemonic mnemonic';
  align-items: start; column-gap: 8px; row-gap: 2px; min-width: 0;
  height: auto; white-space: normal; overflow: visible; }
.rp8 :is(.rp-disasm-address,.rp-disasm-mnemonic,.rp-disasm-bytes) {
  min-width: 0; overflow: visible; text-overflow: clip; }
.rp8 .rp-disasm-address { grid-area: address; color: var(--guest); white-space: nowrap; }
.rp8 .rp-disasm-mnemonic { grid-area: mnemonic; color: #a6e5b3;
  white-space: pre-wrap; overflow-wrap: anywhere; line-height: 14px; }
.rp8 .rp-disasm-cells.has-idea { grid-template-areas: 'address bytes' 'mnemonic idea'; }
.rp8 .rp-disasm-idea { grid-area: idea; color: #a9d6ff; text-align: right;
  white-space: nowrap; min-width: 0; font: 10px/14px var(--mono); opacity: .9; }
.rp8 .rp-disasm-bytes { grid-area: bytes; opacity: .7; text-align: right;
  white-space: normal; overflow-wrap: anywhere; }
.rp8 .rp-instruction-hint { margin: 4px 0 6px; padding: 4px 7px; box-sizing: border-box;
  border-left: 2px solid var(--guest); background: var(--raised);
  color: var(--text); font: 10px/15px var(--mono); white-space: normal; overflow-wrap: anywhere; }
.rp8 .rp-instruction-hint strong { color: var(--guest); }
.rp8 .rp-disasm-insn[aria-pressed='true'] { background: rgba(48,159,136,.28) !important; }
.rp8 .rp-disasm-insn.here { box-shadow: inset 3px 0 0 var(--guest) !important; }
.rp8 .rp-disasm-insn.access { box-shadow: inset 3px 0 0 var(--ok, var(--guest)) !important; }
.rp8 .rp-disasm-insn.access .rp-disasm-mnemonic { color: var(--guest); font-weight: 600; }
.rp8 .rp-disasm-insn.hit { background: rgba(40, 193, 150, .19) !important;
  box-shadow: inset 4px 0 0 #48DFAC !important; outline: 1px solid rgba(72, 223, 172, .44) !important; }
.rp8 .rp-disasm-insn.hit .rp-disasm-mnemonic { color: #77F4CA; font-weight: 700; }
.rp8 .rp-disasm-insn.hit.gpfocus { background: var(--focus) !important; }
.rp8 .rp-disasm-insn.hit.gpfocus .rp-disasm-mnemonic { color: var(--bg) !important; }
.rp8 .rp-disasm-insn.patched .rp-disasm-mnemonic { color: var(--warn); }
.rp8 .rp-disasm-insn.gpfocus { background: var(--focus) !important; }
.rp8 .rp-disasm-insn.gpfocus * { color: var(--bg) !important; }
.rp8 .rp-gba-debug > .rp-card > .rp-context-title { margin-bottom: 6px; }
.rp8 .rp-disasm-editor { margin: 2px 0 6px; padding: 7px 8px 5px; box-sizing: border-box; min-width: 0; overflow: hidden; }
.rp8 .rp-disasm-editor > * { min-width: 0; max-width: 100%; }
.rp8 .rp-disasm-editor .rp-group-label { margin: 6px 0 4px; }
.rp8 .rp-disasm-editor .rp-btn { padding: 0 5px !important; }
.rp8 .rp-disasm-editor .rp-note, .rp8 .rp-disasm-editor .rp-pointer-note { margin: 3px 0 5px; padding: 0; overflow-wrap: anywhere; white-space: normal; }
.rp8 .rp-disasm-editor .rp-instruction-hint { margin: 0 0 5px; }
.rp8 .rp-gba-debug .rp-card.flush > .rp-grid { padding: 5px 5px 0; margin-bottom: 4px; }
.rp8 .rp-disasm-editor :is(.DialogButton,button,[role='button']) { min-height: 29px !important;
  border-radius: 7px !important; border: 1px solid var(--line-2) !important;
  background: var(--raised) !important; color: var(--text) !important; }
.rp8 .rp-disasm-editor :is(.DialogButton,button,[role='button']).gpfocus { background: var(--focus) !important; color: var(--bg) !important; }
.rp8 .rp-az-code { font: 10.5px/15px var(--mono) !important; color: var(--n3ds) !important; }
.rp8 .rp-az-game { display: grid; grid-template-columns: 40px minmax(0,1fr); gap: 9px; align-items: center; margin: 2px 0 6px; }
.rp8 .rp-az-icon { width: 40px; height: 40px; border-radius: 6px; image-rendering: auto; background: var(--raised-2); }
.rp8 .rp-az-icon.blank { display: grid; place-items: center; font: 700 10px var(--mono); color: var(--n3ds); }
.rp8 .rp-az-game-name { font-weight: 600; font-size: 12.5px; line-height: 16px; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
.rp8 .rp-az-game-meta { font: 10px/14px var(--mono); color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.rp8 .rp-az-cheat { font-family: inherit !important; }
.rp8 .rp-az-dot { text-align: center; color: var(--faint); }
.rp8 .rp-az-sure { color: var(--muted); }
.rp8 .rp-az-hitrow .rp-az-text { font-family: var(--mono); }
.rp8 .rp-disasm-insn.reported .rp-disasm-mnemonic { color: var(--muted); }
.rp8 .rp-az-dot.on { color: var(--n3ds); }
.rp8 .rp-az-cheat[aria-pressed='true'] .rp-az-text { color: var(--text); font-weight: 600; }
.rp8 .rp-az-cheat[aria-pressed='false'] .rp-az-text { color: var(--muted); }
.rp8 .rp-probe-row { padding: 4px 0; border-bottom: 1px solid rgba(255,255,255,.06); font-size: 12px; }
.rp8 .rp-probe-detail { opacity: .75; word-break: break-word; }

/* Unified Debug and Library workspace. Keep rows readable in the Deck QAM. */
.rp8 .rp-workspace { --r: 6px; --r-sm: 4px; font-size: 11px; line-height: 15px; }
.rp8 .rp-workspace .rp-btn { height: 24px !important; min-height: 24px !important;
  padding: 0 7px !important; font-size: 10.5px !important; border-radius: 4px !important; }
.rp8 .rp-workspace .rp-card { padding: 6px; margin-bottom: 5px; }
.rp8 .rp-workspace .rp-card.flush { padding: 0; }
.rp8 .rp-workspace .rp-seg { margin-bottom: 5px; }
.rp8 .rp-workspace .rp-seg-btn { min-height: 24px !important; height: 24px !important; padding: 2px 4px !important; font-size: 10.5px !important; }
.rp8 .rp-workspace .rp-note { font-size: 10px; line-height: 14px; margin: 4px 0; overflow-wrap: anywhere; }
.rp8 .rp-workspace .rp-disasm-insn { padding: 5px 6px !important; border-radius: 0 !important; min-height: 36px !important; }
.rp8 .rp-workspace .rp-disasm-address { font-size: 10px; }
.rp8 .rp-workspace .rp-disasm-mnemonic { font-size: 11px; line-height: 15px; white-space: normal; overflow-wrap: anywhere; }
.rp8 .rp-workspace .rp-disasm-bytes, .rp8 .rp-workspace .rp-disasm-idea { font-size: 9px; }
.rp8 .rp-workspace .rp-lib-row { padding: 6px; min-height: 38px; }
.rp8 .rp-workspace .rp-lib-name { font-size: 11px; }
.rp8 .rp-workspace .rp-lib-sub { font-size: 9.5px; line-height: 13px; overflow-wrap: anywhere; }
.rp8 .rp-action-menu { min-width: 0; width: 100%; margin: 3px 0; }
.rp8 .rp-action-menu-body { display: flex; flex-direction: column; gap: 4px; padding: 6px;
  margin-top: 4px; background: var(--surface); border: 1px solid var(--line-2); border-radius: 5px; }
.rp8 .rp-action-menu-body > * { min-width: 0; width: 100%; }
.rp8 .rp-action-menu-body .rp-btn { white-space: normal !important; height: auto !important; min-height: 26px !important; padding: 4px 6px !important; }
.rp8 .rp-debug-tabs { margin-bottom: 5px; }
.rp8 .rp-workspace .rp-runbar { gap: 3px; }
.rp8 .rp-workspace .rp-runbar .rp-btn { font-size: 9px !important; padding: 0 2px !important; }
.rp8 .rp-workspace .rp-runbar-wrap { margin-bottom: 5px; }
.rp8 .rp-workspace .rp-runbar-wrap > .rp-action-menu > .rp-btn { height: 20px !important; min-height: 20px !important; background: transparent !important; color: var(--muted) !important; }

.rp8 .rp-quick-actions { margin: 4px 0; }
.rp8 .rp-quick-actions .rp-grid-row { gap: 4px; margin: 0; }
.rp8 .rp-quick-actions .rp-grid { gap: 4px; margin: 0; }
.rp8 .rp-patch-footer { border-top: 1px solid var(--line-2); margin-top: 7px; padding-top: 6px; }
.rp8 .rp-patch-footer .rp-btn { width: 100% !important; }
.rp8 .rp-workspace .rp-disasm-editor { padding: 6px; border-radius: 5px; background: var(--surface); }
.rp8 .rp-workspace .rp-disasm-editor .rp-btn, .rp8 .rp-workspace .rp-quick-actions .rp-btn {
  min-height: 25px !important; height: auto !important; padding: 4px 5px !important;
  line-height: 15px !important; white-space: normal !important; overflow-wrap: anywhere;
}
.rp8 .rp-workspace .rp-disasm-editor .rp-action-menu > .rp-btn:not(.gpfocus) {
  background: transparent !important; color: var(--muted) !important;
}
.rp8 .rp-workspace .rp-disasm-editor .rp-group-label { margin: 3px 0; }
.rp8 .rp-workspace .rp-disasm-editor .rp-quick-actions .rp-btn.primary:not(.gpfocus) {
  background: var(--accent) !important; color: var(--accent-ink) !important;
}
.rp8 .rp-workspace .rp-disasm-editor .rp-quick-actions .rp-btn.danger:not(.gpfocus) {
  background: var(--bad-soft) !important; color: var(--bad) !important;
}
.rp8 .rp-workspace .rp-disasm-editor .rp-seg-btn[aria-pressed='true']:not(.gpfocus) {
  background: var(--accent-soft) !important; color: var(--accent) !important;
}

.rp8 .rp-hit-card { min-width:0; overflow-wrap:anywhere; }
.rp8 .rp-hit-card .rp-unified-result-row {
  grid-template-columns:minmax(0,36%) minmax(0,1fr) auto;
  height:auto; max-height:none; min-height:24px; padding:3px 5px;
}
.rp8 .rp-hit-card .rp-unified-result-row > span {
  white-space:normal; overflow-wrap:anywhere; line-height:15px; text-align:left;
}
.rp8 .rp-hit-card .rp-unified-result-previous { color:var(--muted); }
.rp8 .rp-hit-value { font-weight:600; margin:3px 0 5px; }
.rp8 .rp-hit-list .rp-unified-result-row.selected:not(.gpfocus) { background:var(--accent-soft); }
.rp8 .rp-hit-reg-panel > .rp-btn, .rp8 .rp-action-menu > .rp-btn,
.rp8 .rp-lib-menu > .rp-btn, .rp8 .rp-btn[aria-expanded] {
  white-space:normal !important; height:auto !important; min-height:26px !important;
  padding:4px 6px !important; line-height:15px !important; overflow-wrap:anywhere;
}
.rp8 .rp-hit-reg-panel strong { overflow-wrap:anywhere; }
.rp8 .rp-action-menu-body, .rp8 .rp-lib-menu, .rp8 .rp-hit-reg-panel {
  padding:6px; border:1px solid var(--line-2); border-radius:var(--r-sm); background:var(--bg);
}
.rp8 .rp-hit-card .rp-unified-result-row.gpfocus > span { color:var(--bg) !important; }
/* Inspect */
.rp8 .rp-mem2 { --mem-cols:minmax(0,1.15fr) minmax(0,1fr) minmax(0,1fr); container-type:inline-size; }
.rp8 .mem-title,.rp8 .mem-reading { display:flex;align-items:center;gap:8px;justify-content:space-between;margin:3px 0 8px;color:var(--muted); }
.rp8 .mem-title strong { color:var(--accent);font-size:13px; }
.rp8 .mem-title span:nth-child(2) { margin-left:auto;overflow:hidden;text-overflow:ellipsis;white-space:nowrap; }
.rp8 .mem-title span:last-child { font:10px var(--mono);border:1px solid var(--line-2);padding:2px 5px;border-radius:4px; }
.rp8 .mem-jump,.rp8 .mem-tabs,.rp8 .mem-page,.rp8 .mem-sub,.rp8 .mem-types,.rp8 .mem-bookmark {
 display:grid;grid-template-columns:minmax(0,1fr) 48px;gap:5px;margin-bottom:7px;align-items:center;
}
.rp8 .mem-jump > *,.rp8 .mem-bookmark > * {min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rp8 .mem-jump input {font:12px var(--mono)!important;}
.rp8 .mem-jump button:not(.gpfocus),.rp8 .rp-mem2 .rp-mem-chip[aria-pressed=true]:not(.gpfocus) {background:var(--accent-soft)!important;color:var(--accent)!important;border-color:var(--accent)!important}
.rp8 .mem-tabs {grid-template-columns:1.2fr .9fr 1fr 1fr}
.rp8 .mem-types {grid-template-columns:repeat(5,1fr)}
.rp8 .mem-sub {grid-template-columns:repeat(3,1fr)}
.rp8 .mem-page {grid-template-columns:1fr 1.5fr 1fr;margin-top:6px}
.rp8 .mem-bookmark {grid-template-columns:minmax(0,1fr) 32px;margin-top:5px}
.rp8 .mem-empty {padding:18px 16px;border:1px dashed var(--line-2);border-radius:9px;text-align:center;color:var(--muted)}
.rp8 .mem-empty strong {display:block;color:var(--text);font-size:13px;margin-bottom:5px}
.rp8 .mem-scroll {overflow:auto;max-height:244px;min-width:0;background:var(--bg);border-radius:7px;border:1px solid var(--line-2);scroll-padding:8px}
.rp8.malory-wide .mem-scroll {max-height:42vh}
.rp8 .rp-mem2 .rp-mem-head,.rp8 .mem-cells {grid-template-columns:var(--mem-cols);gap:4px;padding:0 6px}
.rp8 .mem-cells span:not(:first-child) {text-align:right}
.rp8 .mem-scroll .rp-memory-row,.rp8 .mem-scroll .rp-memory-byte {border:0!important;border-bottom:1px solid var(--line)!important;border-radius:0!important;min-height:26px!important;padding:0!important;background:transparent!important;font:11px var(--mono)!important}
.rp8 .mem-scroll .rp-memory-row:nth-child(even){background:var(--surface)!important}
.rp8 .mem-scroll button[aria-pressed=true]{box-shadow:inset 3px 0 var(--accent)!important;background:var(--accent-soft)!important}
.rp8 .mem-scroll button[data-changed=true]{color:var(--warn)!important}
.rp8 .mem-scroll button.gpfocus,.rp8 .mem-scroll button.gpfocus * {background:var(--focus)!important;color:var(--bg)!important}
.rp8 .mem-ascii {display:none}
.rp8 .mem-scroll > div > span:first-child {direction:rtl;text-align:left;white-space:nowrap}
.rp8 .mem-hint {text-align:center;white-space:pre-wrap;color:var(--muted)}
.rp8 .rp-mem-selected,.rp8 .rp-memory-sheet {border:1px solid var(--line-2);padding:10px;background:var(--surface);border-radius:9px}
.rp8 .mem-reading {font:11px var(--mono);overflow-wrap:anywhere}
.rp8 .mem-reading strong {font-size:15px;color:var(--accent)}
@container (max-width:320px) {
 .rp8 .rp-mem2 .rp-mem-head,.rp8 .mem-cells {grid-template-columns:minmax(0,1.3fr) minmax(0,1fr)}
 .rp8 .mem-cells span:last-child,.rp8 .rp-mem-head span:last-child {display:none}
 .rp8 .mem-scroll > div {grid-template-columns:minmax(0,1fr) repeat(8, minmax(0, 8.1%))!important}
}
@container (min-width:410px) {
 .rp8 .mem-scroll > div {grid-template-columns:1.5fr repeat(8, minmax(24px,.35fr)) 1fr!important}
 .rp8 .mem-ascii {display:block;font:10px var(--mono);color:var(--muted)}
}

.rp8 .rp-compare-actions {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:4px;margin:4px 0}
.rp8 .rp-compare-actions button {font-size:10px!important;white-space:normal!important;padding:2px 4px!important;min-height:25px!important;height:auto!important}

.rp8.malory-route {padding:clamp(40px,6vh,65px) 3vw clamp(44px,7vh,75px);}
.rp8.malory-wide .malory-single {flex:1 1 auto!important;min-height:0;overflow:auto;padding:8px 14px}
.rp8.malory-wide .malory-single .rp-mem2 {max-width:900px;margin:auto}
`;
