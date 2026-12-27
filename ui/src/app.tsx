import { AssemblyWindow } from './assembly';
import { TaskScope, LibraryTabs } from './kit';
// Malory 0.8 "Bench" shell.
//
// Information architecture is organised by task rather than by engine:
//   Find     – locate a value (PC exact / unknown, mGBA, VBA-M, Switch via Eden)
//   Inspect  – browse and edit memory in a named address space
//   Debug    – watchpoints, disassembly, registers (PC x86 or Switch ARM64)
//   Library  – cheats & freezes, pointer chains, patches
// L1/R1 change section everywhere; L2/R2 change the page inside a section.
// A context strip always shows which game and process every action targets.
declare const SP_REACT: any;
declare const DFL: any;

import {
  globalState, $globalState, settings, $settings, useSnapshot, Backend, Logger, InternalRouting,
  ValueTypeOptions, ValueTypeMap, IsValueValid, PlaySound, ActionSoundEffects, Trans,
  DigitRoller, ScanResults, GameProcess, ResolveAppIconURL, Settings, Disclaimer, GamepadButton,
  MaloryExtension as RX, RPMemoryBrowserV2, rpMemoryV2Cache, callable, resetEngineUiCaches,
} from './engine.js';
import { THEME_CSS } from './theme';
import { Btn, Grid, Seg, Label, Note, Status, SheetHead, TypePicker, Mark, IconFind, IconInspect, IconDebug, IconLibrary, IconGear } from './kit';
import { AddressSheet, AddressContext } from './address-sheet';
import { UnifiedAddressSheet, UnifiedAddressContext } from './unified-address-sheet';
import { AzaharFind, AzaharDebug, AzaharCheats, queueAzahar } from './azahar';
import { UnifiedFind, isSimpleFind, getUnifiedTargets, getUnifiedBinding, updateUnifiedResultAfterEdit, resetUnifiedFindState } from './unified-find.js';
import { MesenDebug, queueMesenWatch, resetMesenDebug } from './mesen-debug.js';
import { RetroDebug, queueRetroWatch, resetRetroDebug } from './retro-debug.js';
import { GbaDebug, GbaLibrary, resetGbaDebugState, readGuestMemory } from './gba-debug.js';
import { Ps3PatchLibrary, Ps3Debug, Ps3Library, queuePs3, resetPs3State, ps3Keep, ps3Trigger } from './ps3.js';
import { WiiuPatchLibrary, WiiuDebug, WiiuLibrary, queueWiiu, resetWiiuState, wiiuTrigger } from './wiiu.js';
import { GcPatchLibrary, GcDebug, GcLibrary, queueGc, resetGcState, gcTrigger } from './gc.js';
import { Ps2PatchLibrary, Ps2Debug, queuePs2, resetPs2State, ps2Trigger } from './ps2.js';
import { PspPatchLibrary, PspDebug, PspLibrary, queuePsp, resetPspState, pspKeep, pspTrigger } from './psp.js';
import { PcDebug, PcPatchLibrary, queuePc, resetPcState, pcTrigger, pcClassic } from './pc.js';
import { PcPointers, queuePcPointer, resetPcPointers } from './pc-pointers.js';
import { valueKeep, gameKey, syncValues, ValueLibrary, SHARED_KEEPER } from './values.js';
import { N64PatchLibrary, N64Debug, N64Library, n64Keep, queueN64, resetN64State } from './n64.js';
import { AllLibrary } from './library-all.js';
import { setLibraryNav } from './library-list.js';
import { resetRegisterViewerState } from './register-viewer.js';

const { Focusable, DialogButton } = DFL;
const { useState, useEffect, useMemo, useRef } = SP_REACT;
const targetAsk = callable('malory_target');

export type Section = 'find' | 'inspect' | 'debug' | 'library';
export type FindMode = 'exact' | 'unknown' | 'mgba' | 'vbam' | 'melonds' | 'eden' | 'azahar';
export type Space = 'host' | 'guest' | 'backing' | '3ds' | 'gba' | 'ps1' | 'ps3' | 'psp' | 'n64' | 'retro' | 'wiiu' | 'gc';
export type LibraryTab = 'Cheats' | 'Pointers' | 'Patches' | '3DS' | 'All';

export const SECTIONS: { id: Section; label: string; Icon: any }[] = [
  { id: 'find', label: 'Find', Icon: IconFind },
  { id: 'debug', label: 'Debug', Icon: IconDebug },
  { id: 'inspect', label: 'Inspect', Icon: IconInspect },
  { id: 'library', label: 'Library', Icon: IconLibrary },
];
export const FIND_MODES: { id: FindMode; label: string }[] = [
  { id: 'exact', label: 'Exact' }, { id: 'unknown', label: 'Unknown' },
  // melonDS is available in Unified Find; the pre-0.8 legacy emulator view has no DS adapter.
  { id: 'mgba', label: 'mGBA' }, { id: 'vbam', label: 'VBA-M' }, { id: 'eden', label: 'Switch' }, { id: 'azahar', label: '3DS' },
];
export const LIBRARY_TABS: { id: LibraryTab; label: string }[] = [
  { id: 'Cheats', label: 'Values' }, { id: 'Pointers', label: 'Pointers' }, { id: 'Patches', label: 'Patches' }, { id: '3DS', label: '3DS' },
  { id: 'All', label: 'All' },
];

/** GBA/DS/PS1 have no PC-style cheats or pointer chains: their Library is saved patches plus the all-games view. */
export const GUEST_TARGETS = ['mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2'];
export const libraryTabsFor = (target: string | undefined, classicFind = false) =>
  LIBRARY_TABS.filter(t => classicFind || !target || (target==='mesen-nes' ? ['Patches','All'].includes(t.id)
    : target==='xemu' ? ['Cheats','All'].includes(t.id)
    : t.id!=='3DS' && (t.id!=='Pointers'||target==='native')));

/** Pure navigation helpers (unit-tested in tests/test_bench_shell_v080.cjs). */
export const cycle = <T,>(list: T[], current: T, move: number): T =>
  list[(list.indexOf(current) + move + list.length) % list.length];

// Module-level cache so the shell survives Quick Access remounts within a session.
const shellCache = {
  section: 'find' as Section, findMode: 'exact' as FindMode, libraryTab: 'Cheats' as LibraryTab,
  target: 'native',
};

const handledNav = new WeakSet<any>();

/** Legacy 0.7 saved-session values → 0.8 navigation. */
export function migrateSaved(mainTab: string | undefined, emulatorTab: string | undefined, fuzzy: boolean | undefined) {
  const out: { section?: Section; findMode?: FindMode } = {};
  if (mainTab === 'find' || mainTab === 'inspect' || mainTab === 'debug' || mainTab === 'library') out.section = mainTab;
  else if (mainTab === 'tools') out.section = 'debug';
  else if (mainTab === 'search') out.section = 'find';
  else if (mainTab === 'emulator') out.section = 'find';
  const emu = emulatorTab === 'mgba' || emulatorTab === 'vbam' || emulatorTab === 'melonds' || emulatorTab === 'eden' || emulatorTab === 'azahar' ? emulatorTab : undefined;
  if (emulatorTab === 'exact' || emulatorTab === 'unknown') out.findMode = emulatorTab;
  else if (mainTab === 'emulator' && emu) out.findMode = emu;
  else if (emu && (mainTab === 'find')) out.findMode = emu;
  else if (fuzzy !== undefined && (mainTab === 'search' || !out.findMode)) out.findMode = fuzzy ? 'unknown' : 'exact';
  return out;
}

function SectionBar(props: { value: Section; onChange: (s: Section) => void; disabled: boolean; onButtonDown: (e: any) => void }) {
  return (
    <Focusable className="rp-sections" flow-children="row" navEntryPreferPosition={2} noFocusRing role="tablist" aria-label="Malory sections">
      <span className="rp-bumper" aria-hidden="true">L1</span>
      {SECTIONS.map(({ id, label, Icon }) => (
        <DialogButton key={id} className="rp-section-btn" role="tab" aria-current={id === props.value}
          disabled={props.disabled} onButtonDown={props.onButtonDown}
          onClick={() => { if (!props.disabled && id !== props.value) props.onChange(id); }}>
          <Icon />{label}
        </DialogButton>
      ))}
      <span className="rp-bumper" aria-hidden="true">R1</span>
    </Focusable>
  );
}


function ContextStrip(props: { game: any; process: any; busy: boolean; route: number; onButtonDown: (e: any) => void; target?: string; boundPid?: number; targetGame?: any }) {
  const emulator = props.target && props.target !== 'native';
  const open = () => {
    if (props.busy || !props.game || emulator) return;
    $globalState.navigation(globalState.route === InternalRouting.Main ? InternalRouting.ProcessDetails : InternalRouting.Main);
  };
  const pid = props.boundPid || (!emulator ? props.process?.PID : 0);
  const title = emulator ? props.targetGame?.name || props.targetGame?.title_id ||
    `${getUnifiedTargets().find(x => x.id === props.target)?.label || props.target} · title not identified`
    : props.game ? props.game.display_name : Trans('GAME_INACTIVE', 'No game running');
  const gameMeta = [props.targetGame?.publisher, props.targetGame?.title_id,
    props.targetGame?.product_code].filter(Boolean).join(' · ') ||
    (props.targetGame?.file ? String(props.targetGame.file).split(/[\\/]/).pop() : '');
  return (
    <Focusable className="rp-row" flow-children="row" navEntryPreferPosition={2} noFocusRing
      style={{ display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 34px', gap: 6, margin: '0 0 8px' }}>
      <Focusable className="rp-context" style={{ margin: 0 }} onOKButton={open} onClick={open} onButtonDown={props.onButtonDown}
        onCancelButton={() => { if (globalState.route === InternalRouting.Main) return false; $globalState.navigation(InternalRouting.Main); }}>
        <div className="rp-context-icon">
          {emulator && props.targetGame?.icon ? <img src={props.targetGame.icon} alt="" />
            : !emulator && props.game ? <img src={ResolveAppIconURL(props.game)} alt="" />
              : <span style={{ fontWeight: 700 }}>{emulator ? props.target === 'azahar' ? '3DS' : props.target === 'eden' ? 'NS' : props.target === 'melonds' ? 'DS' : props.target === 'duckstation' ? 'PS1' : props.target === 'pcsx2' ? 'PS2' : props.target === 'mesen-nes' ? 'NES' : props.target === 'retroarch' ? 'RA' : props.target === 'xemu' ? 'XB' : props.target === 'rpcs3' ? 'PS3' : props.target === 'ppsspp' ? 'PSP' : props.target === 'rmg' ? 'N64' : props.target === 'cemu' ? 'WiiU' : props.target === 'dolphin' ? 'GC' : 'GBA' : '▦'}</span>}
        </div>
        <div style={{ minWidth: 0 }}>
          <div className="rp-context-title">{title}</div>
          <div className={'rp-context-sub' + (props.game ? '' : ' off')}>
            {emulator ? !pid && props.targetGame ?
              (gameMeta ? gameMeta + ' · ' : '') + 'Preview · Bind this game in Find before editing'
              : gameMeta || (pid ? 'Game title unavailable · emulator PID confirmed' : 'Choose emulator process in Find')
              : !props.game ? 'Start a game to scan its memory'
              : props.process ? (props.process.Name || props.process.name || 'Game process') + ' · A to change'
                : 'A to choose the game process'}
          </div>
        </div>
        <span className={'rp-pid' + (pid ? '' : ' none')}>{pid ? `PID ${pid}` : 'No PID'}</span>
      </Focusable>
      <DialogButton className="rp-btn quiet" style={{ padding: 0 }} aria-label="Settings" onButtonDown={props.onButtonDown}
        onClick={() => $globalState.navigation(globalState.route === InternalRouting.Settings ? InternalRouting.Main : InternalRouting.Settings)}>
        <IconGear width="16" height="16" />
      </DialogButton>
    </Focusable>
  );
}

/** Exact-value scanner: type, value roller, scan actions, results. */
function ExactPanel(props: { onNav: (e: any) => void; onOpenAddress: (c: AddressContext) => void; onChangeValues: any; onRefreshValues: any }) {
  const snap = useSnapshot(globalState);
  const nextScannable = !snap.scanValueError && !!(snap.results && snap.results.Count > 0);
  const firstScannable = useMemo(() => {
    if (!snap.game || snap.scanValueError) return false;
    if (snap.results && snap.results.Count !== 0) return false;
    const n = Number(snap.scanValue);
    return !(isNaN(n) || n === 0);
  }, [snap.game, snap.scanValueError, snap.scanValue, snap.results]);
  const undoable = !!snap.results && snap.results.CanUndo;
  const resettable = !!snap.results;

  const checkValue = () => {
    if (!globalState.scanValue) { PlaySound(ActionSoundEffects.DigitRollerOut); return; }
    const invalid = !IsValueValid(globalState.scanValue, globalState.scanType);
    globalState.scanValueError = invalid;
    PlaySound(invalid ? ActionSoundEffects.DigitRollerError : ActionSoundEffects.DigitRollerOut);
  };
  const first = async () => {
    if (!globalState.game) return;
    globalState.loading = true;
    const results = await Backend.FirstScan(globalState.game.appid, globalState.scanValue, globalState.scanType, settings.ScanOption);
    globalState.loading = false;
    $globalState.setResults(results);
    PlaySound(ActionSoundEffects.FirstScan);
    Logger.debug('FirstScan', `AppID:${globalState.game.appid}`, globalState.scanValue, ValueTypeMap.get(globalState.scanType), 'Results:', results);
  };
  const next = async () => {
    if (!globalState.game || !globalState.results) return;
    globalState.loading = true;
    const results = await Backend.NextScan(globalState.scanValue);
    globalState.loading = false;
    $globalState.setResults(results);
    PlaySound(ActionSoundEffects.NextScan);
  };
  const undo = async () => {
    globalState.loading = true;
    const results = await Backend.UndoScan();
    globalState.loading = false;
    if (results !== null) $globalState.setResults(results);
    PlaySound(ActionSoundEffects.NextScan);
  };

  const count = snap.results?.Count;
  return <>
    {!nextScannable && <>
      <Label>Value type</Label>
      <DFL.PanelSectionRow>
        <TypePicker value={snap.scanType} disabled={snap.loading} onButtonDown={props.onNav}
          onChange={(t: number) => { $globalState.setScanType(t); PlaySound(ActionSoundEffects.ScanTypeChanged); }} />
      </DFL.PanelSectionRow>
    </>}
    <Label>{nextScannable ? 'Value now' : 'Value to find'}</Label>
    <DFL.PanelSectionRow>
      <DigitRoller onNavigationButton={props.onNav} value={snap.scanValue} type={snap.scanType}
        onChange={$globalState.setScanValue}
        onEnter={() => { globalState.scanValueError = false; PlaySound(ActionSoundEffects.DigitRollerIn); }}
        onLeave={checkValue} isError={snap.scanValueError} disabled={snap.loading}
        showType={nextScannable} autoFocus={true} isFullscreen={snap.footerLegendVisible} />
    </DFL.PanelSectionRow>
    <Grid cols={3} label="Scan actions">
      {nextScannable
        ? <Btn tone="primary" onClick={next} disabled={snap.loading} onButtonDown={props.onNav}>Next scan</Btn>
        : <Btn tone="primary" onClick={first} disabled={snap.loading || !firstScannable} onButtonDown={props.onNav}>First scan</Btn>}
      <Btn onClick={undo} disabled={snap.loading || !undoable} onButtonDown={props.onNav}>Undo</Btn>
      <Btn tone="quiet" onClick={() => $globalState.resetScan()} disabled={snap.loading || !resettable} onButtonDown={props.onNav}>Reset</Btn>
    </Grid>
    {snap.loading ? <Status tone="busy">Scanning…</Status>
      : snap.results && !count ? <Status tone="bad">No results. Reset and try another value or type.</Status> : null}
    <ScanResults onChangeValues={props.onChangeValues} onRefreshValues={props.onRefreshValues}
      onOpenAddressActions={props.onOpenAddress} onNavigationButton={props.onNav} />
  </>;
}

function FindSection(props: {
  mode: FindMode; setMode: (m: FindMode) => void; onNav: (e: any) => void; busy: boolean;
  fuzzyRange: string; setFuzzyRange: (r: string) => void;
  onOpenAddress: (c: AddressContext) => void; onChangeValues: any; onRefreshValues: any;
  goInspect: (space: Space, address?: string) => void;
  openEdenDebugger: (tab: string, target: any) => void;
  openAzaharDebugger: (target: { address: string; length: number; mode: string; auto: boolean }) => void;
}) {
  const snap = useSnapshot(globalState);
  const unknownActive = Boolean(RX.FuzzyCache.state?.Active);
  const body = (() => {
    if (props.mode === 'exact') {
      if (unknownActive) return <>
        <Status>An Unknown scan is active. Its candidates are kept while you look elsewhere.</Status>
        <Grid cols={2}>
          <Btn tone="primary" onClick={() => props.setMode('unknown')} onButtonDown={props.onNav}>Continue Unknown</Btn>
          <Btn onClick={async () => {
            globalState.loading = true;
            try { await Backend.ResetScan(); $globalState.resetScan(true); RX.FuzzyCache.state = null; RX.FuzzyCache.message = ''; }
            finally { globalState.loading = false; }
          }} disabled={snap.loading} onButtonDown={props.onNav}>Start Exact instead</Btn>
        </Grid>
      </>;
      return <ExactPanel onNav={props.onNav} onOpenAddress={props.onOpenAddress} onChangeValues={props.onChangeValues} onRefreshValues={props.onRefreshValues} />;
    }
    if (props.mode === 'unknown') return <div className="rp-fuzzy-scroll">
      {!unknownActive && <>
        <Label>Value type</Label>
        <DFL.PanelSectionRow>
          <TypePicker value={snap.scanType} disabled={snap.loading} onButtonDown={props.onNav}
            onChange={(t: number) => { $globalState.setScanType(t); PlaySound(ActionSoundEffects.ScanTypeChanged); }} />
        </DFL.PanelSectionRow>
      </>}
      <RX.Fuzzy range={props.fuzzyRange} onRangeChange={(next: string) => { RX.FuzzyCache.range = next; props.setFuzzyRange(next); }}
        appid={snap.game?.appid ?? 0} valueType={snap.scanType} loading={snap.loading}
        setLoading={(s: boolean) => { globalState.loading = s; }}
        onResult={(res: any) => {
          $globalState.setResults(res);
          if (res.List?.length && !globalState.changeValue) { globalState.changeValue = String(res.List[0][1]); globalState.changeValueError = false; }
        }}
        onReset={async () => { await Backend.ResetScan(); $globalState.resetScan(true); }}
        renderResults={() => <ScanResults onChangeValues={props.onChangeValues} onRefreshValues={props.onRefreshValues}
          onOpenAddressActions={props.onOpenAddress} onNavigationButton={props.onNav} />} />
    </div>;
    if (props.mode === 'azahar') return <AzaharFind onNav={props.onNav}
      goInspect={(address: string) => props.goInspect('3ds', address)} openDebugger={props.openAzaharDebugger} />;
    if (props.mode === 'eden') return <>
      <RX.Eden key="eden" onNavigationButton={props.onNav}
        onOpenMemory={(address: string) => props.goInspect('backing', address)}
        onOpenDebugger={props.openEdenDebugger} />
      <Grid cols={2}>
        <Btn tone="quiet" onClick={() => props.goInspect('guest')} disabled={snap.loading} onButtonDown={props.onNav}>Browse Switch memory</Btn>
      </Grid>
    </>;
    return <>
      <RX.Emulator key={props.mode} emulator={props.mode} onNavigationButton={props.onNav} />
      <Grid cols={2}>
        <Btn tone="quiet" onClick={() => props.goInspect('host')} disabled={snap.loading} onButtonDown={props.onNav}>Browse emulator memory</Btn>
      </Grid>
    </>;
  })();
  return <>
    <Seg options={FIND_MODES} value={props.mode} onChange={props.setMode} disabled={props.busy}
      hint={['L2', 'R2']} onButtonDown={props.onNav} label="Find mode" />
    {body}
  </>;
}

export const SPACES: { id: Space; label: string }[] = [
  { id: 'host', label: 'Host' }, { id: 'guest', label: 'Guest' }, { id: 'backing', label: 'Backing' }, { id: '3ds', label: '3DS' },
  { id: 'gba', label: 'GBA' }, { id: 'ps1', label: 'PS1' }, { id: 'ps3', label: 'PS3' }, { id: 'psp', label: 'PSP' }, { id: 'retro', label: 'RetroArch' },
  { id: 'n64', label: 'N64' }, { id: 'wiiu', label: 'Wii U' }, { id: 'gc', label: 'GC / Wii' },
];
const SPACE_HELP: Record<string, string> = {
  host: 'PC process virtual addresses (0x…). Needs the game process.',
  guest: 'Switch ARM64 guest addresses. Needs Eden GDB connected and paused.',
  backing: 'Switch physical RAM backing offsets (+0x…). Scan values live here, but ARM64 GDB requires guest virtual addresses.',
  '3ds': 'Azahar 3DS guest addresses (0x08… heap, 0x14… linear). Read live through the page table.',
  gba: 'GBA/DS guest addresses. Read-only, through the connected debugger; each read pauses the game briefly.',
  ps3: 'PS3 guest addresses (0x…). Values are big-endian. Read and edited directly while the game runs.',
  psp: 'PSP addresses (0x08800000 and up is user RAM). Read and edited directly while the game runs.',
  wiiu: 'Wii U addresses (0x10000000 and up is game memory, MEM2; 0xF4000000 is MEM1). Values are big-endian. Read and edited directly while the game runs.',
  gc: 'GameCube / Wii addresses (0x80000000 is MEM1; Wii MEM2 is 0x90000000). Values are big-endian. Read and edited directly while the game runs.',
  n64: 'N64 RAM addresses (0x80000000 and up; 0x80400000+ is the Expansion Pak). Big-endian, shown in N64 byte order. Read and edited directly while the game runs.',
  ps1: 'PlayStation addresses (0x80… cached, 0xA0… uncached). Read-only, through the connected GDB; each read pauses the game briefly.',
  retro: 'RetroArch console addresses, as Find shows them (NES 0x0000, SNES 0x7E0000, GB 0xC000, GBA 0x02000000 / 0x03000000, SMS 0xC000, Mega Drive 0xFF0000). Bytes are in console order. Read and edited directly while the game runs.',
};

function InspectSection(props: { onNav: (e: any) => void; goDebug: () => void; goAzahar: () => void; openGuestDebug: (target: string, address: string, action: string) => void; space: Space; setSpace: (s: any) => void; busy: boolean; targetBackend?: string; keepFor?: (space: string) => any }) {
  const snap = useSnapshot(globalState);
  if (props.targetBackend === 'mesen-nes')
    return <Note>Edit NES internal RAM from scan results in Find.</Note>;
  const allowed = props.targetBackend === 'native' ? SPACES.filter(x => x.id === 'host')
    : props.targetBackend === 'eden' ? SPACES.filter(x => x.id === 'guest' || x.id === 'backing')
    : props.targetBackend === 'azahar' ? SPACES.filter(x => x.id === '3ds')
    : props.targetBackend === 'rpcs3' ? SPACES.filter(x => x.id === 'ps3')
    : props.targetBackend === 'ppsspp' ? SPACES.filter(x => x.id === 'psp')
    : props.targetBackend === 'rmg' ? SPACES.filter(x => x.id === 'n64')
    : props.targetBackend === 'cemu' ? SPACES.filter(x => x.id === 'wiiu')
    : props.targetBackend === 'dolphin' ? SPACES.filter(x => x.id === 'gc')
    : props.targetBackend === 'retroarch' ? SPACES.filter(x => x.id === 'retro')
    : props.targetBackend === 'mgba' || props.targetBackend === 'vbam' || props.targetBackend === 'melonds' ? SPACES.filter(x => x.id === 'gba')
    : props.targetBackend === 'duckstation' || props.targetBackend === 'pcsx2' ? SPACES.filter(x => x.id === 'ps1')
    : SPACES.filter(x => x.id !== 'gba' && x.id !== 'ps1' && x.id !== 'ps3' && x.id !== 'psp' && x.id !== 'n64' && x.id !== 'retro' && x.id !== 'wiiu' && x.id !== 'gc');
  const guestTarget = GUEST_TARGETS.includes(props.targetBackend || '') ? props.targetBackend : '';
  return <>
    {allowed.length > 1 && <Seg options={guestTarget === 'pcsx2' ? [{id:'ps1',label:'PS2 · EE RAM'}] : allowed} value={props.space} onChange={props.setSpace} disabled={props.busy}
      hint={['L2', 'R2']} onButtonDown={props.onNav} label="Address space" itemClass={id => 'space-' + id} />}
    <RPMemoryBrowserV2 appid={snap.game?.appid ?? 0} pid={snap.process?.PID ?? 0}
      spaceHelp={guestTarget==='pcsx2'?'Read-only EE memory via PINE':SPACE_HELP[props.space]} guestSystem={guestTarget} controlledSpace={props.space} keep={props.keepFor}
      readGuest={guestTarget ? (address: string, length: number) => readGuestMemory(guestTarget, address, length) : undefined}
      onNavigationButton={props.onNav}
      onPickProcess={() => $globalState.navigation(InternalRouting.ProcessDetails)}
      onOpenTools={(space: string, address: string, action: string) => {
        if (space === '3ds') {
          queueAzahar({ address, code: action !== 'Watch', length: 4, mode: 'write', auto: false });
          RX.queueAzaharTool(action === 'Watch' ? 'Watch' : 'Code');
          props.goAzahar();
          return;
        }
        if (space === 'ps1' && props.targetBackend === 'pcsx2') { queuePs2({ address, page: action === 'Watch' ? 'watch' : 'code', length: 4 }); bumpTools(); props.goDebug(); return; }
        if (space === 'gba' || space === 'ps1') { props.openGuestDebug(guestTarget, address, action); return; }
        if (space === 'ps3') {
          queuePs3({ address, page: action === 'Watch' ? 'watch' : 'code', length: 4 });
          bumpTools();
          props.goDebug();
          return;
        }
        if (space === 'psp') {
          queuePsp({ address, page: action === 'Watch' ? 'watch' : 'code', length: 4 });
          bumpTools();
          props.goDebug();
          return;
        }
        if (space === 'wiiu') { queueWiiu({ address, page: action === 'Watch' ? 'watch' : 'code', length: 4 }); bumpTools(); props.goDebug(); return; }
        if (space === 'gc') { queueGc({ address, page: action === 'Watch' ? 'watch' : 'code', length: 4 }); bumpTools(); props.goDebug(); return; }
        if (space === 'n64') {                                       // alpha.37 Code / alpha.38 Watch
          queueN64({ address, page: action === 'Watch' ? 'watch' : 'code', length: 4 });
          bumpTools();
          props.goDebug();
          return;
        }
        if (space === 'host') queuePc({ address, page: action === 'Watch' ? 'watch' : 'code', length: 4 });
        if (space === 'host') RX.queueAddressTool(action === 'Watch' ? 'Trace' : 'Disassembler', { pid: snap.process?.PID ?? 0, address, value: '0', type: 3 });
        else RX.queueGuestMemoryTool(action, address);
        props.goDebug();
      }} />
    <Note>Malory never converts addresses between spaces; each tool names the space it expects.</Note>
  </>;
}

const resetEverythingRpc = callable('malory_reset_all');

/** Tester: put the whole plugin back to its start-up state (backend sessions AND every remembered screen). */
function TesterReset(props: { disabled: boolean; onNav: (e: any) => void; onDone: (message: string) => void }) {
  const { useState, useEffect } = SP_REACT;
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    if (!armed) return;
    const timer = setTimeout(() => setArmed(false), 4000);
    return () => clearTimeout(timer);
  }, [armed]);
  const reset = async () => {
    if (busy) return;
    if (!armed) { setArmed(true); setError(''); return; }
    setArmed(false); setBusy(true); setError('');
    try {
      // The UI is cleared even if the backend never answers (a hung emulator must not trap the user).
      const reply: any = await Promise.race([resetEverythingRpc(),
        new Promise(resolve => setTimeout(() => resolve({ ok: true, partial: ['backend (no reply in 25 s)'] }), 25000))]);
      if (reply && reply.ok === false) throw Error(String(reply.error || 'The backend could not reset'));
      try { await Backend.ResetScan(); } catch { /* the full reset above already cleared the native scan */ }
      $globalState.resetScan(true);
      resetUnifiedFindState(); resetGbaDebugState(); resetPs3State(); resetPspState(); resetPcState(); resetMesenDebug(); resetRetroDebug(); resetPcPointers(); resetN64State(); resetWiiuState(); resetGcState(); resetPs2State(); resetRegisterViewerState(); resetEngineUiCaches();
      Object.assign(shellCache, { section: 'find', findMode: 'exact', libraryTab: 'Cheats', target: 'native' });
      props.onDone(Array.isArray(reply?.partial) && reply.partial.length
        ? 'Reset done, but these did not respond: ' + reply.partial.join(', ') + '.' : 'Everything was reset.');
    } catch (e: any) {
      setError(String(e?.message || e));
    } finally { setBusy(false); }
  };
  return <div className="rp-tester">
    <Label>Reset</Label>
    <Btn tone={armed ? 'primary' : 'quiet'} disabled={props.disabled || busy} onClick={reset} onButtonDown={props.onNav}>
      {busy ? 'Resetting…' : armed ? 'Press again to reset everything' : 'Reset everything'}
    </Btn>
    {error ? <Status tone="bad">{error}</Status> : null}
    <Note>Works with no process, a closed one or a stuck one. Stops a running scan, disconnects every debugger (clearing its watches and breakpoints) and clears scans, bindings and saved screens. Code already patched into a game stays until you restore it.</Note>
  </div>;
}

/** Bumped by handoffs that must land on a freshly mounted debugger (it reads its queue on mount). */
// Bumped to remount the debugger views so they pick up an address queued for them (Library / Find / Memory "Go to
// address in Code"). alpha.27: a bump also re-renders ToolsHost; it used to be a plain counter, so from inside Debug
// (e.g. Debug › Patches) setSection('debug') changed nothing, nothing re-rendered and the jump never happened.
const toolsEpoch = { n: 0, listeners: new Set<(n: number) => void>() };
export function bumpTools() { toolsEpoch.n++; toolsEpoch.listeners.forEach(fn => fn(toolsEpoch.n)); }

function ToolsHost(props: any) {
  return <TaskScope onLibrary={(tab: LibraryTab) => { props.setLibraryTab(tab); props.setSection('library'); }}>
    <ToolsContent {...props} />
  </TaskScope>;
}

function ToolsContent(props: {
  section: 'debug' | 'library'; libraryTab: LibraryTab; setLibraryTab: (t: LibraryTab) => void;
  setSection: (s: Section) => void; onNav: (e: any) => void; edenTarget: any; clearEdenTarget: () => void; busy: boolean;
  goInspect3ds: (address: string) => void; targetBackend?: string; gbaTarget?: any; valueGame?: string;
}) {
  const snap = useSnapshot(globalState);
  const [, setToolsTick] = useState(toolsEpoch.n);
  useEffect(() => { toolsEpoch.listeners.add(setToolsTick); return () => { toolsEpoch.listeners.delete(setToolsTick); }; }, []);
  const toolsTab = props.section === 'debug' ? 'Debugger' : props.libraryTab;
  const guestTarget = GUEST_TARGETS.includes(props.targetBackend || '');
  // 0.9.4-alpha.73: Pointers only where pointer chains work (PC); 3DS keeps its own Cheats page (codes + values).
  const libraryOptions = libraryTabsFor(props.edenTarget && props.targetBackend==='native' ? 'eden' : props.targetBackend)
    .map(t=>t.id==='Cheats' && props.targetBackend==='azahar'?{...t,label:'Cheats'}:t);
  const guestTab: LibraryTab = props.libraryTab === 'All' ? 'All' : props.libraryTab === 'Cheats' ? 'Cheats' : 'Patches';
  const valueTarget = props.edenTarget ? 'eden' : props.targetBackend;
  if (props.section === 'library' && props.libraryTab === 'All')
    return <>
      <LibraryTabs options={libraryOptions} value={props.libraryTab} onChange={props.setLibraryTab} disabled={props.busy}
        hint={['L2', 'R2']} onButtonDown={props.onNav} label="Library page" />
      <div key="library-all" className="rp-fade"><AllLibrary onNav={props.onNav} /></div>
    </>;
  const PatchView = ({rpcs3:Ps3PatchLibrary,ppsspp:PspPatchLibrary,rmg:N64PatchLibrary,dolphin:GcPatchLibrary,cemu:WiiuPatchLibrary,pcsx2:Ps2PatchLibrary,retroarch:RetroDebug} as any)[props.targetBackend || ''];
  if(props.section==='library' && props.libraryTab==='Patches' && PatchView) return <>
    <LibraryTabs options={libraryOptions} value="Patches" onChange={props.setLibraryTab} disabled={props.busy}
      hint={['L2','R2']} onButtonDown={props.onNav} label="Library page"/>
    <PatchView key={'patches-'+props.targetBackend} onNav={props.onNav} libraryOnly/>
  </>;
  if (props.section === 'library' && guestTarget)
    return <>
      <LibraryTabs options={libraryOptions} value={guestTab} onChange={props.setLibraryTab} disabled={props.busy}
        hint={['L2', 'R2']} onButtonDown={props.onNav} label="Library page" />
      <div key={'guest-library' + guestTab} className="rp-fade">{guestTab === 'Cheats'
        ? <ValueLibrary key={props.targetBackend} target={props.targetBackend} game={props.valueGame} onNav={props.onNav} />
        : <GbaLibrary key={props.targetBackend} target={props.targetBackend as string} onNav={props.onNav} />}</div>
    </>;
  if (props.section === 'debug' && props.targetBackend === 'rpcs3')
    return <Ps3Debug key={'ps3' + toolsEpoch.n} onNav={props.onNav} />;
  if (props.section === 'library' && props.targetBackend === 'rpcs3')
    return <>
      <LibraryTabs options={libraryOptions}
        value={'Cheats' as LibraryTab} onChange={props.setLibraryTab} disabled={props.busy}
        hint={['L2', 'R2']} onButtonDown={props.onNav} label="Library page" />
      <div key="ps3-library" className="rp-fade"><Ps3Library onNav={props.onNav} /></div>
    </>;
  // 0.9.4-alpha.70: PC Debug on the shared Watch / Code / Patches layout (the old screen stays one tap away)
  if (props.section === 'debug' && props.targetBackend === 'native' && !props.edenTarget && !pcClassic.on)
    return <PcDebug key={'pc' + toolsEpoch.n} onNav={props.onNav} onClassic={() => { pcClassic.on = true; bumpTools(); }} />;
  if (props.targetBackend === 'retroarch' && props.section === 'debug')
    return <RetroDebug key={'retro' + toolsEpoch.n} onNav={props.onNav} />;
  if (props.targetBackend === 'retroarch' && props.section === 'library')
    return <>
      <LibraryTabs options={libraryOptions}
        value={props.libraryTab === 'All' ? 'All' as LibraryTab : 'Cheats' as LibraryTab} onChange={props.setLibraryTab}
        disabled={props.busy} hint={['L2', 'R2']} onButtonDown={props.onNav} label="Library page" />
      <div key={'retro-library' + props.libraryTab} className="rp-fade">{props.libraryTab === 'All'
        ? <AllLibrary onNav={props.onNav} />
        : <ValueLibrary key="retroarch" target="retroarch" game={props.valueGame} onNav={props.onNav} />}</div>
    </>;
  if (props.targetBackend === 'mesen-nes' && props.section === 'debug')
    return <MesenDebug key={'mesen' + toolsEpoch.n} onNav={props.onNav} />;
  if (props.targetBackend === 'mesen-nes' && props.section === 'library')
    return <>
      <LibraryTabs options={libraryTabsFor('mesen-nes')} value="Patches" onChange={props.setLibraryTab}
        disabled={props.busy} hint={['L2', 'R2']} onButtonDown={props.onNav} label="Library page" />
      <MesenDebug key={'mesen-library' + toolsEpoch.n} onNav={props.onNav} libraryOnly />
    </>;
  if (props.section === 'debug' && props.targetBackend === 'xemu')
    return <div className="rp-fade"><Note>The Xbox debugger (Watch / Code / Patches over xemu's own GDB server) is the
      next stage. For now: Find, edits, Freeze and Library › Values work on Xbox games.</Note></div>;
  if (props.section === 'debug' && props.targetBackend === 'ppsspp')
    return <PspDebug key={'psp' + toolsEpoch.n} onNav={props.onNav} />;
  if (props.section === 'library' && props.targetBackend === 'ppsspp')
    return <>
      <LibraryTabs options={libraryOptions}
        value={'Cheats' as LibraryTab} onChange={props.setLibraryTab} disabled={props.busy}
        hint={['L2', 'R2']} onButtonDown={props.onNav} label="Library page" />
      <div key="psp-library" className="rp-fade"><PspLibrary onNav={props.onNav} /></div>
    </>;
  if (props.section === 'debug' && props.targetBackend === 'cemu')
    return <WiiuDebug key={'wiiu' + toolsEpoch.n} onNav={props.onNav} />;
  if (props.section === 'debug' && props.targetBackend === 'pcsx2')     // alpha.71: same Debug as the others
    return <Ps2Debug key={'ps2' + toolsEpoch.n} onNav={props.onNav} />;
  if (props.section === 'debug' && props.targetBackend === 'dolphin')
    return <GcDebug key={'gc' + toolsEpoch.n} onNav={props.onNav} />;
  if (props.section === 'library' && props.targetBackend === 'dolphin')
    return <>
      <LibraryTabs options={libraryOptions}
        value={'Cheats' as LibraryTab} onChange={props.setLibraryTab} disabled={props.busy}
        hint={['L2', 'R2']} onButtonDown={props.onNav} label="Library page" />
      <div key="gc-library" className="rp-fade"><GcLibrary onNav={props.onNav} /></div>
    </>;
  if (props.section === 'library' && props.targetBackend === 'cemu')
    return <>
      <LibraryTabs options={libraryOptions}
        value={'Cheats' as LibraryTab} onChange={props.setLibraryTab} disabled={props.busy}
        hint={['L2', 'R2']} onButtonDown={props.onNav} label="Library page" />
      <div key="wiiu-library" className="rp-fade"><WiiuLibrary onNav={props.onNav} /></div>
    </>;
  if (props.section === 'debug' && props.targetBackend === 'rmg')
    return <N64Debug key={'n64' + toolsEpoch.n} onNav={props.onNav} />;
  if (props.section === 'library' && props.targetBackend === 'rmg')
    return <>
      <LibraryTabs options={libraryOptions}
        value={'Cheats' as LibraryTab} onChange={props.setLibraryTab} disabled={props.busy}
        hint={['L2', 'R2']} onButtonDown={props.onNav} label="Library page" />
      <div key="n64-library" className="rp-fade"><N64Library onNav={props.onNav} /></div>
    </>;
  if (props.section === 'debug' && GUEST_TARGETS.includes(props.targetBackend || ''))
    return <GbaDebug key={props.targetBackend} target={props.targetBackend} onNav={props.onNav} initialAddress={props.gbaTarget} />;
  // 0.9.4-alpha.72: PC Library > Pointers (engine v3) and > Patches (PC patches, not Eden's) on the shared layout
  const pcLibrary = props.section === 'library' && props.targetBackend === 'native' && !props.edenTarget &&
    (props.libraryTab === 'Pointers' || props.libraryTab === 'Patches');
  // Library › Values for PC and Switch: the shared value keeper (Freeze / Save to Library in Find)
  const valuesPage = props.section === 'library' && (props.libraryTab === 'Cheats' || valueTarget === 'xemu') &&
    (valueTarget === 'native' || valueTarget === 'eden' || valueTarget === 'xemu');
  return <>
    {props.section === 'library'
      ? <LibraryTabs options={libraryOptions} value={props.libraryTab} onChange={props.setLibraryTab} disabled={props.busy}
        hint={['L2', 'R2']} onButtonDown={props.onNav} label="Library page" />
      : null}
    <div key={props.section + props.libraryTab} className="rp-fade">
    {valuesPage ? <ValueLibrary key={valueTarget} target={valueTarget} game={props.valueGame} onNav={props.onNav} /> :
     pcLibrary ? (props.libraryTab === 'Pointers' ? <PcPointers onNav={props.onNav} /> : <PcPatchLibrary onNav={props.onNav} />) :
     props.section === 'library' && (props.libraryTab === '3DS' ||
        props.targetBackend === 'azahar') ? <AzaharCheats patchesOnly={props.libraryTab==='Patches'} onNav={props.onNav}
      goInspect={props.goInspect3ds}
      openDebugger={(target: any) => {
        queueAzahar(target); RX.queueAzaharTool(target.code ? 'Code' : 'Watch'); bumpTools(); props.clearEdenTarget(); props.setSection('debug');
      }} /> :
    <RX.Tools key={'tools' + toolsEpoch.n} game={snap.game} process={snap.process} edenTarget={props.edenTarget}
      section={toolsTab}
      targetBackend={props.targetBackend}
      renderAzahar={(p: { page: 'Watch' | 'Code'; setPage: (x: string) => void }) => <AzaharDebug page={p.page} setPage={p.setPage} onNav={props.onNav} />}
      onSectionChange={(tab: string) => {
        if (tab === 'Debugger') { if (props.section !== 'debug') props.setSection('debug'); }
        else { if (props.section !== 'library') props.setSection('library'); if (tab !== props.libraryTab) props.setLibraryTab(tab as LibraryTab); }
      }}
      onMainBumper={props.onNav}
      onOpenProcess={() => { props.clearEdenTarget(); $globalState.navigation(InternalRouting.ProcessDetails); }} />}
    </div>
  </>;
}

// A render error must leave an accessible path back to Find without issuing any game commands.
export const Recovery = SP_REACT.Component && class Recovery extends SP_REACT.Component {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch(error: any) { console.error('Malory panel failed', error); }
  render() {
    if (!this.state.failed) return this.props.children;
    return <div className="rp8"><style>{THEME_CSS}</style>
      <Status tone="bad">Malory could not display this panel. Active watches and freezes may still be running.</Status>
      <Btn tone="primary" onClick={()=>{
        shellCache.section = 'find';
        $globalState.navigation(InternalRouting.Main);
        this.setState({failed:false});
      }}>Reopen Find</Btn>
      <TesterReset disabled={false} onNav={()=>{}} onDone={()=>this.setState({failed:false})} />
    </div>;
  }
};

function SystemDetails({ target, onNav }: any) {
  const [report, setReport] = useState('');
  const [message, setMessage] = useState('');
  const check = async () => {
    setMessage('Checking backend…'); setReport('');
    const start = Date.now();
    let timer: any;
    try {
      const result: any = await Promise.race([targetAsk('catalog', {}), new Promise((_,fail)=>{
        timer = setTimeout(()=>fail(Error('Backend timed out')), 5000);
      })]);
      const spec = result?.result?.targets?.find((item:any)=>item.id===target);
      if (!spec) throw Error('No adapter listed for ' + target);
      setReport(['Malory ' + __RP_VERSION__, spec.name || target, 'Catalog response ' + (Date.now()-start) + ' ms',
        'Channels · ' + (spec.unified_channels || []).join(', '), 'Scans · ' + (spec.scan_modes || []).join(', '),
        getUnifiedBinding(target) ? 'Session selected' : 'No session selected'].join('\n'));
      setMessage('');
    } catch (error:any) { setMessage(error.message); } finally { clearTimeout(timer); }
  };
  useEffect(()=>{void check();}, [target]);
  return <div className="rp-card rp-extra">
    <Label>System check</Label>
    {report && <div style={{whiteSpace:'pre-wrap'}}>{report}</div>}
    {message && <Note>{message}</Note>}
    <Grid cols={2}><Btn onButtonDown={onNav} onClick={check}>Check again</Btn>
    <Btn disabled={!report} onButtonDown={onNav} onClick={async()=>{
      try { await navigator.clipboard.writeText(report); setMessage('Report copied'); }
      catch { setMessage('Clipboard unavailable'); }
    }}>Copy report</Btn></Grid>
    <Label>New in alpha.97</Label>
    <Note>Large PC Unknown → Auto scans now use available RAM alongside disk storage. Scan times appear with the results.</Note>
  </div>;
}

import {openWorkspace,leaveWorkspace} from './fullscreen';
export function Content({standalone=false}:any={}) {
  // Emergency compatibility switch for regression fixtures / rollback.
  // Production defaults to the new backend-driven scanner UI.
  const classicFind = Boolean((window as any).__RP_COMPAT_CLASSIC_FIND__);
  const snap = useSnapshot(globalState);
  const settingsSnap = useSnapshot(settings);
  const [section, setSectionState] = useState(shellCache.section);
  const [wide, setWide] = useState(standalone);
  const toggleWide=()=>{
    if(standalone) {leaveWorkspace();return;}
    if(wide) {setWide(false);return;}
    if(!openWorkspace(()=>setResetNotice('Steam could not open fullscreen. Reopen Quick Access to retry.'))) setWide(true);
  };
  const [info, setInfo] = useState(false);
  const shell = useRef(null as any);
  const useShellLayout = SP_REACT.useLayoutEffect || useEffect;
  useShellLayout(() => {
    const el = shell.current;
    if (!wide || !el) return;
    const view = el.ownerDocument.defaultView;
    if(standalone){
      const back=(e:any)=>{if(e.key==='Escape'){e.preventDefault();e.stopPropagation();leaveWorkspace();}};
      view.addEventListener('keydown',back);
      return ()=>view.removeEventListener('keydown',back);
    }
    const compact = () => setWide(false);
    const close = (event: any) => { if (event.key === 'Escape') compact(); };
    const cancel = (event: any) => { event.preventDefault(); compact(); };
    const scroll = el.scrollTop;
    const focused = el.ownerDocument.activeElement;
    // Both paths escape transformed QAM ancestors without moving React's event target.
    let floating = false;
    if (el.showPopover) {
      el.setAttribute('popover', 'manual');
      try { el.showPopover(); floating = el.matches(':popover-open'); } catch {}
      if (!floating) el.removeAttribute('popover');
    }
    if (!floating) {
      try { el.showModal(); } catch { compact(); return; }
    }
    el.scrollTop = 0;
    if (el.contains(focused)) focused.focus({preventScroll:true});
    view.addEventListener('keydown', close);
    el.addEventListener('cancel', cancel);
    return () => {
      view.removeEventListener('keydown', close);
      el.removeEventListener('cancel', cancel);
      if (floating) {
        try { el.hidePopover(); } catch {}
        el.removeAttribute('popover');
      } else if (el.open) el.close();
      el.scrollTop = scroll;
    };
  }, [wide]);
  const [resetEpoch, setResetEpoch] = useState(0);
  const [resetNotice, setResetNotice] = useState('');
  const [findMode, setFindModeState] = useState(
    RX.FuzzyCache.selected && shellCache.findMode === 'exact' ? 'unknown' : shellCache.findMode);
  const [libraryTab, setLibraryTabState] = useState(shellCache.libraryTab);
  const [fuzzyRange, setFuzzyRange] = useState(RX.FuzzyCache.range);
  const [addressContext, setAddressContext] = useState(null as AddressContext | null);
  const [assemblyOpen, setAssemblyOpen] = useState(false);
  const [unifiedAddress, setUnifiedAddress] = useState(null as UnifiedAddressContext | null);
  const [edenTarget, setEdenTarget] = useState(null as any);
  const [gbaDebugTarget, setGbaDebugTarget] = useState(null as any);
  const [space, setSpace] = useState(rpMemoryV2Cache.space || 'host');
  const [activeTarget, setActiveTargetState] = useState(shellCache.target);
  const [sharedBusy, setSharedBusy] = useState(false);
  const [boundPids, setBoundPids] = useState({} as Record<string, number>);
  const [targetGames, setTargetGames] = useState({} as Record<string, any>);
  const recordBinding = SP_REACT.useCallback((target: string, pid: number) => {
    setBoundPids((previous: Record<string, number>) => previous[target] === pid ? previous : { ...previous, [target]: pid });
  }, []);
  useEffect(() => {   // 0.9.4-alpha.73: saved ON values are kept for every bound game
    for (const t of SHARED_KEEPER) {
      const key = gameKey(t, targetGames[t], snap.game?.appid);
      if ((boundPids[t] || (t === 'native' && snap.game?.appid)) && key) void syncValues(t, key)?.catch(() => {});
    }
  }, [boundPids, targetGames, snap.game?.appid]);
  const recordGame = SP_REACT.useCallback((target: string, game: any) => {
    setTargetGames((previous: Record<string, any>) => {
      const old = previous[target];
      if ((!old && !game) || (old && game && old.name === game.name &&
        old.title_id === game.title_id && old.icon === game.icon && old.file === game.file)) return previous;
      return { ...previous, [target]: game };
    });
  }, []);
  useEffect(() => {
    if (classicFind || section === 'find' || activeTarget === 'native') return;
    let cancelled = false;
    const refreshTitle = async () => {
      const binding = getUnifiedBinding(activeTarget);
      if (!binding) return;
      try {
        const r = await targetAsk('request', { target: activeTarget, token: binding.token,
          channel: 'scan', command: 'status', params: {} });
        if (cancelled) return;
        if (r?.ok) recordGame(activeTarget, r.result?.game || null);
        else if (/session is no longer|process exited|process.*restarted/i.test(String(r?.error || ''))) {
          recordBinding(activeTarget, 0); recordGame(activeTarget, null);
        }
      } catch { /* Temporary inability to read a title is not a write failure. */ }
    };
    void refreshTitle();
    const timer = setInterval(() => { void refreshTitle(); }, 8000);
    return () => { cancelled = true; clearInterval(timer); };
  }, [activeTarget, section, classicFind, recordGame, recordBinding]);
  const setActiveTarget = (next: string) => {
    if (!getUnifiedTargets().some(x => x.id === next)) return;
    shellCache.target = next;
    setActiveTargetState(next);
  };
  useEffect(() => {
    if (classicFind) return;
    // Inspect follows the chosen backend, never a stale guest address space.
    const defaultSpace = activeTarget === 'retroarch' ? 'retro' : activeTarget === 'eden' ? 'guest' : activeTarget === 'azahar' ? '3ds' : activeTarget === 'rpcs3' ? 'ps3' : activeTarget === 'ppsspp' ? 'psp' : activeTarget === 'rmg' ? 'n64' : activeTarget === 'cemu' ? 'wiiu' : activeTarget === 'dolphin' ? 'gc'
      : activeTarget === 'duckstation' || activeTarget === 'pcsx2' ? 'ps1' : ['mgba', 'vbam', 'melonds'].includes(activeTarget) ? 'gba' : 'host';
    setSpace(defaultSpace);
    const allowed=libraryTabsFor(activeTarget);
    if(!allowed.some(t=>t.id===shellCache.libraryTab)) setLibraryTab(allowed[0].id);
  }, [activeTarget, classicFind]);

  const setSection = (s: Section) => { shellCache.section = s; setSectionState(s); setResetNotice(''); };
  const afterReset = (message: string) => {
    // The caches were already cleared by TesterReset; now drop every piece of live component state too.
    setSectionState('find'); setActiveTargetState('native'); setFindModeState('exact'); setLibraryTabState('Cheats');
    setSpace('host'); setBoundPids({}); setTargetGames({}); setEdenTarget(null); setGbaDebugTarget(null);
    setAddressContext(null); setUnifiedAddress(null); setFuzzyRange(RX.FuzzyCache.range);
    setResetEpoch((n: number) => n + 1); setResetNotice(message);
  };
  const setLibraryTab = (t: LibraryTab) => { shellCache.libraryTab = t; setLibraryTabState(t); };
  const setFindMode = (m: FindMode) => {
    shellCache.findMode = m; setFindModeState(m);
    if (m === 'exact' || m === 'unknown') RX.FuzzyCache.selected = m === 'unknown';
  };

  // Session persistence reuses the 0.7 hook; 0.8 values ride in mainTab / emulatorTab.
  const legacyMain = useRef('');
  RX.useSession(
    section === 'debug' || section === 'library',
    // alpha.26: the plugin always starts on Find (Scan). The saved session still restores the scan, the find mode and
    // the process, but not the section; while the plugin runs, shellCache keeps the last section across QAM opens.
    () => {},
    findMode === 'unknown',
    (fuzzy: boolean) => { if (legacyMain.current !== 'find' && (findMode === 'exact' || findMode === 'unknown')) setFindMode(fuzzy ? 'unknown' : 'exact'); },
    fuzzyRange, setFuzzyRange,
    section,
    (tab: string) => { legacyMain.current = tab; },
    findMode,
    (tab: string) => { const m = migrateSaved(legacyMain.current, tab, undefined); if (m.findMode) setFindMode(m.findMode); },
  );
  RX.openTools = () => setSection('debug');

  useEffect(() => { $globalState.setGame((window as any).SteamUIStore.MainRunningApp); }, []);

  const onNav = (event: any) => {
    const key = event?.detail?.button;
    if (key === GamepadButton.RSTICK_CLICK || (key === GamepadButton.LSTICK_CLICK && section === 'find')) {
      if (event.detail?.is_repeat || handledNav.has(event)) return;
      handledNav.add(event); event.stopPropagation?.(); event.preventDefault?.();
      if (key === GamepadButton.RSTICK_CLICK) toggleWide();
      else window.dispatchEvent?.(new Event('malory-history'));
      return;
    }
    const bumper = key === GamepadButton.BUMPER_LEFT || key === GamepadButton.BUMPER_RIGHT;
    const trigger = key === GamepadButton.TRIGGER_LEFT || key === GamepadButton.TRIGGER_RIGHT;
    if (!bumper && !trigger) return;
    if (event.detail?.is_repeat || handledNav.has(event)) return;
    if (trigger && section === 'debug') { // the debugger flips its pages itself
      if (activeTarget === 'rpcs3') ps3Trigger(event);
      if (activeTarget === 'cemu') wiiuTrigger(event);
      if (activeTarget === 'dolphin') gcTrigger(event);
      if (activeTarget === 'pcsx2') ps2Trigger(event);
      if (activeTarget === 'ppsspp') pspTrigger(event);
      if (activeTarget === 'native' && !edenTarget && !pcClassic.on) pcTrigger(event);
      return;
    }
    handledNav.add(event);
    event.stopPropagation?.();
    if (globalState.loading || sharedBusy) return;
    const move = key === GamepadButton.BUMPER_RIGHT || key === GamepadButton.TRIGGER_RIGHT ? 1 : -1;
    if (bumper) setSection(cycle(SECTIONS.map(s => s.id), section, move));
    else if (section === 'find') {
      if (classicFind) setFindMode(cycle(FIND_MODES.map(m => m.id), findMode, move));
      else if (!isSimpleFind()) setActiveTarget(cycle(getUnifiedTargets().map(m => m.id), activeTarget, move));
    }
    else if (section === 'library') {
      const tabs = libraryTabsFor(classicFind ? undefined : edenTarget && activeTarget==='native' ? 'eden':activeTarget, classicFind).map(t => t.id);
      setLibraryTab(cycle(tabs, tabs.includes(libraryTab) ? libraryTab : tabs[0], move));
    }
    else if (section === 'inspect') {
      const available = classicFind ? SPACES : activeTarget === 'eden'
        ? SPACES.filter(x => x.id === 'guest' || x.id === 'backing')
        : SPACES.filter(x => x.id === (activeTarget === 'azahar' ? '3ds' : activeTarget === 'rpcs3' ? 'ps3' : activeTarget === 'ppsspp' ? 'psp' : activeTarget === 'rmg' ? 'n64' : activeTarget === 'cemu' ? 'wiiu' : activeTarget === 'dolphin' ? 'gc' : 'host'));
      setSpace(cycle(available.map(x => x.id), space, move));
    }
  };

  const onChangeValues = async (value: string, ...indexes: number[]) => {
    const results = await Backend.ChangeValues(value, indexes);
    $globalState.setResults(results);
    PlaySound(ActionSoundEffects.ChangeValues);
  };
  const onRefreshValues = async () => {
    if (globalState.loading) return;
    const session = globalState.results;
    const results = await Backend.RefreshValues();
    if (!globalState.loading && globalState.results === session && results?.List) $globalState.updateResultsValues(results.List);
  };
  const openAddress = (c: AddressContext) => { setEdenTarget(null); setAddressContext(c); };

  const findProcess = async (appid: number, pid: number) => {
    const candidates = await Backend.GetGameProcesses(appid);
    const selected = candidates?.find((p: any) => p.PID === pid) || (await Backend.GetRunningExecutables(appid))?.find((p: any) => p.PID === pid);
    if (!selected) throw Error('That process is no longer running; reopen the address');
    return selected;
  };
  const goInspect = (space: Space, address?: string) => {
    Object.assign(rpMemoryV2Cache, { appid: globalState.game?.appid ?? 0, pid: globalState.process?.PID ?? 0, space, snapshot: null });
    if (address) {
      rpMemoryV2Cache.addresses[space] = address;
      if (space === '3ds' || space === 'gba' || space === 'ps1' || space === 'ps3' || space === 'psp' || space === 'n64' || space === 'retro' || space === 'wiiu' || space === 'gc') { rpMemoryV2Cache.autoGo = { space, address }; rpMemoryV2Cache.goSeq = (rpMemoryV2Cache.goSeq || 0) + 1; }
    }
    setSpace(space); setSection('inspect');
  };

  // Shared Find uses the same top-level address-sheet route as the existing
  // native/ARM tools. Never nest a new focus root inside its search results.
  const openSharedDebug = async (target: string, row: any) => {
    const code = row.intent === 'code';
    if (target === 'mesen-nes') {
      queueMesenWatch(String(row.address), getUnifiedBinding(target)?.token);
      bumpTools(); setEdenTarget(null); setSection('debug');
    } else if (target === 'retroarch') {
      queueRetroWatch(String(row.address), getUnifiedBinding(target)?.token, Math.min(4, row.length || 1), code ? 'code' : 'watch');
      bumpTools(); setEdenTarget(null); setSection('debug');
    } else if (target === 'azahar') {
      queueAzahar({ address: row.address, length: row.length || 4, mode: 'write', auto: !code, code });
      RX.queueAzaharTool(code ? 'Code' : 'Watch'); setEdenTarget(null); setSection('debug');
    } else if (target === 'ppsspp') {
      queuePsp({ address: row.address, page: code ? 'code' : 'watch', length: row.length || 4 });
      bumpTools(); setEdenTarget(null); setSection('debug');
    } else if (target === 'rpcs3') {
      queuePs3({ address: row.address, page: code ? 'code' : 'watch', length: row.length || 4 });
      bumpTools(); setEdenTarget(null); setSection('debug');
    } else if (target === 'pcsx2') {
      queuePs2({ address: row.address, page: code ? 'code' : 'watch', length: row.length || ({ i8: 1, u8: 1, i16: 2, u16: 2, i32: 4, u32: 4, f32: 4, i64: 8, u64: 8, f64: 8 } as any)[row.type] || 4 });
      bumpTools(); setEdenTarget(null); setSection('debug');
    } else if (target === 'dolphin') {
      queueGc({ address: row.address, page: code ? 'code' : 'watch', length: row.length || 4 });   // alpha.67
      bumpTools(); setEdenTarget(null); setSection('debug');
    } else if (target === 'cemu') {
      queueWiiu({ address: row.address, page: code ? 'code' : 'watch', length: row.length || 4 });   // alpha.62
      bumpTools(); setEdenTarget(null); setSection('debug');
    } else if (target === 'rmg') {
      queueN64({ address: row.address, page: code ? 'code' : 'watch', length: row.length || 4 });  // alpha.37/38
      bumpTools(); setEdenTarget(null); setSection('debug');
    } else if (target === 'eden') {
      const tab = code ? 'Disassembler' : 'Trace';
      RX.queueAddressTool(tab, { pid: row.pid, address: row.address,
        value: row.value, type: row.width === 1 ? 1 : row.width === 2 ? 2 : row.width === 4 ? 3 : 4 });
      setEdenTarget({ ...row, tab }); setSection('debug');
    } else if (target === 'native') {
      globalState.process = await findProcess(snap.game?.appid ?? 0, row.pid);
      RX.queueAddressTool(code ? 'Disassembler' : 'Trace', { pid: row.pid, address: row.address,
        value: row.value, type: row.type, appid: snap.game?.appid ?? 0 });
      queuePc({ address: row.address, page: code ? 'code' : 'watch',
        length: row.length || ({ 1: 1, 2: 2, 3: 4, 4: 8, 5: 4, 6: 8 } as any)[row.type] || 4 });
      bumpTools(); setEdenTarget(null); setSection('debug');
    } else if (GUEST_TARGETS.includes(target)) {
      setGbaDebugTarget((previous: any) => ({ target, address: row.address,
        page: code ? 'code' : 'watch', length: row.length || ({ i8: 1, u8: 1, i16: 2, u16: 2, i32: 4, u32: 4, f32: 4, i64: 8, u64: 8, f64: 8 } as any)[row.type] || 4, nonce: (previous?.nonce || 0) + 1 }));
      setEdenTarget(null); setSection('debug');
    }
    setUnifiedAddress(null);
  };

  // Library X menu → "Go to address in Code / Memory" on every platform, through the same routes as Find.
  const memorySpaceFor = (target: string): Space => target === 'retroarch' ? 'retro' : target === 'eden' ? 'backing' : target === 'azahar' ? '3ds' : target === 'rpcs3' ? 'ps3' : target === 'ppsspp' ? 'psp' : target === 'rmg' ? 'n64' : target === 'cemu' ? 'wiiu' : target === 'dolphin' ? 'gc'
    : target === 'duckstation' || target === 'pcsx2' ? 'ps1' : ['mgba', 'vbam', 'melonds'].includes(target) ? 'gba' : 'host';
  setLibraryNav((target: string, address: string, where: 'code' | 'memory' | 'watch', length?: number) => {
    const t = target || activeTarget;
    // Switch: '+0x…' is a HostMemory backing offset (Find results); '0x…' is a guest address (code, cheats).
    if (where === 'memory') { goInspect(t === 'eden' && !String(address).startsWith('+') ? 'guest' : memorySpaceFor(t), address); return; }
    const pid = getUnifiedBinding(t)?.pid || globalState.process?.PID || 0;
    void openSharedDebug(t, { address, intent: where === 'watch' ? 'watch' : 'code', pid, length: length || 4 }).catch((e: any) => setResetNotice(String(e?.message || e)));
  });

  const sharedAddressDebug = async (ctx: UnifiedAddressContext, intent: 'watch' | 'code') => {
    const binding = getUnifiedBinding(ctx.target);
    if (!binding?.token || binding.pid !== ctx.pid) throw Error('Game process changed. Bind it again in Find.');
    let hit: any = { ...ctx.row, pid: ctx.pid, type: ctx.type,
      length: [0, 1, 2, 4, 8, 4, 8][ctx.type] || 4, intent };
    if (ctx.target === 'eden') {
      const response = await targetAsk('request', { target: ctx.target, token: binding.token,
        channel: 'scan', command: 'resolve', params: { address: ctx.row.address } });
      if (!response?.ok) throw Error(response?.error || 'Cannot resolve Switch address');
      const resolved = response.result?.backend_result?.target;
      if (!resolved?.address || !resolved?.pid) throw Error('Cannot verify Eden host address');
      hit = { ...resolved, intent };
    }
    await openSharedDebug(ctx.target, hit);
  };

  const sharedAddressEdit = async (ctx: UnifiedAddressContext, value: string) => {
    if (!IsValueValid(value, ctx.type)) throw Error('Enter a valid replacement number');
    const binding = getUnifiedBinding(ctx.target);
    if (!binding?.token || binding.pid !== ctx.pid) throw Error('Game process changed. Bind it again in Find.');
    const types = ['u8', 'u8', 'u16', 'u32', 'u64', 'f32', 'f64'];
    const params: any = { value, value_type: types[ctx.type] || 'u32' };
    if (ctx.target === 'native') {
      if (ctx.appid !== (snap.game?.appid ?? 0)) throw Error('Steam game changed. Bind it again.');
      params.indexes = [ctx.index];
      params.address = ctx.row.address;
    } else params.address = ctx.row.address;
    if (ctx.target === 'eden') {
      params.expected = String(ctx.row.value);
      if (ctx.row.scanValue != null) params.scan_value = String(ctx.row.scanValue);
    }
    const response = await targetAsk('request', { target: ctx.target, token: binding.token,
      channel: 'scan', command: 'edit', params });
    if (!response?.ok) throw Error(response?.error || 'Value edit was not verified');
    updateUnifiedResultAfterEdit(ctx.target, ctx.row.address || '', ctx.index, value, response.result);
    // Keep the address sheet/editor mounted across writes, just like other
    // ARM address actions. The user can immediately adjust the value again.
    setUnifiedAddress((previous: UnifiedAddressContext | null) => previous &&
      previous.target === ctx.target && previous.index === ctx.index
      ? { ...previous, row: { ...previous.row, value, scanValue: value } } : previous);
  };

  const wrap = (children: any) => standalone ? (
    <div ref={shell} className="rp8 malory-wide malory-route"><style>{THEME_CSS}</style>{children}</div>
  ) : (
    <dialog ref={shell} role={wide ? 'dialog' : 'presentation'} aria-label={wide ? 'Malory' : undefined} className={wide ? 'rp8 malory-wide' : 'rp8'}>
      <style>{THEME_CSS}</style>
      {children}
    </dialog>
  );

  if (!settingsSnap.HasAcceptedDisclaimer) return wrap(<Disclaimer onAgree={$settings.acceptDisclaimer} />);

  if (snap.route === InternalRouting.Settings) return wrap(<>
    <SheetHead title="Settings" sub="Scanner defaults" onBack={() => $globalState.navigation(InternalRouting.Main)} />
    <Settings />
  </>);

  if (snap.route === InternalRouting.ProcessDetails) return wrap(
    <Focusable noFocusRing flow-children="column" onCancelButton={() => $globalState.navigation(InternalRouting.Main)}>
      <SheetHead title="Game process" sub={snap.game?.display_name || 'No game running'} onBack={() => $globalState.navigation(InternalRouting.Main)} />
      <GameProcess game={snap.game} process={snap.process} isFullscreen={!snap.footerLegendVisible} />
    </Focusable>);

  if (addressContext) return wrap(
    <AddressSheet context={addressContext} onClose={() => setAddressContext(null)}
      onEdit={(value, index) => onChangeValues(value, index)}
      onBrowseMemory={async ctx => {
        globalState.process = await findProcess(ctx.appid, ctx.pid);
        Object.assign(rpMemoryV2Cache, { appid: ctx.appid, pid: ctx.pid, space: 'host', snapshot: null });
        rpMemoryV2Cache.addresses.host = ctx.address;
        setSpace('host'); setAddressContext(null); setSection('inspect');
      }}
      onOpenTools={async (tab, ctx) => {
        globalState.process = await findProcess(ctx.appid, ctx.pid); // UI metadata only; never resets the scan
        RX.queueAddressTool(tab, ctx);
        if (tab === 'Pointers') queuePcPointer(ctx.address);
        setAddressContext(null);
        if (tab === 'Pointers' || tab === 'Cheats') { setLibraryTab(tab); setSection('library'); }
        else setSection('debug');
      }} />);

  if (assemblyOpen) return wrap(<AssemblyWindow binding={getUnifiedBinding('native')} onClose={() => setAssemblyOpen(false)} />);

  if (unifiedAddress) {
    const t = unifiedAddress.target;
    const keeper = valueKeep(t, gameKey(t, targetGames[t], unifiedAddress.appid || snap.game?.appid));
    const fail = (r: any, what: string) => { if (!r?.ok) throw Error(r?.error || what + ' failed'); };
    const addr = String(unifiedAddress.row.address || '');
    return wrap(
    <UnifiedAddressSheet context={unifiedAddress} onClose={() => setUnifiedAddress(null)}
      onEdit={value => sharedAddressEdit(unifiedAddress, value)}
      onWatch={() => sharedAddressDebug(unifiedAddress, 'watch')}
      keep={keeper ? {
        freeze: async (value: string) => fail(await keeper.freeze(addr, unifiedAddress.type, value), 'Freeze'),
        unfreeze: async () => fail(await keeper.unfreeze(addr), 'Unfreeze'),
        isFrozen: () => keeper.isFrozen(addr),
        save: async (value: string, name: string) => fail(await keeper.save(addr, unifiedAddress.type, value, name), 'Save'),
      } : undefined}
      libraryName={t === 'azahar' ? '3DS' : 'Values'}
      onInspect={['native', 'eden', 'azahar', 'mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'rpcs3', 'ppsspp', 'rmg', 'cemu', 'dolphin', 'retroarch'].includes(t) ? () => {
        const view: Space = t === 'retroarch' ? 'retro' : t === 'eden' ? 'backing' : t === 'azahar' ? '3ds' : t === 'rpcs3' ? 'ps3' : t === 'ppsspp' ? 'psp' : t === 'rmg' ? 'n64' : t === 'cemu' ? 'wiiu' : t === 'dolphin' ? 'gc'
          : t === 'duckstation' || t === 'pcsx2' ? 'ps1' : ['mgba', 'vbam', 'melonds'].includes(t) ? 'gba' : 'host';
        goInspect(view, addr); setUnifiedAddress(null);
      } : undefined}
      onPointers={t === 'native' ? () => {
        queuePcPointer(addr); setLibraryTab('Pointers'); setSection('library'); setUnifiedAddress(null);
      } : undefined} />);
  }

  return wrap(
    <Focusable key={'shell' + resetEpoch} className="rp-shell" noFocusRing flow-children="column" onButtonDown={onNav}>
      <SectionBar value={section} onChange={setSection} disabled={snap.loading || sharedBusy} onButtonDown={onNav} />
      {resetNotice ? <Status>{resetNotice}</Status> : null}
      <ContextStrip game={snap.game} process={snap.process} busy={snap.loading || sharedBusy} route={snap.route} onButtonDown={onNav} target={activeTarget} boundPid={boundPids[activeTarget]} targetGame={targetGames[activeTarget]} />
      <Grid cols={2}>
        <Btn tone="quiet" onButtonDown={onNav} onClick={toggleWide}>{standalone ? 'R3 · Back' : wide ? 'R3 · Compact' : 'R3 · Fullscreen'}</Btn>
        <Btn tone="quiet" onButtonDown={onNav} onClick={() => setInfo(!info)}>{info ? 'Hide details' : 'System & updates'}</Btn>
      </Grid>
      {section === 'find' && activeTarget === 'native' && !classicFind &&
        <Btn tone="quiet" disabled={sharedBusy || snap.loading} onClick={() => setAssemblyOpen(true)}>Unity · Assembly-CSharp</Btn>}
      {info && <SystemDetails target={activeTarget} onNav={onNav} />}
      <div className={wide && section!=='inspect' ? 'malory-columns' : 'malory-single'}>
      <div key={section === 'debug' || section === 'library' ? 'tools' : section} className="rp-fade">
      {section === 'find' && !classicFind ? <UnifiedFind key={activeTarget} target={activeTarget} onTargetChange={setActiveTarget}
        onNav={onNav} onBusyChange={setSharedBusy} onSessionChange={recordBinding} onGameChange={recordGame} appid={snap.game?.appid ?? 0}
        onOpenActions={(ctx: UnifiedAddressContext) => setUnifiedAddress(ctx)}
        onInspect={(target: string, address: string) => {
          goInspect(memorySpaceFor(target), address);
        }}
        onDebug={openSharedDebug} /> : null}
      {section === 'find' && classicFind ? <FindSection mode={findMode} setMode={setFindMode} onNav={onNav} busy={snap.loading}
        fuzzyRange={fuzzyRange} setFuzzyRange={setFuzzyRange}
        onOpenAddress={openAddress} onChangeValues={onChangeValues} onRefreshValues={onRefreshValues}
        goInspect={goInspect}
        openAzaharDebugger={(target) => {
          queueAzahar(target); RX.queueAzaharTool('Watch'); setEdenTarget(null); setSection('debug');
        }}
        openEdenDebugger={(tab: string, target: any) => {
          RX.queueAddressTool(tab, { pid: target.pid, address: target.address, value: target.value,
            type: target.width === 1 ? 1 : target.width === 2 ? 2 : target.width === 4 ? 3 : 4 });
          setEdenTarget({ ...target, tab }); setSection('debug');
        }} /> : null}
      {section === 'inspect' ? <InspectSection keepFor={(sp: string) => { const t = ({ host: 'native', backing: 'eden', '3ds': 'azahar', ps3: 'rpcs3', psp: 'ppsspp', n64: 'rmg', wiiu: 'cemu', gc: 'dolphin', retro: 'retroarch' } as any)[sp] || (sp === 'gba' || sp === 'ps1' ? activeTarget : '');
        return t ? valueKeep(t, gameKey(t, targetGames[t], snap.game?.appid)) : null; }} onNav={onNav} goDebug={() => setSection('debug')} goAzahar={() => { setEdenTarget(null); setSection('debug'); }} openGuestDebug={(target: string, address: string, action: string) => { setGbaDebugTarget((previous: any) => ({ target, address, page: action === 'Watch' ? 'watch' : 'code', length: 4, nonce: (previous?.nonce || 0) + 1 })); setSection('debug'); }} space={space} setSpace={setSpace} busy={snap.loading} targetBackend={classicFind ? undefined : activeTarget} /> : null}
      {section === 'debug' || section === 'library'
        ? <ToolsHost section={section} libraryTab={libraryTab} setLibraryTab={setLibraryTab} setSection={setSection}
          onNav={onNav} edenTarget={edenTarget} clearEdenTarget={() => setEdenTarget(null)} busy={snap.loading}
          goInspect3ds={(address: string) => goInspect('3ds', address)} targetBackend={classicFind ? undefined : activeTarget}
          gbaTarget={gbaDebugTarget}
          valueGame={gameKey(edenTarget ? 'eden' : activeTarget, targetGames[edenTarget ? 'eden' : activeTarget], snap.game?.appid)} />
        : null}
      {/* On Find and Debug, with or without a process, and while a scan is running (it stops the scan). */}
      {section === 'debug' || section === 'find' ? <TesterReset disabled={false} onNav={onNav} onDone={afterReset} /> : null}
      </div>
      {wide && section!=='inspect' && <div className="malory-side">
        <Label>{section === 'inspect' ? 'Saved values' : 'Memory inspector'}</Label>
        {activeTarget === 'xemu' || activeTarget === 'mesen-nes' ? <SystemDetails target={activeTarget} onNav={onNav} />
          : <InspectSection key={activeTarget} keepFor={()=>valueKeep(activeTarget,gameKey(activeTarget,targetGames[activeTarget],snap.game?.appid))} onNav={onNav} space={space} setSpace={setSpace} targetBackend={activeTarget}
            busy={snap.loading || sharedBusy} goDebug={()=>setSection('debug')} goAzahar={()=>setSection('debug')}
            openGuestDebug={(target,address,action)=>{ void openSharedDebug(target,{address,intent:action==='Watch'?'watch':'code'}); }} />}
      </div>}
      </div>
    </Focusable>);
}

export function TitleContent() {
  const snap = useSnapshot(globalState);
  useEffect(() => {
    Backend.Version().then((v: string) => { globalState.version = v; Logger.log('Core', `v${v}`); });
  }, []);
  return (
    <div style={{ display: 'flex', flex: 1, alignItems: 'center', gap: 7 }}>
      <style>{`.${DFL.quickAccessMenuClasses.TabGroupPanel} > .Panel.Focusable > div:last-child > div { padding-bottom: 0 !important; }`}</style>
      <Mark size={22} busy={snap.loading} />
      <span style={{ fontWeight: 700 }}>Malory</span>
      <span style={{ fontSize: 10, opacity: .55, fontWeight: 400 }}>{__RP_VERSION__.replace(/-alpha\.(\d+)/, 'α$1')}</span>
    </div>
  );
}
declare const __RP_VERSION__: string;
