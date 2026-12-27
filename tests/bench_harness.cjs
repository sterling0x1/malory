/** Run the *built* dist/index.js shell in Node with a tiny hook-capable React stand-in.
 * No Steam, Decky or DOM: elements are plain objects, so tests can find buttons by
 * text/props, fire their handlers and re-render. Used by the v0.8 Bench shell tests. */
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function createShell(options = {}) {
  const calls = [];
  const backend = options.backend || {};
  const hookStore = new Map();
  let effectsQueue = [];
  let renderPath = '', hookIndex = 0;

  const Fragment = 'Fragment';
  const createElement = (type, props, ...children) => {
    const p = { ...(props || {}) };
    const kids = children.length ? children : (p.children === undefined ? [] : [p.children]);
    p.children = kids.length === 1 ? kids[0] : kids;
    return { type, props: p, key: p.key };
  };
  const slot = (init) => {
    const key = renderPath + '#' + (hookIndex++);
    if (!hookStore.has(key)) hookStore.set(key, init());
    return hookStore.get(key);
  };
  const React = {
    Fragment, createElement,
    useState(initial) {
      const s = slot(() => ({ v: typeof initial === 'function' ? initial() : initial }));
      return [s.v, next => { s.v = typeof next === 'function' ? next(s.v) : next; }];
    },
    useReducer(reducer, initial) {
      const s = slot(() => ({ v: initial }));
      return [s.v, action => { s.v = reducer(s.v, action); }];
    },
    useRef(initial) { return slot(() => ({ current: initial })); },
    useMemo(fn, deps) {
      const s = slot(() => ({ deps: undefined, v: undefined }));
      if (!deps || !s.deps || deps.some((d, i) => !Object.is(d, s.deps[i]))) { s.v = fn(); s.deps = deps; }
      return s.v;
    },
    useCallback(fn, deps) { return React.useMemo(() => fn, deps); },
    useEffect(fn, deps) {
      const s = slot(() => ({ deps: undefined, cleanup: undefined }));
      if (!deps || !s.deps || deps.some((d, i) => !Object.is(d, s.deps[i]))) {
        s.deps = deps;
        effectsQueue.push(() => { try { s.cleanup?.(); } catch { } const c = fn(); s.cleanup = typeof c === 'function' ? c : undefined; });
      }
    },
    useLayoutEffect(fn, deps) { return React.useEffect(fn, deps); },
    useSyncExternalStore(_sub, get) { return get(); },
    useDebugValue() { },
    useContext(ctx) { return ctx?._value; },
    createContext(value) { const ctx = { _value: value }; ctx.Provider = options.contextProviders ? { context: ctx } : Fragment; return ctx; },
    memo: c => c,
    forwardRef: fn => props => fn(props, null),
    Children: { toArray: c => (Array.isArray(c) ? c.flat(Infinity) : c == null ? [] : [c]).filter(x => x != null && x !== false), map: (c, f) => React.Children.toArray(c).map(f) },
  };

  const stub = name => name;
  const DFL = new Proxy({
    quickAccessMenuClasses: { TabGroupPanel: 'tgp' }, libraryAssetImageClasses: { Image: 'i', Visibility: 'v' },
    mainMenuAppRunningClasses: { Visible: 'v' }, showModal: () => ({ Close() { } }),
  }, { get: (t, k) => (k in t ? t[k] : stub(String(k))) });

  const ctx = vm.createContext({
    console: options.console || { log() { }, debug() { }, warn() { }, error: console.error, info() { } },
    setTimeout: (f, ms, ...a) => { const t = setTimeout(f, ms, ...a); t.unref?.(); return t; }, clearTimeout, setInterval: options.setInterval || (() => 1), clearInterval: options.clearInterval || (() => {}), queueMicrotask, Promise,
    SP_REACT: React, SP_JSX: { jsx: (t, p, k) => createElement(t, { ...p, key: k }), jsxs: (t, p, k) => createElement(t, { ...p, key: k }), Fragment },
    DFL, navigator: { clipboard: { writeText: async () => { } } },
    ResizeObserver: class { observe() { } disconnect() { } }, Audio: class { play() { return Promise.resolve(); } },
    document: { hidden: false }, WeakSet, WeakMap, Map, Set, Symbol, Proxy, Reflect, BigInt, Object, Array, JSON, Math, Number, String, Error,
  });
  ctx.window = ctx;
  // Find's Simple/Full view is remembered in localStorage; historical tests drive the Full view unless they opt in.
  const lsData = new Map([['malory.findView', options.simple ? 'simple' : 'full']]);
  ctx.localStorage = { getItem: k => (lsData.has(k) ? lsData.get(k) : null), setItem: (k, v) => { lsData.set(k, String(v)); },
    removeItem: k => { lsData.delete(k); } };
  // Historical UI regression tests still exercise the classic implementation.
  // New shared-interface tests opt in to the production default via unified:true.
  ctx.__RP_COMPAT_CLASSIC_FIND__ = options.unified !== true;
  ctx.LocalizationManager = { m_rgLocalesToUse: ['en'] };
  ctx.SteamUIStore = { MainRunningApp: options.game === null ? null : (options.game || { appid: 70, gameid: '70', display_name: 'Test Game', icon_hash: '' }) };
  ctx.SteamClient = { GameSessions: { RegisterForAppLifetimeNotifications: cb => { ctx.__lifetime = cb; return { unregister() { } }; } }, Apps: { RegisterForGameActionUserRequest: cb => { ctx.__gameAction = cb; return { unregister() { } }; } } };
  ctx.__DECKY_SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED_deckyLoaderAPIInit = {
    connect: () => ({ _version: 2, callable: name => async (...args) => {
      calls.push({ name, args });
      if (backend[name]) return backend[name](...args);
      if (name === 'get_setting') return args[0] === 'HasAcceptedDisclaimer' ? true : args[1];
      if (name === 'malory_load_ui') return { ok: true, state: null };
      return name.startsWith('malory') || name.startsWith('fuzzy') ? { ok: true, result: {} } : null;
    } }),
  };

  let code = fs.readFileSync(options.bundle || path.join(__dirname, '../dist/index.js'), 'utf8');
  const exportAt = code.lastIndexOf('export {');
  if (exportAt < 0) throw Error('bundle has no export block');
  const exported = /export\s*\{\s*([\w$]+)\s+as\s+default\s*\}/.exec(code.slice(exportAt));
  code = code.slice(0, exportAt) + `\nthis.__plugin = ${exported[1]}; this.__engine = { globalState, $globalState, settings, rpMemoryV2Cache, MaloryExtension, Content, cycle, migrateSaved };`;
  if (options.components) code += '\nthis.__shared = { PcDebug,Ps2Debug,Ps3Debug,GcDebug,WiiuDebug,N64Debug,PspDebug,TaskScope, Grid, Btn, PatchStep, QuickActions, EditorTools, PatchFooter, DebugTabs, ActionMenu, RunBar, LibraryList };';
  ctx.requestAnimationFrame = fn => fn();
  vm.runInContext(code, ctx, { filename: 'dist/index.js' });
  const plugin = ctx.__plugin();
  const engine = ctx.__engine;
  engine.settings.HasAcceptedDisclaimer = true;

  // ---- renderer ----
  function render(el, p = 'root') {
    if (el == null || el === false || el === true) return null;
    if (Array.isArray(el)) return el.map((c, i) => render(c, p + '.' + i));
    if (typeof el !== 'object') return el;
    const { type, props } = el;
    if (type?.context) {
      const old = type.context._value; type.context._value = props.value;
      const result = render(props.children, p + '/provider'); type.context._value = old; return result;
    }
    if (typeof type === 'function') {
      const prevPath = renderPath, prevIndex = hookIndex;
      renderPath = p + '>' + (type.name || 'anon') + (el.key != null ? ':' + el.key : '');
      hookIndex = 0;
      const out = type(props);
      const sub = renderPath;
      renderPath = prevPath; hookIndex = prevIndex;
      // Keep component nodes (with their props) so tests can drive callbacks.
      const inner = render(out, sub);
      return { type, props, component: true, children: [inner].flat(Infinity).filter(x => x != null) };
    }
    const kids = props.children === undefined ? [] : Array.isArray(props.children) ? props.children : [props.children];
    return { type, props, children: kids.map((c, i) => render(c, p + '/' + (c && c.key != null ? 'k' + c.key : i))).flat(Infinity).filter(x => x != null) };
  }
  let tree = null;
  let renderRoot = plugin.content;
  const flushEffects = () => { const q = effectsQueue; effectsQueue = []; q.forEach(f => f()); };
  function update() { tree = render(renderRoot); flushEffects(); tree = render(renderRoot); effectsQueue = []; return tree; }
  const nodes = (n = tree) => n == null || typeof n !== 'object' ? [] : Array.isArray(n) ? n.flatMap(nodes) : [n, ...(n.children || []).flatMap(nodes)];
  const text = n => n == null ? '' : typeof n !== 'object' ? String(n) : Array.isArray(n) ? n.map(text).join('') : (n.children || []).map(text).join('');
  const button = label => nodes().find(n => (n.type === 'DialogButton') && text(n).trim() === label);
  const settle = async () => { for (let i = 0; i < 6; i++) { await new Promise(r => setImmediate(r)); update(); } };
  const pad = (button, extra = {}) => {
    const ev = { detail: { button, is_repeat: false, ...extra }, stopPropagation() { this.stopped = true; } };
    const root = nodes().find(n => n.props?.className === 'rp-shell');
    root.props.onButtonDown(ev);
    update();
    return ev;
  };
  update();
  return { ctx, engine, plugin, calls, components: ctx.__shared, element: React.createElement,
    mount(element) { renderRoot = element; return update(); }, update, nodes, text, button, settle, pad, get tree() { return tree; } };
}

module.exports = { createShell, PAD: { L1: 5, R1: 6, L2: 7, R2: 8 } };
