// Game Mode (Steam's embedded browser) can refuse navigator.clipboard. Wrap writeText so every
// existing "Copy" button first tries the normal API, then the older execCommand route. If both
// are refused the original error is rethrown and callers show their usual notice.
function legacyCopy(text) {
  try {
    const doc = typeof document !== 'undefined' ? document : null;
    if (!doc?.body || typeof doc.execCommand !== 'function') return false;
    const area = doc.createElement('textarea');
    area.value = String(text);
    area.setAttribute('readonly', '');
    area.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0;';
    doc.body.appendChild(area);
    const previous = doc.activeElement;
    area.focus(); area.select();
    let ok = false;
    try { ok = Boolean(doc.execCommand('copy')); } catch { ok = false; }
    doc.body.removeChild(area);
    try { previous?.focus?.(); } catch { /* ignore */ }
    return ok;
  } catch { return false; }
}

export function installClipboardFallback() {
  try {
    if (typeof navigator === 'undefined' || navigator.__rerollClipboard) return;
    const real = navigator.clipboard;
    const writeText = async text => {
      let failure;
      try {
        if (real?.writeText) { await real.writeText(text); return; }
        failure = Error('Clipboard unavailable');
      } catch (error) { failure = error; }
      if (legacyCopy(text)) return;
      throw failure;
    };
    const wrapper = Object.create(real || null);
    Object.defineProperty(wrapper, 'writeText', { value: writeText, configurable: true, writable: true });
    Object.defineProperty(navigator, 'clipboard', { value: wrapper, configurable: true });
    Object.defineProperty(navigator, '__rerollClipboard', { value: true, configurable: true });
  } catch { /* leave the browser's own behaviour */ }
}
