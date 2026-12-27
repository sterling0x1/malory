// 0.9.5-alpha.66: Malory keeps itself first in Decky's plugin order.
const assert = require('assert');
const path = require('path');
const fs = require('fs');
const src = fs.readFileSync(path.join(__dirname, '../ui/src/pin-top.js'), 'utf8')
  .replace(/export /g, '') + '\nmodule.exports = { orderWithFirst, pinMaloryFirst };';
const m = { exports: {} };
new Function('module', 'window', src)(m, {});
const { orderWithFirst, pinMaloryFirst } = m.exports;

assert.deepStrictEqual(orderWithFirst(['A', 'Malory', 'B'], ['A', 'B', 'Malory']), ['Malory', 'A', 'B']);
assert.deepStrictEqual(orderWithFirst([], ['CSS Loader', 'Malory', 'PowerTools']), ['Malory', 'CSS Loader', 'PowerTools']);
assert.deepStrictEqual(orderWithFirst(['A'], ['A', 'New']), ['Malory', 'A', 'New']);

(async () => {
  const saved = { pluginOrder: ['PowerTools', 'Malory', 'CSS Loader'] };
  let live = null;
  const win = {
    DeckyBackend: { call: async (route, key, value) => route.endsWith('/get') ? saved[key] : (saved[key] = value) },
    DeckyPluginLoader: { plugins: [{ name: 'PowerTools' }, { name: 'Malory' }, { name: 'CSS Loader' }],
      deckyState: { setPluginOrder: o => { live = o; } } },
  };
  assert.strictEqual(await pinMaloryFirst(win), true);
  assert.deepStrictEqual(saved.pluginOrder, ['Malory', 'PowerTools', 'CSS Loader']);
  assert.deepStrictEqual(live, ['Malory', 'PowerTools', 'CSS Loader']);
  assert.strictEqual(await pinMaloryFirst(win), false);              // already first: setting not rewritten
  assert.strictEqual(await pinMaloryFirst({}), false);               // no Decky backend: does nothing
  console.log('pin-top ok');
})().catch(e => { console.error(e); process.exit(1); });
