/** 0.9.5-alpha.2: the UI's Decky API shim must name the same plugin as plugin.json. In 0.9.4-alpha.71 the rename
 * missed ui/src/vendor/decky-api.js ("RerollPlus"), so every backend call failed with a KeyError on the Deck. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
const name = JSON.parse(read('plugin.json')).name;
const shim = read('ui/src/vendor/decky-api.js').match(/const manifest = (\{.*?\});/);
assert(shim, 'manifest in the Decky API shim');
assert.equal(JSON.parse(shim[1]).name, name, 'UI calls the plugin Decky knows');
const dist = read('dist/index.js');
assert(dist.includes(`{"name":"${name}"}`) || dist.includes(`name: "${name}"`), 'built bundle carries the same name');
assert(!/rerollplus/i.test(dist), 'no old plugin name left in the bundle');
console.log(`PASS UI and backend agree on the plugin name (${name})`);
