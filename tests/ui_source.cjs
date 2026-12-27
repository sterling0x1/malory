/** The UI source that used to live in one file, ui/src/engine.js. Since 0.9.4-alpha.21 engine.js is split into
 * reroll-core.js, memory-browser.js and vendor/*.js (moved unchanged); tests that search or slice the source text
 * read them all through here. engine.js comes first, so slices between markers inside one file still work. */
const fs = require('node:fs');
const path = require('node:path');
const SRC = path.join(__dirname, '..', 'ui', 'src');
const FILES = ['engine.js', 'reroll-core.js', 'memory-browser.js', 'vendor/decky-api.js', 'vendor/react-icons.js',
  'vendor/decky-ui-enums.js', 'vendor/valtio.js', 'vendor/qrcode.js'];
module.exports = () => FILES.map(f => fs.readFileSync(path.join(SRC, f), 'utf8')).join('\n');
module.exports.FILES = FILES;
