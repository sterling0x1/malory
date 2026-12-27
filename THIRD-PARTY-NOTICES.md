# Attribution and editable sources

Malory's UI extends [Kayon's Reroll](https://github.com/kayon/decky-reroll) and retains its GPL-3.0-or-later notice (LICENSE). All changes in this preview are independently maintained; this is not an official Reroll or Decky Store release.

The adapted shims in `ui/src/vendor` remain editable source modules. Package versions, licenses and integrity records are under `licenses/ui`. The @decky/api and @decky/ui components are LGPL-2.1; see [loader-api](https://github.com/SteamDeckHomebrew/loader-api/tree/d1b7f16070777a0ada939cbacd3606eeba0574f5) and [decky-frontend-lib](https://github.com/SteamDeckHomebrew/decky-frontend-lib/tree/f8fda380f1e23bd85bd2fdd5e58267c3b1081399). To replace a shim, edit its source and run `npm run build`; no signing keys or proprietary build tools are required. No built frontend is distributed in this branch.

qrcode.react and its Nayuki QR generator, Valtio and proxy-compare, and react-icons retain their individual notices. Original Font Awesome Free and Remix Icon designs, attribution and terms are included under `licenses/extra-notices/artwork`. React and React DOM (MIT) and esbuild (MIT) are development dependencies fetched using the lockfile, not vendored binary distributions. Their licenses are in the respective installed packages.
