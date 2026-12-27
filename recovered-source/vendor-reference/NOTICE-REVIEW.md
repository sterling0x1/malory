# Third-party provenance recovery (Malory v0.9.6 no-Unity candidate)
 
This is a private release-audit staging record, not a legal opinion or a claim that a build has been reproduced. Source ZIPs under `source/` are upstream reference artifacts, not installer payloads. Use the associated manifests for SHA-256 and commit evidence. Include the relevant license texts in both distributed installer and source package. Where the original source archives contain extra materials for their own tests, review before including them; do not silently expand the actual executable payload.
 
## UI
- Decky API 1.1.3: LGPL-2.1. Exact published npm gitHead `d1b7f16070777a0ada939cbacd3606eeba0574f5` (SteamDeckHomebrew/loader-api).
- Decky UI 4.11.1: LGPL-2.1. Exact published npm gitHead `f8fda380f1e23bd85bd2fdd5e58267c3b1081399` (SteamDeckHomebrew/decky-frontend-lib).
- Both npm package archives were independently verified against the original fork's integrity pins; upstream source ZIP commit and build lockfiles are preserved. Malory's extracted/adapted shims must also remain in the published source. Provide a usable procedure allowing recipients to edit or replace those portions and rebuild/reinstall; retain the actual source and build inputs for the shipped JS, include LGPL notices clearly in the application's documentation, and do not add contractual prohibitions on modifying/debugging the library. Verify the existing `npm ci --prefix ui; npm run build` workflow against the shipped JS and provide a replaceable/modified-library test before claiming corresponding-source compliance. Do not assert exact byte provenance of the recovered JS fragments until compared to the pinned packages. 
- qrcode.react 4.2.0: Paul O'Shannessy, ISC. Source at `f91d2bdcc39def6c5c77178743a44f935a740992`; vendored QR Code Generator by Project Nayuki, MIT. The exact source tree contains the complete Nayuki MIT license, recovered in `artifact-notices/Nayuki-QR-Code-Generator.LICENSE`.
- Valtio 2.2.0, proxy-compare 3.0.1, and react-icons 5.5.0: MIT notices independently recovered from SHA-512 verified npm archives in the preceding `ui-notices/` pass. React-icons' upstream v5.5.0 source tag pins the upstream artwork below.
   
### Attributions for the icons in the bundled react-icons.js
All seven upstream SVGs were matched to their actual path geometry in Malory's vendor JS, not merely inferred from names.
- **Font Awesome Free 5.15.4** by Fonticons, Inc. / @fontawesome. `FaCaretDown`, `FaCaretUp`, `FaCog`: converted from CC BY 4.0-licensed SVGs into JavaScript/React components by react-icons, with geometry preserved. Source: <https://github.com/FortAwesome/Font-Awesome/tree/afecf2af5d897b763e5e8e28d46aad2f710ccad6>, license: <https://creativecommons.org/licenses/by/4.0/>. Retain full upstream license and original comments in the recovered SVGs, and preserve this attribution in distributed notices.
- **Remix Icon** by Remix Design. `RiAlertFill`, `RiArrowDropLeftLine`, `RiArrowDropRightLine`, `RiDiceFill`: converted SVG-to-React with path geometry preserved. Source: <https://github.com/Remix-Design/RemixIcon/tree/c1c01303b97f81bce88374220e08c3d80c9f241a>. This specific pinned version is Apache-2.0 (not a newer license); keep its full license and any attribution/NOTICE requirements. See `artwork/` and its manifest.
- The UI also contains generated esbuild/Babel helpers. Review generated-code license notices (especially Babel's MIT) when finalizing the source and installer. None of these attributions changes the overall Malory GPL-3.0-or-later designation.
 
## Scope of this candidate

The optional managed-assembly companion and its runtime were removed from the
v0.9.6 no-Unity candidate. This record retains the relevant UI source and
artwork license review only. Historical private owner archives preserve the
prior companion provenance separately.

## Remaining checks
- Verify the artifact actually reproduced from all recovered source and build/toolchain pins, with prebuilt private paths stripped where needed. 
- Ensure all applicable license/attribution/source/relink information travels with the public release assets.
- New Eden fallback, if accepted, must be disclosed as a replacement and tested; the old `cmd/eden-range` source remains unavailable.
