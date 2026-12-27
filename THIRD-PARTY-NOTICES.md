# Third-party notices — Malory v0.9.6 no-Unity (source prerelease)

Malory is derived from Kayon's Reroll and its memscan engine. See LICENSE and
MEMSCAN_GPL_3_LICENSE.txt; inherited Decky template BSD notices are retained.
RegLatch and its x86asm notices are supplied under licenses/RegLatch.
Historical Go helpers and memscan dependencies have notices under
licenses/legacy-go and the original source trees under recovered-source/.

This is a full source prerelease, not clearance for publishing assembled
binary installers. No compiled native or loader payload is included.
The optional Unity component and its runtime, companion and dependency-specific
source archives/notices have been removed entirely from this candidate. All
other incorporated components retain their applicable licenses and notices.

UI notices under licenses/ui cover the pinned @decky/api, @decky/ui, Valtio,
proxy-compare, react-icons and qrcode.react distributions. Full upstream Decky,
qrcode.react and react-icons source snapshots and provenance are in
recovered-source/vendor-reference; relevant license texts accompany the
installer. Review applicable LGPL corresponding-source and relinking
obligations before a public release.

The alpha.99 replacement Eden range helper is a new implementation, exact
direct source and build recipe under recovered-source/legacy-go with original
licenses and tests. Its two clean independent builds matched SHA-256
5d4ec3e7498c84cb62fbe3da568f3f97141c93aa5f36edfd9223f5ba0265eaa8.
The duplicate bundle containing the old compiled artifact and logs has been
omitted; all direct corresponding source is retained. The missing-original-
source legacy Eden helper is not included.

The seven embedded SVG path geometries were matched to pinned Font Awesome
Free 5.15.4 (CC BY 4.0) and Remix Icon (Apache 2.0 revision) upstream assets;
original attribution and licenses are in licenses/extra-notices/artwork.
Nayuki QR Generator MIT and generated helper notices are in
licenses/extra-notices/artifact-notices. See the UI source manifest and
NOTICE-REVIEW.md for remaining rebuild and redistribution checks.

The vendor Capstone 5.0.9 and Keystone 0.9.2 source archives and existing
notices are retained in this source tree and verify against the official PyPI
source digests. Both old private shared libraries matched exact official
Linux wheel members; the pins are in recovered-source/native-python-dependency-pins.json.
The compiled libraries are not redistributed in this source branch. Review
applicable Keystone exception and corresponding-source obligations before
any assembled binary distribution. Matching Go runtime
and dependency notices for 1.23.2, 1.24.7 and 1.25.4 are collected under
licenses/go-runtime. Earlier and fresh scanner build evidence is recorded
under recovered-source, without swapping unvalidated new runtime binaries.
