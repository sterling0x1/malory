# v0.9.6 no-Unity source prerelease

This branch contains source only; the following private-candidate test record
is historical evidence, not verification of a newly rebuilt public installer.

# Prior v0.9.6 private no-Unity packaging candidate

Status: NOT a public release. The separate managed-assembly feature is removed
as approved, with its UI, RPC, dependencies, reference archives and tests.
All other existing runtime backend source and native payloads are preserved
unchanged. The original private v0.9.6 remains untouched. No native PS5 feature
is included.

The independent scanner build audit covers two cold builds of memscan.so and
mgba-fastscan from unmodified recovered source (pinned Go 1.23.2) and five
read-only numeric C scanner helpers (GCC 14.2.0). Newly built bytes match each
other; the public C header and exports match prior copies. Both sets passed
synthetic scanning/pure array checks. These are alternative new hashes, not
exact historical binaries or hardware validation. See
recovered-source/standard-scanner-reproducibility/.

Source/installer parity, UI rebuild, absence of the removed feature, and
mock controller/UI smoke tests are packaging checks. Actual supported target
scope/permissions, source/licence review, surviving legacy component
reproducibility, clean install and rollback, and offline physical hardware
testing remain necessary before a genuine public release. The removed feature's
proprietary build references are no longer required by this candidate.

Historical evidence follows; prior test results are not new hardware tests.

# Alpha.99 private release candidate validation

Status: NOT a public release. Alpha.98 native Known Auto improvements are retained
and the legacy missing-source Eden helper was replaced with a newly implemented
read-only helper built from restored GPL memscan source.

- Alpha.99 staged verification: 6 existing Eden memscan protocol/service fixture
  tests passed, 7 alpha.98 native Known Auto fixture tests passed, 4 targeted
  compiled UI test files passed, pinned UI build matched source.
- The direct recovered helper source and tests were verified alongside the original reference bundle containing the Go tests, 288 direct
  owned-memfd differential cases, bounded protocol and error tests, dense
  saturation fallback (262,144 hits recovered), race test for its new code,
  raw timing samples and a clean independent reproducible build. SHA-256
  5d4ec3e7498c84cb62fbe3da568f3f97141c93aa5f36edfd9223f5ba0265eaa8.
- This is not a benchmark on physical Deck or Eden. No real game was run in
  these tests, no public release was created, and no user's saves were touched.

Physical test before public release: clean install with prior ZIP/settings
backup, launch an offline native game, run Known Auto 8 and small refinement,
try large Unknown then New scan, repeat Known Auto, confirm cleanup and timing;
test Eden Exact in an offline title, dense/capped and sparse search and normal
fallback, game switching, shutdown/restart, rollback. Record device/SteamOS/
Decky versions and measured scan times. Do not claim stable release readiness
until remaining source, licence and build checks in private release audit are
resolved.

Independent source rebuild review: three existing native binaries were reproduced
byte-for-byte (malory, RegLatch, Azahar .so), and the memscan public API header
matched exactly. Eight other Go/C helper sources build with matching shared
library exports where applicable but differ from original binary hashes. Fifty
synthetic tests passed on the independently rebuilt code. This is distinct
from the new helper's exact cold-cache build and does not establish physical
Deck compatibility. Build commands, toolchain hashes and ABI limits are in
recovered-source/BUILD-RECIPES.md and native-sha256-table.tsv. Historical validation of removed components is not claimed.
