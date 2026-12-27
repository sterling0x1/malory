# Source prerelease scope

This is the full prior 0.9.6 Malory implementation source except for the
explicitly removed optional Unity component, not a browser-only preview.
The full Decky frontend, Python and Lua services, recovered C/Go helpers,
and corresponding build sources and licenses are retained. No existing
non-Unity backend implementation has been extended or modified.

The branch intentionally excludes generated frontend output and precompiled
binary payloads, including native helpers and vendor shared libraries. Each
omission is recorded in SOURCE-PRERELEASE-OMITTED-BUILDS.tsv and can be rebuilt
or, for pinned upstream libraries, restored from the official verified
dependency archives. Upstream source snapshots and original notices are
preserved. Generated test ROMs/saves and private development artifacts
were omitted in the no-Unity candidate; original synthetic generators and
verified test fixture hashes remain.

No prebuilt Decky installer, executable binary release, public release tag
or hardware-verified support claim accompanies this branch. A separate
private no-Unity package retains the previous runtime bytes for its owner's
testing and rollback. A fresh local build has different hashes where original
historical toolchain paths differed; the prior reproducibility evidence
covers seven conventional scanner helpers, not every private runtime.

This software is experimental and privileged when run through Decky, with
debugger functions limited by the user's target authorization. Use only on
owned or authorized **offline single-player** test targets. Do not attach to
protected multiplayer games or other users' processes, bypass access controls,
or use this as a remote service. Source availability does not certify a safe
target, actual hardware or any particular game compatibility. Inspect the
code and test in a disposable environment. Physical clean-install and
rollback, complete corresponding-source/licence review for redistributed
binaries, and supported-target/privilege safety assessment are required before
any public binary release.

See BUILD-SOURCE.md for the path from the complete source tree to a local
private test package; do not try to install the source archive directly.
