# Native helper reconstruction — validation against alpha.98

Scope: the six legacy helpers with matching older archives, plus the existing Azahar and three Eden C helpers and RegLatch. All work used copies of the recovery and alpha.98 source trees. No originals, staged binaries or packages were changed. No game/emulator, shipped executable or shipped shared library was run; tests were reviewed and used freshly built code and synthetic arrays, sparse file descriptors or self-owned memory. This does not certify hardware compatibility.

## Source preservation

All 417 files listed under legacy-go/ and legacy-eden/ in the recovery manifest matched their recorded SHA-256. All six corresponding alpha.98 binaries matched the original paired archive hashes. The rebuilt Go executable `bin/malory` and RegLatch executable `bin/reglatch` exactly match the old bytes; this proves that the tested source and build inputs generate those existing artifacts. The recovered source for memscan likewise generated the byte-identical shipped C API header, but the shared library itself is not byte-identical. See `native-sha256-table.tsv` for all hashes and dependencies, including the other mismatches.

Keep the full recovered source trees under `Malory/recovered-source/legacy-go` and `Malory/recovered-source/legacy-eden`, the project and C sources under `Malory/project` and `Malory/native`, and their original licenses. The current alpha.99 source-backed Eden replacement is a separate build and is outside this audit. The old `bin/eden-memscan` lacked recovered source and is not approved by this report.

## Pinned build environment

Linux x86-64, GNU GCC 14.2.0 (Debian 14.2.0-19), GNU Binutils 2.44. The official Go releases and SHA-256 for linux-amd64 tarballs were checked against the official release index. Download from https://go.dev/dl/ (not mirrors) and verify before extracting.

| Tool | Verified SHA-256 | Used for |
| --- | --- | --- |
| go1.23.2.linux-amd64.tar.gz | 542d3c1705f1c6a1c5a80d5dc62e2e45171af291e755d591c5e6531ef63b454e | recovered Go helpers |
| go1.24.7.linux-amd64.tar.gz | da18191ddb7db8a9339816f3e2b54bdded8047cdc2a5d67059478f8d1595c43f | RegLatch |
| go1.25.4.linux-amd64.tar.gz | 9fa5ffeda4170de60f67f3aa0f824e426421ba724c21e133c1e35d6159ca1bec | alternate compiler check, future scanner prototype only |

Matching versions were determined from the shipping binaries' Go metadata. Go 1.25.4 also successfully compiled all four Go projects; those outputs are not the verified exact versions. No packages were installed. Modules build offline: memscan's vendored source and manifest hashes pin its nominal v0.0.0 x/sync, x/sys dependencies, not a resolvable latest version. mGBA imports the scanner package through its existing relative replacement ../memscan-source; it does not download dependencies.

## Build (separate output, never overwrite a live plugin)

Run from the extracted Malory/ root. Set GO123 and GO124 to the absolute paths of the respective verified go binaries; OUT to an absolute empty output directory. These are the commands actually used, adapted to the intended release source directory structure.

```sh
export GOOS=linux GOARCH=amd64 GOAMD64=v1 GOTOOLCHAIN=local
export GOPROXY=off GOSUMDB=off LC_ALL=C
mkdir -p "$OUT"

# Exact originals.
(cd recovered-source/legacy-go/native &&
 CGO_ENABLED=0 "$GO123" build -buildvcs=false -trimpath -ldflags="-s -w" -o "$OUT/malory" .)
(cd project/RegLatch &&
 CGO_ENABLED=0 "$GO124" build -buildvcs=false -trimpath -ldflags="-s -w" -o "$OUT/reglatch" .)
cc -O3 -fPIC -shared -o "$OUT/azahar-scan.so" native/azahar_scan.c -lm

# Original metadata does NOT include -trimpath for these two Go builds.
# Successful recreation of buildable source; output bytes differ because original
# non-trimmed debug metadata contained different absolute paths. Other changes
# may also contribute. Existing memscan.h is byte-identical to the generated one.
(cd recovered-source/legacy-go/memscan-source &&
 CGO_ENABLED=1 "$GO123" build -mod=vendor -buildvcs=false -buildmode=c-shared -o "$OUT/memscan.so" ./cmd/backend)
(cd recovered-source/legacy-go/mgba-fastscan &&
 CGO_ENABLED=1 "$GO123" build -mod=mod -buildvcs=false -o "$OUT/mgba-fastscan" .)

# Historical C helpers use GCC 13.3.0 Ubuntu build metadata, whereas this
# verification used GCC 14.2.0. Public exported symbol sets match; hashes differ.
cc -O3 -std=c11 -Wall -Wextra -Werror -pthread -o "$OUT/eden-fastscan" recovered-source/legacy-eden/native/eden_fastscan.c
cc -O3 -std=c11 -fPIC -shared -Wall -Wextra -Werror -o "$OUT/eden-scan.so" recovered-source/legacy-eden/native/eden_scan.c
cc -O3 -fPIC -shared -o "$OUT/eden-xor.so" recovered-source/legacy-eden/native/eden_xor.c
cc -O3 -march=x86-64-v2 -mtune=znver2 -fPIC -shared -pthread -o "$OUT/eden-auto.so" native/eden_auto.c
cc -O3 -fPIC -shared -pthread -o "$OUT/eden-capture.so" native/eden_capture.c -ldl
cc -O3 -fPIC -shared -o "$OUT/eden-compare.so" native/eden_compare.c
```

For a future rebuilt release, prefer `-trimpath` for both Go helpers that currently lack it, using new audited hashes, and align `CC`/sysroot to the oldest supported SteamOS environment. Do not imply that such a new build reproduces the older binary byte-for-byte. Old C helper identities require the matching pinned Ubuntu GCC/sysroot; exact source-byte reproduction has not been established for them. The unchanged alpha.98 Azahar C source produced exact bytes with the generic command above; the README x86-64-v2/znver2 build command produces a different hash and should not be called its original recipe.

## Results and limits

- 3 binary exact matches: malory, reglatch, azahar-scan.so. The exact generated memscan.h is also confirmed.
- Recreated non-exact Go binaries: memscan.so (19/19 public exported functions, exact header) and mgba-fastscan (same Linux x86-64 static executable build target/dependency metadata). Their originals use Go 1.23.2 and absolute debug/build paths; exact binary parity is not proved.
- Recreated non-exact C binaries: eden-fastscan, eden-scan.so, eden-xor.so, eden-auto.so, eden-capture.so, eden-compare.so. Shared exported sets equal; tested fixture behavior is not full ABI proof.
- ELF GLIBC symbol floors: original/rebuilt memscan.so and eden-fastscan, eden-auto.so, eden-capture.so have maximum required GLIBC symbol version 2.34; azahar-scan.so max 2.33; eden-scan.so max 2.15; rebuilt eden-xor.so and eden-compare.so have no versioned glibc dependencies (old binaries max 2.4). These are maximum symbol version requirements, not guarantees that other runtime facilities are available. Eden capture dynamically loads system libzstd.so.1. Go malory, mgba-fastscan and RegLatch are statically linked. The oldest maintained SteamOS/glibc and actual Decky environment still need checks.
- 18 selected Go 1.23.2 tests passed (native engine six non-process fixture tests, memscan scanner seven, mGBA five); six Go 1.24.7 native engine fixture tests passed. 25 Python-driven tests ran against freshly built Eden C helpers with synthetic memory/dummy buffers; all passed. One additional owned memfd test directly checked all three Eden Auto bitmap lanes, read/skip counts and sparse holes; passed. A ResourceWarning for an unclosed self-process environ file occurred in one existing test but did not fail it. No actual game process or physical Deck was tested. Full ptrace/integration suite or Unity runtime testing not claimed.
- Prior scanner prototype audit using Go 1.25.4 found upstream vectorized float paths can abort with race/checkptr enabled; this remains a separate upstream risk, not a failure reproduced by the ordinary Go 1.23.2 tests in this review.

## Notices (historical native helper reconstruction)

Retain GPL-3.0-or-later, the original Kayon/Reroll and memscan notices and BSD-style x86asm licenses in both historical native Go and current RegLatch. Preserve all memscan vendor notices (golang.org/x/sync and golang.org/x/sys). The accompanying `go-runtime-notices` holds verified Go toolchain LICENSE/PATENTS and vendor notice files matching 1.23.2, 1.24.7 and 1.25.4; include notices matching every compiled Go version distributed, including static binaries and Go code in shared libraries. Do not remove license notices from source headers. Compiler/link/runtime and dependency licenses must remain addressed in the wider release audit; this report does not clear vendored Capstone, Keystone or UI assets.

The optional managed-assembly companion is absent in the current no-Unity
candidate. Additional fresh builds of seven standard scanners are recorded
under standard-scanner-reproducibility; their output hashes match between two
isolated builds but differ from prior shipping hashes. The installed binaries
are deliberately retained, not swapped on synthetic tests alone.

No publication, staged replacement, remote update, original-file modification or test on hardware was performed.
