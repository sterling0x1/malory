# Build the v0.9.6 no-Unity source prerelease

The code is the full non-Unity implementation. No generated executable
payloads or installer are shipped by this branch. A public binary build
requires separate reviewed runtime and license evidence; the steps below are
for an authorized offline maintainer's local development/testing.

## Check out the source

```sh
git clone --branch prerelease/malory-v0.9.6 --single-branch https://github.com/sterling0x1/malory.git
cd malory
```

## Prerequisites and pinned source

- Linux x86-64 build environment, GNU compiler/binutils, Python 3, Node.js LTS
  and npm. Build in an isolated checkout rather than a live plugin directory.
- The UI uses the locked esbuild 0.25.12 dependency under ui/.
- The recovered native build notes specify Go 1.23.2 for the historical
  scanner helpers, Go 1.24.7 for the original RegLatch build and Go 1.25.4
  for the source-backed read-only Eden range replacement. The compiler archive
  URLs and SHA-256 pins are listed in the native build/source notes.
- All relevant recovered native source and vendored Go dependency sources
  are included. Original dependency source snapshots and notices for Capstone,
  Keystone and the adapted UI components are present. The pinned upstream
  Python wheels and source archives verify against official package hashes;
  the source branch does not distribute their compiled shared libraries.

## Build frontend

From the repository root:

```sh
npm ci --prefix ui
npm run build
node ui/build.mjs --check
node tests/test_no_unity_v096.cjs
python tests/test_no_unity_runtime_v096.py
```

The last two checks exercise mock UI/static structure only; they are not
physical-controller or live-game tests.

## Build the native prerequisites in a separate directory

The existing complete source and historical build recipes live here:

| Component | Build source / recipe |
| --- | --- |
| Original Malory helper, memscan shared library/header, mGBA helper | recovered-source/legacy-go/ |
| RegLatch host debugger | project/RegLatch/ |
| Azahar scanner / Eden full-range helpers | native/ and recovered-source/legacy-eden/ |
| Source-backed read-only Eden range replacement | recovered-source/legacy-go/EDEN-RANGE-BUILD.md |

The original/reconstructed compiler commands, source paths and known limits
are in [recovered-source/BUILD-RECIPES.md](recovered-source/BUILD-RECIPES.md).
The new repeatable ordinary scanner build recipe and independent hash/ABI
evidence are in [recovered-source/standard-scanner-reproducibility/README.md](recovered-source/standard-scanner-reproducibility/README.md).
Do not treat a compiler success, matching public export names, or synthetic
fixtures as evidence of Steam Deck hardware compatibility.

After compiling with those recipes, review the build output/ABI and copy the
required generated helper files into the checkout's bin/ only for local
testing. The full required runtime file list is enforced by scripts/package.py.
SOURCE-PRERELEASE-OMITTED-BUILDS.tsv identifies the deliberate omissions and
prior private hashes; newly rebuilt output can differ from historical binaries.

## Restore official pinned developer libraries

The verified Linux x86-64 wheel filenames, direct official URLs and SHA-256
values are recorded in [recovered-source/native-python-dependency-pins.json](recovered-source/native-python-dependency-pins.json).
Obtain the two official wheels separately and verify their hashes. The
offline helper below accepts the exact two downloaded wheel paths, verifies
the entire archive and native member hashes, and copies only the expected
two library files to the local checkout. It does not execute them or fetch
anything from the network.

```sh
python scripts/restore_native_libraries.py --capstone /path/to/capstone-5.0.9-linux-x86_64.whl --keystone /path/to/keystone_engine-0.9.2-linux-x86_64.whl
```

These native libraries and generated UI/helper outputs are ignored by Git.
The source snapshots and license notices remain in the source tree.

## Make a private local development package

Only after all required generated runtime artifacts are present, and only
in an isolated reviewed checkout:

```sh
python scripts/package.py /path/outside/source/tree --private-test
```

This creates a **local private test** source/installer pair with CRC and
byte-parity checks. The packager rejects missing runtime components; it
doesn't turn a source prerelease into a public installer automatically.

Do not install this branch directly. Back up the previously working installer
and settings. Use an authorized offline single-player target, and evaluate
clean install, controller navigation, scanning and rollback before relying
on this code. No hardware-validated or stable binary release is represented
by the source branch.
