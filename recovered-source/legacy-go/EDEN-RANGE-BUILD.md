# Eden memscan range helper — source-backed replacement

**New implementation, not the missing original source.** The older Reroll+ / Malory v0.6.10 package shipped a separate `eden-memscan` executable, yet its `cmd/eden-range` corresponding source was missing. This replacement was written from the existing Python JSON interface and recovered Kayon memscan GPL scanner source, without reverse engineering the old executable. Original restored memscan files remain unchanged; `cmd/eden-range/main.go` and its Go tests are the only additions inside the memscan source tree. This binary does not restore the original executable's provenance. Do not label this as the old build; remove the obsolete copy from any prospective distribution.

## Build

- Official Go 1.25.4 linux-amd64: https://go.dev/dl/go1.25.4.linux-amd64.tar.gz
- Archive SHA-256 from https://go.dev/dl/?mode=json&include=all:
  `9fa5ffeda4170de60f67f3aa0f824e426421ba724c21e133c1e35d6159ca1bec`.
- Download/verify/extract the compiler separately. No toolchain downloads or network access in the build. Vendored `x/sys` and original source/build materials are included.

From the extracted bundle:

    GO=/absolute/path/to/go/bin/go ./build-eden-range.sh

Equivalent module-root command (run from memscan-source):

    GOTOOLCHAIN=local GOENV=off GOPROXY=off GOSUMDB=off GOFLAGS= \
      GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 \
      /absolute/path/to/go/bin/go build -mod=vendor -buildvcs=false \
      -trimpath -ldflags='-s -w -buildid=' -o ../eden-memscan ./cmd/eden-range

Expected binary SHA-256:

    5d4ec3e7498c84cb62fbe3da568f3f97141c93aa5f36edfd9223f5ba0265eaa8  eden-memscan

Two independent commands rebuilt identical bytes with the pinned toolchain. Linux x86_64, static, stripped, baseline amd64/v1, no libc dependency, no dynamic loader, no embedded private workspace paths. Needs executable permission, Linux inherited file descriptors, procfs self-fd inspection, and ordinary pread/fstat/lseek; no root needed for its owned-memfd test. Steam Deck/Eden physical compatibility and performance are not independently tested.

## Interface and trust boundary

Accept exactly one JSON object on stdin with `pid,backing,offset,length,width,value,capacity,fd` as the existing bridge specifies; up to 4 KiB request, scan length 256 MiB, widths 1/2/4/8, unsigned value representable by width, at most 40,000 returned offsets. Return JSON containing sorted naturally aligned backing offsets plus `processed,failures,read_bytes,skipped_bytes,engine` and an optional `error`.

The Python bridge must still verify the selected emulator, mapping identity, shared offset-zero HostMemory backing, device, inode and size. The helper will not discover a process or open arbitrary external process handles. It only accepts the inherited read-only fd (regular unlinked, exact `/memfd:HostMemory (deleted)`, tmpfs/hugetlbfs, range within st_size), checks its identity/size before and after, and uses position-independent `pread`. It never writes, attaches, pauses, or uses PID/backing to open remote memory.

Nonzero values can skip confirmed zero-backed sparse holes with SEEK_DATA/SEEK_HOLE when internal boundaries are aligned to the width. Zero values scan every byte. Unsupported extent queries, excessively fragmented extent plans or unexpected unaligned boundaries revert to full reads. Actual seek failure (other than feature unavailability) and any unreadable/short read return explicit error, failures=1, no offsets. Successful results satisfy processed = read_bytes + skipped_bytes = requested length. Saturation returns the first capacity sorted offsets, reads every allocated byte even after reaching capacity, and leaves the caller to run the existing uncapped dense rescan (verified in tests). It does not guarantee a coherent instant-in-time snapshot if underlying game pages mutate during scanning. The exact memfd name match is stricter than some versions of the bridge: unexpected backing names cause normal fallback, not risky reads.

## Validation

    cd memscan-source
    go test -mod=vendor ./cmd/eden-range ./scanner
    go test -mod=vendor -race ./cmd/eden-range
    cd ..
    python3 -m unittest discover -s tests -p test_helper.py -v
    python3 tests/benchmark_helper.py

The two retained Python adapter files under integration/ allow standalone helper tests. For optional service integration, copy **the project's existing Python files and its owned-fixture test dependencies** into integration/, put only the replacement helper at integration/bin/eden-memscan, and run tests/test_service_fallback.py or the archived test_eden_memscan_v0610.py from that project copy. Do not install or run the old executable. The fixture tests do not require an actual Eden game.

Results: six existing test_eden_memscan_v0610 cases passed with the replacement in a separate test copy. Four new Go test groups passed, including 120 exact comparisons across widths/values/alignments/capacity; short/error read after cap; sparse plan, zero and extent fallback; strict JSON bounds. Original scanner tests passed. New Go test groups passed under -race. Four Python tests passed against actual owned memfd descriptors, including 288 direct range/width/value/shape/cap combinations, rejection of invalid descriptors/overflow, and no memory mutation. Two additional service-layer fixture cases passed: all 262,144 dense candidates recovered after helper's 40k output saturation, and injected error fell back to reference scanner without losing results. Actual game-memory access not tested.

## Synthetic benchmark

64 MiB owned HostMemory memfd; nine randomized/interleaved fresh memfds per engine/shape. Times medians in milliseconds, Go includes subprocess startup, JSON processing and actual fd reads. Reference is Python mmap.find on its own equivalent fixture; tensor/game/read speeds are not inferred.

| Shape | New helper (ms) | Python oracle (ms) | Helper reads | Helper confirmed skips | Returned hits |
|---|---:|---:|---:|---:|---:|
| Three rare values in three allocated pages | 3.298 | 72.905 | 12,288 B | 67,096,576 B | 3 |
| Entire 64 MiB allocated, three rare values | 30.862 | 50.374 | 67,108,864 B | 0 B | 3 |
| Every 32-bit word matches | 38.407 | 9.173 | 67,108,864 B | 0 B | first 40,000 |

In the last case the oracle only enumerates to the cap; the helper also verifies remaining byte-read coverage, and the caller still needs the dense rescan. Thus this is a useful sparse helper, not a universal dense performance improvement. Fresh memfds matter: touching a sparse hole with mmap may allocate pages before the next trial. Every returned offset matched the oracle. Raw timing is included.

## Licensing

The original Kayon scanner implementation and recovered source copyright notices and GPLv3 license remain intact; the new glue, recipe and tests are GPL-3.0-or-later. Original third-party vendor licenses included. Go standard-library/runtime notices included separately (Go executable includes static runtime). Do not claim the recovered historical fork equals an authenticated upstream version without comparing it. This source and recipe correspond to the *new* provided binary, not any old shipped missing source artifact.
