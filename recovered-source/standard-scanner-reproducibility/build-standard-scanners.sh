#!/bin/sh
# Build existing, unmodified conventional scanner sources offline for
# a private provenance comparison. Outputs must not replace live binaries.
# Usage: build-standard-scanners.sh <private extracted Malory source root> <fresh output root> <verified Go 1.23.2 executable>
set -eu
[ "$#" -eq 3 ] || exit 2
SRC=$(realpath "$1")
OUT=$(realpath -m "$2")
GO=$(realpath "$3")
[ ! -e "$OUT" ] || { echo "Output root must be new" >&2; exit 1; }
case "$OUT/" in "$SRC/"*) echo "Output must be outside source" >&2; exit 1;; esac
[ "$("$GO" version)" = "go version go1.23.2 linux/amd64" ] || exit 1
gcc --version | head -1
export GOOS=linux GOARCH=amd64 GOAMD64=v1 CC=gcc CGO_ENABLED=1 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off LC_ALL=C
mkdir -p "$OUT/src" "$OUT/cache" "$OUT/modcache" "$OUT/bin"
export GOCACHE="$OUT/cache" GOMODCACHE="$OUT/modcache"
cp -a "$SRC/recovered-source/legacy-go/memscan-source" "$OUT/src/"
cp -a "$SRC/recovered-source/legacy-go/mgba-fastscan" "$OUT/src/"
cd "$OUT/src/memscan-source"
"$GO" test -mod=vendor ./scanner -count=1
"$GO" build -mod=vendor -buildvcs=false -trimpath -buildmode=c-shared -o "$OUT/bin/memscan.so" ./cmd/backend
cd "$OUT/src/mgba-fastscan"
"$GO" test -mod=mod -count=1 -run '^(TestExactAndFuzzy|TestNoCrossBank|TestUnsigned32AndBytes|TestUnalignedExactAndRefine)$' .
"$GO" build -mod=mod -buildvcs=false -trimpath -o "$OUT/bin/mgba-fastscan" .
mkdir "$OUT/csrc"
cp "$SRC/recovered-source/legacy-eden/native/eden_fastscan.c" "$SRC/recovered-source/legacy-eden/native/eden_scan.c" "$SRC/native/eden_auto.c" "$SRC/native/eden_capture.c" "$SRC/native/eden_compare.c" "$OUT/csrc/"
cd "$OUT/csrc"
gcc -O3 -std=c11 -Wall -Wextra -Werror -pthread -o "$OUT/bin/eden-fastscan" eden_fastscan.c
gcc -O3 -std=c11 -fPIC -shared -Wall -Wextra -Werror -o "$OUT/bin/eden-scan.so" eden_scan.c
gcc -O3 -march=x86-64-v2 -mtune=znver2 -fPIC -shared -pthread -o "$OUT/bin/eden-auto.so" eden_auto.c
gcc -O3 -fPIC -shared -pthread -o "$OUT/bin/eden-capture.so" eden_capture.c -ldl
gcc -O3 -fPIC -shared -o "$OUT/bin/eden-compare.so" eden_compare.c
sha256sum "$OUT"/bin/*
