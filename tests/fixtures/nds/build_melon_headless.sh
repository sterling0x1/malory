#!/bin/sh
# Builds the headless melonDS driver used by tests/test_melonds_v093.py (NOT shipped to users).
# Usage: build_melon_headless.sh /path/to/melonDS-checkout /path/to/build-dir [extra g++ flags, e.g. -D_FORTIFY_SOURCE=3]
# Needs: cmake, ninja, g++ >= 11. Qt/SDL are not required (BUILD_QT_SDL=OFF).
set -e
SRC="$1"; OUT="$2"; shift 2
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$OUT"
cmake -G Ninja -S "$SRC" -B "$OUT/core" -DBUILD_QT_SDL=OFF -DCMAKE_BUILD_TYPE=Release \
      -DENABLE_OGLRENDERER=OFF -DENABLE_LTO_RELEASE=OFF -DCMAKE_CXX_FLAGS="$*" -DCMAKE_C_FLAGS="$*"
ninja -C "$OUT/core" src/libcore.a src/teakra/src/libteakra.a
g++ -O1 -g "$@" -DARCHITECTURE_x86_64=1 -DGDBSTUB_ENABLED -DJIT_ENABLED -DNDEBUG -std=gnu++17 \
    -I"$SRC/src/teakra/include" -I"$OUT/core/src" -I"$SRC/src" \
    -o "$OUT/melon_headless" "$HERE/melon_headless.cpp" \
    "$OUT/core/src/libcore.a" "$OUT/core/src/teakra/src/libteakra.a" -lpthread -lrt
echo "built $OUT/melon_headless"
