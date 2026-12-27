#!/bin/sh
# Builds the headless mGBA driver used by tests/test_gba_debug_mgba.py.
# Needs: cmake, ninja (or make), a C compiler, zlib headers, and an mGBA source checkout.
#   MGBA_SRC=/path/to/mgba ./build_mgba_headless.sh /path/to/outdir
# Tested with mGBA master 39a3d93 (GDB stub as of Nov 2026). The result is a test fixture only:
# it runs mGBA's real GDB stub, not the Qt/SDL frontend a player uses.
set -e
SRC=${MGBA_SRC:?set MGBA_SRC to an mGBA checkout}
OUT=${1:?output directory}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT" && cd "$OUT"
cmake -G Ninja "$SRC" -DCMAKE_BUILD_TYPE=Release -DBUILD_QT=OFF -DBUILD_SDL=OFF -DBUILD_GL=OFF -DBUILD_GLES2=OFF \
  -DBUILD_GLES3=OFF -DUSE_EPOXY=OFF -DUSE_SQLITE3=OFF -DUSE_LIBZIP=OFF -DUSE_ZLIB=ON -DUSE_PNG=OFF -DUSE_LUA=OFF \
  -DUSE_FFMPEG=OFF -DUSE_LIBEDIT=OFF -DUSE_EDITLINE=OFF -DUSE_DISCORD_RPC=OFF -DUSE_MINIZIP=OFF -DUSE_LZMA=OFF \
  -DUSE_ELF=OFF -DENABLE_GDB_STUB=ON -DBUILD_SHARED=OFF -DBUILD_STATIC=ON -DBUILD_TEST=OFF -DBUILD_PERF=OFF \
  -DBUILD_EXAMPLE=OFF -DBUILD_HEADLESS=OFF -DM_CORE_GB=OFF -DM_CORE_GBA=ON
ninja mgba
# The driver must be compiled with the library's own definitions or struct layouts differ.
DEFS=$(ninja -t commands mgba | grep 'gba/core.c' | head -1 | tr ' ' '\n' | grep '^-D' | tr '\n' ' ')
gcc -O1 $DEFS -o mgba_headless "$HERE/mgba_headless.c" -I"$SRC/include" -I"$OUT/include" -L. -lmgba -lz -lpthread -lm
echo "built $OUT/mgba_headless"
