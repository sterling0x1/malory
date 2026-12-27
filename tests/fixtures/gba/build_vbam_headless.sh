#!/bin/sh
# Builds the headless VBA-M driver used by tests/test_gba_debug_vbam.py.
#   VBAM_SRC=/path/to/visualboyadvance-m ./build_vbam_headless.sh /path/to/outdir
# Tested with the v2.2.3 tag. SDL2 is not needed; a stub SDL2Config.cmake satisfies configure on trees that
# insist on it. The core is built WITHOUT _FORTIFY_SOURCE because the GDB stub aborts under it (see
# malory_gba_debug.py). Test fixture only: not the wx/SDL/Qt frontend.
set -e
SRC=${VBAM_SRC:?set VBAM_SRC to a VBA-M checkout}
OUT=${1:?output directory}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT/fakesdl" && cd "$OUT"
cat > fakesdl/SDL2Config.cmake <<'CM'
set(SDL2_FOUND TRUE)
if(NOT TARGET SDL2::SDL2)
  add_library(SDL2::SDL2 INTERFACE IMPORTED)
endif()
CM
cmake -G Ninja "$SRC" -DSDL2_DIR="$OUT/fakesdl" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DENABLE_SDL=OFF \
  -DENABLE_WX=OFF -DENABLE_QT=OFF -DENABLE_DEBUGGER=ON -DENABLE_LTO=OFF -DENABLE_BZ2=OFF -DENABLE_LZMA=OFF \
  -DENABLE_ASM=OFF -DDISABLE_OPENGL=ON \
  -DCMAKE_CXX_FLAGS="-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0" -DCMAKE_C_FLAGS="-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
ninja vbam-core
FLAGS=$(ninja -t commands vbam-core | grep 'gbaRemote.cpp' | head -1 | tr ' ' '\n' | grep '^-D\|^-I\|^-std' | tr '\n' ' ')
g++ -O1 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 $FLAGS -o vbam_headless "$HERE/vbam_headless.cpp" \
  src/core/libvbam-core.a -lz third_party/sfml/src/SFML/Network/libsfml-network.a \
  third_party/sfml/src/SFML/System/libsfml-system.a -lpthread -lrt
echo "built $OUT/vbam_headless"
