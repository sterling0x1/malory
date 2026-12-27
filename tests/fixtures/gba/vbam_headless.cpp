// Headless VBA-M driver for Malory backend tests. GPL-2.0-or-later (derived from VBA-M's
// src/core/test/frame_dump.cpp for the system callbacks; the debugger wiring mirrors src/sdl/SDL.cpp).
//
// Runs a GBA ROM with VBA-M's REAL GDB remote stub (src/core/gba/gbaRemote.cpp) on TCP <port>.
// Like `vbam -G tcp:<port>` the game is halted until a debugger resumes it. The stub blocks in
// remoteInit() until a client connects. Test fixture only: not the wx/SDL/Qt frontend.
// Usage: vbam_headless rom.gba [port] [entry]   (port 0: free-running, no GDB stub, for the native debugger)
//   entry = cpuloop (default): run the CPU with CPULoop(), the pre-2.2 entry point.
//   entry = emumain: run it through GBASystem.emuMain() like the 2.2.x frontends do. With v2.2.3 a
//   breakpoint then re-triggers forever instead of reaching the stub (see malory_gba_debug.py).
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include <zlib.h>

#include "core/base/file_util.h"
#include "core/base/sizes.h"
#include "core/base/system.h"
#include "core/base/sound_driver.h"
#include "core/gb/gb.h"
#include "core/gb/gbGlobals.h"
#include "core/gb/gbSound.h"
#include "core/gba/gba.h"
#include "core/gba/gbaGlobals.h"
#include "core/gba/gbaEeprom.h"
#include "core/gba/gbaFlash.h"
#include "core/gba/gbaSound.h"
#include "components/filters_agb/filters_agb.h"

static uint32_t g_joy_mask = 0;
struct CoreOptions coreOptions;

uint8_t  systemColorMap8[0x10000];
uint16_t systemColorMap16[0x10000];
uint32_t systemColorMap32[0x10000];
int systemRedShift = 0;
int systemGreenShift = 0;
int systemBlueShift = 0;
int systemColorDepth = 32;
int systemVerbose = 0;
int systemFrameSkip = 0;
int systemSaveUpdateCounter = 0;
int systemSpeed = 0;
int emulating = 0;
uint16_t systemGbPalette[24];

void systemMessage(int, const char*, ...) {}
void log(const char*, ...) {}
bool systemPauseOnFrame() { return false; }
void systemGbPrint(uint8_t*, int, int, int, int, int) {}
void systemScreenCapture(int) {}
void systemDrawScreen() {}
void systemSendScreen() {}
bool systemReadJoypads() { return true; }
uint32_t systemReadJoypad(int) { return g_joy_mask; }
uint32_t systemGetClock() { return 0; }
void systemSetTitle(const char*) {}
namespace {
class NullSoundDriver : public SoundDriver {
  public:
    bool init(long) override { return true; }
    void pause() override {}
    void reset() override {}
    void resume() override {}
    void write(uint16_t*, int) override {}
    void setThrottle(unsigned short) override {}
};
}
std::unique_ptr<SoundDriver> systemSoundInit() {
    soundShutdown();
    return std::make_unique<NullSoundDriver>();
}
void systemOnWriteDataToSoundBuffer(const uint16_t*, int) {}
void systemOnSoundShutdown() {}
void systemScreenMessage(const char*) {}
void systemUpdateMotionSensor() {}
int systemGetSensorX() { return 0; }
int systemGetSensorY() { return 0; }
int systemGetSensorZ() { return 0; }
uint8_t systemGetSensorDarkness() { return 0; }
void systemCartridgeRumble(bool) {}
void systemPossibleCartridgeRumble(bool) {}
void updateRumbleFrame() {}
bool systemCanChangeSoundQuality() { return false; }
void systemShowSpeed(int) {}
void system10Frames() {}
static int g_frames_done = 0;
void systemFrame() { ++g_frames_done; }
void systemGbBorderOn() {}
void (*dbgOutput)(const char* s, uint32_t addr);
void (*dbgSignal)(int sig, int number);

// One frame of cycles per core, as the frontends count them.
static constexpr int kGbaTicksPerFrame = 280896;
static constexpr int kGbTicksPerFrame = 70000;

// Screen size of the ROM being run; set in main() from its type.
static int kW = 240, kH = 160;
static size_t kFrameBytes = 4 * 240 * 160;
static bool g_is_gb = false;

// g_pix is allocated one column and two rows larger than the screen (241x162
// for the GBA in gba.cpp, 161x146 for the Game Boy with no border): the
// renderer writes scanline N at `(uint32_t*)g_pix + kPixStride * (N + 1)`, so
// the visible image starts one whole row in and each row is followed by a
// spare pixel. Filters that read a neighbourhood rely on that padding, which
// is why this is not a plain width x height buffer.
static int kPixStride = 241;
static constexpr int kPixFirstRow = 1;


extern bool debugger;
extern void CPULoop(int);
extern void remoteSetProtocol(int p);
extern void remoteSetPort(int port);
extern void remoteInit();
extern void remoteStubMain();
extern void remoteStubSignal(int sig, int number);
extern void remoteOutput(const char* s, uint32_t addr);

int main(int argc, char** argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s rom.gba [port]\n", argv[0]); return 2; }
    int port = argc > 2 ? std::atoi(argv[2]) : 55555;
    const bool use_emumain = argc > 3 && !std::strcmp(argv[3], "emumain");
    long padded = 0;
    systemColorDepth = 32;
    systemRedShift = 3; systemGreenShift = 11; systemBlueShift = 19;
    for (int i = 0; i < 0x10000; ++i) {
        systemColorMap32[i] = ((i & 0x1F) << 3) | (((i >> 5) & 0x1F) << 11) | (((i >> 10) & 0x1F) << 19) | 0xFF000000u;
    }


    soundInit();   // before the ROM is loaded, like vbam's SDL port (g_ioMem is still empty)
    coreOptions.skipBios = true;
    // CPULoadRom (not CPULoadRomData, whose g_pix is too small for CPUReset in v2.2.3)
    padded = CPULoadRom(argv[1]);
    if (padded == 0) { fprintf(stderr, "load failed\n"); return 2; }
    flashDetectSaveType((int)padded);
    CPUInit("", false);
    CPUReset();
    emulating = 1;
    if (port == 0) {
        // port 0: no GDB stub at all. Free-running core, like an ordinary VBA-M with no debugger enabled.
        printf("READY 0\n");
        fflush(stdout);
        while (emulating) CPULoop(280896);
        return 0;
    }
    // exactly what `vbam -G tcp:<port>` sets up
    dbgSignal = remoteStubSignal;
    dbgOutput = remoteOutput;
    debugger = true;
    remoteSetProtocol(0);
    remoteSetPort(port);
    printf("READY %d\n", port);
    fflush(stdout);
    remoteInit();            // listens and waits for the client
    while (emulating) {
        if (debugger)
            remoteStubMain();
        else
        {
            if (use_emumain)
                GBASystem.emuMain(280896);
            else
                CPULoop(280896);
        }
    }
    return 0;
}
