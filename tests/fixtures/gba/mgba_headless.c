/* Headless mGBA driver for Malory backend tests.
 * Runs a GBA ROM with mGBA's real built-in GDB stub (port from argv[2], default 2345).
 * Build: see tests/fixtures/gba/build_mgba_headless.sh
 * This is a TEST FIXTURE, not shipped. It exercises the real stub code, but it is not the Qt/SDL
 * frontend a user runs, so frontend-only behaviour (menus, window events) is not covered. */
#include <mgba/flags.h>
#include <mgba/core/core.h>
#include <mgba-util/image.h>
#include <mgba/core/config.h>
#include <mgba/core/log.h>
#include <mgba/debugger/debugger.h>
#include <mgba/internal/debugger/gdb-stub.h>
#include <mgba/gba/core.h>
#include <mgba-util/vfs.h>
#include <mgba-util/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void quiet(struct mLogger* l, int category, enum mLogLevel level, const char* fmt, va_list args) {
	(void) l; (void) category;
	if (level & (mLOG_ERROR | mLOG_FATAL)) { vfprintf(stderr, fmt, args); fputc('\n', stderr); }
}

int main(int argc, char** argv) {
	if (argc < 2) { fprintf(stderr, "usage: %s rom.gba [port] [behavior 0|1|2]\n", argv[0]); return 2; }
	int port = argc > 2 ? atoi(argv[2]) : 2345;
	int behavior = argc > 3 ? atoi(argv[3]) : 0;
	static struct mLogger logger = { .log = quiet };
	mLogSetDefaultLogger(&logger);
	SocketSubsystemInit();
	struct mCore* core = mCoreFind(argv[1]);
	if (!core) { fprintf(stderr, "no core for rom\n"); return 1; }
	core->init(core);
	mCoreInitConfig(core, NULL);
	static uint32_t video[256 * 256];
	core->setVideoBuffer(core, video, 256);
	if (!mCoreLoadFile(core, argv[1])) { fprintf(stderr, "load failed\n"); return 1; }
	mCoreAutoloadSave(core);
	mCoreAutoloadPatch(core); /* name.ips / name.ups / name.bps next to the ROM */
	mCoreConfigSetDefaultIntValue(&core->config, "idleOptimization", 0);
	core->reset(core);

	struct mDebugger debugger;
	mDebuggerInit(&debugger);
	struct mDebuggerModule* module = mDebuggerCreateModule(DEBUGGER_GDB, core);
	if (!module) { fprintf(stderr, "no gdb module\n"); return 1; }
	struct GDBStub* stub = (struct GDBStub*) module;
	struct Address bind;
	bind.version = IPV4;
	bind.ipv4 = 0x7F000001; /* 127.0.0.1, host order as mGBA expects */
	/* re-listen on requested port and watchpoint behaviour */
	mDebuggerAttachModule(&debugger, module);
	mDebuggerAttach(&debugger, core);
	/* the module already listens on 2345; move it to the requested port and behaviour */
	if (!GDBStubListen(stub, port, &bind, (enum GDBWatchpointsBehvaior) behavior)) { fprintf(stderr, "listen failed\n"); return 1; }
	mDebuggerEnter(&debugger, DEBUGGER_ENTER_MANUAL, NULL);
	printf("READY %d\n", port); fflush(stdout);
	for (;;) {
		mDebuggerRun(&debugger);
	}
	return 0;
}
