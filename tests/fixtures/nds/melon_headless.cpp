// Headless melonDS driver for Malory backend tests. GPL-3.0-or-later (links melonDS's core, GPL-3.0).
// Runs a .nds with the real core (JIT + fastmem as in the official Linux builds), optional REAL GDB stub.
// Usage: melon_headless rom.nds [arm9_port|0] [arm7_port|0] [nojit]
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdarg>
#include <chrono>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <fstream>
#include <iterator>
#include <vector>
#include <unistd.h>
#include "NDS.h"
#include "NDSCart.h"
#include "Platform.h"
#include "Args.h"
#include "SPI_Firmware.h"

using namespace melonDS;
using namespace melonDS::Platform;

namespace melonDS::Platform {
struct FileHandle { FILE* f; };
struct Thread { std::thread t; };
struct Semaphore { std::mutex m; std::condition_variable cv; int n = 0; };
struct Mutex { std::mutex m; };
struct DynamicLibrary {};
struct AACDecoder {};
void SignalStop(StopReason, void*) {}
std::string GetLocalFilePath(const std::string& f) { return f; }
static const char* mode_str(FileMode m) {
    bool r = m & FileMode::Read, w = m & FileMode::Write, a = m & FileMode::Append;
    if (a) return "ab"; if (w && r) return "r+b"; if (w) return "wb"; return "rb";
}
FileHandle* OpenFile(const std::string& p, FileMode m) { FILE* f = fopen(p.c_str(), mode_str(m)); return f ? new FileHandle{f} : nullptr; }
FileHandle* OpenLocalFile(const std::string& p, FileMode m) { return OpenFile(p, m); }
bool FileExists(const std::string& n) { return access(n.c_str(), F_OK) == 0; }
bool LocalFileExists(const std::string& n) { return FileExists(n); }
bool CheckFileWritable(const std::string&) { return false; }
bool CheckLocalFileWritable(const std::string&) { return false; }
bool CloseFile(FileHandle* f) { if (!f) return false; fclose(f->f); delete f; return true; }
bool IsEndOfFile(FileHandle* f) { return feof(f->f); }
bool FileReadLine(char* s, int c, FileHandle* f) { return fgets(s, c, f->f) != nullptr; }
u64 FilePosition(FileHandle* f) { return ftell(f->f); }
bool FileSeek(FileHandle* f, s64 o, FileSeekOrigin w) { return fseek(f->f, o, w == FileSeekOrigin::Start ? SEEK_SET : w == FileSeekOrigin::Current ? SEEK_CUR : SEEK_END) == 0; }
void FileRewind(FileHandle* f) { rewind(f->f); }
u64 FileRead(void* d, u64 s, u64 c, FileHandle* f) { return fread(d, s, c, f->f); }
bool FileFlush(FileHandle* f) { return fflush(f->f) == 0; }
u64 FileWrite(const void* d, u64 s, u64 c, FileHandle* f) { return fwrite(d, s, c, f->f); }
u64 FileWriteFormatted(FileHandle* f, const char* fmt, ...) { va_list a; va_start(a, fmt); int n = vfprintf(f->f, fmt, a); va_end(a); return n < 0 ? 0 : n; }
u64 FileLength(FileHandle* f) { long p = ftell(f->f); fseek(f->f, 0, SEEK_END); long n = ftell(f->f); fseek(f->f, p, SEEK_SET); return n; }
void Log(LogLevel l, const char* fmt, ...) { if (l < LogLevel::Warn && !getenv("MELON_LOG")) return; va_list a; va_start(a, fmt); vfprintf(stderr, fmt, a); va_end(a); }
Thread* Thread_Create(std::function<void()> f) { return new Thread{std::thread(f)}; }
void Thread_Free(Thread* t) { if (t->t.joinable()) t->t.join(); delete t; }
void Thread_Wait(Thread* t) { if (t->t.joinable()) t->t.join(); }
Semaphore* Semaphore_Create() { return new Semaphore; }
void Semaphore_Free(Semaphore* s) { delete s; }
void Semaphore_Reset(Semaphore* s) { std::lock_guard<std::mutex> g(s->m); s->n = 0; }
void Semaphore_Wait(Semaphore* s) { std::unique_lock<std::mutex> g(s->m); s->cv.wait(g, [&] { return s->n > 0; }); --s->n; }
bool Semaphore_TryWait(Semaphore* s, int ms) { std::unique_lock<std::mutex> g(s->m); if (!s->cv.wait_for(g, std::chrono::milliseconds(ms), [&] { return s->n > 0; })) return false; --s->n; return true; }
void Semaphore_Post(Semaphore* s, int c) { { std::lock_guard<std::mutex> g(s->m); s->n += c; } s->cv.notify_all(); }
Mutex* Mutex_Create() { return new Mutex; }
void Mutex_Free(Mutex* m) { delete m; }
void Mutex_Lock(Mutex* m) { m->m.lock(); }
void Mutex_Unlock(Mutex* m) { m->m.unlock(); }
bool Mutex_TryLock(Mutex* m) { return m->m.try_lock(); }
void Sleep(u64 us) { std::this_thread::sleep_for(std::chrono::microseconds(us)); }
u64 GetMSCount() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
u64 GetUSCount() { return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
void WriteNDSSave(const u8*, u32, u32, u32, void*) {}
void WriteGBASave(const u8*, u32, u32, u32, void*) {}
void WriteFirmware(const Firmware&, u32, u32, void*) {}
void WriteDateTime(int, int, int, int, int, int, void*) {}
void MP_Begin(void*) {}
void MP_End(void*) {}
int MP_SendPacket(u8*, int, u64, void*) { return 0; }
int MP_RecvPacket(u8*, u64*, void*) { return 0; }
int MP_SendCmd(u8*, int, u64, void*) { return 0; }
int MP_SendReply(u8*, int, u64, u16, void*) { return 0; }
int MP_SendAck(u8*, int, u64, void*) { return 0; }
int MP_RecvHostPacket(u8*, u64*, void*) { return 0; }
u16 MP_RecvReplies(u8*, u64, u16, void*) { return 0; }
int Net_SendPacket(u8*, int, void*) { return 0; }
int Net_RecvPacket(u8*, void*) { return 0; }
void Camera_Start(int, void*) {}
void Camera_Stop(int, void*) {}
void Camera_CaptureFrame(int, u32*, int, int, bool, void*) {}
void Mic_Start(void*) {}
void Mic_Stop(void*) {}
int Mic_ReadInput(s16*, int, void*) { return 0; }
AACDecoder* AAC_Init() { return nullptr; }
void AAC_DeInit(AACDecoder*) {}
bool AAC_Configure(AACDecoder*, int, int) { return false; }
bool AAC_DecodeFrame(AACDecoder*, const void*, int, void*, int) { return false; }
bool Addon_KeyDown(KeyType, void*) { return false; }
void Addon_RumbleStart(u32, void*) {}
void Addon_RumbleStop(void*) {}
float Addon_MotionQuery(MotionQueryType, void*) { return 0; }
DynamicLibrary* DynamicLibrary_Load(const char*) { return nullptr; }
void DynamicLibrary_Unload(DynamicLibrary*) {}
void* DynamicLibrary_LoadFunction(DynamicLibrary*, const char*) { return nullptr; }
}

int main(int argc, char** argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s rom.nds [arm9_port] [arm7_port] [nojit]\n", argv[0]); return 2; }
    std::ifstream in(argv[1], std::ios::binary);
    std::vector<u8> rom((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    int p9 = argc > 2 ? atoi(argv[2]) : 0, p7 = argc > 3 ? atoi(argv[3]) : 0;
    bool nojit = argc > 4 && !strcmp(argv[4], "nojit");
    NDSArgs args;
    if (nojit) args.JIT = std::nullopt;
    if (p9 || p7) args.GDB = GDBArgs{(u16)p7, (u16)p9, false, false};
    NDS* nds = new NDS(std::move(args));
    auto cart = NDSCart::ParseROM(rom.data(), (u32)rom.size());
    if (!cart) { fprintf(stderr, "bad rom\n"); return 2; }
    nds->SetNDSCart(std::move(cart));
    nds->Reset();
    if (nds->NeedsDirectBoot()) nds->SetupDirectBoot(argv[1]);
    nds->Start();
    printf("READY %d\n", (int)getpid());
    fflush(stdout);
    for (;;) {
        nds->RunFrame();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}
