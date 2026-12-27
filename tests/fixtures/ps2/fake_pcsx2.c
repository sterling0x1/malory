// Lab model of the parts of a stock PCSX2 that Malory relies on (NOT PCSX2 code):
//  * a PINE server on $XDG_RUNTIME_DIR/pcsx2.sock (size-prefixed batches, one result byte per reply)
//  * 32 MiB EE RAM at an offset inside one shared memory file (like PCSX2's data file): one main view, plus a
//    4 KiB-page "fastmem" view at fastmem_base + guest address (with holes, so no row spans 32 MiB) and a
//    partial mirror at fastmem_base + 0x20000000
//  * a global cpuRegs laid out like PCSX2 2.x (GPR[32]x128, HI, LO, CP0[32], sa, IsDelaySlot, pc, code)
//  * an EE interpreter that, like PCSX2's execI(), advances pc by 4 BEFORE fetching the instruction from RAM
//  * FAKE_RECOMPILER=1: instructions come from a private block cache (no RAM fetch), registers live in a shadow
//    copy that is stored to cpuRegs (with pc) only when a branch ends the block, data goes through the fastmem
//    view, and a PINE write over cached code drops the cache (PCSX2 clears recompiled blocks on such writes).
// Build: cc -O1 -pthread -o pcsx2-qt fake_pcsx2.c
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>

typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64;
#define RAM_SIZE 0x2000000u

typedef union { u64 UD[2]; u32 UL[4]; u8 UC[16]; } GPR_reg;
struct cpuRegisters {
    GPR_reg GPR[32];
    GPR_reg HI, LO;
    u32 CP0[32];
    u32 sa, IsDelaySlot, pc, code;
    u32 PERF[8];
    u32 eCycle[32], sCycle[32];
    u32 cycle, interrupt; int branch, opmode;
};
__attribute__((aligned(16))) struct cpuRegisters cpuRegs;
__attribute__((used)) static u8 big_bss[24u << 20];   // real PCSX2 has a large data segment; reads must cope (>1 MiB)
static u8 *volatile mainA, *volatile mainB;
static int recompiler, no_write64;
static volatile int paused;

static inline u32 memRead32(u32 a) { return *(volatile u32 *)(mainA + (a & (RAM_SIZE - 1))); }
static inline void dataWrite32(u32 a, u32 v) { *(volatile u32 *)((recompiler ? mainB : mainA) + (a & (RAM_SIZE - 1))) = v; }
static inline u32 dataRead32(u32 a) { return *(volatile u32 *)((recompiler ? mainB : mainA) + (a & (RAM_SIZE - 1))); }
static inline u64 sx(u32 v) { return (u64)(int64_t)(int32_t)v; }
static GPR_reg shadow[32];
static GPR_reg *G = cpuRegs.GPR;
#define R(n) G[n].UD[0]

// ---------------------------------------------------------------- interpreter
static volatile u32 cache_words[64]; static volatile u32 cache_base = 0xFFFFFFFF; static u32 rpc;
static volatile u32 code_gen, cached_gen = 0xFFFFFFFF;    // a PINE write bumps code_gen: "recompiled code dropped"
static u32 fetch(u32 pc) {
    if (!recompiler) return memRead32(pc);
    if (cached_gen != code_gen || cache_base == 0xFFFFFFFF || pc < cache_base || pc >= cache_base + sizeof cache_words) {
        u32 gen = code_gen, base = pc & ~0xFFu;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        for (u32 i = 0; i < 64; i++) cache_words[i] = memRead32(base + i * 4);
        cache_base = base; cached_gen = gen;
    }
    return cache_words[(pc - cache_base) / 4];
}
static u32 *PC(void) { return recompiler ? &rpc : &cpuRegs.pc; }
static void execI(void);
static void doBranch(u32 target) { cpuRegs.IsDelaySlot = 1; execI(); cpuRegs.IsDelaySlot = 0; *PC() = target;
    if (recompiler) { memcpy(cpuRegs.GPR, shadow, sizeof shadow); cpuRegs.pc = target; } }   // block end: flush
static void execI(void) {
    u32 pc = *PC();
    *PC() += 4;
    u32 code = fetch(pc);
    if (!recompiler) cpuRegs.code = code;
    u32 op = code >> 26, rs = (code >> 21) & 31, rt = (code >> 16) & 31, rd = (code >> 11) & 31;
    int32_t imm = (int16_t)(code & 0xFFFF);
    switch (op) {
    case 0:
        switch (code & 0x3F) {
        case 0x00: if (rd) R(rd) = sx((u32)R(rt) << ((code >> 6) & 31)); break;
        case 0x08: doBranch((u32)R(rs)); break;
        case 0x21: if (rd) R(rd) = sx((u32)R(rs) + (u32)R(rt)); break;
        case 0x25: if (rd) R(rd) = R(rs) | R(rt); break;
        case 0x2D: if (rd) R(rd) = R(rs) + R(rt); break;
        }
        break;
    case 2: doBranch(((pc + 4) & 0xF0000000u) | ((code & 0x03FFFFFF) << 2)); break;
    case 3: R(31) = pc + 8; doBranch(((pc + 4) & 0xF0000000u) | ((code & 0x03FFFFFF) << 2)); break;
    case 4: if (R(rs) == R(rt)) doBranch(pc + 4 + (imm << 2)); break;
    case 5: if (R(rs) != R(rt)) doBranch(pc + 4 + (imm << 2)); break;
    case 9: if (rt) R(rt) = sx((u32)R(rs) + (u32)imm); break;
    case 0x0D: if (rt) R(rt) = R(rs) | (code & 0xFFFF); break;
    case 0x0F: if (rt) R(rt) = sx((code & 0xFFFF) << 16); break;
    case 0x23: { u32 v = dataRead32((u32)R(rs) + imm); if (rt) R(rt) = sx(v); } break;
    case 0x2B: dataWrite32((u32)R(rs) + imm, (u32)R(rt)); break;
    }
}
static void *ee_thread(void *arg) {
    (void)arg;
    for (u64 n = 0;; n++) {
        execI();
        if ((n & 255) == 0) usleep(100);
    }
    return NULL;
}

// ---------------------------------------------------------------- PINE
static int recv_all(int fd, void *buf, size_t n) {
    size_t got = 0;
    while (got < n) { ssize_t r = recv(fd, (u8 *)buf + got, n - got, 0); if (r <= 0) return -1; got += r; }
    return 0;
}
static size_t put_str(u8 *out, const char *s) { u32 n = strlen(s) + 1; memcpy(out, &n, 4); memcpy(out + 4, s, n); return 4 + n; }
static void *pine_client(void *arg) {
    int fd = (int)(intptr_t)arg;
    static u8 req[700000], rep[500000];
    for (;;) {
        u32 size;
        if (recv_all(fd, &size, 4) || size < 5 || size > sizeof req) break;
        if (recv_all(fd, req, size - 4)) break;
        size_t at = 0, out = 5; int fail = 0;
        while (at < size - 4) {
            u8 op = req[at++]; u32 addr = 0;
            if (op <= 7) { memcpy(&addr, req + at, 4); at += 4; }
            int width = op <= 3 ? 1 << op : (op <= 7 ? 1 << (op - 4) : 0);
            int inram = op <= 7 && addr < RAM_SIZE;
            if (op <= 3) { if (!inram) { fail = 1; break; } memcpy(rep + out, mainA + addr, width); out += width; }
            else if (op <= 7) { if (!inram || (op == 7 && no_write64)) { fail = 1; at += width; break; } memcpy(mainA + addr, req + at, width); at += width;
                if (recompiler) { __atomic_thread_fence(__ATOMIC_SEQ_CST); code_gen++; } }
            else if (op == 8) out += put_str(rep + out, "PCSX2 v2.2.0 (Malory lab model)");
            else if (op == 11) out += put_str(rep + out, "Fake Game");
            else if (op == 12) out += put_str(rep + out, "SLUS-99999");
            else if (op == 13) out += put_str(rep + out, "1a2b3c4d");
            else if (op == 14) out += put_str(rep + out, "1.00");
            else if (op == 15) { u32 st = paused ? 1 : 0; memcpy(rep + out, &st, 4); out += 4; }
            else { fail = 1; break; }
        }
        if (fail) out = 5;
        u32 total = out; memcpy(rep, &total, 4); rep[4] = fail ? 0xFF : 0x00;
        if (send(fd, rep, out, MSG_NOSIGNAL) < 0) break;
    }
    close(fd);
    return NULL;
}
static void *pine_thread(void *arg) {
    int srv = (int)(intptr_t)arg;
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pthread_t t; pthread_create(&t, NULL, pine_client, (void *)(intptr_t)fd); pthread_detach(t);
    }
    return NULL;
}

int main(void) {
    recompiler = getenv("FAKE_RECOMPILER") && atoi(getenv("FAKE_RECOMPILER"));
    no_write64 = getenv("FAKE_NO_WRITE64") && atoi(getenv("FAKE_NO_WRITE64"));       // a PINE without 64-bit writes
    u32 seg = getenv("FAKE_KSEG0") && atoi(getenv("FAKE_KSEG0")) ? 0x80000000u : 0;  // run code through a mirror
    const u32 FILE_SIZE = 0x4000000u, EE_OFF = 0x1000000u;     // EE RAM at 16 MiB inside a 64 MiB data file
    int mfd = memfd_create("pcsx2", 0);
    if (mfd < 0 || ftruncate(mfd, FILE_SIZE)) return 1;
    u8 *file = mmap(NULL, FILE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    u8 *fast = mmap(NULL, 0x40000000u, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (file == MAP_FAILED || fast == MAP_FAILED) return 1;
    for (u32 page = 0; page < RAM_SIZE; page += 4096) {           // fastmem: one page at a time
        if ((page & 0xFFFFF) == 0xFF000) continue;                  // a hole every MiB
        if (mmap(fast + page, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, mfd, EE_OFF + page) == MAP_FAILED) return 1;
    }
    for (u32 page = 0; page < 0x400000; page += 4096)               // uncached mirror (first 4 MiB only)
        if (mmap(fast + 0x20000000u + page, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, mfd, EE_OFF + page) == MAP_FAILED) return 1;
    mainA = file + EE_OFF;
    mainB = fast;                                                   // recompiler data: fastmem_base + guest address
    u64 x = 0x9E3779B97F4A7C15ull;                      // fill RAM with "game data" (a PRNG), keep low RAM sparse
    for (u32 i = 0x100000; i < RAM_SIZE; i += 8) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; memcpy(mainA + i, &x, 8); }
    static const u32 prog[] = {
        0x3C040020, 0x8C880000, 0x25080001, 0xAC880000,   // lui a0,0x20; lw t0,0(a0); addiu t0,t0,1; sw t0,0(a0)
        0x3C050020, 0x8CA90010, 0x08040001, 0x00000000};  // lui a1,0x20; lw t1,16(a1); j 0x100004; nop
    static const u32 delay_prog[] = {                     // FAKE_DELAY_STORE: the store sits in a jump's delay slot
        0x3C040020, 0x8C880000, 0x25080001, 0x3C050020,   // lui a0,0x20; lw t0,0(a0); addiu t0,t0,1; lui a1,0x20
        0x8CA90010, 0x08040000, 0xAC880000, 0x00000000};  // lw t1,16(a1); j 0x100000; sw t0,0(a0) (delay slot); nop
    memcpy(mainA + 0x100000, getenv("FAKE_DELAY_STORE") && atoi(getenv("FAKE_DELAY_STORE")) ? delay_prog : prog,
           sizeof prog);
    memset(mainA + 0x200000, 0, 32);
    cpuRegs.CP0[15] = 0x00002E20;                         // PRId: R5900
    cpuRegs.CP0[12] = 0x70030C13;
    cpuRegs.pc = seg | 0x100000; rpc = seg | 0x100000;
    R(29) = 0x01FFF000;
    if (recompiler) { memcpy(shadow, cpuRegs.GPR, sizeof shadow); G = shadow; }

    const char *dir = getenv("XDG_RUNTIME_DIR"); if (!dir) dir = "/tmp";
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s/pcsx2.sock", dir);
    unlink(sa.sun_path);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(srv, (struct sockaddr *)&sa, sizeof sa) || listen(srv, 4)) return 2;
    pthread_t pt, et;
    pthread_create(&pt, NULL, pine_thread, (void *)(intptr_t)srv);
    printf("ready %p %p %p\n", (void *)mainA, (void *)mainB, (void *)&cpuRegs); fflush(stdout);
    pthread_create(&et, NULL, ee_thread, NULL);
    pthread_join(et, NULL);
    return 0;
}
