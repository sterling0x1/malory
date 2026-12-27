/* Fake RPCS3 for Malory tests: one shared memory file mapped twice (guest view at base, "sudo" view at base+4G),
 * like vm::g_base_addr / vm::g_sudo_addr. Only some guest ranges are mapped, as in a real game.
 *
 * Exec table (vm::g_exec_addr): base + 8 GiB, 8-byte entry per 4-byte guest instruction. Entries at chunk starts hold
 * the compiled chunk's host address; every other entry holds fallback_ghc (RPCS3's interpreter for uncompiled code,
 * which re-reads each instruction from guest memory).
 *
 * Like RPCS3, PS3 code pages are read-only in the guest view (shared memory: /proc/pid/mem cannot force them) and
 * compiled code lives in shared memory too: chunk 0x10400 in an r-x page with no writable view, chunk 0x10800 in an
 * r-x page that also has a writable alias. The "w" command writes through the sudo view.
 *
 * Compiled chunks use RPCS3's GHC register convention: rbp = ppu_thread, rbx = guest base, r13 = exec table.
 * ppu_thread here: gpr[32] at 0, cia (u32) at 0x1F8.
 *
 * stdin: "w <guest hex> <hex bytes>"  write through the guest view
 *        "t <guest hex> <count>"     the "PPU[0x1000000]" thread stores count increasing big-endian u32 values by
 *                                     calling PS3 chunk 0x10400 THROUGH THE TABLE (cia set first, like RPCS3)
 *        "d <guest hex> <count>"     the same by a DIRECT call to the compiled chunk (table skipped, cia not set)
 *        "b <guest hex> <count>"     the same store from an unregistered compiled BLOCK of chunk 0x10400 entered
 *                                     directly (like a loop already running): never passes the chunk's start
 *        "i <guest hex> <count>"     interpreter style: a register points at the PS3 stw at 0x10404
 * Each command answers "ok". */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct ppu { uint64_t gpr[32]; char pad[0xF8]; uint32_t cia; };
static uint8_t *base;
static uint64_t *exec_table;
static const struct { uint64_t lo, len; } ranges[] = {
    {0x00010000, 0x100000}, {0x20000000, 0x1000000}, {0xC0000000, 0x100000}, {0xD0000000, 0x10000}};

void chunk_10400(void); void block_10404(void); void chunk_10800(void); void fallback_ghc(void); void chunks_end(void);
static uint8_t *jit_10400, *jit_10800;
void enter_ghc(void *fn, struct ppu *ctx, uint8_t *guest_base, void *exec);
void fallback_c(struct ppu *ctx);

__asm__(
    ".text\n"
    ".globl chunk_10400\n"
    "chunk_10400:\n"                       /* compiled PS3 chunk 0x10400: stw r4, 0(r3) */
    "    mov 0x18(%rbp), %rax\n"           /* gpr3 = guest address */
    "    mov 0x20(%rbp), %rcx\n"           /* gpr4 = value */
    "    movl %ecx, (%rbx,%rax)\n"         /* the store a watch traps on */
    "    .fill 16, 1, 0x90\n"
    "    ret\n"
    "    mov (%r13,%rax,2), %rcx\n"        /* never run: RPCS3-style table call: table read, store cia, jump */
    "    movl %eax, 0x1f8(%rbp)\n"
    "    movl %esi, 0x20(%rbp)\n"          /* noise: a GPR write-back */
    "    jmp *%rcx\n"
    "    mov (%r13,%rdx,2), %rax\n"
    "    movl %edx, 0x1f8(%rbp)\n"
    "    jmp *%rax\n"
    ".globl block_10404\n"
    "block_10404:\n"                      /* inner block of 0x10400 (no table entry): the same stw r4, 0(r3) */
    "    mov 0x18(%rbp), %rax\n"
    "    mov 0x20(%rbp), %rcx\n"
    "    movl %ecx, (%rbx,%rax)\n"
    "    ret\n"
    ".globl chunk_10800\n"
    "chunk_10800:\n"
    "    ret\n"
    "    mov %rbp, %r14\n"                 /* thread pointer copied to another register */
    "    mov (%r13,%rax,2), %rdx\n"
    "    movl %eax, 0x1f8(%r14)\n"
    "    jmp *%rdx\n"
    "    .fill 24, 1, 0x90\n"
    ".globl chunks_end\n"
    "chunks_end:\n"
    ".globl fallback_ghc\n"
    "fallback_ghc:\n"                      /* like ppu_recompiler_fallback_ghc: thread in rbp -> first argument */
    "    mov %rbp, %rdi\n"
    "    jmp fallback_c\n"
    ".globl enter_ghc\n"
    "enter_ghc:\n"                         /* host -> GHC gateway */
    "    push %rbp\n    push %rbx\n    push %r13\n"
    "    mov %rsi, %rbp\n    mov %rdx, %rbx\n    mov %rcx, %r13\n"
    "    call *%rdi\n"
    "    pop %r13\n    pop %rbx\n    pop %rbp\n"
    "    ret\n");

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static uint64_t entry_of(uint32_t guest) { return *(uint64_t *)((uint8_t *)exec_table + (uint64_t)guest * 2); }

/* Like ppu_recompiler_fallback: interpret from ppu.cia, re-reading guest memory, until a compiled entry is reached. */
void fallback_c(struct ppu *ctx) {
    for (int steps = 0; steps < 4096; steps++) {
        if (entry_of(ctx->cia) != (uintptr_t)fallback_ghc) return;
        uint32_t op = be32(base + ctx->cia), primary = op >> 26;
        uint32_t rs = (op >> 21) & 31, ra = (op >> 16) & 31;
        int16_t imm = (int16_t)op;
        if (op == 0x4E800020) return;                                         /* blr */
        if (primary == 36) *(uint32_t *)(base + ctx->gpr[ra] + imm) = (uint32_t)ctx->gpr[rs];   /* stw */
        else if (primary == 14 && ra == 0) ctx->gpr[rs] = (uint64_t)(int64_t)imm;              /* li */
        ctx->cia += 4;                                                        /* everything else: no effect here */
    }
}

/* Interpreter-style store for the "i" command: rcx holds a host pointer to the PS3 instruction being run. */
__attribute__((noinline)) static void interp_store(volatile uint32_t *p, uint32_t v, uint64_t op) {
    __asm__ volatile("mov %2, %%rcx\n\tmovl %1, (%0)" :: "r"(p), "r"(v), "r"(op) : "rcx", "memory");
}

/* One long-lived "PPU" thread, like RPCS3's PPU threads that exist before a watch is set. */
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER, done_cv = PTHREAD_COND_INITIALIZER;
static uint32_t job_guest; static unsigned job_count; static int job_ready, job_done, job_mode;
static void *writer(void *arg) {
    (void)arg;
    static struct ppu ctx;
    ctx.gpr[1] = 0xD00FFF00;                /* r1: PS3 stack pointer (RPCS3's PPU stacks are at 0xD0000000) */
    ctx.gpr[2] = 0x00890000;                /* r2: TOC */
    ctx.gpr[31] = 0x1234;
    pthread_setname_np(pthread_self(), "PPU[0x1000000]");
    for (;;) {
        pthread_mutex_lock(&mu);
        while (!job_ready) pthread_cond_wait(&cv, &mu);
        job_ready = 0;
        uint32_t guest = job_guest; unsigned count = job_count; int mode = job_mode;
        pthread_mutex_unlock(&mu);
        for (unsigned i = 0; i < count; i++) {
            uint32_t value = __builtin_bswap32(1000 + i);
            if (mode == 'i') {
                interp_store((volatile uint32_t *)(base + guest), value, (uint64_t)(uintptr_t)(base + 0x10404));
            } else {
                ctx.gpr[3] = guest; ctx.gpr[4] = value;
                if (mode == 't') { ctx.cia = 0x10400; enter_ghc((void *)(uintptr_t)entry_of(0x10400), &ctx, base, exec_table); }
                else if (mode == 'b') { ctx.cia = 0xDEAD0000; enter_ghc((void *)(jit_10400 + ((uint8_t *)block_10404 - (uint8_t *)chunk_10400)), &ctx, base, exec_table); }
                else { ctx.cia = 0xDEAD0000; enter_ghc((void *)jit_10400, &ctx, base, exec_table); }
            }
            usleep(2000);
        }
        pthread_mutex_lock(&mu); job_done = 1; pthread_cond_signal(&done_cv); pthread_mutex_unlock(&mu);
    }
    return NULL;
}

int main(void) {
    uint64_t span = 1ull << 32;
    uint8_t *raw = mmap(NULL, 6 * span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    base = (uint8_t *)(((uintptr_t)raw + span - 1) & ~(uintptr_t)(span - 1));
    int fd = memfd_create("rpcs3_vm", 0);
    if (ftruncate(fd, (off_t)span)) return 1;
    for (unsigned i = 0; i < sizeof ranges / sizeof ranges[0]; i++) {
        mmap(base + ranges[i].lo, ranges[i].len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, (off_t)ranges[i].lo);
        mmap(base + span + ranges[i].lo, ranges[i].len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, (off_t)ranges[i].lo);
    }
    uint64_t x = 88172645463325252ull;
    for (uint64_t i = 0; i < 0x100000; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; base[0x10000 + i] = (uint8_t)x; }
    /* guest code: chunk 0x10400 = mflr r0; stw r4,0(r3); sth r5,4(r3); blr  — chunk 0x10800 = li r3,0; blr */
    static const uint32_t f1[] = {0x7C0802A6, 0x90830000, 0xB0A30004, 0x4E800020}, f2[] = {0x38600000, 0x4E800020};
    for (uint32_t g = 0x10400; g < 0x10900; g += 4) *(uint32_t *)(base + g) = __builtin_bswap32(0x60000000);  /* nops */
    for (int i = 0; i < 4; i++) *(uint32_t *)(base + 0x10400 + 4 * i) = __builtin_bswap32(f1[i]);
    for (int i = 0; i < 2; i++) *(uint32_t *)(base + 0x10800 + 4 * i) = __builtin_bswap32(f2[i]);
    exec_table = (uint64_t *)(base + 2 * span);
    mmap((uint8_t *)exec_table + 0x20000, 0x200000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    for (uint64_t g = 0x10000; g < 0x110000; g += 4) *(uint64_t *)((uint8_t *)exec_table + g * 2) = (uintptr_t)fallback_ghc;
    /* compiled code in shared memory, like a JIT: page 0 r-x only, page 1 r-x plus a writable alias */
    int jfd = memfd_create("rpcs3_jit", 0);
    if (ftruncate(jfd, 0x2000)) return 1;
    uint8_t *jrw = mmap(NULL, 0x2000, PROT_READ | PROT_WRITE, MAP_SHARED, jfd, 0);
    size_t n1 = (size_t)((uint8_t *)chunk_10800 - (uint8_t *)chunk_10400), n2 = (size_t)((uint8_t *)chunks_end - (uint8_t *)chunk_10800);
    memcpy(jrw, (void *)chunk_10400, n1);
    memcpy(jrw + 0x1000, (void *)chunk_10800, n2);
    munmap(jrw, 0x1000);                                         /* page 0 keeps no writable view */
    jit_10400 = mmap(NULL, 0x1000, PROT_READ | PROT_EXEC, MAP_SHARED, jfd, 0);
    jit_10800 = mmap(NULL, 0x1000, PROT_READ | PROT_EXEC, MAP_SHARED, jfd, 0x1000);
    *(uint64_t *)((uint8_t *)exec_table + 0x10400 * 2) = (uintptr_t)jit_10400;
    *(uint64_t *)((uint8_t *)exec_table + 0x10800 * 2) = (uintptr_t)jit_10800;
    mprotect(base + 0x10000, 0x1000, PROT_READ);                 /* PS3 code page: read-only in the guest view */
    pthread_t worker; pthread_create(&worker, NULL, writer, NULL);
    printf("%p\n", (void *)base); fflush(stdout);
    char line[8192];
    while (fgets(line, sizeof line, stdin)) {
        unsigned long a, n; char hex[8000];
        if (sscanf(line, "w %lx %7999s", &a, hex) == 2) {
            for (size_t i = 0; hex[2 * i] && hex[2 * i + 1]; i++) { unsigned v; sscanf(hex + 2 * i, "%2x", &v); base[span + a + i] = (uint8_t)v; }
        } else if (strchr("tdib", line[0]) && sscanf(line + 1, " %lx %lu", &a, &n) == 2) {
            pthread_mutex_lock(&mu);
            job_guest = (uint32_t)a; job_count = (unsigned)n; job_ready = 1; job_done = 0; job_mode = line[0];
            pthread_cond_signal(&cv);
            while (!job_done) pthread_cond_wait(&done_cv, &mu);
            pthread_mutex_unlock(&mu);
        }
        puts("ok"); fflush(stdout);
    }
    return 0;
}
