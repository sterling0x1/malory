/* A model of RMG / mupen64plus memory for Malory N64 tests (alpha.29). NOT RMG: it lays memory out the way the
 * mupen64plus core does, as far as Malory relies on it:
 *   - RDRAM is an array of host-native (little-endian) 32-bit words holding the big-endian N64 words, so an N64
 *     byte at address A sits at host offset A ^ 3 and an N64 halfword at A ^ 2;
 *   - the boot code (IPL3, or mupen's HLE boot) leaves osTvType / osRomBase / osResetType / osCicId / osVersion /
 *     osMemSize at 0x80000300..0x8000031C;
 *   - the cartridge ROM is held in memory in the same word order; IPL3 copies ROM 0x1000.. to the entry point.
 * Also present, to keep Malory honest: a stale copy of RDRAM that never changes (like a savestate buffer) and
 * another game's ROM header (like RMG's ROM browser keeps).
 * Prints "rdram rom stale" host addresses, then runs: a frame counter at 0x80100040 (live RAM only) and a value the
 * game rewrites to 100 every 20 ms at 0x80100030 (to test Keep).
 * argv[1] = RAM size in MiB (4 or 8, default 8); argv[2] = RAM order: words (default) or big; argv[3] = fp (default) or
 * nofp (no boot fingerprint: Malory must find RAM from the ROM's boot code); argv[4] = ROM order: words (default),
 * big (.z64) or v64 (byte-swapped). Lets the tests cover every layout Malory can detect (alpha.30).
 * argv[5] = MiB of extra memory in one big block, filled with data (like a graphics plugin's buffers; alpha.31).
 * argv[6] = options: "cic6103" (header entry 0x80125C00, IPL3 loads the boot code 1 MiB lower, like Paper Mario) and/or
 * "membase" (RDRAM at the start of one 512 MiB mapping, like mupen64plus's mem_base; alpha.32) and/or
 * "interp" (alpha.39: the cached interpreter: live registers + a PC pointer in r4300_core; the frame counter is
 * written by a real `sw v0, 0x40(a1)` at 0x80100200; the recompiler's hot state stays idle) and/or
 * "copy" (a second RAM copy refreshed from the real one every frame, so it follows it; alpha.31). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static uint32_t *rdram, *stale, *rom, *browser;
/* When linked against tests' fake libmupen64plus.so (fake_core.c), the core's RAM and ROM pointers + sizes live
 * there, as in mupen64plus's g_dev (alpha.32). */
struct fake_rdram { uint32_t *dram; size_t dram_size; uint32_t regs[64]; };
extern struct fake_rdram g_fake_rdram __attribute__((weak));
struct fake_cart { uint8_t *rom; size_t rom_size; uint32_t flash[16]; };
extern struct fake_cart g_fake_cart __attribute__((weak));
extern struct fake_rdram g_fake_decoy __attribute__((weak));
struct fake_r4300 {                 /* shaped like mupen64plus's new_dynarec_hot_state (x86-64) */
    uint8_t head[0x40];
    uint32_t next_interupt; int32_t cycle_count, last_count, pending_exception;
    uint32_t pcaddr; int32_t stop;          /* pcaddr: regs - 0x38 */
    uint64_t invc_ptr; uint32_t address, pad0; uint64_t rdword, wdword; uint32_t wword, fcr0, fcr31, pad1;
    int64_t regs[32]; int64_t hi, lo;       /* at 0x88 */
    uint32_t cp0[32];                       /* regs + 0x110 */
    uint8_t other[0x4B0 - 0x110 - 0x80];
    struct { uint32_t vaddr, pad; uint64_t host; } mini_ht[32];   /* regs + 0x4B0: jump lookup, not the PC */
    uint8_t more[4000];
};
extern struct fake_r4300 g_fake_r4300 __attribute__((weak));
extern struct fake_r4300 g_fake_idle __attribute__((weak));
extern uint8_t g_fake_invalid_code[0x100000] __attribute__((weak));
/* The cached interpreter's view (alpha.39): r4300_core keeps int64 regs[32], hi, lo, llbit, then
 * `struct precomp_instr *pc`, which points at the instruction being run; precomp_instr holds that instruction's N64
 * address at +0x28 (ops pointer + a 32-byte operand union first). Laid out as Malory looks for it, NOT mupen's code. */
struct fake_precomp { void *ops; uint8_t f[32]; uint32_t addr; uint32_t pad; uint8_t rest[16]; };
struct fake_core_r4300 {
    int64_t regs[32]; int64_t hi, lo; uint32_t llbit; uint32_t pad; struct fake_precomp *pc; uint32_t delay_slot;
    uint8_t other[2000];
};
extern struct fake_core_r4300 g_fake_core_r4300 __attribute__((weak));
extern uint64_t g_fake_hash[65536][4] __attribute__((weak));
extern void fake_cheats_vi(uint32_t *ram) __attribute__((weak));
/* alpha.42: "compiled code" in executable memory that does the game's store, like a recompiled N64 sw:
 * mov [rdi], esi; ret. rdx carries the N64 base register's value (a1 = 0x80100000), as a recompiler keeps N64
 * registers in host registers. */
typedef void (*jit_store)(volatile uint32_t *host, uint32_t value, uint64_t base);
static void hash_add(uint32_t vaddr, void *host) {
    if (!&g_fake_hash) return;
    uint64_t *bin = g_fake_hash[((vaddr >> 16) ^ vaddr) & 0xFFFF];
    if (!bin[0]) { bin[0] = vaddr; bin[1] = (uint64_t)(uintptr_t)host; } else { bin[2] = vaddr; bin[3] = (uint64_t)(uintptr_t)host; }
}
static int64_t sext(uint32_t v) { return (int64_t)(int32_t)v; }
static size_t ram_size;
static int ram_big, rom_order;          /* rom_order: 0 words, 1 big, 2 v64 */

/* order: 0 native words, 1 big-endian (N64 bytes as they are), 2 byte-swapped halfwords (.v64) */
static void put8o(uint32_t *mem, uint32_t n64, uint8_t value, int order) {
    uint32_t o = n64 & 0x1FFFFFFF;
    ((uint8_t *)mem)[order == 0 ? o ^ 3 : order == 2 ? o ^ 1 : o] = value;
}
static void put32o(uint32_t *mem, uint32_t n64, uint32_t value, int order) {
    uint32_t o = n64 & 0x1FFFFFFF;
    if (order == 0 && !(o & 3)) { ((volatile uint32_t *)mem)[o >> 2] = value; return; }  /* one store, like mupen */
    for (int i = 0; i < 4; i++) put8o(mem, n64 + i, (uint8_t)(value >> (24 - 8 * i)), order);
}
static int order_of(uint32_t *mem) { return mem == rom ? rom_order : mem == browser ? 0 : ram_big; }
static void put32(uint32_t *mem, uint32_t n64, uint32_t value) { put32o(mem, n64, value, order_of(mem)); }
static void put8(uint32_t *mem, uint32_t n64, uint8_t value) { put8o(mem, n64, value, order_of(mem)); }
static void put16(uint32_t *mem, uint32_t n64, uint16_t value) {
    put8(mem, n64, (uint8_t)(value >> 8)); put8(mem, n64 + 1, (uint8_t)value);
}

static uint32_t entry_point = 0x80000400, load_point = 0x80000400;

static void header(uint32_t *image, uint32_t crc1, uint32_t crc2, const char *name, const char *code) {
    put32(image, 0x00, 0x80371240);          /* PI settings: the .z64 magic */
    put32(image, 0x04, 0x0000000F);          /* clock rate */
    put32(image, 0x08, entry_point);         /* entry point */
    put32(image, 0x0C, 0x00001444);          /* libultra release */
    put32(image, 0x10, crc1);
    put32(image, 0x14, crc2);
    for (int i = 0; i < 20; i++) put8(image, 0x20 + i, (uint8_t)(i < (int)strlen(name) ? name[i] : ' '));
    for (int i = 0; i < 4; i++) put8(image, 0x3B + i, (uint8_t)code[i]);   /* media, cart id (2), region */
    put8(image, 0x3F, 0);                     /* version */
}

int main(int argc, char **argv) {
    ram_size = (size_t)(argc > 1 ? atoi(argv[1]) : 8) << 20;
    ram_big = argc > 2 && !strcmp(argv[2], "big");
    int with_fp = !(argc > 3 && !strcmp(argv[3], "nofp"));
    rom_order = argc > 4 ? (!strcmp(argv[4], "big") ? 1 : !strcmp(argv[4], "v64") ? 2 : 0) : 0;
    const char *options = argc > 6 ? argv[6] : "";
    if (strstr(options, "cic6103")) { entry_point = 0x80125C00; load_point = 0x80025C00; }
    int follow = strstr(options, "copy") != NULL;
    int interp = strstr(options, "interp") != NULL;
    struct fake_precomp *instrs = NULL;
    size_t ballast_size = (size_t)(argc > 5 ? atoi(argv[5]) : 0) << 20;
    uint8_t *ballast = NULL;
    if (ballast_size) {
        ballast = malloc(ballast_size);
        for (size_t i = 0; i < ballast_size; i++) ballast[i] = (uint8_t)(i * 131 + (i >> 12));
    }
    size_t rom_size = 8 << 20;
    if (strstr(options, "membase")) {         /* like mupen64plus's mem_base: one big mapping, RDRAM at offset 0 */
        rdram = mmap(NULL, 0x20000000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    } else {
        rdram = aligned_alloc(4096, ram_size);
    }
    stale = aligned_alloc(4096, ram_size);
    rom = aligned_alloc(4096, rom_size);
    browser = calloc(1, 64);
    memset(rdram, 0, ram_size);
    memset(rom, 0, rom_size);

    header(rom, 0x635A2BFF, 0x8B022326, "SUPER MARIO 64", "NSME");
    header(browser, 0x3E5055B6, 0x2E92DA52, "ZELDA MAJORA'S MASK", "NZSE");
    for (uint32_t i = 0; i < 0x400; i += 4) put32(rom, 0x1000 + i, 0x3C080000u | (i * 7919u & 0xFFFF));  /* boot code */
    for (uint32_t i = 0x40; i < 0x1000; i += 4) put32(rom, i, 0x27BD0000u | (i * 104729u & 0xFFFF));     /* IPL3 */

    /* what IPL3 leaves in RAM */
    if (with_fp) {
    put32(rdram, 0x80000300, 1);              /* osTvType: NTSC */
    put32(rdram, 0x80000304, 0);              /* osRomType: cartridge */
    put32(rdram, 0x80000308, 0xB0000000);     /* osRomBase */
    put32(rdram, 0x8000030C, 0);              /* osResetType: cold */
    put32(rdram, 0x80000310, 2);              /* osCicId: 6102 */
    put32(rdram, 0x80000314, 0);              /* osVersion */
    put32(rdram, 0x80000318, (uint32_t)ram_size);   /* osMemSize */
    }
    for (uint32_t i = 0; i < 0x400; i += 4)   /* IPL3 copied the boot code (in RAM's own order) */
        put32(rdram, load_point + i, 0x3C080000u | (i * 7919u & 0xFFFF));

    /* game values */
    put32(rdram, 0x80100000, 1234);
    put16(rdram, 0x80100012, 0x1234);
    put8(rdram, 0x80100021, 0x7F);
    float f = 2.5f;
    uint32_t fbits; memcpy(&fbits, &f, 4);
    put32(rdram, 0x80100050, fbits);
    memcpy(stale, rdram, ram_size);           /* a savestate-like copy, frozen in time */
    if (&g_fake_rdram) { g_fake_rdram.dram = rdram; g_fake_rdram.dram_size = ram_size; }
    if (&g_fake_decoy && ballast_size >= ram_size) { g_fake_decoy.dram = (uint32_t *)ballast; g_fake_decoy.dram_size = ram_size; }
    if (&g_fake_r4300) {                       /* a CPU in the middle of the game's main loop */
        for (int r = 1; r < 32; r++) g_fake_r4300.regs[r] = sext(r * 0x111u);
        g_fake_r4300.regs[29] = sext(0x801FFF00);  /* sp */
        g_fake_r4300.regs[31] = sext(0x80100400);  /* ra */
        g_fake_r4300.regs[4] = sext(0x80100030);   /* a0 */
        g_fake_r4300.hi = 7; g_fake_r4300.lo = sext(0xFFFFFFF0);
        g_fake_r4300.pcaddr = 0x80100100;
        g_fake_r4300.cp0[12] = 0x34000001;         /* Status */
        g_fake_r4300.cp0[15] = 0x00000B00;         /* PRId as mupen64plus sets it */
        g_fake_r4300.cp0[16] = 0x0006E463;         /* Config */
    }
    if (&g_fake_idle) {                        /* registers frozen in time, COP0 never set */
        for (int r = 1; r < 32; r++) g_fake_idle.regs[r] = sext(r * 0x222u);
        g_fake_idle.regs[29] = sext(0x80110000);
        g_fake_idle.regs[31] = 0x64;
    }
    if (interp && &g_fake_core_r4300) {
        instrs = calloc(64, sizeof *instrs);               /* heap, like mupen's precompiled blocks */
        for (int i = 0; i < 64; i++) instrs[i].addr = 0x80100180 + 4 * i;   /* instrs[32] is 0x80100200 */
        put32(rdram, 0x80100200, 0xACA20040);              /* sw v0, 0x40(a1) */
        put32(rdram, 0x80100204, 0x24420001);              /* addiu v0, v0, 1 */
        for (int r = 1; r < 32; r++) g_fake_core_r4300.regs[r] = sext(r * 0x333u);
        g_fake_core_r4300.regs[29] = sext(0x801FFE00);
        g_fake_core_r4300.regs[31] = sext(0x80100300);
        g_fake_core_r4300.pc = &instrs[0];
    }
    jit_store jit = NULL;
    if (!interp && !ram_big && &g_fake_hash) {     /* the recompiler model */
        uint8_t *code = mmap(NULL, 0x10000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        static const uint8_t store[] = {0x90, 0x90, 0x89, 0x37, 0xC3};   /* nop; nop; mov [rdi], esi; ret */
        memcpy(code + 0x40, store, sizeof store);
        memset(code + 0x100, 0xC3, 16);
        if (strstr(options, "llentry") && ballast_size >= (96 << 20)) {
            /* alpha.48: no hash-table entry; the block is known only through a jump_in-style list node
             * {u32 vaddr; u32 flags; void *addr; void *next} far inside a big heap row (> 64 MiB) */
            uint64_t *node = (uint64_t *)(ballast + (80u << 20));
            node[0] = 0x80100200u; node[1] = (uint64_t)(uintptr_t)(code + 0x40); node[2] = 0;
        } else {
            hash_add(0x80100200, code + 0x40);           /* the block at 0x80100200 starts at code + 0x40 */
        }
        hash_add(0x80100300, code + 0x100);              /* another block, later in the cache */
        hash_add(0x80100180, code + 0x10);               /* and one before it */
        jit = (jit_store)(void *)(code + 0x40);
    }
    if (jit) {   /* the N64 code of that block: two word stores, so the right one must be told apart */
        put32(rdram, 0x80100200, 0xACA20040);          /* sw v0, 0x40(a1) */
        put32(rdram, 0x80100204, 0xACA30044);          /* sw v1, 0x44(a1) */
        put32(rdram, 0x80100208, 0x03E00008);          /* jr ra */
        put32(rdram, 0x8010020C, 0x00000000);          /* nop */
        put32(rdram, 0x80100300, 0xA0A20040);          /* sb v0, 0x40(a1): same register, wrong size (alpha.47) */
    }
    if (g_fake_invalid_code) {
        memset(g_fake_invalid_code, 1, 0x100000);
        for (uint32_t page = 0x80000; page < 0x80000 + 0x300; page++) g_fake_invalid_code[page] = 0;  /* compiled code */
    }
    if (&g_fake_cart) { g_fake_cart.rom = (uint8_t *)rom; g_fake_cart.rom_size = rom_size; }

    uint32_t *copy = follow ? aligned_alloc(4096, ram_size) : NULL;
    if (copy) memcpy(copy, rdram, ram_size);
    printf("%p %p %p %p\n", (void *)rdram, (void *)rom, (void *)stale, (void *)copy);
    fflush(stdout);
    for (uint32_t frame = 0;; frame++) {
        if (instrs) {                         /* the interpreter runs the store: registers and PC are current */
            g_fake_core_r4300.regs[5] = sext(0x80100000);      /* a1 */
            g_fake_core_r4300.regs[2] = sext(frame);           /* v0 */
            g_fake_core_r4300.pc = &instrs[32];               /* sw v0, 0x40(a1) at 0x80100200 */
        }
        if (jit) jit(&rdram[0x100040 >> 2], frame, 0x80100000u);   /* the recompiled sw v0, 0x40(a1) */
        else put32(rdram, 0x80100040, frame);      /* only the live RAM changes */
        if (instrs) {
            g_fake_core_r4300.pc = &instrs[33 + frame % 20];
            for (int r = 8; r < 12; r++) g_fake_core_r4300.regs[r] = sext(frame * r);
        }
        if (&g_fake_r4300 && !instrs) {
            g_fake_r4300.cp0[9] += 93750 / 50;    /* Count */
            g_fake_r4300.pcaddr = 0x80100100 + 4 * (frame % 16);
            g_fake_r4300.mini_ht[frame % 32].vaddr = 0x80040000 + 0x40 * (frame % 61);
            g_fake_r4300.regs[2] = sext(frame);   /* v0 */
        }
        put32(rdram, 0x80100030, 100);        /* the game keeps resetting this one */
        for (uint32_t i = 0; i < 64; i++) put32(rdram, 0x80200000 + 4 * i, frame * (i + 1));  /* busy game data */
        if (fake_cheats_vi && !ram_big) fake_cheats_vi(rdram);   /* the cheat engine, once a frame (VI) */
        usleep(8000);
        if (copy) memcpy(copy, rdram, ram_size);   /* the copy catches up a moment later */
        usleep(12000);
    }
}
