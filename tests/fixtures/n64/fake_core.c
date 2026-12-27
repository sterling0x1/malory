/* A stand-in for libmupen64plus.so's statics (alpha.32-34 tests). NOT mupen64plus: it holds what Malory looks for,
 * laid out the way mupen64plus 2.x keeps it as far as Malory relies on it:
 *   - `uint32_t *dram; size_t dram_size;` (struct rdram) and `uint8_t *rom; size_t rom_size;` (struct cart_rom);
 *   - the CPU as new_dynarec_hot_state keeps it (alpha.35, from the Deck Probe): pcaddr before int64 regs[32],
 *     hi, lo; cp0_regs[32] straight after (PRId 0x0B00, Config 0x0006E463, Count rising); a jump lookup table
 *     of changing code addresses every 16 bytes at regs + 0x4B0;
 *   - invalid_code[0x100000]: one byte per 4 KiB page, 1 until that page's code is compiled.
 * fake_rmg.c fills these when linked against this library. */
#include <stddef.h>
#include <stdint.h>
struct fake_rdram { uint32_t *dram; size_t dram_size; uint32_t regs[64]; };
struct fake_cart { uint8_t *rom; size_t rom_size; uint32_t flash[16]; };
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
/* The cached interpreter's view (alpha.39): r4300_core keeps int64 regs[32], hi, lo, llbit, then
 * `struct precomp_instr *pc`, which points at the instruction being run; precomp_instr holds that instruction's N64
 * address at +0x28 (ops pointer + a 32-byte operand union first). Laid out as Malory looks for it, NOT mupen's code. */
struct fake_precomp { void *ops; uint8_t f[32]; uint32_t addr; uint32_t pad; uint8_t rest[16]; };
struct fake_core_r4300 {
    int64_t regs[32]; int64_t hi, lo; uint32_t llbit; uint32_t pad; struct fake_precomp *pc; uint32_t delay_slot;
    uint8_t other[2000];
};
struct fake_core_r4300 g_fake_core_r4300;
/* alpha.42: the recompiler's lookup of compiled blocks, shaped like new_dynarec's hash_table[65536][4]
 * (vaddr, host code, vaddr, host code as 64-bit words; bin = ((vaddr >> 16) ^ vaddr) & 0xFFFF). */
uint64_t g_fake_hash[65536][4];
struct fake_rdram g_fake_rdram;
struct fake_cart g_fake_cart;
struct fake_rdram g_fake_decoy;    /* another pointer + 8 MiB (at the ballast): must not be taken for RAM */
struct fake_r4300 g_fake_idle;     /* an idle copy of the registers (the Deck has two): no live COP0 */
struct fake_r4300 g_fake_r4300;
uint8_t g_fake_invalid_code[0x100000];
static char ballast_bss[64 << 20];  /* the Deck's RMG core has ~64 MiB of statics (alpha.33 Probe) */
char *fake_core_ballast(void) { return ballast_bss; }

/* alpha.42/43: stand-ins for mupen64plus's exported cheat API (m64p_frontend.h) and its cheat engine as Malory relies
 * on it (src/main/cheat.c, read upstream): named cheats of GameShark codes; every frame (VI) an enabled cheat's 80 / 81
 * writes are done (the original value saved the first time), a cheat switched off has its originals put back once.
 * fake_rmg.c calls fake_cheats_vi() each frame with N64 RAM. Adding a cheat with an existing name replaces its codes.
 * NOT mupen64plus: no mutex, no invalidation (the model has nothing compiled to drop). */
typedef struct { unsigned int address; int value; } m64p_cheat_code;
#define FAKE_CHEATS 16
#define FAKE_CODES 8
struct fake_cheat { char name[64]; int count, enabled, was_enabled; m64p_cheat_code codes[FAKE_CODES]; int old[FAKE_CODES]; };
struct fake_cheat g_fake_cheats[FAKE_CHEATS];
int g_fake_cheat_calls;
static struct fake_cheat *fake_find(const char *name, int create) {
    for (int i = 0; i < FAKE_CHEATS; i++) {
        int same = 1;
        for (int k = 0; k < 64; k++) { if (g_fake_cheats[i].name[k] != name[k]) { same = 0; break; } if (!name[k]) break; }
        if (g_fake_cheats[i].name[0] && same) return &g_fake_cheats[i];
    }
    if (!create) return 0;
    for (int i = 0; i < FAKE_CHEATS; i++)
        if (!g_fake_cheats[i].name[0]) {
            int k = 0;
            for (; k < 63 && name[k]; k++) g_fake_cheats[i].name[k] = name[k];
            g_fake_cheats[i].name[k] = 0;
            return &g_fake_cheats[i];
        }
    return 0;
}
int CoreAddCheat(const char *name, m64p_cheat_code *codes, int count) {
    struct fake_cheat *c = fake_find(name, 1);
    g_fake_cheat_calls++;
    if (!c || count < 1 || count > FAKE_CODES) return 1;
    c->count = count;
    for (int i = 0; i < count; i++) { c->codes[i] = codes[i]; c->old[i] = -1; }
    c->enabled = 1;
    return 0;
}
int CoreCheatEnabled(const char *name, int enabled) {
    struct fake_cheat *c = fake_find(name, 0);
    g_fake_cheat_calls++;
    if (!c) return 1;
    c->enabled = enabled;
    return 0;
}
static void fake_poke(uint32_t *ram, unsigned int address, int value, int *old) {
    uint32_t a = address & 0xFFFFFF;
    if ((address >> 24) == 0x81) {
        uint16_t *p = (uint16_t *)((uint8_t *)ram + (a ^ 2));
        if (old && *old == -1) *old = *p;
        *p = (uint16_t)value;
    } else if ((address >> 24) == 0x80) {
        uint8_t *p = (uint8_t *)ram + (a ^ 3);
        if (old && *old == -1) *old = *p;
        *p = (uint8_t)value;
    }
}
void fake_cheats_vi(uint32_t *ram) {
    for (int i = 0; i < FAKE_CHEATS; i++) {
        struct fake_cheat *c = &g_fake_cheats[i];
        if (!c->name[0]) continue;
        if (c->enabled) {
            c->was_enabled = 1;
            for (int k = 0; k < c->count; k++) fake_poke(ram, c->codes[k].address, c->codes[k].value, &c->old[k]);
        } else if (c->was_enabled) {
            c->was_enabled = 0;
            for (int k = 0; k < c->count; k++)
                if (c->old[k] != -1) { fake_poke(ram, c->codes[k].address, c->old[k], 0); c->old[k] = -1; }
        }
    }
}
