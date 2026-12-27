// Pointer-scanner test game (Malory 0.9.4-alpha.72).
//
// Two static roots reach the same heap chain to the player's HP, like a real game:
//   ELF  : <exe>+off(world.manager)      -> +0x30 -> +0x8 -> +0x18C = HP
//   Wine : Game.exe+0x20010 (in .data)   -> +0x30 -> +0x8 -> +0x18C = HP
// The Game.exe image is laid out the way Wine maps PE files: the header page file-mapped at the image base, a code
// section file-mapped at an RVA that is NOT its file offset, and .data as nameless anonymous memory (so
// "mapping start - file offset" is not the module base and .data has no path in /proc/PID/maps).
// world.manager sits deep in a large .bss, i.e. in nameless anonymous memory right after the executable's mappings.
// Noise: <noise_mb> MiB of heap objects full of pointers to each other; some point into the player/list/manager, and a
// static table points at random heap objects, so there are many valid-but-random chains that a restart must remove.
//
// usage: pointer_game <dir> <noise_mb>     prints one line of key=value, then waits for SIGTERM.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct Player { char pad[0x18c]; int32_t hp; };
struct List { void *first; struct Player *player; };          /* player at +0x8 */
struct Manager { char pad[0x30]; struct List *list; };          /* list at +0x30 */

static struct { char pad[0x400000]; struct Manager *manager; char tail[0x100000]; } world;  /* big .bss */
static void *statics[4096];   /* a static table full of heap pointers (like engine registries) */
extern char __executable_start;

#define IMAGE 0x40000
#define DATA_RVA 0x20000
#define TEXT_RVA 0x3000      /* file offset 0x1000: offset != RVA */

static uint8_t *map_fake_exe(const char *dir) {
    char path[4096];
    snprintf(path, sizeof path, "%s/Game.exe", dir);
    uint8_t file[0x2000] = {0};
    file[0] = 'M'; file[1] = 'Z';
    *(uint32_t *)(file + 0x3C) = 0x80;                          /* e_lfanew */
    memcpy(file + 0x80, "PE\0\0", 4);
    *(uint16_t *)(file + 0x84) = 0x8664;                        /* machine x86-64 */
    *(uint16_t *)(file + 0x86) = 2;                             /* sections */
    *(uint16_t *)(file + 0x94) = 0xF0;                          /* SizeOfOptionalHeader */
    *(uint16_t *)(file + 0x98) = 0x20B;                         /* PE32+ */
    *(uint32_t *)(file + 0x98 + 56) = IMAGE;                    /* SizeOfImage */
    memset(file + 0x1000, 0xC3, 0x1000);                        /* "code" */
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, file, sizeof file) != (ssize_t)sizeof file) { perror("Game.exe"); exit(1); }
    uint8_t *base = mmap(NULL, IMAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);   /* Wine reserves the image */
    if (base == MAP_FAILED) { perror("reserve"); exit(1); }
    if (mmap(base, 0x1000, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0) == MAP_FAILED) { perror("hdr"); exit(1); }
    if (mmap(base + TEXT_RVA, 0x1000, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd, 0x1000) == MAP_FAILED) { perror("text"); exit(1); }
    if (mmap(base + DATA_RVA, 0x2000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0) == MAP_FAILED) { perror("data"); exit(1); }
    close(fd);
    return base;
}

static uint64_t rng = 88172645463325252ull;
static uint64_t next(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    rng ^= (uint64_t)getpid() * 0x9E3779B97F4A7C15ull;
    long noise_mb = atol(argv[2]);
    /* noise first, so the real chain is in the middle of a busy heap */
    size_t objects = (size_t)noise_mb * (1 << 20) / 64, made = 0;
    void ***noise = malloc(objects * sizeof *noise + 8);
    for (size_t i = 0; i < objects; i++) { noise[i] = malloc(64 - 16); if (!noise[i]) break; made++; }
    for (size_t i = 0; i < made; i++)
        for (int j = 0; j < 6; j++) noise[i][j] = noise[next() % made] + (next() % 6);
    struct Player *decoys[64];
    for (int i = 0; i < 64; i++) { decoys[i] = calloc(1, sizeof(struct Player)); decoys[i]->hp = 100; }

    struct Player *player = calloc(1, sizeof *player);
    struct List *list = calloc(1, sizeof *list);
    struct Manager *manager = calloc(1, sizeof *manager);
    player->hp = 100; list->first = decoys[0]; list->player = player; manager->list = list;
    world.manager = manager;
    /* Real games reference the player from all over the heap, and static tables reference random heap objects:
     * chains through these are valid now but random, so a restart must remove them. */
    size_t refs = made / 64 + 64; if (refs > 4096) refs = 4096;   /* thousands of references to the player, not millions */
    for (size_t i = 0; made && i < refs; i++) {
        void **o = noise[next() % made];
        switch (next() % 3) {
        case 0: o[0] = (char *)player + (next() % 0x180) / 8 * 8; break;
        case 1: o[1] = list; break;
        default: o[2] = manager; break;
        }
    }
    for (int i = 0; made && i < 4096; i++) statics[i] = noise[next() % made];
    uint8_t *exe = map_fake_exe(argv[1]);
    *(struct Manager **)(exe + DATA_RVA + 0x10) = manager;

    printf("hp=%p elf_root_off=0x%lx pe_base=%p pe_root_off=0x%x noise_objects=%zu\n", (void *)&player->hp,
           (unsigned long)((char *)&world.manager - &__executable_start), (void *)exe, DATA_RVA + 0x10, made);
    fflush(stdout);
    for (;;) pause();
}
