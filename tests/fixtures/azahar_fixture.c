/* Test fixture that reproduces Azahar's host memory layout (src/core/memory.cpp,
 * src/core/memory.h at azahar-emu/azahar e3c916e):
 *   - fcram = make_unique<u8[]>(FCRAM_N3DS_SIZE)  -> glibc mmapped chunk, data at +16
 *   - vram / n3ds_extra_ram / dsp_ram allocated right after (adjacent mmaps may merge)
 *   - make_shared<PageTable>(): control block (16 bytes) then
 *       u8* raw[1<<20]; MemoryRef refs[1<<20]; PageType attributes[1<<20];
 * Guest mappings: code 0x00100000 (scattered FCRAM pages), heap 0x08000000, linear heap
 * 0x14000000 + fcram offset. Commands on stdin:
 *   info                      -> "fcram <hex> table <hex> pid <n>"
 *   set <vaddr> <width> <dec> -> write little-endian value through the page table
 *   get <vaddr> <width>       -> print value
 *   quit
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#define PAGE 4096u
#define ENTRIES (1u << 20)
typedef struct { void *a, *b; uint8_t *cptr; uint64_t csize, offset; } MemoryRef; /* 40 bytes */
typedef struct { uint8_t *raw[ENTRIES]; MemoryRef refs[ENTRIES]; uint8_t attributes[ENTRIES]; } PageTable;

static PageTable *table;

static uint8_t *host(uint32_t vaddr) {
    uint8_t *page = table->raw[vaddr >> 12];
    return page ? page + (vaddr & (PAGE - 1)) : NULL;
}

int main(int argc, char **argv) {
    /* Like Azahar: keep the game file (RomFS reads) and the log file open. */
    FILE *rom = argc > 1 ? fopen(argv[1], "rb") : NULL;
    FILE *log = argc > 2 ? fopen(argv[2], "a") : NULL;
    (void)rom; (void)log;
    uint8_t *fcram;
    const char *embedded = getenv("AZ_FCRAM_OFFSET");
    if (embedded) {
        /* Newer layout (Deck report, 3 Dec 2026): FCRAM inside one larger anonymous block (274 MiB) at an
         * unknown page offset, with no glibc chunk header of its own. */
        uint64_t offset = strtoull(embedded, NULL, 0), size = 274ull << 20;
        uint8_t *arena = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (arena == MAP_FAILED) return 1;
        memset(arena, 0x11, size);                     /* the rest of the block is not zero */
        fcram = arena + offset;
        memset(fcram, 0, 0x10000000);
    } else {
        fcram = calloc(1, 0x10000000);                 /* FCRAM_N3DS_SIZE */
        if (fcram) memset(fcram, 0, 0x10000000);       /* make_unique value-initialises (touches every page) */
        if (fcram && getenv("AZ_HEADER_WORD"))           /* the chunk size word another glibc writes (never freed) */
            ((uint64_t *)fcram)[-1] = strtoull(getenv("AZ_HEADER_WORD"), NULL, 0);
        if (fcram && getenv("AZ_SPLIT_FCRAM")) {
            /* Deck report (Azahar 2126.2): the kernel shows FCRAM as two touching 128 MiB mappings. */
            uint8_t *half = (uint8_t *)(((uintptr_t)fcram + 0x08000000) & ~(uintptr_t)0xFFF);
            madvise(half, 0x08000000 - ((uintptr_t)half - (uintptr_t)fcram) + 0x08000000 - 0x1000, MADV_NOHUGEPAGE);
        }
    }
    uint8_t *vram = calloc(1, 0x00600000);
    uint8_t *n3ds = calloc(1, 0x00400000);
    uint8_t *dsp = calloc(1, 0x00080000);
    /* make_shared: 16-byte control block precedes the object */
    uint8_t *block = calloc(1, 16 + sizeof(PageTable));
    if (!fcram || !vram || !n3ds || !dsp || !block) return 1;
    table = (PageTable *)(block + 16);

    /* process image: 0x40 pages scattered through FCRAM */
    for (uint32_t i = 0; i < 0x40; i++) {
        table->raw[0x100 + i] = fcram + (uint64_t)(0x2000 + i * 3) * PAGE;
        table->attributes[0x100 + i] = 1;
    }
    /* application heap: 0x100 pages */
    for (uint32_t i = 0; i < 0x100; i++) {
        table->raw[0x8000 + i] = fcram + (uint64_t)(0x4000 + i) * PAGE;
        table->attributes[0x8000 + i] = 1;
    }
    /* linear heap: first 0x800 FCRAM pages at 0x14000000 + offset */
    for (uint32_t i = 0; i < 0x800; i++) {
        table->raw[0x14000 + i] = fcram + (uint64_t)i * PAGE;
        table->attributes[0x14000 + i] = 1;
    }
    /* VRAM at 0x1F000000 */
    for (uint32_t i = 0; i < 0x600; i++) table->raw[0x1F000 + i] = vram + (uint64_t)i * PAGE;
    /* Decoys: FCRAM-looking data elsewhere must not win discovery */
    uint64_t *noise = malloc(1 << 20);
    for (uint32_t i = 0; i < (1u << 17); i += 97) noise[i] = (uint64_t)(uintptr_t)(fcram + (uint64_t)i * PAGE);

    /* initial game values */
    *(uint32_t *)host(0x08000100) = 1234;   /* money */
    *(uint16_t *)host(0x08000200) = 99;     /* item count */
    *(float *)host(0x08000300) = 12.5f;     /* speed */
    *(uint8_t *)host(0x14000010) = 7;       /* linear heap byte */
    *(uint32_t *)host(0x00100000) = 0xE3A00001; /* mov r0, #1 */
    *(uint32_t *)host(0x0800FFFC) = 4321;   /* crosses into the next heap page? no: aligned end */

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("ready\n");
    char line[256];
    while (fgets(line, sizeof line, stdin)) {
        char cmd[16];
        unsigned vaddr = 0, width = 0;
        long long value = 0;
        if (sscanf(line, "%15s", cmd) != 1) continue;
        if (!strcmp(cmd, "info")) {
            printf("fcram %llx table %llx pid %d\n", (unsigned long long)(uintptr_t)fcram,
                   (unsigned long long)(uintptr_t)table, getpid());
        } else if (!strcmp(cmd, "set") && sscanf(line, "%*s %x %u %lld", &vaddr, &width, &value) == 3) {
            uint8_t *p = host(vaddr);
            if (p) memcpy(p, &value, width);
            printf("ok\n");
        } else if (!strcmp(cmd, "setf") && sscanf(line, "%*s %x", &vaddr) == 1) {
            float f = 0;
            sscanf(line, "%*s %*x %f", &f);
            uint8_t *p = host(vaddr);
            if (p) memcpy(p, &f, 4);
            printf("ok\n");
        } else if (!strcmp(cmd, "get") && sscanf(line, "%*s %x %u", &vaddr, &width) == 2) {
            long long out = 0;
            uint8_t *p = host(vaddr);
            if (p) memcpy(&out, p, width);
            printf("%lld\n", out);
        } else if (!strcmp(cmd, "random") && sscanf(line, "%*s %u", &vaddr) == 1) {
            /* fill the heap with values drawn from a small alphabet so equality hits */
            srand(vaddr);
            for (uint32_t pg = 0; pg < 0x100; pg++) {
                uint8_t *p = host(0x08000000 + pg * PAGE);
                for (uint32_t i = 0; i < PAGE; i++) p[i] = (uint8_t)(rand() % 3 == 0 ? rand() : rand() % 4);
            }
            printf("ok\n");
        } else if (!strcmp(cmd, "mutate") && sscanf(line, "%*s %u", &vaddr) == 1) {
            srand(vaddr);
            for (uint32_t k = 0; k < 20000; k++) {
                uint8_t *p = host(0x08000000 + (uint32_t)(rand() % (0x100 * PAGE)));
                int r = rand() % 4;
                *p = r == 0 ? *p + 1 : r == 1 ? *p - 1 : r == 2 ? (uint8_t)rand() : *p;
            }
            printf("ok\n");
        } else if (!strcmp(cmd, "quit")) {
            break;
        }
    }
    free(noise);
    return 0;
}
