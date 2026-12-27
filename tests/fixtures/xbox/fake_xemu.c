/* A stand-in for xemu (Malory 0.9.5-alpha.4 tests): 64 MiB of "Xbox RAM", 2 MiB aligned in anonymous memory, holding
 * an i386 PE at physical 0x10000 (the kernel), a page directory at physical 0xF000 that maps itself (entry 0x300) and
 * maps all RAM at 0x80000000 with 4 MiB pages, and a page table that maps the game:
 *   VA 0x00010000 -> PA 0x00100000  XBE header ("XBEH", certificate at VA 0x00010200: Title ID 4D530004, "Halo")
 *   VA 0x00200000 -> PA 0x00300000  game data: a u32 0x12345678 at VA 0x00200040
 * Build as "xemu" so Malory recognises it. Prints the host RAM address, then waits. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define MB (1u << 20)
int main(void) {
    uint8_t *raw = mmap(NULL, 70 * MB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *ram = (uint8_t *)(((uintptr_t)raw + 2 * MB - 1) & ~(uintptr_t)(2 * MB - 1));
    memset(ram, 0, 64 * MB);
    uint8_t *k = ram + 0x10000;                                   /* kernel PE */
    k[0] = 'M'; k[1] = 'Z'; *(uint32_t *)(k + 0x3C) = 0x80; memcpy(k + 0x80, "PE\0\0", 4); *(uint16_t *)(k + 0x84) = 0x14C;
    uint32_t *pd = (uint32_t *)(ram + 0xF000);
    pd[0x300] = 0xF000 | 3;                                       /* self-map */
    for (int i = 0; i < 16; i++) pd[0x200 + i] = (i << 22) | 0x83; /* 0x80000000 -> all RAM, 4 MiB pages */
    pd[0] = 0x20000 | 7;                                          /* page table for 0x00000000-0x003FFFFF */
    uint32_t *pt = (uint32_t *)(ram + 0x20000);
    pt[0x10] = 0x100000 | 7;                                      /* XBE header */
    pt[0x200] = 0x300000 | 7;                                     /* game data */
    uint8_t *xbe = ram + 0x100000;
    memcpy(xbe, "XBEH", 4); *(uint32_t *)(xbe + 0x118) = 0x10200;
    uint8_t *cert = xbe + 0x200;
    *(uint32_t *)(cert + 0x08) = 0x4D530004;
    const char *name = "Halo";
    for (int i = 0; name[i]; i++) cert[0x0C + 2 * i] = name[i];
    *(uint32_t *)(ram + 0x300040) = 0x12345678;
    printf("%p\n", (void *)ram); fflush(stdout);
    for (;;) pause();
}
