// Malory Azahar (Nintendo 3DS) native memory engine. GPL-3.0-or-later.
//
// Azahar keeps the emulated 3DS FCRAM in one host allocation
// (std::make_unique<u8[]>(FCRAM_N3DS_SIZE), 256 MiB) and maps guest pages through a
// per-process Memory::PageTable whose first member is a raw array of 2^20 host
// pointers, one per 4 KiB guest page. This library works on that layout from outside
// the emulator with process_vm_readv / process_vm_writev (the plugin runs as root):
//
//   * discovery helpers: find glibc mmapped-chunk headers and vote for the page table
//   * a scan engine: candidates are a bitmap over aligned slots plus a sparse,
//     file-backed snapshot of previous values. Exact and Unknown first scans and all
//     refinements share one path, and refinements read only pages that still hold
//     candidates, so later rounds take milliseconds.
//
// Build (Linux x86-64):  cc -O3 -fPIC -shared -o bin/azahar-scan.so native/azahar_scan.c -lm
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include <emmintrin.h>

#define AZ_PAGE 4096u
#define AZ_PAGE_SHIFT 12
#define AZ_MAX_PAGES 65536u            /* 256 MiB / 4 KiB */
#define AZ_CHUNK (4u << 20)            /* remote read window */
#define AZ_IOV 1024
#define AZ_TABLE_ENTRIES (1u << 20)    /* PAGE_TABLE_NUM_ENTRIES */

enum { T_I8 = 1, T_I16 = 2, T_I32 = 3, T_I64 = 4, T_F32 = 5, T_F64 = 6 };
enum { OP_EQ = 0, OP_NE, OP_CHANGED, OP_UNCHANGED, OP_INC, OP_DEC, OP_INC_BY, OP_DEC_BY, OP_GT, OP_LT, OP_XOR };
/* OP_XOR: encoded values (game stores value ^ key): keep slots where old ^ cur == operand (old value ^ new value). */

/* ------------------------------------------------------------------ remote IO */

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

/* Read len bytes; unreadable tails are zero-filled. Returns bytes actually read or -errno. */
int64_t az_read(int pid, uint64_t addr, void *dst, uint64_t len) {
    uint64_t done = 0;
    while (done < len) {
        uint64_t want = len - done > AZ_CHUNK ? AZ_CHUNK : len - done;
        struct iovec local = {(char *)dst + done, want};
        struct iovec remote = {(void *)(uintptr_t)(addr + done), want};
        ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (got <= 0) {
            if (done == 0) return got < 0 ? -errno : -EFAULT;
            memset((char *)dst + done, 0, len - done);
            return (int64_t)done;
        }
        done += (uint64_t)got;
    }
    return (int64_t)done;
}

int64_t az_write(int pid, uint64_t addr, const void *src, uint64_t len) {
    struct iovec local = {(void *)src, len};
    struct iovec remote = {(void *)(uintptr_t)addr, len};
    ssize_t put = process_vm_writev(pid, &local, 1, &remote, 1, 0);
    return put < 0 ? -errno : (int64_t)put;
}

/* Batch read of n small values (each `width` bytes) from addrs[] into out[] (8 bytes each). */
/* Find several byte patterns in [base, base+size) of another process in one pass (alpha.31, N64 RAM search: the
 * Python search took seconds on the Deck). Patterns are concatenated in `needles` with their lengths in `lens`; a hit
 * counts only at an address equal to residues[i] modulo aligns[i]. Reads 4 MiB chunks with process_vm_readv
 * (unreadable chunks skipped), overlapping by the longest pattern. Writes up to `max` hits (address + pattern index)
 * and returns how many there were in all (may exceed max), or -errno when nothing could be read. */
int64_t az_find_multi(int pid, uint64_t base, uint64_t size, const uint8_t *needles, const uint32_t *lens,
                      const uint32_t *aligns, const uint32_t *residues, uint32_t count,
                      uint64_t *out_addr, uint32_t *out_idx, int64_t max) {
    enum { CHUNK = 4u << 20 };
    uint32_t longest = 1;
    for (uint32_t i = 0; i < count; i++) if (lens[i] > longest) longest = lens[i];
    uint8_t *buf = malloc(CHUNK + longest);
    if (!buf) return -ENOMEM;
    int64_t hits = 0, readable = 0;
    uint64_t at = base, end = base + size;
    while (at < end) {
        uint64_t want = end - at < CHUNK ? end - at : CHUNK;
        struct iovec local = {buf, want}, remote = {(void *)(uintptr_t)at, want};
        ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (got > 0) {
            readable = 1;
            /* 4-byte patterns on 4-byte boundaries (the N64 markers): one SSE2 sweep compares every 16 bytes against
             * all of them at once; memmem is far slower for short patterns. */
            uint32_t words[16], word_idx[16], nwords = 0;
            const uint8_t *scan = needles;
            for (uint32_t i = 0; i < count; i++) {
                if (lens[i] == 4 && aligns[i] && aligns[i] % 4 == 0 && nwords < 16 && (at % 4) == 0) {
                    memcpy(&words[nwords], scan, 4);
                    word_idx[nwords++] = i;
                }
                scan += lens[i];
            }
            if (nwords) {
                __m128i want[16];
                for (uint32_t w = 0; w < nwords; w++) want[w] = _mm_set1_epi32((int)words[w]);
                uint64_t whole = (uint64_t)got & ~(uint64_t)15;
                for (uint64_t off = 0; off < whole; off += 16) {
                    __m128i v = _mm_loadu_si128((const __m128i *)(buf + off));
                    for (uint32_t w = 0; w < nwords; w++) {
                        int mask = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(v, want[w])));
                        while (mask) {
                            int lane = __builtin_ctz(mask);
                            mask &= mask - 1;
                            uint64_t addr = at + off + 4u * (uint32_t)lane;
                            uint32_t i = word_idx[w];
                            if (addr % aligns[i] == residues[i] % aligns[i]) {
                                if (hits < max) { out_addr[hits] = addr; out_idx[hits] = i; }
                                hits++;
                            }
                        }
                    }
                }
                for (uint64_t off = whole; off + 4 <= (uint64_t)got; off += 4)
                    for (uint32_t w = 0; w < nwords; w++)
                        if (!memcmp(buf + off, &words[w], 4)) {
                            uint64_t addr = at + off;
                            uint32_t i = word_idx[w];
                            if (addr % aligns[i] == residues[i] % aligns[i]) {
                                if (hits < max) { out_addr[hits] = addr; out_idx[hits] = i; }
                                hits++;
                            }
                        }
            }
            const uint8_t *needle = needles;
            for (uint32_t i = 0; i < count; i++) {
                uint32_t n = lens[i];
                int swept = 0;
                for (uint32_t w = 0; w < nwords; w++) swept |= word_idx[w] == i;
                if (swept) { needle += n; continue; }
                const uint8_t *p = buf, *stop = buf + got;
                while (n && p + n <= stop) {
                    const uint8_t *q = memmem(p, (size_t)(stop - p), needle, n);
                    if (!q) break;
                    uint64_t addr = at + (uint64_t)(q - buf);
                    if (!aligns[i] || addr % aligns[i] == residues[i] % aligns[i]) {
                        if (hits < max) { out_addr[hits] = addr; out_idx[hits] = i; }
                        hits++;
                    }
                    p = q + 1;
                }
                needle += n;
            }
        }
        if (want < CHUNK || at + want >= end) break;
        at += (want - (longest - 1)) & ~(uint64_t)3;   /* stays word-aligned; overlap may repeat a hit: deduped */
    }
    free(buf);
    return readable ? hits : -EFAULT;
}

int64_t az_read_many(int pid, const uint64_t *addrs, int64_t n, int width, uint64_t *out) {
    int64_t ok = 0;
    for (int64_t at = 0; at < n; at += AZ_IOV) {
        int count = (int)(n - at > AZ_IOV ? AZ_IOV : n - at);
        struct iovec local[AZ_IOV], remote[AZ_IOV];
        for (int i = 0; i < count; i++) {
            out[at + i] = 0;
            local[i].iov_base = &out[at + i];
            local[i].iov_len = (size_t)width;
            remote[i].iov_base = (void *)(uintptr_t)addrs[at + i];
            remote[i].iov_len = (size_t)width;
        }
        ssize_t got = process_vm_readv(pid, local, count, remote, count, 0);
        if (got < 0) return -errno;
        ok += got / width;
    }
    return ok;
}

/* ------------------------------------------------------------- discovery */

/* Find page-aligned addresses in [start,end) whose glibc chunk size word equals size_word.
 * A mmapped glibc chunk starts at a page boundary with {prev_size, size|IS_MMAPPED}; user
 * memory begins 16 bytes later. Returns the number of hits written to out (max cap). */
int64_t az_find_chunk(int pid, uint64_t start, uint64_t end, uint64_t size_word, uint64_t *out, int64_t cap) {
    int64_t hits = 0;
    uint64_t heads[AZ_IOV][2];
    start = (start + AZ_PAGE - 1) & ~(uint64_t)(AZ_PAGE - 1);
    for (uint64_t page = start; page + 16 <= end && hits < cap;) {
        int count = 0;
        struct iovec local[AZ_IOV], remote[AZ_IOV];
        for (; count < AZ_IOV && page + 16 <= end; count++, page += AZ_PAGE) {
            heads[count][0] = heads[count][1] = 0;
            local[count].iov_base = heads[count];
            local[count].iov_len = 16;
            remote[count].iov_base = (void *)(uintptr_t)page;
            remote[count].iov_len = 16;
        }
        ssize_t got = process_vm_readv(pid, local, count, remote, count, 0);
        if (got < 0) return hits ? hits : -errno;
        int complete = (int)(got / 16);
        for (int i = 0; i < complete && hits < cap; i++)
            if (heads[i][1] == size_word) out[hits++] = page - (uint64_t)(count - i) * AZ_PAGE;
    }
    return hits;
}

/* As az_find_chunk, but accept any IS_MMAPPED chunk whose size lies in [min_size, max_size]
 * (glibc tuned for transparent huge pages rounds big mmaps up to 2 MiB). */
int64_t az_find_chunk_range(int pid, uint64_t start, uint64_t end, uint64_t min_size, uint64_t max_size,
                            uint64_t *out, int64_t cap) {
    int64_t hits = 0;
    uint64_t heads[AZ_IOV][2];
    start = (start + AZ_PAGE - 1) & ~(uint64_t)(AZ_PAGE - 1);
    for (uint64_t page = start; page + 16 <= end && hits < cap;) {
        int count = 0;
        struct iovec local[AZ_IOV], remote[AZ_IOV];
        for (; count < AZ_IOV && page + 16 <= end; count++, page += AZ_PAGE) {
            heads[count][0] = heads[count][1] = 0;
            local[count].iov_base = heads[count];
            local[count].iov_len = 16;
            remote[count].iov_base = (void *)(uintptr_t)page;
            remote[count].iov_len = 16;
        }
        ssize_t got = process_vm_readv(pid, local, count, remote, count, 0);
        if (got < 0) return hits ? hits : -errno;
        int complete = (int)(got / 16);
        for (int i = 0; i < complete && hits < cap; i++) {
            uint64_t w = heads[i][1], size = w & ~7ull;
            if ((w & 2) && heads[i][0] == 0 && size >= min_size && size <= max_size && !(size & (AZ_PAGE - 1)))
                out[hits++] = page - (uint64_t)(count - i) * AZ_PAGE;
        }
    }
    return hits;
}

typedef struct { uint64_t base; uint32_t votes; } vote_t;

static void vote(vote_t *slots, int nslots, uint64_t base, uint32_t weight) {
    uint64_t h = (base >> 3) * 0x9E3779B97F4A7C15ull;
    for (int probe = 0; probe < nslots; probe++) {
        vote_t *v = &slots[(h + (uint64_t)probe) & (uint64_t)(nslots - 1)];
        if (v->votes == 0 || v->base == base) {
            v->base = base;
            v->votes += weight;
            return;
        }
    }
}

/* Vote for page-table base addresses inside [start,end). Every 8-byte word pointing exactly
 * at an FCRAM page start votes for base = word_address - 8*(L + fcram_page), for both
 * linear-heap bases L (0x14000000 and 0x30000000 in 4 KiB pages). Returns candidates in
 * out_bases/out_votes sorted by votes (descending). */
int64_t az_table_vote(int pid, uint64_t start, uint64_t end, uint64_t fbase, uint64_t fsize,
                      uint64_t *out_bases, uint32_t *out_votes, int64_t cap) {
    const uint64_t linear[2] = {0x14000, 0x30000};
    enum { NSLOT = 1 << 14 };
    vote_t *slots = calloc(NSLOT, sizeof(vote_t));
    uint64_t *buf = malloc(AZ_CHUNK);
    if (!slots || !buf) { free(slots); free(buf); return -ENOMEM; }
    uint64_t last[2] = {0, 0};
    uint32_t pending[2] = {0, 0};
    start &= ~7ull;
    for (uint64_t at = start; at < end; at += AZ_CHUNK) {
        uint64_t len = end - at > AZ_CHUNK ? AZ_CHUNK : end - at;
        int64_t got = az_read(pid, at, buf, len);
        if (got <= 0) continue;
        uint64_t words = (uint64_t)got / 8;
        for (uint64_t i = 0; i < words; i++) {
            uint64_t w = buf[i];
            if (w < fbase || w >= fbase + fsize || ((w - fbase) & (AZ_PAGE - 1))) continue;
            uint64_t fpage = (w - fbase) >> AZ_PAGE_SHIFT, addr = at + i * 8;
            for (int l = 0; l < 2; l++) {
                if (addr < 8 * (linear[l] + fpage)) continue;
                uint64_t base = addr - 8 * (linear[l] + fpage);
                if (base == last[l]) { pending[l]++; continue; }
                if (pending[l]) vote(slots, NSLOT, last[l], pending[l]);
                last[l] = base;
                pending[l] = 1;
            }
        }
    }
    for (int l = 0; l < 2; l++) if (pending[l]) vote(slots, NSLOT, last[l], pending[l]);
    int64_t n = 0;
    for (int64_t k = 0; k < cap; k++) {
        int best = -1;
        for (int s = 0; s < NSLOT; s++)
            if (slots[s].votes && (best < 0 || slots[s].votes > slots[best].votes)) best = s;
        if (best < 0) break;
        out_bases[n] = slots[best].base;
        out_votes[n] = slots[best].votes;
        slots[best].votes = 0;
        n++;
    }
    free(slots);
    free(buf);
    return n;
}

/* Score a page-table candidate. stats[0]=FCRAM page pointers, [1]=null entries,
 * [2]=other non-null entries, [3]=1 if vaddrs below 1 MiB are unmapped,
 * [4]=1 if the process image page 0x00100000 maps into FCRAM. */
int64_t az_table_score(int pid, uint64_t table, uint64_t fbase, uint64_t fsize, uint64_t *stats) {
    uint64_t *raw = malloc((size_t)AZ_TABLE_ENTRIES * 8);
    if (!raw) return -ENOMEM;
    int64_t got = az_read(pid, table, raw, (uint64_t)AZ_TABLE_ENTRIES * 8);
    if (got < (int64_t)AZ_TABLE_ENTRIES * 8) { free(raw); return got < 0 ? got : -EFAULT; }
    memset(stats, 0, 5 * sizeof(uint64_t));
    for (uint32_t i = 0; i < AZ_TABLE_ENTRIES; i++) {
        uint64_t w = raw[i];
        if (!w) stats[1]++;
        else if (w >= fbase && w < fbase + fsize && !((w - fbase) & (AZ_PAGE - 1))) stats[0]++;
        else stats[2]++;
    }
    stats[3] = 1;
    for (uint32_t i = 0; i < 0x100; i++) if (raw[i]) { stats[3] = 0; break; }
    uint64_t code = raw[0x100];
    stats[4] = code >= fbase && code < fbase + fsize && !((code - fbase) & (AZ_PAGE - 1));
    free(raw);
    return (int64_t)stats[0];
}

static int vaddr_rank(uint64_t vpage) {
    uint64_t v = vpage << AZ_PAGE_SHIFT;
    if (v >= 0x08000000 && v < 0x10000000) return 0;   /* application heap */
    if (v >= 0x00100000 && v < 0x08000000) return 1;   /* process image */
    if ((v >= 0x14000000 && v < 0x1C000000) || (v >= 0x30000000 && v < 0x40000000)) return 2; /* linear */
    return 3;
}

/* Reverse map FCRAM pages to guest virtual pages through the page table.
 * out_vpage[fpage] = preferred guest page or -1; mask[fpage] = 1 when mapped.
 * Returns the number of mapped FCRAM pages. */
int64_t az_table_reverse(int pid, uint64_t table, uint64_t fbase, uint64_t fsize,
                         int32_t *out_vpage, uint8_t *mask) {
    uint64_t *raw = malloc((size_t)AZ_TABLE_ENTRIES * 8);
    if (!raw) return -ENOMEM;
    int64_t got = az_read(pid, table, raw, (uint64_t)AZ_TABLE_ENTRIES * 8);
    if (got < (int64_t)AZ_TABLE_ENTRIES * 8) { free(raw); return got < 0 ? got : -EFAULT; }
    uint64_t pages = fsize >> AZ_PAGE_SHIFT;
    if (pages > AZ_MAX_PAGES) pages = AZ_MAX_PAGES;
    for (uint64_t p = 0; p < pages; p++) { out_vpage[p] = -1; mask[p] = 0; }
    int64_t mapped = 0;
    for (uint32_t i = 0; i < AZ_TABLE_ENTRIES; i++) {
        uint64_t w = raw[i];
        if (w < fbase || w >= fbase + fsize || ((w - fbase) & (AZ_PAGE - 1))) continue;
        uint64_t fp = (w - fbase) >> AZ_PAGE_SHIFT;
        if (fp >= pages) continue;
        if (out_vpage[fp] < 0) { out_vpage[fp] = (int32_t)i; mask[fp] = 1; mapped++; }
        else if (vaddr_rank(i) < vaddr_rank((uint64_t)out_vpage[fp])) out_vpage[fp] = (int32_t)i;
    }
    free(raw);
    return mapped;
}

/* ------------------------------------------------------------ scan engine */

/* One saved step for Undo: the candidate bitmap plus the previous values of every page that still had candidates
 * (other pages' previous values are never read again). */
typedef struct az_level {
    uint64_t *bits; size_t bits_len;
    uint32_t *pages; uint64_t npages;
    uint8_t *snaps;
    uint64_t count;
    uint64_t bytes;
    int known; uint32_t value; /* compact exact baseline */
    struct az_level *older;
} az_level;

#define AZ_UNDO_DEPTH 6

typedef struct az_scan {
    int pid;
    uint64_t base, size, pages;
    int type;
    uint32_t width, align, slots_per_page, words_per_page;
    size_t disk_len;
    int pc_exact, known; uint32_t value; /* native PC only: one previous value for every matching slot */
    int large_auto, started;   /* fresh oversized native Auto, no undo */

    uint8_t *snap; size_t snap_len;     /* previous values, anonymous + lazily touched */
    uint64_t *bits; size_t bits_len;    /* one bit per aligned slot */
    uint8_t mask[AZ_MAX_PAGES];
    uint64_t count;
    double last_ms, read_ms;
    uint64_t last_bytes;
    uint8_t *buf;
    az_level *undo;                     /* newest first */
    int depth;
    /* Auto type: the head scan is the 8-bit lane and links 16- and 32-bit lanes. Lanes share the head's snapshot
     * (raw bytes do not depend on width) and read buffer, so every page is read and copied once for all widths. */
    struct az_scan *lane;
    int shared;                         /* snapshot and buffer belong to the head */
    int skip;                           /* this lane cannot hold the operand: no candidates this step */
    uint32_t maxw;                      /* widest lane (decides the tail-context read) */
    int be;                             /* 1: big-endian guest (PS3), values byte-swapped before comparing;
                                           2: big-endian 16-bit words kept in host order (Saturn): 16-bit values
                                           are native, 32-bit values have their halves swapped (alpha.56) */
} az_scan;

static uint32_t type_width(int type) {
    switch (type) {
    case T_I8: return 1;
    case T_I16: return 2;
    case T_I32: case T_F32: return 4;
    case T_I64: case T_F64: return 8;
    default: return 0;
    }
}

static void *anon(size_t len) {
    void *map = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (map == MAP_FAILED) return NULL;
    /* No huge pages by default: sparse hits would each pin a 2 MiB page. Full snapshots ask for them (az_scan_first). */
    return map;
}

static void level_free(az_level *l) {
    while (l) {
        az_level *older = l->older;
        free(l->bits); free(l->pages); free(l->snaps); free(l);
        l = older;
    }
}

void az_scan_forget(az_scan *s);

void az_scan_close(az_scan *s) {
    if (!s) return;
    az_scan_close(s->lane);
    level_free(s->undo);
    if (s->snap && !s->shared) munmap(s->snap, s->snap_len);
    if (s->bits) munmap(s->bits, s->bits_len);
    if (!s->shared) free(s->buf);
    free(s);
}

/* Open a scan over remote [base, base+size). mask (size/4096 bytes, NULL = all pages)
 * restricts the scan to pages the game process maps. `dir` is kept for API stability;
 * state is held in anonymous memory (at most 256 MiB + 32 MiB, only touched pages count). */
az_scan *az_scan_open(const char *dir, int pid, uint64_t base, uint64_t size, int type, const uint8_t *mask) {
    (void)dir;
    uint32_t width = type_width(type);
    if (!width || !size || (size & (AZ_PAGE - 1)) || size > (uint64_t)AZ_MAX_PAGES * AZ_PAGE) return NULL;
    az_scan *s = calloc(1, sizeof(az_scan));
    if (!s) return NULL;
    s->pid = pid; s->base = base; s->size = size; s->pages = size >> AZ_PAGE_SHIFT;
    s->type = type; s->width = width; s->align = width > 4 ? 4 : width;
    s->slots_per_page = AZ_PAGE / s->align;
    s->words_per_page = s->slots_per_page / 64;
    s->snap_len = size + AZ_PAGE; /* guard: 8-byte loads at the last 4-aligned slot */
    s->bits_len = (size_t)s->pages * s->words_per_page * 8;
    s->snap = anon(s->snap_len);
    s->bits = anon(s->bits_len);
    s->buf = malloc(AZ_CHUNK + AZ_PAGE);
    if (!s->snap || !s->bits || !s->buf) { az_scan_close(s); return NULL; }
    for (uint64_t p = 0; p < s->pages; p++) s->mask[p] = mask ? (mask[p] ? 1 : 0) : 1;
    s->maxw = width;
    return s;
}

/* Lane sharing the head's snapshot, buffer and page mask. */
static az_scan *open_lane(az_scan *head, int type) {
    az_scan *l = calloc(1, sizeof(az_scan));
    if (!l) return NULL;
    l->pid = head->pid; l->base = head->base; l->size = head->size; l->pages = head->pages;
    l->type = type; l->width = type_width(type); l->align = l->width > 4 ? 4 : l->width;
    l->slots_per_page = AZ_PAGE / l->align;
    l->words_per_page = l->slots_per_page / 64;
    l->bits_len = (size_t)l->pages * l->words_per_page * 8;
    l->bits = anon(l->bits_len);
    if (!l->bits) { free(l); return NULL; }
    l->snap = head->snap; l->snap_len = head->snap_len; l->buf = head->buf; l->shared = 1;
    l->maxw = l->width;
    return l;
}

/* Auto type: one scan over 8-, 16- and 32-bit values at once (unsigned 8/16, 32-bit as T_I32). */
az_scan *az_scan_open_auto(const char *dir, int pid, uint64_t base, uint64_t size, const uint8_t *mask) {
    az_scan *s = az_scan_open(dir, pid, base, size, T_I8, mask);
    if (!s) return NULL;
    s->lane = open_lane(s, T_I16);
    if (s->lane) s->lane->lane = open_lane(s, T_I32);
    if (!s->lane || !s->lane->lane) { az_scan_close(s); return NULL; }
    s->maxw = 4;
    return s;
}

/* Opt in only on a fresh native PC Known Auto handle (x86 host byte order). */
void az_scan_pc_exact(az_scan *s) { if (!s->started && s->lane && !s->be && !s->large_auto) s->pc_exact = 1; }

int az_scan_is_auto(const az_scan *s) { return s->lane != NULL; }

/* Big-endian guest (PS3: 1; host-order 16-bit words, Saturn: 2). Set before the first scan; applies to every
 * Auto lane. */
void az_scan_set_be(az_scan *s, int be) {
    for (az_scan *l = s; l; l = l->lane) l->be = be == 2 ? 2 : be ? 1 : 0;
}

typedef struct { int64_t iv; double fv, tol; } operand_t;

static inline uint64_t load_bits(const uint8_t *p, uint32_t width) {
    uint64_t v = 0;
    memcpy(&v, p, width);
    return v;
}

#define LD(T, P) ({ T _v; memcpy(&_v, (P), sizeof(T)); _v; })
/* Load in guest byte order: `be` is loop-invariant, so -O3 unswitches the loops (no per-slot branch). */
#define LDE(T, P) ({ T _v; memcpy(&_v, (P), sizeof(T));                                      \
    if (be == 2) {                                                                            \
        if (sizeof(T) == 4) { uint32_t _u; memcpy(&_u, &_v, 4); _u = (_u << 16) | (_u >> 16); memcpy(&_v, &_u, 4); } \
    } else if (be) {                                                                          \
        if (sizeof(T) == 2) { uint16_t _u; memcpy(&_u, &_v, 2); _u = __builtin_bswap16(_u); memcpy(&_v, &_u, 2); } \
        else if (sizeof(T) == 4) { uint32_t _u; memcpy(&_u, &_v, 4); _u = __builtin_bswap32(_u); memcpy(&_v, &_u, 4); } \
        else if (sizeof(T) == 8) { uint64_t _u; memcpy(&_u, &_v, 8); _u = __builtin_bswap64(_u); memcpy(&_v, &_u, 8); } \
    } _v; })

static inline uint64_t swap_w(uint64_t v, uint32_t width) {
    return width == 2 ? __builtin_bswap16((uint16_t)v) : width == 4 ? __builtin_bswap32((uint32_t)v)
         : width == 8 ? __builtin_bswap64(v) : v;
}

/* Guest <-> host value for the scan's byte order (both directions are the same operation). */
static inline uint64_t swap_e(uint64_t v, uint32_t width, int be) {
    if (be == 2) return width == 4 ? (uint32_t)(((uint32_t)v << 16) | ((uint32_t)v >> 16)) : v;
    return be ? swap_w(v, width) : v;
}

/* One tight, branch-free loop per (type, predicate): the compiler vectorises the inner
 * 64-slot loop. `cur`/`old` point at one 4 KiB page; `bits` at that page's words.
 * `in_all` = 1 for first scans (every slot is a candidate). `last_valid` = number of
 * leading slots whose bytes are fully inside the read buffer. */
#define KERNEL(T, A, PRED)                                                               \
    for (uint32_t word = 0; word < wpp; word++) {                                        \
        uint64_t in = in_all ? ~0ull : bits[word];                                       \
        if (!in) continue;                                                               \
        uint64_t out = 0;                                                                \
        const uint8_t *cw = cur + (size_t)word * 64 * (A), *ow = old + (size_t)word * 64 * (A); \
        for (uint32_t j = 0; j < 64; j++) {                                              \
            T c = LDE(T, cw + j * (A)); T p = LDE(T, ow + j * (A)); (void)p;             \
            out |= (uint64_t)(PRED) << j;                                                \
        }                                                                                \
        uint32_t first_slot = word * 64;                                                 \
        if (first_slot + 64 > last_valid)                                                \
            out &= first_slot >= last_valid ? 0 : ((1ull << (last_valid - first_slot)) - 1); \
        if ((out & in) || bits[word]) bits[word] = out & in;  /* untouched pages stay unallocated */ \
    }

#define INT_OPS(T, A)                                                                    \
    switch (op) {                                                                        \
    case OP_EQ: { T t = (T)o->iv; KERNEL(T, A, c == t) break; }                          \
    case OP_NE: { T t = (T)o->iv; KERNEL(T, A, c != t) break; }                          \
    case OP_CHANGED: KERNEL(T, A, c != p) break;                                         \
    case OP_UNCHANGED: KERNEL(T, A, c == p) break;                                       \
    case OP_INC: KERNEL(T, A, c > p) break;                                              \
    case OP_DEC: KERNEL(T, A, c < p) break;                                              \
    case OP_INC_BY: { T t = (T)o->iv; KERNEL(T, A, (T)(c - p) == t) break; }             \
    case OP_DEC_BY: { T t = (T)o->iv; KERNEL(T, A, (T)(p - c) == t) break; }             \
    case OP_GT: { T t = (T)o->iv; KERNEL(T, A, c > t) break; }                           \
    case OP_LT: { T t = (T)o->iv; KERNEL(T, A, c < t) break; }                           \
    case OP_XOR: { T t = (T)o->iv; KERNEL(T, A, (T)(c ^ p) == t) break; }                \
    }

#define FLOAT_OPS(T, U, A)                                                               \
    switch (op) {                                                                        \
    case OP_EQ: { double t = o->fv, e = o->tol; KERNEL(T, A, fabs((double)c - t) <= e) break; } \
    case OP_NE: { double t = o->fv, e = o->tol; KERNEL(T, A, c == c && !(fabs((double)c - t) <= e)) break; } \
    case OP_CHANGED: KERNEL(U, A, c != p) break;                                         \
    case OP_UNCHANGED: KERNEL(U, A, c == p) break;                                       \
    case OP_INC: KERNEL(T, A, c > p) break;                                              \
    case OP_DEC: KERNEL(T, A, c < p) break;                                              \
    case OP_INC_BY: { double t = o->fv, e = o->tol; KERNEL(T, A, fabs((double)c - (double)p - t) <= e) break; } \
    case OP_DEC_BY: { double t = o->fv, e = o->tol; KERNEL(T, A, fabs((double)p - (double)c - t) <= e) break; } \
    case OP_GT: { double t = o->fv; KERNEL(T, A, (double)c > t) break; }                 \
    case OP_LT: { double t = o->fv; KERNEL(T, A, (double)c < t) break; }                 \
    case OP_XOR: { U t = (U)o->iv; KERNEL(U, A, (U)(c ^ p) == t) break; }                \
    }

/* SSE2 equality masks for 64 consecutive slots (bit j = slot j equal). */
static inline uint64_t eqm8(const uint8_t *a, const uint8_t *b, __m128i t, int vs) {
    uint64_t m = 0;
    for (int k = 0; k < 4; k++) {
        __m128i x = _mm_loadu_si128((const __m128i *)(a + 16 * k));
        __m128i y = vs ? _mm_loadu_si128((const __m128i *)(b + 16 * k)) : t;
        m |= (uint64_t)(uint16_t)_mm_movemask_epi8(_mm_cmpeq_epi8(x, y)) << (16 * k);
    }
    return m;
}
static inline uint64_t eqm16(const uint8_t *a, const uint8_t *b, __m128i t, int vs) {
    uint64_t m = 0;
    for (int k = 0; k < 4; k++) {
        __m128i x0 = _mm_loadu_si128((const __m128i *)(a + 32 * k)), x1 = _mm_loadu_si128((const __m128i *)(a + 32 * k + 16));
        __m128i y0 = vs ? _mm_loadu_si128((const __m128i *)(b + 32 * k)) : t;
        __m128i y1 = vs ? _mm_loadu_si128((const __m128i *)(b + 32 * k + 16)) : t;
        __m128i c = _mm_packs_epi16(_mm_cmpeq_epi16(x0, y0), _mm_cmpeq_epi16(x1, y1));
        m |= (uint64_t)(uint16_t)_mm_movemask_epi8(c) << (16 * k);
    }
    return m;
}
static inline uint64_t eqm32(const uint8_t *a, const uint8_t *b, __m128i t, int vs) {
    uint64_t m = 0;
    for (int k = 0; k < 16; k++) {
        __m128i x = _mm_loadu_si128((const __m128i *)(a + 16 * k));
        __m128i y = vs ? _mm_loadu_si128((const __m128i *)(b + 16 * k)) : t;
        m |= (uint64_t)_mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(x, y))) << (4 * k);
    }
    return m;
}

/* SSE2 greater-than masks (bit j = a[j] > b[j]); 8/16-bit unsigned via sign flip, 32-bit signed. */
static inline uint64_t gtm8(const uint8_t *a, const uint8_t *b, __m128i t, int vs) {
    const __m128i f = _mm_set1_epi8((char)0x80);
    uint64_t m = 0;
    for (int k = 0; k < 4; k++) {
        __m128i x = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(a + 16 * k)), f);
        __m128i y = _mm_xor_si128(vs ? _mm_loadu_si128((const __m128i *)(b + 16 * k)) : t, f);
        m |= (uint64_t)(uint16_t)_mm_movemask_epi8(_mm_cmpgt_epi8(x, y)) << (16 * k);
    }
    return m;
}
static inline uint64_t gtm16(const uint8_t *a, const uint8_t *b, __m128i t, int vs) {
    const __m128i f = _mm_set1_epi16((short)0x8000);
    uint64_t m = 0;
    for (int k = 0; k < 4; k++) {
        __m128i x0 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(a + 32 * k)), f);
        __m128i x1 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(a + 32 * k + 16)), f);
        __m128i y0 = _mm_xor_si128(vs ? _mm_loadu_si128((const __m128i *)(b + 32 * k)) : t, f);
        __m128i y1 = _mm_xor_si128(vs ? _mm_loadu_si128((const __m128i *)(b + 32 * k + 16)) : t, f);
        __m128i c = _mm_packs_epi16(_mm_cmpgt_epi16(x0, y0), _mm_cmpgt_epi16(x1, y1));
        m |= (uint64_t)(uint16_t)_mm_movemask_epi8(c) << (16 * k);
    }
    return m;
}
static inline uint64_t gtm32(const uint8_t *a, const uint8_t *b, __m128i t, int vs) {
    uint64_t m = 0;
    for (int k = 0; k < 16; k++) {
        __m128i x = _mm_loadu_si128((const __m128i *)(a + 16 * k));
        __m128i y = vs ? _mm_loadu_si128((const __m128i *)(b + 16 * k)) : t;
        m |= (uint64_t)_mm_movemask_ps(_mm_castsi128_ps(_mm_cmpgt_epi32(x, y))) << (4 * k);
    }
    return m;
}

/* Returns 1 when the op was handled by a SIMD path. */
static int eval_page_simd(const az_scan *s, int op, const operand_t *o, const uint8_t *cur, const uint8_t *old,
                          uint64_t *bits, int in_all, uint32_t last_valid) {
    int is_float = s->type == T_F32 || s->type == T_F64;
    int vs, gt = 0, swap = 0;          /* vs: compare against previous values */
    if (op == OP_CHANGED || op == OP_UNCHANGED) vs = 1;
    else if (is_float) return 0;
    else if (op == OP_EQ || op == OP_NE) vs = 0;
    else if (op == OP_INC || op == OP_DEC) { vs = 1; gt = 1; swap = op == OP_DEC; }
    else if (op == OP_GT || op == OP_LT) { vs = 0; gt = 1; swap = op == OP_LT; }
    else return 0;
    int invert = op == OP_NE || op == OP_CHANGED;
    uint32_t w = s->width;
    if (w == 8) return 0;
    if (s->be && gt && w > 1) return 0;           /* ordered compares need native order: scalar path */
    int64_t iv = s->be ? (int64_t)swap_e((uint64_t)o->iv, w, s->be) : o->iv;   /* equality: compare raw bytes */
    __m128i t = w == 1 ? _mm_set1_epi8((char)iv) : w == 2 ? _mm_set1_epi16((short)iv) : _mm_set1_epi32((int)iv);
    for (uint32_t word = 0; word < s->words_per_page; word++) {
        uint64_t in = in_all ? ~0ull : bits[word];
        if (!in) continue;
        const uint8_t *cw = cur + (size_t)word * 64 * w, *ow = old + (size_t)word * 64 * w;
        uint64_t m;
        if (!gt) m = w == 1 ? eqm8(cw, ow, t, vs) : w == 2 ? eqm16(cw, ow, t, vs) : eqm32(cw, ow, t, vs);
        else if (!swap) m = w == 1 ? gtm8(cw, ow, t, vs) : w == 2 ? gtm16(cw, ow, t, vs) : gtm32(cw, ow, t, vs);
        else if (vs) m = w == 1 ? gtm8(ow, cw, t, 1) : w == 2 ? gtm16(ow, cw, t, 1) : gtm32(ow, cw, t, 1);
        else { /* c < t  ==  !(c > t) && c != t */
            uint64_t g = w == 1 ? gtm8(cw, ow, t, 0) : w == 2 ? gtm16(cw, ow, t, 0) : gtm32(cw, ow, t, 0);
            uint64_t e = w == 1 ? eqm8(cw, ow, t, 0) : w == 2 ? eqm16(cw, ow, t, 0) : eqm32(cw, ow, t, 0);
            m = ~(g | e);
        }
        if (invert) m = ~m;
        uint32_t first_slot = word * 64;
        if (first_slot + 64 > last_valid)
            m &= first_slot >= last_valid ? 0 : ((1ull << (last_valid - first_slot)) - 1);
        if ((m & in) || bits[word]) bits[word] = m & in;
    }
    return 1;
}

static void eval_page(const az_scan *s, int op, const operand_t *o, const uint8_t *cur, const uint8_t *old,
                      uint64_t *bits, int in_all, uint32_t last_valid) {
    const uint32_t wpp = s->words_per_page;
    const int be = s->be;
#ifndef AZ_NO_SIMD /* tests build a reference library without the SIMD paths */
    if (eval_page_simd(s, op, o, cur, old, bits, in_all, last_valid)) return;
#else
    (void)eval_page_simd;
#endif
    switch (s->type) {
    case T_I8: INT_OPS(uint8_t, 1) break;      /* 8/16-bit: unsigned (counters) */
    case T_I16: INT_OPS(uint16_t, 2) break;
    case T_I32: INT_OPS(int32_t, 4) break;     /* 32/64-bit: signed */
    case T_I64: INT_OPS(int64_t, 4) break;     /* 64-bit values on 4-byte alignment */
    case T_F32: FLOAT_OPS(float, uint32_t, 4) break;
    case T_F64: FLOAT_OPS(double, uint64_t, 4) break;
    }
}

static int lane_has_bits(const az_scan *s, uint64_t page) {
    const uint64_t *w = s->bits + page * s->words_per_page;
    for (uint32_t i = 0; i < s->words_per_page; i++) if (w[i]) return 1;
    return 0;
}

/* Any lane still has a candidate on this page. */
static int page_has_bits(const az_scan *s, uint64_t page) {
    if (s->mask[page] == 2) return 1; /* all slots implicit */
    for (const az_scan *l = s; l; l = l->lane) if (lane_has_bits(l, page)) return 1;
    return 0;
}

/* Can this lane hold the operand? (Auto only; a single-type scan keeps its historical casting behaviour.) */
static int lane_fits(const az_scan *l, int64_t iv) {
    if (l->width == 1) return iv >= 0 && iv <= 0xFF;
    if (l->width == 2) return iv >= 0 && iv <= 0xFFFF;
    return iv >= INT32_MIN && iv <= (int64_t)UINT32_MAX;
}

static int op_uses_value(int op) { return op == OP_EQ || op == OP_NE || op == OP_INC_BY || op == OP_DEC_BY || op == OP_GT || op == OP_LT || op == OP_XOR; }

typedef struct { int op; operand_t operand; int first; int unknown; } scan_ctx;

/* A little-endian 8/16/32-bit match must start at the low byte. Most
 * real pages have either no occurrence or very few; for <=4, compare the
 * aligned slots directly. Dense pages retain the normal SIMD kernels. */
static int sparse_exact_page(az_scan *s, const uint8_t *cur, size_t len, uint64_t page, uint32_t v) {
    uint16_t at[4];
    size_t n = 0, from = 0;
    while (from < len) {
        const uint8_t *p = memchr(cur + from, (uint8_t)v, len - from);
        if (!p) break;
        if (n == 4) return 0;  /* nothing written; evaluate full page instead */
        from = (size_t)(p-cur) + 1;
        at[n++] = (uint16_t)(from - 1);
    }
    for (size_t i=0; i<n; i++) {
        uint32_t pos = at[i];
        for (az_scan *l=s; l; l=l->lane) {
            if (l->skip || (pos & (l->width - 1)) || pos + l->width > len) continue;
            if (l->width != 1 && load_bits(cur + pos, l->width) != v) continue;
            uint32_t slot = pos / l->width;
            l->bits[page * l->words_per_page + slot/64] |= 1ull << (slot%64);
        }
    }
    return 1;
}

/* Read runs of consecutive selected pages (plus one page of tail context so slots that
 * straddle a page edge read real bytes), evaluate, then store current bytes as previous. */
static int64_t walk(az_scan *s, const scan_ctx *c) {
    const uint64_t max_pages = AZ_CHUNK / AZ_PAGE;
    uint64_t bytes = 0, hits = 0;
    const int fast = s->large_auto && (!c->first || (c->unknown && !s->started));
    s->read_ms = 0;
    const int compact = s->pc_exact && !c->unknown && (c->op == OP_EQ || (!c->first && s->known && c->op == OP_UNCHANGED));
    const int fresh_exact = s->pc_exact && c->first && !c->unknown && !s->started;
    /* All survivors of an exact scan have the same previous value, regardless
     * of width. For a relative comparison, synthesize one page per lane, not
     * one snapshot per matching game page. Overlapping widths remain distinct. */
    uint32_t old8[AZ_PAGE/4], old16[AZ_PAGE/4], old32[AZ_PAGE/4];
    int scalar_prev = !c->first && s->known && c->op != OP_EQ;
    if (scalar_prev) {
        for (uint32_t i=0; i<AZ_PAGE/4; i++) {
            old8[i] = (s->value & 255u) * 0x01010101u;
            old16[i] = (s->value & 65535u) * 0x00010001u;
            old32[i] = s->value;
        }
    }
    s->started = 1;
    static const uint8_t zeros[AZ_PAGE] = {0};
    for (uint64_t p = 0; p < s->pages;) {
        int sel = s->mask[p] && (c->first || page_has_bits(s, p));
        if (!sel) { p++; continue; }
        uint64_t first = p, n = 0;
        while (p < s->pages && n < max_pages && s->mask[p] && (c->first || page_has_bits(s, p))) { p++; n++; }
        uint64_t len = n * AZ_PAGE;
        uint64_t extra = !fast && !s->pc_exact && s->maxw > 1 && p < s->pages ? AZ_PAGE : 0;
        double io_t = s->pc_exact ? now_ms() : 0;
        int64_t got = az_read(s->pid, s->base + first * AZ_PAGE, s->buf, len + extra);
        if (s->pc_exact) s->read_ms += now_ms() - io_t;
        /* Keep complete pages on both sides of an unreadable page. Only
         * EFAULT is local to the mapping. Other errors still abort the piece. */
        if ((fast || s->pc_exact) && (got == -EFAULT || (got >= 0 && (uint64_t)got < len))) {
            if (got < 0) got = 0;
            n = (uint64_t)got / AZ_PAGE + 1;
            p = first + n;
            len = n * AZ_PAGE;
        }
        if (got < 0) return got;
        uint64_t buf_len = (uint64_t)got;
        if (buf_len < len + extra) memset(s->buf + buf_len, 0, len + extra - buf_len);
        /* only what was actually read in this run (not the borrowed tail page): a short read shows as partial */
        bytes += buf_len < len ? buf_len : len;
        for (uint64_t k = 0; k < n; k++) {
            uint64_t page = first + k;
            const uint8_t *cur = s->buf + k * AZ_PAGE;
            uint8_t *old = s->snap + page * AZ_PAGE;
            /* slots whose width fits inside the bytes we actually read */
            uint64_t room = buf_len > k * AZ_PAGE ? buf_len - k * AZ_PAGE : 0;
            int all = s->mask[page] == 2;
            if (fresh_exact && sparse_exact_page(s, cur, room < AZ_PAGE ? (size_t)room : AZ_PAGE,
                                                  page, (uint32_t)c->operand.iv)) continue;
            if (fast && c->first && room >= AZ_PAGE) {
                /* Fresh anonymous or preallocated file pages already read zero. */
                if (memcmp(cur, zeros, AZ_PAGE)) memcpy(old, cur, AZ_PAGE);
                s->mask[page] = 2;
                hits += AZ_PAGE + AZ_PAGE / 2 + AZ_PAGE / 4;
                continue;
            }
            if (fast && !c->first && all && room >= AZ_PAGE &&
                (c->op == OP_CHANGED || c->op == OP_INC || c->op == OP_DEC ||
                 c->op == OP_UNCHANGED) && !memcmp(cur, old, AZ_PAGE)) {
                if (c->op == OP_UNCHANGED) hits += AZ_PAGE + AZ_PAGE / 2 + AZ_PAGE / 4;
                else s->mask[page] = 0;
                continue;
            }
            s->mask[page] = 1;
            uint64_t page_hits = 0;
            for (az_scan *l = s; l; l = l->lane) {
                uint64_t *bits = l->bits + page * l->words_per_page;
                if (l->skip) {
                    for (uint32_t w = 0; w < l->words_per_page; w++) if (bits[w]) bits[w] = 0;
                    continue;
                }
                uint32_t last_valid = room >= AZ_PAGE + l->width ? l->slots_per_page
                                    : room >= l->width ? (uint32_t)((room - l->width) / l->align + 1) : 0;
                if (last_valid > l->slots_per_page) last_valid = l->slots_per_page;
                if (c->first && c->unknown) {
                    for (uint32_t w = 0; w < l->words_per_page; w++) {
                        uint32_t fs = w * 64;
                        bits[w] = fs + 64 <= last_valid ? ~0ull : fs >= last_valid ? 0 : ((1ull << (last_valid - fs)) - 1);
                    }
                } else {
                    const uint8_t *prev = scalar_prev ? (const uint8_t *)(l->width == 1 ? old8 : l->width == 2 ? old16 : old32) : old;
                    eval_page(l, c->first ? OP_EQ : c->op, &c->operand, cur, prev, bits, c->first || all, last_valid);
                }
                if (fast) for (uint32_t w = 0; w < l->words_per_page; w++)
                    page_hits += __builtin_popcountll(bits[w]);
            }
            if (fast) {
                hits += page_hits;
                if (!page_hits) s->mask[page] = 0;
                else if (c->first || memcmp(cur, old, AZ_PAGE)) memcpy(old, cur, AZ_PAGE);
                continue;
            }
            /* Exact first scan: previous values are only ever read for pages that hold candidates */
            if (!compact && ((s->pc_exact || (c->first && !c->unknown)) ? page_has_bits(s, page) : 1))
                memcpy(old, cur, AZ_PAGE);
        }
    }
    if (s->pc_exact) {
        if (compact && c->op == OP_EQ) s->value = (uint32_t)c->operand.iv;
        /* A later Exact returns to scalar state. Undo owns its own old pages. */
        if (compact && !s->known && !c->first) madvise(s->snap, s->snap_len, MADV_DONTNEED);
        s->known = compact;
    }
    if (fast) s->count = hits;
    s->last_bytes = bytes;
    return (int64_t)bytes;
}

static uint64_t popcount_all(const az_scan *s) {
    uint64_t total = 0;
    for (const az_scan *l = s; l; l = l->lane) {
        uint64_t words = l->pages * l->words_per_page;
        for (uint64_t i = 0; i < words; i++) total += (uint64_t)__builtin_popcountll(l->bits[i]);
    }
    return total;
}

static void set_skip(az_scan *s, int op, int64_t iv) {
    for (az_scan *l = s; l; l = l->lane) l->skip = s->lane && op_uses_value(op) && !lane_fits(l, iv);
}

/* Only fresh, oversized native Auto snapshots use this route. One unlinked,
 * preallocated file backs all pieces. Each mapping begins on a fresh page.
 * Closing individual lanes still unmaps their own bitmap as usual. */
static size_t round_page(size_t n) { return (n + AZ_PAGE - 1) & ~(size_t)(AZ_PAGE - 1); }

int64_t az_scan_disk(az_scan *s, int fd, uint64_t offset) {
    if (!s || s->shared || s->disk_len || offset % AZ_PAGE) return -EINVAL;
    size_t len = s->snap_len;
    for (az_scan *l = s; l; l = l->lane) len += round_page(l->bits_len);
    struct stat st;
    if (fstat(fd, &st) || offset > (uint64_t)st.st_size || len > (uint64_t)st.st_size - offset) return -EINVAL;
    uint8_t *map = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)offset);
    if (map == MAP_FAILED) return -errno;
    munmap(s->snap, s->snap_len);
    s->disk_len = len;
    s->large_auto = !!s->lane;
    size_t pos = s->snap_len;
    for (az_scan *l = s; l; l = l->lane) {
        munmap(l->bits, l->bits_len);
        l->snap = map;
        l->bits = (uint64_t *)(map + pos);
        pos += round_page(l->bits_len);
    }
    return (int64_t)len;
}

/* MAP_SHARED keeps current data in the backing file. Release private staging
 * pages too, so each region does not keep a 4 MiB read buffer resident. */
void az_scan_large_ram(az_scan *s) { s->large_auto = !!s->lane; }

static void release_window(az_scan *s) {
    if (!s->disk_len && !s->large_auto) return;
    if (s->disk_len) madvise(s->snap, s->disk_len, MADV_DONTNEED);
    uintptr_t start = round_page((uintptr_t)s->buf);
    madvise((void *)start, AZ_CHUNK, MADV_DONTNEED);
}

/* First scan. unknown=1 records every aligned slot; otherwise slots equal to the operand. */
int64_t az_scan_first(az_scan *s, int unknown, int64_t iv, double fv, double tol) {
    double t0 = now_ms();
    az_scan_forget(s);
    int fresh = s->large_auto && unknown && !s->started;
    if (s->started && s->large_auto) return -EINVAL; /* one baseline per handle */
    if (!fresh)
    /* zero the bitmaps by dropping their pages (no RAM until a page gets a hit) */
    for (az_scan *l = s; l; l = l->lane)
        if (s->disk_len || madvise(l->bits, l->bits_len, MADV_DONTNEED) != 0) memset(l->bits, 0, l->bits_len);
    /* Unknown initializes every width bitmap against the same snapshot. */
#ifdef MADV_HUGEPAGE
    if (unknown && !s->disk_len) madvise(s->snap, s->snap_len, MADV_HUGEPAGE);   /* dense copy: far fewer first-touch faults */
#endif
    set_skip(s, unknown ? OP_CHANGED : OP_EQ, iv);
    scan_ctx c = {OP_EQ, {iv, fv, tol}, 1, unknown};
    int64_t r = walk(s, &c);
    if (r < 0) { release_window(s); return r; }
    if (!fresh) s->count = popcount_all(s);
    release_window(s);
    s->last_ms = now_ms() - t0;
    return (int64_t)s->count;
}

/* Refinement. Reads only pages that still contain candidates. */
int64_t az_scan_next(az_scan *s, int op, int64_t iv, double fv, double tol) {
    if (op < OP_EQ || op > OP_XOR) return -EINVAL;
    double t0 = now_ms();
    set_skip(s, op, iv);
    scan_ctx c = {op, {iv, fv, tol}, 0, 0};
    int64_t r = walk(s, &c);
    if (r < 0) { release_window(s); return r; }
    if (!s->large_auto) s->count = popcount_all(s);
    release_window(s);
    s->last_ms = now_ms() - t0;
    return (int64_t)s->count;
}

int64_t az_scan_count(const az_scan *s) { return (int64_t)s->count; }
double az_scan_read_ms(const az_scan *s) { return s->read_ms; }
double az_scan_last_ms(const az_scan *s) { return s->last_ms; }
int64_t az_scan_last_bytes(const az_scan *s) { return (int64_t)s->last_bytes; }

/* Explicit enumeration and individual drops need actual words. */
static void materialize(az_scan *s) {
    if (!s->large_auto) return;
    for (uint64_t p = 0; p < s->pages; p++) if (s->mask[p] == 2) {
        for (az_scan *l = s; l; l = l->lane)
            memset(l->bits + p*l->words_per_page, 255, l->words_per_page*8);
        s->mask[p] = 1;
    }
}

/* Page of results: FCRAM offsets, previous (snapshot) and current values. */
int64_t az_scan_page(az_scan *s, int64_t start, int64_t n, uint64_t *offs, uint64_t *old_vals, uint64_t *cur_vals) {
    materialize(s);
    if (start < 0 || n <= 0) return 0;
    int64_t seen = 0, filled = 0;
    uint64_t words = s->pages * s->words_per_page;
    for (uint64_t i = 0; i < words && filled < n; i++) {
        uint64_t w = s->bits[i];
        if (!w) continue;
        int64_t pc = __builtin_popcountll(w);
        if (seen + pc <= start) { seen += pc; continue; }
        while (w && filled < n) {
            int bit = __builtin_ctzll(w);
            w &= w - 1;
            if (seen++ < start) continue;
            uint64_t page = i / s->words_per_page;
            uint64_t slot = (i % s->words_per_page) * 64 + (uint64_t)bit;
            uint64_t off = page * AZ_PAGE + slot * s->align;
            offs[filled] = off;
            old_vals[filled] = s->known ? (s->value & 255u) : off + s->width <= s->size ? load_bits(s->snap + off, s->width) : 0;
            if (s->be) old_vals[filled] = swap_e(old_vals[filled], s->width, s->be);
            filled++;
        }
    }
    uint64_t *addrs = malloc((size_t)(filled ? filled : 1) * 8);
    if (!addrs) return -ENOMEM;
    for (int64_t k = 0; k < filled; k++) addrs[k] = s->base + offs[k];
    int64_t r = az_read_many(s->pid, addrs, filled, (int)s->width, cur_vals);
    free(addrs);
    if (r >= 0 && s->be)
        for (int64_t k = 0; k < filled; k++) cur_vals[k] = swap_e(cur_vals[k], s->width, s->be);
    return r < 0 ? r : filled;
}

typedef struct { uint64_t off; uint32_t width; } hit_t;
static int hit_cmp(const void *a, const void *b) {
    const hit_t *x = a, *y = b;
    if (x->off != y->off) return x->off < y->off ? -1 : 1;
    return (int)x->width - (int)y->width;
}

static int64_t lane_page_count(const az_scan *l, uint64_t page) {
    int64_t c = 0;
    const uint64_t *w = l->bits + page * l->words_per_page;
    for (uint32_t i = 0; i < l->words_per_page; i++) c += __builtin_popcountll(w[i]);
    return c;
}

/* Like az_scan_page, plus each row's width. Auto rows are ordered by offset, then width. */
int64_t az_scan_page_w(az_scan *s, int64_t start, int64_t n, uint64_t *offs, uint64_t *old_vals, uint64_t *cur_vals,
                       uint32_t *widths) {
    materialize(s);
    if (!s->lane) {
        int64_t r = az_scan_page(s, start, n, offs, old_vals, cur_vals);
        for (int64_t i = 0; widths && i < r; i++) widths[i] = s->width;
        return r;
    }
    if (start < 0 || n <= 0) return 0;
    hit_t *hits = malloc(sizeof(hit_t) * (AZ_PAGE + AZ_PAGE / 2 + AZ_PAGE / 4));
    if (!hits) return -ENOMEM;
    int64_t seen = 0, filled = 0;
    for (uint64_t p = 0; p < s->pages && filled < n; p++) {
        int64_t pc = 0;
        for (const az_scan *l = s; l; l = l->lane) pc += lane_page_count(l, p);
        if (!pc) continue;
        if (seen + pc <= start) { seen += pc; continue; }
        int64_t m = 0;
        for (const az_scan *l = s; l; l = l->lane) {
            const uint64_t *w = l->bits + p * l->words_per_page;
            for (uint32_t i = 0; i < l->words_per_page; i++) {
                uint64_t b = w[i];
                while (b) {
                    int bit = __builtin_ctzll(b); b &= b - 1;
                    hits[m].off = p * AZ_PAGE + ((uint64_t)i * 64 + (uint64_t)bit) * l->align;
                    hits[m].width = l->width; m++;
                }
            }
        }
        qsort(hits, (size_t)m, sizeof(hit_t), hit_cmp);
        for (int64_t k = 0; k < m && filled < n; k++) {
            if (seen++ < start) continue;
            offs[filled] = hits[k].off;
            widths[filled] = hits[k].width;
            old_vals[filled] = s->known ? s->value : hits[k].off + hits[k].width <= s->size ? load_bits(s->snap + hits[k].off, hits[k].width) : 0;
            if (s->be) old_vals[filled] = swap_e(old_vals[filled], hits[k].width, s->be);
            filled++;
        }
    }
    free(hits);
    /* current values: one batched read per width */
    uint64_t *addrs = malloc((size_t)(filled ? filled : 1) * 8), *vals = malloc((size_t)(filled ? filled : 1) * 8);
    int64_t *idx = malloc((size_t)(filled ? filled : 1) * 8);
    if (!addrs || !vals || !idx) { free(addrs); free(vals); free(idx); return -ENOMEM; }
    for (uint32_t w = 1; w <= 4; w <<= 1) {
        int64_t g = 0;
        for (int64_t k = 0; k < filled; k++) if (widths[k] == w) { idx[g] = k; addrs[g] = s->base + offs[k]; g++; }
        if (!g) continue;
        int64_t r = az_read_many(s->pid, addrs, g, (int)w, vals);
        if (r < 0) { free(addrs); free(vals); free(idx); return r; }
        for (int64_t k = 0; k < g; k++) cur_vals[idx[k]] = s->be ? swap_e(vals[k], w, s->be) : vals[k];
    }
    free(addrs); free(vals); free(idx);
    return filled;
}

/* Save the current step so az_scan_undo can return to it. max_bytes bounds ALL saved steps together: the oldest are
 * forgotten to make room. Returns 1 saved, 0 skipped (this step alone is bigger than max_bytes), negative errno on
 * failure. Keeps at most AZ_UNDO_DEPTH steps. */
static void drop_oldest(az_scan *s) {
    if (!s->undo) return;
    if (!s->undo->older) { level_free(s->undo); s->undo = NULL; s->depth = 0; return; }
    az_level *l = s->undo;
    while (l->older->older) l = l->older;
    level_free(l->older);
    l->older = NULL;
    s->depth--;
}

static uint64_t saved_bytes(const az_scan *s) {
    uint64_t total = 0;
    for (const az_level *l = s->undo; l; l = l->older) total += l->bytes;
    return total;
}

int64_t az_scan_push(az_scan *s, uint64_t max_bytes) {
    if (s->large_auto) return 0;
    uint64_t npages = 0;
    if (!s->known) for (uint64_t p = 0; p < s->pages; p++) if (page_has_bits(s, p)) npages++;
    size_t all_bits = 0;
    for (const az_scan *ln = s; ln; ln = ln->lane) all_bits += ln->bits_len;
    uint64_t need = all_bits + npages * (AZ_PAGE + 4);
    if (need > max_bytes) return 0;
    while (s->undo && saved_bytes(s) + need > max_bytes) drop_oldest(s);
    az_level *l = calloc(1, sizeof(az_level));
    if (!l) return -ENOMEM;
    l->bits = malloc(all_bits);
    l->pages = malloc((size_t)(npages ? npages : 1) * 4);
    l->snaps = malloc((size_t)(npages ? npages : 1) * AZ_PAGE);
    if (!l->bits || !l->pages || !l->snaps) { level_free(l); return -ENOMEM; }
    size_t at = 0;
    for (const az_scan *ln = s; ln; ln = ln->lane) { memcpy((uint8_t *)l->bits + at, ln->bits, ln->bits_len); at += ln->bits_len; }
    l->bits_len = all_bits;
    uint64_t k = 0;
    l->known = s->known; l->value = s->value;
    if (!s->known) for (uint64_t p = 0; p < s->pages; p++) {
        if (!page_has_bits(s, p)) continue;
        l->pages[k] = (uint32_t)p;
        memcpy(l->snaps + k * AZ_PAGE, s->snap + p * AZ_PAGE, AZ_PAGE);
        k++;
    }
    l->npages = npages;
    l->count = s->count;
    l->bytes = need;
    l->older = s->undo;
    s->undo = l;
    s->depth++;
    while (s->depth > AZ_UNDO_DEPTH) drop_oldest(s);
    return 1;
}

/* Return to the step saved last. Returns the restored candidate count, or -ENOENT when nothing is saved. */
int64_t az_scan_undo(az_scan *s) {
    az_level *l = s->undo;
    if (!l) return -ENOENT;
    size_t at = 0;
    for (az_scan *ln = s; ln; ln = ln->lane) { memcpy(ln->bits, (uint8_t *)l->bits + at, ln->bits_len); at += ln->bits_len; }
    for (uint64_t k = 0; k < l->npages; k++)
        memcpy(s->snap + (uint64_t)l->pages[k] * AZ_PAGE, l->snaps + k * AZ_PAGE, AZ_PAGE);
    if (l->known && !s->known) madvise(s->snap, s->snap_len, MADV_DONTNEED);
    s->known = l->known; s->value = l->value;
    s->count = l->count;
    s->undo = l->older;
    s->depth--;
    l->older = NULL;
    level_free(l);
    return (int64_t)s->count;
}

int az_scan_depth(const az_scan *s) { return s->depth; }

/* Forget every saved step (a new first scan). */
void az_scan_forget(az_scan *s) { level_free(s->undo); s->undo = NULL; s->depth = 0; }

/* Drop one candidate of a given width (Auto); width 0 = the scan's own width. */
int az_scan_drop_w(az_scan *s, uint64_t off, uint32_t width) {
    materialize(s);
    az_scan *l = s;
    while (l && width && l->width != width) l = l->lane;
    if (!l || off >= s->size || off % l->align) return -EINVAL;
    uint64_t slot = (off & (AZ_PAGE - 1)) / l->align, page = off >> AZ_PAGE_SHIFT;
    uint64_t *word = l->bits + page * l->words_per_page + slot / 64;
    if (*word & (1ull << (slot % 64))) { *word &= ~(1ull << (slot % 64)); s->count--; }
    return 0;
}

/* Drop one candidate (e.g. after the user removes a row). */
int az_scan_drop(az_scan *s, uint64_t off) {
    materialize(s);
    if (off >= s->size || off % s->align) return -EINVAL;
    uint64_t slot = (off & (AZ_PAGE - 1)) / s->align, page = off >> AZ_PAGE_SHIFT;
    uint64_t *word = s->bits + page * s->words_per_page + slot / 64;
    if (*word & (1ull << (slot % 64))) { *word &= ~(1ull << (slot % 64)); s->count--; }
    return 0;
}

/* Malory alpha.33 (N64): (pointer, size) pairs in an emulator core's statics, like mupen64plus's
 * `uint32_t *dram; size_t dram_size;`. Finds 8-byte-aligned u64 pairs in [base, base+size) whose second value is in
 * [min_size, max_size] and whose first lies inside one of `nranges` [lo, hi) ranges (ranges = lo0, hi0, lo1, hi1...).
 * Writes up to `max` triples (pointer, size, where) and returns how many there were in all, or -errno when nothing
 * could be read. Reads 4 MiB chunks, overlapping by 8 bytes so no pair is split. */
int64_t az_find_pairs(int pid, uint64_t base, uint64_t size, uint64_t min_size, uint64_t max_size,
                      const uint64_t *ranges, uint32_t nranges, uint64_t *out, int64_t max) {
    enum { CHUNK = 4u << 20 };
    uint64_t *buf = malloc(CHUNK + 16);
    if (!buf) return -ENOMEM;
    int64_t hits = 0, readable = 0;
    uint64_t start = (base + 7) & ~(uint64_t)7, end = base + size;
    uint64_t lowest = ~(uint64_t)0, highest = 0;
    for (uint32_t r = 0; r < nranges; r++) {
        if (ranges[2 * r] < lowest) lowest = ranges[2 * r];
        if (ranges[2 * r + 1] > highest) highest = ranges[2 * r + 1];
    }
    for (uint64_t at = start; at + 16 <= end;) {
        uint64_t want = end - at < CHUNK + 8 ? end - at : CHUNK + 8;
        want &= ~(uint64_t)7;
        struct iovec local = {buf, want}, remote = {(void *)(uintptr_t)at, want};
        ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (got >= 16) {
            readable = 1;
            uint64_t words = (uint64_t)got / 8;
            for (uint64_t i = 0; i + 1 < words; i++) {
                uint64_t s = buf[i + 1], p = buf[i];
                if (s < min_size || s > max_size || p < lowest || p >= highest) continue;
                for (uint32_t r = 0; r < nranges; r++)
                    if (ranges[2 * r] <= p && p < ranges[2 * r + 1]) {
                        if (hits < max) { out[3 * hits] = p; out[3 * hits + 1] = s; out[3 * hits + 2] = at + 8 * i; }
                        hits++;
                        break;
                    }
            }
        }
        if (want <= 16) break;
        at += want - 8;
    }
    free(buf);
    return readable ? hits : -EFAULT;
}

/* Malory alpha.34 (N64 CPU state). In [base, base+size): 8-aligned places holding a MIPS register file as 34 u64s
 * (r0..r31, hi, lo) in 32-bit mode: r0 == 0, every value the sign extension of its low 32 bits, sp (r29) a KSEG0
 * address inside RAM (0x80000000 + ram_size). Writes up to `max` places; returns how many in all or -errno. */
static int az_sext32(uint64_t v) { return (uint64_t)(int64_t)(int32_t)(uint32_t)v == v; }
static int az_kseg0(uint64_t v, uint64_t ram_size) {
    return az_sext32(v) && (uint32_t)v >= 0x80000000u && (uint32_t)v < 0x80000000u + ram_size;
}
int64_t az_find_gprs(int pid, uint64_t base, uint64_t size, uint64_t ram_size, uint64_t *out, int64_t max) {
    enum { CHUNK = 4u << 20, SPAN = 34 * 8 };
    uint64_t *buf = malloc(CHUNK + SPAN);
    if (!buf) return -ENOMEM;
    int64_t hits = 0, readable = 0;
    uint64_t start = (base + 7) & ~(uint64_t)7, end = base + size;
    for (uint64_t at = start; at + SPAN <= end;) {
        uint64_t want = end - at < CHUNK + SPAN ? end - at : CHUNK + SPAN;
        want &= ~(uint64_t)7;
        struct iovec local = {buf, want}, remote = {(void *)(uintptr_t)at, want};
        ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (got >= SPAN) {
            readable = 1;
            uint64_t words = (uint64_t)got / 8;
            for (uint64_t i = 0; i + 34 <= words; i++) {
                if (buf[i] || !az_kseg0(buf[i + 29], ram_size)) continue;
                int ok = 1;
                for (int r = 1; r < 34 && ok; r++) ok = az_sext32(buf[i + r]);
                if (!ok) continue;
                if (hits < max) out[hits] = at + 8 * i;
                hits++;
            }
        }
        if (want <= SPAN) break;
        at += want - SPAN;
    }
    free(buf);
    return readable ? hits : -EFAULT;
}

/* Runs of at least `min_len` bytes all equal to `value` (e.g. mupen64plus's invalid_code[]: one byte per 4 KiB page,
 * 1 until the page's code is compiled, so the unused low half of the address space is one long run of 1s). Writes up to `max` (start, length) pairs; returns how many in all or -errno. */
int64_t az_find_byte_runs(int pid, uint64_t base, uint64_t size, uint32_t value, uint64_t min_len,
                          uint64_t *out, int64_t max) {
    enum { CHUNK = 4u << 20 };
    uint8_t *buf = malloc(CHUNK);
    if (!buf) return -ENOMEM;
    int64_t hits = 0, readable = 0;
    uint64_t run_start = 0, run_len = 0, end = base + size;
    for (uint64_t at = base; at < end; at += CHUNK) {
        uint64_t want = end - at < CHUNK ? end - at : CHUNK;
        struct iovec local = {buf, want}, remote = {(void *)(uintptr_t)at, want};
        ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (got <= 0) { got = 0; }
        else readable = 1;
        for (uint64_t i = 0; i < (uint64_t)got; i++) {
            if (buf[i] == value) { if (!run_len) run_start = at + i; run_len++; continue; }
            if (run_len >= min_len) { if (hits < max) { out[2 * hits] = run_start; out[2 * hits + 1] = run_len; } hits++; }
            run_len = 0;
        }
        if ((uint64_t)got < want) {          /* unreadable tail ends any run */
            if (run_len >= min_len) { if (hits < max) { out[2 * hits] = run_start; out[2 * hits + 1] = run_len; } hits++; }
            run_len = 0;
        }
    }
    if (run_len >= min_len) { if (hits < max) { out[2 * hits] = run_start; out[2 * hits + 1] = run_len; } hits++; }
    free(buf);
    return readable ? hits : -EFAULT;
}

/* PS1 (MIPS R3000A, little-endian) watch attribution, 0.9.4-alpha.60.
 * DuckStation reports the NEXT instruction's PC at a watch stop. When the access was in a branch delay slot, that PC
 * is the branch target, so the writer is not at pc-4. Lists every word B in `ram` (guest address `base`) that
 * transfers control to `target` given the registers at the stop (`regs`, r0..r31; the delay-slot access does not
 * change them for stores) and whose delay slot B+4 is a load (want 1), store (want 2) or either (0).
 * check_cond = 0 skips evaluating branch conditions / link registers (a delay-slot load may have changed them).
 * Writes up to `max` addresses of B to `out`; returns how many in all. */
static int az_mips_is_access(uint32_t w, int want) {
    uint32_t op = w >> 26;
    int load = (op >= 0x20 && op <= 0x26) || op == 0x32;            /* lb lh lwl lw lbu lhu lwr lwc2 */
    int store = (op >= 0x28 && op <= 0x2B) || op == 0x2E || op == 0x3A; /* sb sh swl sw swr swc2 */
    if (want == 3) return 1;                                         /* any delay slot */
    return want == 1 ? load : want == 2 ? store : (load || store);
}

int64_t az_mips_transfers(const uint8_t *ram, uint64_t len, uint32_t base, uint32_t target, const uint32_t *regs,
                          int want, int check_cond, uint32_t *out, int64_t max) {
    int64_t hits = 0;
    if (len < 8) return 0;
    for (uint64_t i = 0; i + 8 <= len; i += 4) {
        uint32_t w, d, b = base + (uint32_t)i;
        memcpy(&w, ram + i, 4);
        memcpy(&d, ram + i + 4, 4);
        if (!az_mips_is_access(d, want)) continue;
        uint32_t op = w >> 26, rs = (w >> 21) & 31, rt = (w >> 16) & 31, rd = (w >> 11) & 31;
        uint32_t branch = b + 4 + (uint32_t)((int32_t)(int16_t)(w & 0xFFFF) * 4);
        int32_t s = (int32_t)regs[rs];
        int ok = 0;
        switch (op) {
        case 0:
            if ((w & 0x3F) == 8 && (w & 0x001FFFC0) == 0) ok = regs[rs] == target;                  /* jr */
            else if ((w & 0x3F) == 9 && (w & 0x001F07C0) == 0 && rd != rs)
                ok = regs[rs] == target && (!check_cond || rd == 0 || regs[rd] == b + 8);         /* jalr */
            break;
        case 1: {
            uint32_t kind = rt & 0x1F;
            int link = (kind & 0x1E) == 0x10, taken = (kind & 1) ? s >= 0 : s < 0;
            if (kind != 0 && kind != 1 && kind != 0x10 && kind != 0x11) break;
            ok = branch == target && (!check_cond || ((rs != 31 || !link) && taken && (!link || regs[31] == b + 8)));
            break;
        }
        case 2: case 3:
            ok = (((b + 4) & 0xF0000000u) | ((w & 0x03FFFFFF) << 2)) == target &&
                 (op == 2 || !check_cond || regs[31] == b + 8);
            break;
        case 4: ok = branch == target && (!check_cond || regs[rs] == regs[rt]); break;
        case 5: ok = branch == target && (!check_cond || regs[rs] != regs[rt]); break;
        case 6: ok = rt == 0 && branch == target && (!check_cond || s <= 0); break;
        case 7: ok = rt == 0 && branch == target && (!check_cond || s > 0); break;
        default: break;
        }
        if (!ok) continue;
        if (hits < max) out[hits] = b;
        hits++;
    }
    return hits;
}

/* 0.9.4-alpha.61: the GPR an R3000 instruction writes (-1 none). */
static int az_mips_dest(uint32_t w) {
    uint32_t op = w >> 26, rs = (w >> 21) & 31, rt = (w >> 16) & 31, rd = (w >> 11) & 31, fn = w & 0x3F;
    if (w == 0) return -1;
    switch (op) {
    case 0:
        if (fn == 8 || fn == 0x0C || fn == 0x0D || fn == 0x11 || fn == 0x13 || (fn >= 0x18 && fn <= 0x1B)) return -1;
        return (int)rd;
    case 1: return ((rt & 0x1E) == 0x10) ? 31 : -1;
    case 3: return 31;
    case 2: case 4: case 5: case 6: case 7: return -1;
    case 0x10: case 0x11: case 0x12: case 0x13: return (rs == 0 || rs == 2) ? (int)rt : -1;
    default:
        if (op >= 8 && op <= 0x0F) return (int)rt;
        if (op >= 0x20 && op <= 0x26) return (int)rt;
        return -1;
    }
}

static int az_mips_is_xfer(uint32_t w) {
    uint32_t op = w >> 26, fn = w & 0x3F;
    return (op == 0 && (fn == 8 || fn == 9)) || (op >= 1 && op <= 7);
}

/* The basic block that ends at `end` (its last instruction, a delay slot or the instruction before a block start):
 * walking back from `end`, every load/store of kind `want` whose effective address (base register not written by a
 * later instruction of the block, so it is computable from the stop registers) touches [lo, hi]. Appends
 * (block tag, store address) pairs to out (2 words each). */
static int64_t az_mips_block_scan(const uint8_t *ram, uint64_t len, uint32_t base, uint32_t end, uint32_t tag,
                                  const uint32_t *regs, int want, uint32_t lo, uint32_t hi, uint32_t *out,
                                  int64_t hits, int64_t max) {
    uint32_t written = 0;            /* bit n: register n written by a later instruction of the block */
    for (int n = 0; n < 64; n++) {
        uint32_t a = end - 4u * (uint32_t)n, w, prev = 0;
        uint64_t off = (uint64_t)(a - base);
        if (off + 4 > len) break;
        memcpy(&w, ram + off, 4);
        if (off >= 4) memcpy(&prev, ram + off - 4, 4);
        int prev_x = az_mips_is_xfer(prev);
        if (prev_x && n > 0) break;             /* a is an earlier branch's delay slot: not on this path */
        if (az_mips_is_access(w, want == 3 ? 0 : want)) {
            uint32_t rs = (w >> 21) & 31;
            if (!(written & (1u << rs))) {
                uint32_t op = w >> 26, ea = regs[rs] + (uint32_t)(int32_t)(int16_t)(w & 0xFFFF);
                uint32_t width = (op == 0x20 || op == 0x24 || op == 0x28) ? 1 :
                                 (op == 0x21 || op == 0x25 || op == 0x29) ? 2 : 4;
                uint32_t first = ea;
                if (op == 0x22 || op == 0x26 || op == 0x2A || op == 0x2E) { first = ea & ~3u; width = 4; }
                uint32_t p_first = first & 0x1FFFFFFF, p_lo = lo & 0x1FFFFFFF, p_hi = hi & 0x1FFFFFFF;
                if (p_first <= p_hi && p_lo <= p_first + width - 1) {
                    if (hits < max) { out[2 * hits] = tag; out[2 * hits + 1] = a; }
                    hits++;
                }
            }
        }
        int d = az_mips_dest(w);
        if (d > 0) written |= 1u << d;
        if (prev_x && tag == 0) break;          /* fall-through from a not-taken branch's delay slot: stop */
    }
    return hits;
}

/* Every access that can explain a watch stop at `target`, whatever DuckStation's stop granularity: the blocks that
 * end with a jump / branch reaching `target` with the stop registers (tag = the transfer's address), and the
 * straight-line block falling through into `target` (tag 0). counts[0] = transfers found (any delay slot),
 * counts[1] = of which direct (j / jal / branches). Returns the number of (tag, address) pairs. */
int64_t az_mips_writer_blocks(const uint8_t *ram, uint64_t len, uint32_t base, uint32_t target, const uint32_t *regs,
                              int want, int check_cond, uint32_t lo, uint32_t hi, uint32_t *out, int64_t max,
                              uint32_t *xfers, int64_t xmax, int64_t *counts) {
    int64_t n = az_mips_transfers(ram, len, base, target, regs, 3, check_cond, xfers, xmax), hits = 0, direct = 0;
    int64_t shown = n < xmax ? n : xmax;
    for (int64_t i = 0; i < shown; i++) {
        uint32_t b = xfers[i], w;
        memcpy(&w, ram + (b - base), 4);
        if (!((w >> 26) == 0)) direct++;
        hits = az_mips_block_scan(ram, len, base, b + 4, b, regs, want, lo, hi, out, hits, max);
    }
    /* fall-through into target: the previous instruction must not be an unconditional jump's delay slot */
    uint64_t off = (uint64_t)(target - base);
    if (off >= 8 && off <= len) {
        uint32_t prev2;
        memcpy(&prev2, ram + off - 8, 4);
        uint32_t op = prev2 >> 26, fn = prev2 & 0x3F;
        int uncond = op == 2 || op == 3 || (op == 0 && (fn == 8 || fn == 9)) ||
                     (op == 4 && ((prev2 >> 21) & 31) == ((prev2 >> 16) & 31));   /* j jal jr jalr b */
        if (!uncond) hits = az_mips_block_scan(ram, len, base, target - 4, 0, regs, want, lo, hi, out, hits, max);
    }
    counts[0] = n;
    counts[1] = direct;
    return hits;
}

// Compact masks for snapshot-based scanners. Bits in address/width order:
// +0 u8/u16/u32, +1 u8, +2 u8/u16, +3 u8. Both inputs are little endian.
int64_t az_auto_refine(const uint8_t *old, const uint8_t *now, size_t size,
                       const uint8_t *prev, uint8_t *next, int op, uint32_t value) {
    if (!old || !now || !next || size % 4 || op < 0 || op > 4) return -EINVAL;
    int64_t count = 0;
    static const unsigned offsets[] = {0,0,0,1,2,2,3}, widths[] = {1,2,4,1,1,2,1};
    for (size_t i=0; i<size; i+=4) {
        unsigned mask = prev ? (prev[i/4] & 127) : 127, kept = 0;
        if (mask && op && !memcmp(old+i, now+i, 4)) {
            if (op == 2) kept = mask;
        } else while (mask) {
            unsigned bit = __builtin_ctz(mask);
            mask &= mask-1;
            size_t off = i + offsets[bit];
            uint32_t a = load_bits(old+off, widths[bit]), b = load_bits(now+off, widths[bit]);
            if (op == 0 ? b == value : op == 1 ? b != a : op == 2 ? b == a : op == 3 ? b > a : b < a)
                kept |= 1u << bit;
        }
        next[i/4] = kept;
        count += __builtin_popcount(kept);
    }
    return count;
}
