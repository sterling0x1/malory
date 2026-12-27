/* Malory — Switch (Eden) Auto value type: one pass over HostMemory finds a value as 8-, 16- and 32-bit at once.
 *
 * Output is the exact per-window format of malory_eden_candidates.ExactCandidates: for every 256 KiB window and
 * width, a bitmap with one bit per aligned slot (LSB first) plus the hit count. Exact first scans store no values
 * (every hit equals the target), so Python never touches individual hits.
 *
 * Windows that are entirely a hole of the memfd are skipped (SEEK_DATA), like the regular fast scanner.
 * Build: cc -O3 -march=x86-64-v2 -mtune=znver2 -fPIC -shared -pthread -o bin/eden-auto.so native/eden_auto.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <immintrin.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHUNK (256u * 1024u)

typedef struct {
    int fd;
    uint64_t off, len, value;
    int lanes;                      /* bit0 = 8-bit, bit1 = 16-bit, bit2 = 32-bit */
    uint8_t *bm[3];
    uint32_t *cnt[3];
    uint64_t w_first, w_end;        /* window range handled by this worker */
    uint64_t skipped, read;
    int err;
} job_t;

static const uint32_t WIDTH[3] = {1, 2, 4};

__attribute__((target("avx2")))
static void scan_avx2(const uint8_t *buf, uint32_t n, uint64_t value, int lanes, uint8_t *b1, uint8_t *b2, uint8_t *b4) {
    const __m256i v8 = _mm256_set1_epi8((char)value), v16 = _mm256_set1_epi16((short)value),
                  v32 = _mm256_set1_epi32((int)value);
    uint32_t i = 0;
    for (; i + 64 <= n; i += 64) {
        __m256i a = _mm256_loadu_si256((const __m256i *)(buf + i));
        __m256i b = _mm256_loadu_si256((const __m256i *)(buf + i + 32));
        if (lanes & 1) {
            uint32_t m0 = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(a, v8));
            uint32_t m1 = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(b, v8));
            memcpy(b1 + i / 8, &m0, 4); memcpy(b1 + i / 8 + 4, &m1, 4);
        }
        if (lanes & 2) {
            __m256i p = _mm256_packs_epi16(_mm256_cmpeq_epi16(a, v16), _mm256_cmpeq_epi16(b, v16));
            p = _mm256_permute4x64_epi64(p, 0xD8);
            uint32_t m = (uint32_t)_mm256_movemask_epi8(p);
            memcpy(b2 + i / 16, &m, 4);
        }
        if (lanes & 4) {
            uint32_t m0 = (uint32_t)_mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpeq_epi32(a, v32)));
            uint32_t m1 = (uint32_t)_mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpeq_epi32(b, v32)));
            uint16_t m = (uint16_t)(m0 | (m1 << 8));     /* 64 bytes = 16 slots = 2 bitmap bytes */
            memcpy(b4 + i / 32, &m, 2);
        }
    }
    for (; i < n; i++) {             /* tail (only the last window can be short) */
        if ((lanes & 1) && buf[i] == (uint8_t)value) b1[i >> 3] |= (uint8_t)(1u << (i & 7));
        if ((lanes & 2) && !(i & 1) && i + 2 <= n) {
            uint16_t x; memcpy(&x, buf + i, 2);
            if (x == (uint16_t)value) b2[(i / 2) >> 3] |= (uint8_t)(1u << ((i / 2) & 7));
        }
        if ((lanes & 4) && !(i & 3) && i + 4 <= n) {
            uint32_t x; memcpy(&x, buf + i, 4);
            if (x == (uint32_t)value) b4[(i / 4) >> 3] |= (uint8_t)(1u << ((i / 4) & 7));
        }
    }
}

static void scan_scalar(const uint8_t *buf, uint32_t n, uint64_t value, int lanes, uint8_t *b1, uint8_t *b2, uint8_t *b4) {
    for (uint32_t i = 0; i < n; i++) {
        if ((lanes & 1) && buf[i] == (uint8_t)value) b1[i >> 3] |= (uint8_t)(1u << (i & 7));
        if ((lanes & 2) && !(i & 1) && i + 2 <= n) {
            uint16_t x; memcpy(&x, buf + i, 2);
            if (x == (uint16_t)value) b2[(i / 2) >> 3] |= (uint8_t)(1u << ((i / 2) & 7));
        }
        if ((lanes & 4) && !(i & 3) && i + 4 <= n) {
            uint32_t x; memcpy(&x, buf + i, 4);
            if (x == (uint32_t)value) b4[(i / 4) >> 3] |= (uint8_t)(1u << ((i / 4) & 7));
        }
    }
}

static int use_avx2 = -1;

static uint32_t popcount_bytes(const uint8_t *p, uint32_t n) {
    uint32_t c = 0, i = 0;
    for (; i + 8 <= n; i += 8) { uint64_t x; memcpy(&x, p + i, 8); c += (uint32_t)__builtin_popcountll(x); }
    for (; i < n; i++) c += (uint32_t)__builtin_popcount(p[i]);
    return c;
}

static void *worker(void *arg) {
    job_t *j = arg;
    uint8_t *buf = aligned_alloc(64, CHUNK);
    if (!buf) { j->err = ENOMEM; return NULL; }
    for (uint64_t w = j->w_first; w < j->w_end; w++) {
        uint64_t woff = j->off + w * CHUNK;
        uint32_t wlen = (uint32_t)(j->len - w * CHUNK < CHUNK ? j->len - w * CHUNK : CHUNK);
        uint8_t *b[3];
        for (int k = 0; k < 3; k++) b[k] = j->bm[k] + w * (CHUNK / WIDTH[k] / 8);
        off_t data = lseek(j->fd, (off_t)woff, SEEK_DATA);
        if ((data < 0 && errno == ENXIO) || (data >= 0 && (uint64_t)data >= woff + wlen)) {
            j->skipped += wlen;     /* never-touched guest memory: not game data */
            continue;
        }
        uint32_t got = 0;
        while (got < wlen) {
            ssize_t r = pread(j->fd, buf + got, wlen - got, (off_t)(woff + got));
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) { j->err = r < 0 ? errno : EIO; free(buf); return NULL; }
            got += (uint32_t)r;
        }
        j->read += wlen;
        if (use_avx2) scan_avx2(buf, wlen, j->value, j->lanes, b[0], b[1], b[2]);
        else scan_scalar(buf, wlen, j->value, j->lanes, b[0], b[1], b[2]);
        for (int k = 0; k < 3; k++)
            if (j->lanes & (1 << k)) j->cnt[k][w] = popcount_bytes(b[k], CHUNK / WIDTH[k] / 8);
    }
    free(buf);
    return NULL;
}

int eden_auto_avx2(void) {
    if (use_avx2 < 0) { __builtin_cpu_init(); use_avx2 = __builtin_cpu_supports("avx2") ? 1 : 0; }
    return use_avx2;
}

/* Scan [off, off+len) of fd. off must be 256 KiB aligned. Bitmaps (zeroed here) hold windows*(CHUNK/width/8) bytes and
 * counts hold one uint32 per window. Returns bytes read (>= 0) or -errno; *skipped receives the hole bytes. */
int64_t eden_auto_span(int fd, uint64_t off, uint64_t len, uint64_t value, int lanes,
                       uint8_t *bm1, uint8_t *bm2, uint8_t *bm4, uint32_t *cnt1, uint32_t *cnt2, uint32_t *cnt4,
                       uint64_t *skipped, int workers) {
    if (fd < 0 || off % CHUNK || !len || !(lanes & 7) || value > 0xFFFFFFFFull) return -EINVAL;
    eden_auto_avx2();
    uint64_t windows = (len + CHUNK - 1) / CHUNK;
    uint8_t *bm[3] = {bm1, bm2, bm4};
    uint32_t *cnt[3] = {cnt1, cnt2, cnt4};
    for (int k = 0; k < 3; k++) {
        if (!(lanes & (1 << k))) continue;
        if (!bm[k] || !cnt[k]) return -EINVAL;
        memset(bm[k], 0, windows * (CHUNK / WIDTH[k] / 8));
        memset(cnt[k], 0, windows * 4);
    }
    if (workers < 1) workers = 1;
    if (workers > 4) workers = 4;
    if ((uint64_t)workers > windows) workers = (int)windows;
    job_t jobs[4];
    pthread_t th[4];
    int started[4] = {0};
    for (int t = 0; t < workers; t++) {
        jobs[t] = (job_t){fd, off, len, value, lanes, {bm1, bm2, bm4}, {cnt1, cnt2, cnt4},
                          windows * (uint64_t)t / (uint64_t)workers, windows * (uint64_t)(t + 1) / (uint64_t)workers, 0, 0, 0};
        if (t == workers - 1) continue;
        started[t] = pthread_create(&th[t], NULL, worker, &jobs[t]) == 0;
        if (!started[t]) worker(&jobs[t]);
    }
    worker(&jobs[workers - 1]);
    int64_t read = 0;
    uint64_t skip = 0;
    int err = 0;
    for (int t = 0; t < workers; t++) {
        if (t < workers - 1 && started[t]) pthread_join(th[t], NULL);
        read += (int64_t)jobs[t].read; skip += jobs[t].skipped;
        if (jobs[t].err) err = jobs[t].err;
    }
    if (skipped) *skipped = skip;
    return err ? -err : read;
}
