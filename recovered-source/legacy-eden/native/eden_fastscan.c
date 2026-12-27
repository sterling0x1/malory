/* Reroll+ Eden exact scanner: isolated, read-only HostMemory memfd worker.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The caller independently verifies PID/start-time, maps, inode and fd.
 * This executable receives only the validated fd and a bounded range;
 * it never attaches to, pauses, or modifies a target process.
 *
 * Build: gcc -O3 -std=c11 -Wall -Wextra -Werror -pthread \
 *        -o eden-fastscan eden_fastscan.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#ifdef __x86_64__
#include <immintrin.h>
#endif

#define WINDOW (256ull << 20)
#define SLICE (4ull << 20)
#define MAX_HITS 40000u
#define MAX_RANGE (64ull << 30)
#define MAX_WORKERS 4u
#define MAX_TASKS (WINDOW / SLICE)

typedef struct {
    uint64_t begin, end;
    uint64_t *hits;
    size_t count, allocated;
    int failed;
} task;

typedef struct {
    const uint8_t *mapped;
    uint64_t window_offset;
    uint32_t width;
    uint64_t target;
    size_t hit_limit;
    task tasks[MAX_TASKS];
    size_t task_count;
    atomic_size_t next;
    bool use_avx2;
} scan_state;

static bool parse_unsigned(const char *raw, uint64_t *value) {
    if (!raw || !*raw || *raw == '-') return false;
    /* Avoid newer glibc's __isoc23_strtoull ABI on older SteamOS images. */
    uint64_t result = 0;
    for (const char *cursor = raw; *cursor; ++cursor) {
        if (*cursor < '0' || *cursor > '9') return false;
        const unsigned digit = (unsigned)(*cursor - '0');
        if (result > (UINT64_MAX - digit) / 10) return false;
        result = result * 10 + digit;
    }
    *value = result;
    return true;
}

static double elapsed_ms(struct timespec start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)(now.tv_sec - start.tv_sec) * 1000 +
           (double)(now.tv_nsec - start.tv_nsec) / 1e6;
}

static void record_hit(task *part, size_t limit, uint64_t offset) {
    if (part->count >= limit || part->failed) return;
    if (part->count == part->allocated) {
        size_t next = part->allocated ? part->allocated * 2 : 64;
        if (next > limit) next = limit;
        uint64_t *larger = realloc(part->hits, next * sizeof(*larger));
        if (!larger) { part->failed = 1; return; }
        part->hits = larger;
        part->allocated = next;
    }
    part->hits[part->count++] = offset;
}

static void scan_scalar(const scan_state *state, task *part, uint64_t begin, uint64_t end) {
    const uint8_t *data = state->mapped;
    const uint32_t width = state->width;
    const uint64_t mask = width == 8 ? UINT64_MAX : (UINT64_C(1) << (width * 8)) - 1;
    uint64_t offset = begin + ((width - begin % width) % width);
    while (offset + width <= end && part->count < state->hit_limit && !part->failed) {
        uint64_t value = 0;
        memcpy(&value, data + (offset - state->window_offset), width);
        if ((value & mask) == state->target) record_hit(part, state->hit_limit, offset);
        offset += width;
    }
}

#if defined(__x86_64__)
__attribute__((target("avx2")))
static void scan_avx2(const scan_state *state, task *part, uint64_t begin, uint64_t end) {
    const uint32_t width = state->width;
    const uint8_t *data = state->mapped;
    const __m256i needle = width == 1 ? _mm256_set1_epi8((char)state->target) :
        width == 2 ? _mm256_set1_epi16((short)state->target) :
        width == 4 ? _mm256_set1_epi32((int)state->target) :
                     _mm256_set1_epi64x((long long)state->target);
    const uint32_t lane_mask = width == 1 ? UINT32_MAX :
        width == 2 ? UINT32_C(0xaaaaaaaa) :
        width == 4 ? UINT32_C(0x88888888) : UINT32_C(0x80808080);
    uint64_t offset = begin + ((width - begin % width) % width);
    while (offset + 32 <= end && part->count < state->hit_limit && !part->failed) {
        const __m256i block = _mm256_loadu_si256((const __m256i *)(data + offset - state->window_offset));
        const __m256i eq = width == 1 ? _mm256_cmpeq_epi8(block, needle) :
            width == 2 ? _mm256_cmpeq_epi16(block, needle) :
            width == 4 ? _mm256_cmpeq_epi32(block, needle) :
                         _mm256_cmpeq_epi64(block, needle);
        uint32_t bits = (uint32_t)_mm256_movemask_epi8(eq) & lane_mask;
        while (bits && part->count < state->hit_limit && !part->failed) {
            const unsigned bit = (unsigned)__builtin_ctz(bits);
            record_hit(part, state->hit_limit, offset + (bit / width) * width);
            bits &= bits - 1;
        }
        offset += 32;
    }
    if (offset < end && part->count < state->hit_limit)
        scan_scalar(state, part, offset, end);
}
#endif

static void *scan_worker(void *opaque) {
    scan_state *state = opaque;
    for (;;) {
        size_t n = atomic_fetch_add_explicit(&state->next, 1, memory_order_relaxed);
        if (n >= state->task_count) break;
        task *part = &state->tasks[n];
        if (state->use_avx2) {
#if defined(__x86_64__)
            scan_avx2(state, part, part->begin, part->end);
#endif
        } else {
            scan_scalar(state, part, part->begin, part->end);
        }
    }
    return NULL;
}

static int scan_window(int fd, uint64_t begin, uint64_t length, uint32_t width,
                       uint64_t target, unsigned workers, size_t capacity,
                       uint64_t *processed, uint64_t *skipped, double *ms,
                       size_t *written, bool *simd) {
    const struct timespec start = ({ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); t; });
    const long pagesize = sysconf(_SC_PAGESIZE);
    if (pagesize <= 0 || begin % (uint64_t)pagesize) return -1;
    void *memory = mmap(NULL, (size_t)length, PROT_READ, MAP_SHARED, fd, (off_t)begin);
    if (memory == MAP_FAILED) return -1;
    (void)madvise(memory, (size_t)length, MADV_SEQUENTIAL);
    scan_state state = {0};
    state.mapped = memory;
    state.window_offset = begin;
    state.width = width;
    state.target = target;
    state.hit_limit = capacity;
#if defined(__x86_64__)
    state.use_avx2 = __builtin_cpu_supports("avx2") != 0;
#endif
    *simd = state.use_avx2;
    *processed = length;
    const uint64_t end = begin + length;
    for (uint64_t at = begin; at < end; at += SLICE) {
        const uint64_t block_end = at + SLICE < end ? at + SLICE : end;
        if (target != 0) {
            errno = 0;
            off_t next_data = lseek(fd, (off_t)at, SEEK_DATA);
            if (next_data < 0 && errno == ENXIO) {
                *skipped += block_end - at;
                continue;
            }
            if (next_data >= 0 && (uint64_t)next_data >= block_end) {
                *skipped += block_end - at;
                continue;
            }
            if (next_data < 0 && errno != EINVAL && errno != ENOTSUP && errno != EOPNOTSUPP) {
                munmap(memory, (size_t)length);
                return -1;
            }
        }
        task *part = &state.tasks[state.task_count++];
        part->begin = at;
        part->end = block_end;
    }
    atomic_init(&state.next, 0);
    pthread_t threads[MAX_WORKERS - 1];
    unsigned created = 0;
    for (unsigned i = 1; i < workers && state.task_count > 0; ++i) {
        if (pthread_create(&threads[created], NULL, scan_worker, &state) == 0)
            created++;
    }
    if (state.task_count > 0) scan_worker(&state);
    for (unsigned i = 0; i < created; ++i) pthread_join(threads[i], NULL);
    *ms = elapsed_ms(start);
    for (size_t i = 0; i < state.task_count; ++i) {
        if (state.tasks[i].failed) {
            for (size_t j = 0; j < state.task_count; ++j) free(state.tasks[j].hits);
            munmap(memory, (size_t)length);
            return -1;
        }
    }
    printf("{\"processed\":%" PRIu64 ",\"skipped_bytes\":%" PRIu64 ",\"read_bytes\":%" PRIu64
           ",\"elapsed_ms\":%.3f,\"workers\":%u,\"avx2\":%s,\"offsets\":[",
           length, *skipped, length - *skipped, *ms, created + 1, state.use_avx2 ? "true" : "false");
    size_t output_count = 0;
    for (size_t i = 0; i < state.task_count && output_count < capacity; ++i) {
        const task *part = &state.tasks[i];
        for (size_t j = 0; j < part->count && output_count < capacity; ++j) {
            printf("%s%" PRIu64, output_count == 0 ? "" : ",", part->hits[j]);
            output_count++;
        }
    }
    printf("]}\n");
    fflush(stdout);
    *written = output_count;
    for (size_t i = 0; i < state.task_count; ++i) free(state.tasks[i].hits);
    munmap(memory, (size_t)length);
    return ferror(stdout) ? -1 : 0;
}

int main(int argc, char **argv) {
    /* fd, offset, length, width, value, capacity, workers */
    if (argc != 8) return 2;
    uint64_t number[7];
    for (int i = 0; i < 7; ++i)
        if (!parse_unsigned(argv[i + 1], &number[i])) return 2;
    if (number[0] > INT32_MAX || number[1] % SLICE || !number[2] ||
        number[2] > MAX_RANGE || number[1] > UINT64_MAX - number[2] ||
        (number[3] != 1 && number[3] != 2 && number[3] != 4 && number[3] != 8) ||
        (number[3] < 8 && number[4] >= (UINT64_C(1) << (number[3] * 8))) ||
        !number[5] || number[5] > MAX_HITS || !number[6] || number[6] > MAX_WORKERS)
        return 2;
    const int fd = (int)number[0];
    const uint64_t offset = number[1], length = number[2];
    const uint32_t width = (uint32_t)number[3];
    const uint64_t target = number[4];
    const unsigned workers = (unsigned)number[6];
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size < offset + length) return 3;
    uint64_t cursor = offset;
    size_t capacity = (size_t)number[5];
    while (cursor < offset + length && capacity > 0) {
        uint64_t scanned = 0, skipped = 0;
        double ms = 0;
        size_t found = 0;
        bool simd = false;
        const uint64_t bytes = offset + length - cursor > WINDOW ? WINDOW : offset + length - cursor;
        if (scan_window(fd, cursor, bytes, width, target, workers, capacity,
                        &scanned, &skipped, &ms, &found, &simd)) return 4;
        (void)simd;
        cursor += scanned;
        capacity -= found;
    }
    return 0;
}
