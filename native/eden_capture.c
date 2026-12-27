/* Malory full-range baseline capture for Eden HostMemory.
 * GPL-3.0-or-later. Read-only mmap of a verified memfd; bounded parallel
 * compression into a caller-owned anonymous temporary file. Never ptrace.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define RP_CHUNK (256u * 1024u)
#define RP_MAX_WINDOW (256u * 1024u * 1024u)

typedef struct {
    uint64_t offset;
    uint64_t file_pos;
    uint32_t length;
    uint32_t stored_length;
    uint8_t codec; /* 0=raw, 1=zstd, 2=uniform */
    uint8_t pattern[8];
    uint8_t reserved[7];
} rp_capture_record;

typedef size_t (*zstd_bound_t)(size_t);
typedef size_t (*zstd_compress_t)(void *, size_t, const void *, size_t, int);
typedef size_t (*zstd_decompress_t)(void *, size_t, const void *, size_t);
typedef unsigned (*zstd_is_error_t)(size_t);

static void *zstd_handle;
static zstd_bound_t zstd_bound;
static zstd_compress_t zstd_compress;
static zstd_decompress_t zstd_decompress;
static zstd_is_error_t zstd_error;
static pthread_once_t zstd_once = PTHREAD_ONCE_INIT;

static void load_zstd(void) {
    zstd_handle = dlopen("libzstd.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!zstd_handle) return;
    zstd_bound = (zstd_bound_t)dlsym(zstd_handle, "ZSTD_compressBound");
    zstd_compress = (zstd_compress_t)dlsym(zstd_handle, "ZSTD_compress");
    zstd_decompress = (zstd_decompress_t)dlsym(zstd_handle, "ZSTD_decompress");
    zstd_error = (zstd_is_error_t)dlsym(zstd_handle, "ZSTD_isError");
}

int rp_capture_available(void) {
    pthread_once(&zstd_once, load_zstd);
    return zstd_bound && zstd_compress && zstd_decompress && zstd_error;
}

int rp_capture_unpack(const uint8_t *source, uint32_t stored_length,
                      uint8_t *target, uint32_t raw_length) {
    if (!rp_capture_available() || !source || !target) return -1;
    size_t size = zstd_decompress(target, raw_length, source, stored_length);
    return !zstd_error(size) && size == raw_length ? 0 : -1;
}

typedef struct {
    const uint8_t *mapping;
    uint64_t source_offset;
    uint32_t length, count, width;
    int output_fd;
    uint64_t output_start, maximum_bytes, next_pos;
    rp_capture_record *records;
    uint32_t next_index;
    int error;
    pthread_mutex_t lock;
} capture_context;

static int uniform(const uint8_t *source, uint32_t size, uint32_t width) {
    for (uint32_t i = width; i < size; i += width)
        if (memcmp(source, source + i, width) != 0) return 0;
    return 1;
}

static void set_error(capture_context *ctx, int error) {
    pthread_mutex_lock(&ctx->lock);
    if (!ctx->error) ctx->error = error;
    pthread_mutex_unlock(&ctx->lock);
}

static void *capture_worker(void *arg) {
    capture_context *ctx = (capture_context *)arg;
    size_t capacity = zstd_bound(RP_CHUNK);
    uint8_t *compressed = (uint8_t *)malloc(capacity);
    if (!compressed) { set_error(ctx, ENOMEM); return NULL; }
    for (;;) {
        pthread_mutex_lock(&ctx->lock);
        uint32_t index = ctx->next_index++;
        int failed = ctx->error;
        pthread_mutex_unlock(&ctx->lock);
        if (failed || index >= ctx->count) break;
        uint32_t relative = index * RP_CHUNK;
        uint32_t size = ctx->length - relative;
        if (size > RP_CHUNK) size = RP_CHUNK;
        const uint8_t *raw = ctx->mapping + relative;
        rp_capture_record *record = &ctx->records[index];
        record->offset = ctx->source_offset + relative;
        record->length = size;
        if (size % ctx->width == 0 && uniform(raw, size, ctx->width)) {
            record->codec = 2;
            memcpy(record->pattern, raw, ctx->width);
            continue;
        }
        size_t packed = zstd_compress(compressed, capacity, raw, size, 1);
        if (zstd_error(packed)) { set_error(ctx, EIO); break; }
        int use_compressed = packed < (size_t)size * 95 / 100;
        const uint8_t *payload = use_compressed ? compressed : raw;
        uint32_t stored = use_compressed ? (uint32_t)packed : size;
        pthread_mutex_lock(&ctx->lock);
        uint64_t position = ctx->next_pos;
        if (position - ctx->output_start > ctx->maximum_bytes ||
            stored > ctx->maximum_bytes - (position - ctx->output_start)) {
            ctx->error = ENOSPC;
            pthread_mutex_unlock(&ctx->lock);
            break;
        }
        ctx->next_pos += stored;
        pthread_mutex_unlock(&ctx->lock);
        ssize_t written = pwrite(ctx->output_fd, payload, stored, (off_t)position);
        if (written != (ssize_t)stored) { set_error(ctx, errno ? errno : EIO); break; }
        record->codec = use_compressed ? 1 : 0;
        record->file_pos = position;
        record->stored_length = stored;
    }
    free(compressed);
    return NULL;
}

/* Returns 0 on success, or a positive errno on failure. On failure the
 * caller discards this window and ftruncates the temporary file to its
 * original length; existing indexed baseline windows remain intact.
 */
int rp_capture_window(int input_fd, int output_fd, uint64_t start,
                      uint32_t length, uint64_t output_start,
                      uint64_t maximum_bytes, uint32_t width,
                      uint32_t workers, rp_capture_record *records,
                      uint32_t capacity, uint64_t *bytes_written) {
    if (!rp_capture_available()) return ENOSYS;
    if (!records || !bytes_written || !length || length > RP_MAX_WINDOW ||
        (width != 1 && width != 2 && width != 4 && width != 8) ||
        length % width || workers < 1 || workers > 4 ||
        capacity < (length + RP_CHUNK - 1) / RP_CHUNK) return EINVAL;
    struct stat statbuf;
    if (fstat(output_fd, &statbuf)) return errno;
    if (fstat(input_fd, &statbuf) || start > (uint64_t)statbuf.st_size ||
        length > (uint64_t)statbuf.st_size - start) return EINVAL;
    /* A user-specified scan window may start at any offset. mmap itself
     * requires a page-aligned offset, so align only the mapped region. */
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size < 1) return EINVAL;
    uint64_t aligned = start - start % (uint64_t)page_size;
    size_t delta = (size_t)(start - aligned);
    size_t mapped_length = (size_t)length + delta;
    void *mapping = mmap(NULL, mapped_length, PROT_READ, MAP_SHARED, input_fd, (off_t)aligned);
    if (mapping == MAP_FAILED) return errno;
    capture_context ctx = {
        .mapping=(const uint8_t *)mapping+delta,.source_offset=start,.length=length,
        .count=(length+RP_CHUNK-1)/RP_CHUNK,.width=width,
        .output_fd=output_fd,.output_start=output_start,
        .maximum_bytes=maximum_bytes,.next_pos=output_start,
        .records=records,.next_index=0,.error=0,
        .lock=PTHREAD_MUTEX_INITIALIZER
    };
    pthread_t threads[4];
    uint32_t started = 0;
    for (uint32_t i = 0; i < workers; ++i) {
        int error = pthread_create(&threads[i], NULL, capture_worker, &ctx);
        if (error) { set_error(&ctx,error); break; }
        started++;
    }
    for (uint32_t i = 0; i < started; ++i) pthread_join(threads[i], NULL);
    *bytes_written = ctx.next_pos - output_start;
    int result = ctx.error;
    pthread_mutex_destroy(&ctx.lock);
    munmap(mapping,mapped_length);
    return result;
}
