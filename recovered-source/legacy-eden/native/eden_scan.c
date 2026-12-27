/* Reroll+ native Eden exact scanner for Linux/x86-64 Steam Deck.
 *
 * Reads ONLY an already-validated HostMemory address range supplied by the
 * Python Eden adapter; never enumerates processes, attaches, stops or writes.
 * Result addresses are offsets from the HostMemory backing, NOT guest VAs.
 *
 * Compile: gcc -O3 -std=c11 -fPIC -shared -Wall -Wextra -Werror \
 *            -o eden-scan.so eden_scan.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#define EDEN_BLOCK (1024u * 1024u)
#define EDEN_PAGE 4096u
#define EDEN_MAX_RANGE (256ull * 1024ull * 1024ull)
#define EDEN_MAX_HITS 40000u

typedef struct {
    uint64_t processed;
    uint32_t count;
    uint32_t failures;
    int32_t error_no;
} rp_eden_scan_result;

typedef struct {
    pid_t pid;
    int mem_fd;
    int use_proc_mem;
} remote_reader;

static ssize_t read_remote(remote_reader *reader, uintptr_t address, uint8_t *buf, size_t length) {
    if (reader->use_proc_mem) return pread(reader->mem_fd, buf, length, (off_t)address);
    struct iovec local = {.iov_base = buf, .iov_len = length};
    struct iovec remote = {.iov_base = (void *)address, .iov_len = length};
    ssize_t count = process_vm_readv(reader->pid, &local, 1, &remote, 1, 0);
    if (count >= 0 || (errno != EPERM && errno != EACCES && errno != ENOSYS))
        return count;
    // The existing Python reader supports /proc/PID/mem for systems which
    // restrict process_vm_readv. Match that behaviour with one reused FD.
    char path[64];
    // /proc/self/mem is equivalent for self-scans and is also usable in
    // restricted local test environments that hide numeric /proc/PID paths.
    const char *target_path = "/proc/self/mem";
    if (reader->pid != getpid()) {
        if (snprintf(path, sizeof(path), "/proc/%d/mem", reader->pid) <= 0)
            return -1;
        target_path = path;
    }
    reader->mem_fd = open(target_path, O_RDONLY | O_CLOEXEC);
    if (reader->mem_fd < 0) return -1;
    reader->use_proc_mem = 1;
    return pread(reader->mem_fd, buf, length, (off_t)address);
}

static void scan_block(const uint8_t *data, size_t size, uint64_t offset, uint32_t width,
                       uint64_t target, uint64_t *hits, uint32_t capacity,
                       rp_eden_scan_result *result) {
    // glibc memchr/memmem use optimized search implementations. Scanning
    // native words one at a time was measurably slower on sparse hit sets.
    // We retain the existing width-alignment rule for exact numeric matches.
    uint8_t needle[8];
    memcpy(needle, &target, width);  // little-endian Steam Deck x86-64
    const uint8_t *cursor = data;
    const uint8_t *limit = data + size;
    while ((size_t)(limit - cursor) >= width && result->count < capacity) {
        const uint8_t *found = width == 1
            ? memchr(cursor, needle[0], (size_t)(limit - cursor))
            : memmem(cursor, (size_t)(limit - cursor), needle, width);
        if (!found) break;
        const uint64_t hit_at = offset + (uint64_t)(found - data);
        if (hit_at % width == 0) hits[result->count++] = hit_at;
        cursor = found + 1;
    }
}

/* Returns 0 on success, -1 on invalid argument / denied process access.
 * Scans at most 256 MiB in one call and keeps <=1 MiB of scratch RAM.
 * Unreadable ranges are counted/skipped. A partially unreadable MiB is retried
 * per 4-KiB page, so one inaccessible page cannot hide adjacent game values.
 */
__attribute__((visibility("default")))
int rp_eden_scan_exact(int pid, uint64_t backing_address, uint64_t begin,
                       uint64_t length, uint32_t width, uint64_t target,
                       uint64_t *hits, uint32_t capacity,
                       rp_eden_scan_result *result) {
    if (!result) return -1;
    memset(result, 0, sizeof(*result));
    if (pid <= 0 || !hits || !capacity || capacity > EDEN_MAX_HITS ||
        (width != 1 && width != 2 && width != 4 && width != 8) ||
        !length || length > EDEN_MAX_RANGE ||
        backing_address > UINTPTR_MAX || begin > UINTPTR_MAX - backing_address ||
        length > UINTPTR_MAX - backing_address - begin ||
        (width < 8 && target >= (UINT64_C(1) << (width * 8)))) {
        result->error_no = EINVAL;
        return -1;
    }

    uint8_t *buffer = malloc(EDEN_BLOCK);
    if (!buffer) {
        result->error_no = ENOMEM;
        return -1;
    }
    uint64_t cursor = begin;
    const uint64_t end = begin + length;
    remote_reader reader = {.pid = (pid_t)pid, .mem_fd = -1, .use_proc_mem = 0};
    while (cursor < end && result->count < capacity) {
        const size_t amount = (size_t)((end - cursor) > EDEN_BLOCK ? EDEN_BLOCK : (end - cursor));
        errno = 0;
        ssize_t read_bytes = read_remote(&reader, (uintptr_t)(backing_address + cursor), buffer, amount);
        if (read_bytes == (ssize_t)amount) {
            scan_block(buffer, amount, cursor, width, target, hits, capacity, result);
        } else {
            if (read_bytes < 0 && (errno == EPERM || errno == EACCES || errno == ENOSYS || errno == ESRCH)) {
                result->error_no = errno;
                if (reader.mem_fd >= 0) close(reader.mem_fd);
                free(buffer);
                return -1;
            }
            // A partially readable block is retried in smaller pieces.
            for (size_t at = 0; at < amount && result->count < capacity; at += EDEN_PAGE) {
                const size_t page_len = amount - at > EDEN_PAGE ? EDEN_PAGE : amount - at;
                errno = 0;
                read_bytes = read_remote(&reader,
                    (uintptr_t)(backing_address + cursor + at), buffer + at, page_len);
                if (read_bytes == (ssize_t)page_len) {
                    scan_block(buffer + at, page_len, cursor + at, width,
                               target, hits, capacity, result);
                } else {
                    if (read_bytes < 0 && (errno == EPERM || errno == EACCES || errno == ENOSYS || errno == ESRCH)) {
                        result->error_no = errno;
                        if (reader.mem_fd >= 0) close(reader.mem_fd);
                        free(buffer);
                        return -1;
                    }
                    result->failures++;
                }
            }
        }
        cursor += amount;
        result->processed = cursor - begin;
    }
    if (reader.mem_fd >= 0) close(reader.mem_fd);
    free(buffer);
    return 0;
}
