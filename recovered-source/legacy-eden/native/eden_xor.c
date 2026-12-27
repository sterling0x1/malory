/* Reroll+ Eden XOR delta matcher. x86-64 Linux/Steam Deck.
 *
 * No process access or syscalls: only compares the two caller-provided byte
 * buffers. This is deliberately separate from Reroll's original memscan.so.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

__attribute__((visibility("default")))
uint32_t rp_eden_xor_offsets(const uint8_t *old_bytes, const uint8_t *new_bytes,
                             uint32_t length, uint32_t width, uint64_t delta,
                             uint32_t *offsets, uint32_t capacity) {
    if (!old_bytes || !new_bytes || !offsets || !capacity ||
        (width != 1 && width != 2 && width != 4 && width != 8)) return 0;
    const uint64_t mask = width == 8 ? UINT64_MAX : ((UINT64_C(1) << (width * 8)) - 1);
    if (delta & ~mask) return 0;
    uint32_t count = 0;
    for (uint32_t i = 0; i + width <= length; i += width) {
        uint64_t before = 0, after = 0;
        memcpy(&before, old_bytes + i, width);
        memcpy(&after, new_bytes + i, width);
        if (((before ^ after) & mask) == delta) {
            offsets[count++] = i;
            if (count == capacity) break;
        }
    }
    return count;
}
