/* Malory native numeric comparison for Eden's verified HostMemory backing.
 * GPL-3.0-or-later. The caller supplies two equally sized, aligned windows.
 * This helper is read-only and never attaches to or modifies the emulator.
 */
#include <stdint.h>
#include <string.h>
#include <math.h>

static uint64_t bits_at(const uint8_t *p, unsigned width) {
    uint64_t value = 0;
    memcpy(&value, p, width);
    return value;
}

/* type: 0 unsigned, 1 f32, 2 f64. mode: 0 exact, 1 changed,
 * 2 unchanged, 3 increased, 4 decreased. Returns all matching byte offsets.
 * Caller must provide at least length/width output entries.
 */
uint32_t rp_eden_compare(const uint8_t *old, const uint8_t *now,
                         uint32_t length, uint32_t width, uint32_t type,
                         uint32_t mode, uint64_t target,
                         uint32_t *positions, uint32_t capacity) {
    if (!old || !now || !positions || !width || length % width ||
        (width != 1 && width != 2 && width != 4 && width != 8) ||
        (type == 1 && width != 4) || (type == 2 && width != 8) ||
        type > 2 || mode > 4 || capacity < length / width) return 0;
    uint32_t count = 0;
    for (uint32_t at = 0; at < length; at += width) {
        uint64_t a = bits_at(old + at, width);
        uint64_t b = bits_at(now + at, width);
        int equal, greater, less;
        if (type == 1) {
            uint32_t ai=(uint32_t)a, bi=(uint32_t)b, ti=(uint32_t)target;
            float x, y, t;
            memcpy(&x,&ai,4); memcpy(&y,&bi,4); memcpy(&t,&ti,4);
            equal = (mode == 0) ? (y == t) : (y == x);
            greater = y > x; less = y < x;
        } else if (type == 2) {
            double x, y, t;
            memcpy(&x,&a,8); memcpy(&y,&b,8); memcpy(&t,&target,8);
            equal = (mode == 0) ? (y == t) : (y == x);
            greater = y > x; less = y < x;
        } else {
            equal = (mode == 0) ? (b == target) : (b == a);
            greater = b > a; less = b < a;
        }
        int match = mode == 0 ? equal : mode == 1 ? !equal :
                    mode == 2 ? equal : mode == 3 ? greater : less;
        if (match) positions[count++] = at;
    }
    return count;
}
