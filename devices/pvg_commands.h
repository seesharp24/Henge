// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef HENGE_PVG_COMMANDS_H
#define HENGE_PVG_COMMANDS_H
#include <stdint.h>
#include <string.h>

/* macOS 26.6.2 captures. These are the bytes after the record header.
   The indirect arguments themselves stay on the GPU. */
enum { HV5_DRAW = 16, HV5_VISIBILITY = 132, HV5_DISPATCH = 201 };
typedef struct {
    uint64_t offset, x, y, z;
    uint32_t ref, value;
} Hv5Command;

static inline int hv5_decode(uint32_t tag, const void *data, uint32_t n, Hv5Command *out) {
    if (!data || !out) return 0;
    const uint8_t *p = data;
    Hv5Command c = {0};
    if (tag == HV5_DRAW && n == 16) {
        memcpy(&c.offset, p, 8);
        memcpy(&c.ref, p+8, 4);
        memcpy(&c.value, p+12, 4);  /* primitive */
        if (!c.ref || c.value > 4 || (c.offset & 3u)) return 0;
    } else if (tag == HV5_DISPATCH && n == 36) {
        memcpy(&c.x, p, 8);
        memcpy(&c.y, p+8, 8);
        memcpy(&c.z, p+16, 8);
        memcpy(&c.offset, p+24, 8);
        memcpy(&c.ref, p+32, 4);
        if (!c.ref || !c.x || !c.y || !c.z || (c.offset & 3u)) return 0;
    } else if (tag == HV5_VISIBILITY && n == 16) {
        uint64_t mode;
        memcpy(&c.offset, p, 8);
        memcpy(&mode, p+8, 8);
        if (mode > 2 || (c.offset & 7u)) return 0;
        c.value = (uint32_t)mode;
    } else return 0;
    *out = c;
    return 1;
}
static inline int hv5_fits(uint64_t length, uint64_t offset, uint64_t need) {
    return need && offset <= length && need <= length - offset;
}
static inline int hv5_group(Hv5Command c, uint64_t x, uint64_t y, uint64_t z, uint64_t limit) {
    return c.x && c.y && c.z && c.x <= x && c.y <= y && c.z <= z &&
           c.z <= limit / c.x / c.y;
}

/* Only compare the small metadata prefix of a Metal library. A different
   length or prefix proves that a slot changed. Equal prefixes alone cannot
   prove that a complete library is identical. Do not invalidate on I/O errors. */
enum { HV5_PREFIX = 384 };
static inline uint32_t hv5_prefix_size(uint64_t address, uint32_t length) {
    uint32_t n = length < HV5_PREFIX ? length : HV5_PREFIX;
    if (!address || n < 16 || address > UINT64_MAX - n) return 0;
    return n;
}
#endif
