// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef HV_PVG_D32S8_H
#define HV_PVG_D32S8_H
#include <stdint.h>

typedef struct {
    uint32_t width, height, samples;
} HvD32S8Layout;

/* Experimental. Only the first 96 bytes of the 184-byte type 12 object
   are known. Limit this to the observed, single-level
   guest layout, with a separately verified depth + stencil binding. */
static inline int hv_pvg_d32s8_shape(uint32_t entry, const uint32_t p[24], HvD32S8Layout *out) {
    if (!p || !out || entry != ((184u << 8) | 12u)) return 0;
    const uint32_t w = p[15], h = p[16];
    if (!w || !h || w > 8192 || h > 8192 || p[17] != 1) return 0;
    if (p[3] != 0x00010001 || p[18] != 0x00010001 ||
        p[8] != 0x04010101 || p[23] != 0x01010101) return 0;
    if (p[1] || p[4] || p[5] || p[7] || p[9] || p[10] || p[12] ||
        p[14] || p[20] || p[22]) return 0;
    const uint32_t samples = p[13] == w * 4u ? 1u : p[13] == w * 8u ? 2u : p[13] == w * 16u ? 4u : 0u;
    if (!samples) return 0;
    const uint64_t plane = (uint64_t)p[13] * h;
    /* In the 257 x 129 capture, [11] is 132612 and [6,19,21] are 132624.
       Retain the original unpadded form too. Use 16-byte rounding only
       for the second plane boundary, never for dimensions or row bytes. */
    const uint64_t padded = (plane + 15u) & ~UINT64_C(15);
    const uint64_t boundary = p[6];
    if (p[11] != plane || (boundary != plane && boundary != padded) ||
        p[19] != boundary || p[21] != boundary) return 0;
    const uint64_t alloc = (boundary + plane + 16383) & ~UINT64_C(16383);
    if (p[0] != alloc || alloc > 256u * 1024u * 1024u) return 0;
    *out = (HvD32S8Layout){w, h, samples};
    return 1;
}
#endif
