// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef HENGE_PVG_STORE_H
#define HENGE_PVG_STORE_H
#include <stdint.h>
#include <string.h>

/* Trial for the three 8-byte render records isolated by henge-store.sh.
   Tags are measured. Word order is still provisional. Never treat a guest
   value as an array subscript or send an unchecked enum to Metal. */
enum { HVST_COLOR = 102, HVST_DEPTH = 105, HVST_STENCIL = 120 };
enum { HVST_DISCARD = 0, HVST_STORE = 1, HVST_RESOLVE = 2, HVST_BOTH = 3 };
typedef struct {
    unsigned bound, pending, can_store, can_resolve;
} HvStoreTarget;
typedef struct {
    unsigned slot, action, fallback;
} HvStoreChoice;

/* Only the low eight slots are colors. Slots 8 and 9 are local identifiers. */
static inline int hvst_allowed(HvStoreTarget t, uint32_t action) {
    return t.bound && action <= HVST_BOTH &&
        (!(action & HVST_STORE) || t.can_store) &&
        (!(action & HVST_RESOLVE) || t.can_resolve);
}

static inline int hvst_choose(uint32_t tag, const uint8_t *bytes, uint32_t length,
                             const HvStoreTarget slots[10], HvStoreChoice *out) {
    if (!bytes || length != 8 || !slots || !out) return 0;
    unsigned first, end;
    if (tag == HVST_COLOR) first = 0, end = 8;
    else if (tag == HVST_DEPTH) first = 8, end = 9;
    else if (tag == HVST_STENCIL) first = 9, end = 10;
    else return 0;

    uint32_t w[2];
    memcpy(w, bytes, sizeof w);
    /* Color looks like index + action in some order. Depth and stencil
       have no API index: accept a small zero-extended action in either word.
       If both interpretations identify different live color targets, prefer
       a unique deferred one. Otherwise do not guess an MRT index. */
    unsigned matches = 0, deferred = 0, pending = 0, pending_slot = 0;
    HvStoreChoice choice = {0}, late = {0};
    for (unsigned i = first; i < end; ++i) {
        if (!slots[i].bound) continue;
        if (slots[i].pending) { ++pending; pending_slot = i; }
        uint32_t key = tag == HVST_COLOR ? i : 0;
        if (w[0] != key && w[1] != key) continue;
        uint32_t action = w[0] == key ? w[1] : w[0];
        if (!hvst_allowed(slots[i], action)) continue;
        choice = (HvStoreChoice){ i, action, 0 };
        ++matches;
        if (slots[i].pending) { late = choice; ++deferred; }
    }
    if (deferred == 1) { *out = late; return 1; }
    if (matches == 1) { *out = choice; return 1; }
    if (matches || pending != 1) return 0;

    /* Unrecognized encoding. Only rescue one explicitly unknown attachment.
       No override of fixed actions. For color MSAA prefer a valid resolve.
       A depth or stencil resolve needs its own filter, so avoid guessing it. */
    HvStoreTarget t = slots[pending_slot];
    if (tag != HVST_COLOR && t.can_resolve) return 0;
    unsigned action = t.can_resolve ? HVST_RESOLVE : HVST_STORE;
    if (!hvst_allowed(t, action)) return 0;
    *out = (HvStoreChoice){ pending_slot, action, 1 };
    return 1;
}
#endif
