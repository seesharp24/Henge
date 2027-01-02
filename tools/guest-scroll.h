#ifndef HENGE_GUEST_SCROLL_H
#define HENGE_GUEST_SCROLL_H

#include "pixel_scroll.h"

typedef struct {
    uint64_t sequence, last_sample, last_arrival, last_motion;
    uint32_t source, streak;
    double frac[2], velocity[2];
    int coast;
    uint64_t received, stale, missing, clipped, resets;
} HengePixel;

typedef struct { int x, y; } HengeScrollStep;

/* Both clocks are monotonic, but their epochs differ. All times are microseconds. */
int hengePixelBatch(HengePixel *p, const HvPixelHeader *h, const HvPixelSample *samples,
                    uint64_t requested, uint64_t received, HengeScrollStep *step);

typedef int (*HengeScrollOutput)(HengeScrollStep step, void *context);
int hengePixelStream(int fd, HengeScrollOutput output, void *context);
void hengePixelConnectIfNeeded(void);
int hengePixelConnected(void);
void hengePixelStats(uint64_t *received, uint64_t *stale, uint64_t *clipped);
#endif
