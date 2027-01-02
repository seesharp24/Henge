#ifndef HENGE_PIXEL_SCROLL_H
#define HENGE_PIXEL_SCROLL_H

#include <stdint.h>

/* Private iPad -> Mac stream. Both builds are little-endian arm64. One byte of credit
   ('S') asks for a batch. 'T' checks for input before a short coast. No unsolicited output can accumulate in a socket while the
   Mac is stalled. A credit can sleep until input or the idle connectivity check. */
#define HV_PIXEL_PATH "/.henge/scroll-v1"
#define HV_PIXEL_UPGRADE "henge-scroll-v1"
#define HV_PIXEL_HELLO "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " HV_PIXEL_UPGRADE "\r\n\r\n"
#define HV_PIXEL_CAP 128
#define HV_PIXEL_STALE_US 75000
#define HV_PIXEL_TICK_US 33333

typedef struct {
    uint64_t seq;
    uint64_t sample_us; /* device uptime, or arrival if the device supplied no stamp */
    uint64_t arrival_us;
    uint32_t source; /* attachment number, never a device identifier */
    float dx, dy, scale;
} HvPixelSample;

typedef struct {
    uint64_t sent_us, held_us;
    uint32_t count, lost;
} HvPixelHeader;

_Static_assert(sizeof(HvPixelSample) == 40 && sizeof(HvPixelHeader) == 24, "scroll wire layout");

void hv_pixel_reset(unsigned long session);
void hv_pixel_enable(int enabled);
int hv_pixel_ready(void);
int hv_pixel_push(uint32_t source, float dx, float dy, float scale, double timestamp);
int hv_pixel_serve(int fd, unsigned long session);
uint32_t hv_pixel_stats(uint64_t *samples, uint64_t *lost, uint64_t *batches);

#endif
