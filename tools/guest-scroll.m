// Guest only. No input monitoring. The only output is a two-axis pixel scroll.
#include "guest-scroll.h"
#include <CoreGraphics/CoreGraphics.h>
#include <dispatch/dispatch.h>
#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/tcp.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "share.h"

static void stopMotion(HengePixel *p) {
    p->last_sample = p->last_arrival = p->last_motion = 0;
    p->streak = p->coast = 0;
    p->frac[0] = p->frac[1] = p->velocity[0] = p->velocity[1] = 0;
}

/* GameController reports both devices as mice. Sparse deltas need a usable
   first notch. A sustained swipe can accelerate, with a hard limit on travel
   per output interval. No motion debt survives clipping or a reversal. */
int hengePixelBatch(HengePixel *p, const HvPixelHeader *h, const HvPixelSample *samples,
                    uint64_t requested, uint64_t received, HengeScrollStep *step) {
    *step = (HengeScrollStep){0};
    if (h->count > HV_PIXEL_CAP || received < requested || h->held_us > h->sent_us) return 0;
    uint64_t elapsed = received - requested;
    /* Subtract only the time spent parked in the iPad's input wait. Include
       both network legs and the time spent waiting for the guest to run. */
    uint64_t transit = elapsed > h->held_us ? elapsed - h->held_us : 0;
    double sum[2] = {0};
    int moved = 0;
    if (h->lost || transit > HV_PIXEL_STALE_US) stopMotion(p);
    for (unsigned i = 0; i < h->count; i++) {
        const HvPixelSample *s = &samples[i];
        if (!s->source || !s->seq || s->seq <= p->sequence || s->sample_us > s->arrival_us ||
            s->arrival_us > h->sent_us || !isfinite(s->dx) || !isfinite(s->dy) ||
            !isfinite(s->scale) || !s->scale || fabsf(s->scale) > 5.01f) return 0;
        int gap = p->sequence && s->seq != p->sequence + 1;
        if (p->sequence) p->missing += s->seq - p->sequence - 1;
        else p->missing += h->lost;
        p->sequence = s->seq;
        p->received++;
        if (gap || s->source != p->source) {
            stopMotion(p);
            sum[0] = sum[1] = 0;
            p->source = s->source;
        }
        if (transit > HV_PIXEL_STALE_US || h->sent_us - s->sample_us > HV_PIXEL_STALE_US - transit) {
            p->stale++;
            stopMotion(p);
            continue;
        }
        /* An axis returning to zero is common between samples of a swipe. */
        if (s->dx == 0 && s->dy == 0) continue;
        uint64_t dt = s->sample_us >= p->last_sample ? s->sample_us - p->last_sample : 0;
        if (!p->last_sample || dt >= 95000 || s->arrival_us - p->last_arrival >= 95000) {
            stopMotion(p);
            p->resets++;
        }
        int sparse = !p->last_sample || dt >= 60000;
        double delta[2] = {-(double)s->dx * s->scale, -(double)s->dy * s->scale};
        double amount = fmax(fabs(delta[0]), fabs(delta[1]));
        double gain = sparse ? 10 : 6 + 3 * fmin(1, amount * 3500 / fmax(8000, dt));
        for (int k = 0; k < 2; k++) {
            if (delta[k] == 0) continue;
            double d = delta[k] * gain;
            if (sum[k] * d < 0 || p->velocity[k] * d < 0) {
                sum[k] = p->velocity[k] = p->frac[k] = 0;
                p->streak = 0;
            }
            sum[k] += d;
            double speed = copysign(fmin(1500, fabs(d) * 1e6 / fmax(8000, dt)), d);
            p->velocity[k] = sparse ? 0 : p->velocity[k] * 0.55 + speed * 0.45;
        }
        p->streak = sparse ? 1 : p->streak + 1;
        p->last_sample = s->sample_us;
        p->last_arrival = s->arrival_us;
        p->last_motion = received - (h->sent_us - s->sample_us + transit);
        moved = 1;
    }
    /* The OS may have supplied its own deceleration. Only a short, fast
       continuous gesture earns a small tail. Check for new input every tick. */
    if (moved) {
        for (int k = 0; k < 2; k++) {
            if (!sum[k]) p->velocity[k] = 0;
        }
        p->coast = p->streak >= 4 && fmax(fabs(p->velocity[0]), fabs(p->velocity[1])) > 400 ? 3 : 0;
    } else if (p->coast) {
        uint64_t age = received - p->last_motion;
        if (age >= 115000) stopMotion(p);
        else if (age >= 45000) {
            for (int k = 0; k < 2; k++) {
                sum[k] = p->velocity[k] * 0.010;
                p->velocity[k] *= 0.45;
            }
        }
        if (p->coast) p->coast--;
    }
    double peak = fmax(fabs(sum[0]), fabs(sum[1]));
    double factor = peak > 64 ? 64 / peak : 1;
    if (factor < 1) p->clipped++;
    for (int k = 0; k < 2; k++) {
        if (!sum[k]) continue;
        double v = fmax(-64, fmin(64, sum[k] * factor + p->frac[k]));
        int out = (int)round(v);
        p->frac[k] = v - out;
        if (k) step->y = out; else step->x = out;
    }
    return 1;
}

static uint64_t uptime(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000; }
static int exactly(int fd, void *data, size_t len) {
    char *p = data;
    while (len) {
        ssize_t got = recv(fd, p, len, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return 0;
        len -= (size_t)got;
        p += got;
    }
    return 1;
}

static _Atomic int running, connected;
static _Atomic uint64_t receivedCount, staleCount, clippedCount;

static void publishStats(const HengePixel *p) {
    atomic_store(&receivedCount, p->received);
    atomic_store(&staleCount, p->stale);
    atomic_store(&clippedCount, p->clipped);
}

void hengePixelStats(uint64_t *received, uint64_t *stale, uint64_t *clipped) {
    *received = atomic_load(&receivedCount);
    *stale = atomic_load(&staleCount);
    *clipped = atomic_load(&clippedCount);
}

int hengePixelStream(int fd, HengeScrollOutput output, void *context) {
    static const char get[] = "GET " HV_PIXEL_PATH " HTTP/1.1\r\nHost: " HV_SHARE_ADDR
        "\r\nX-Henge-Helper: " HENGE_HELPER_VERSION "\r\nConnection: Upgrade\r\nUpgrade: " HV_PIXEL_UPGRADE "\r\n\r\n";
    char reply[sizeof(HV_PIXEL_HELLO) - 1];
    if (send(fd, get, sizeof get - 1, 0) != sizeof get - 1 ||
        !exactly(fd, reply, sizeof reply) || memcmp(reply, HV_PIXEL_HELLO, sizeof reply)) return 0;
    HengePixel p = {0};
    publishStats(&p);
    atomic_store(&connected, 1);
    for (;;) {
        uint64_t before = uptime();
        HvPixelHeader h;
        HvPixelSample samples[HV_PIXEL_CAP];
        if (send(fd, p.coast ? "T" : "S", 1, 0) != 1 || !exactly(fd, &h, sizeof h) ||
            h.count > HV_PIXEL_CAP || !exactly(fd, samples, h.count * sizeof *samples)) break;
        uint64_t now = uptime();
        HengeScrollStep step;
        if (!hengePixelBatch(&p, &h, samples, before, now, &step)) break;
        publishStats(&p);
        if (!output(step, context)) break;
        /* Don't poll when idle. Only delay before the next pull if we sent
           movement or still need to evaluate the end of a fast gesture. */
        if (step.x || step.y || p.coast) {
            uint64_t spent = uptime() - now;
            if (spent < HV_PIXEL_TICK_US) usleep((useconds_t)(HV_PIXEL_TICK_US - spent));
        }
    }
    atomic_store(&connected, 0);
    return 1;
}

static int postScroll(HengeScrollStep step, void *context) {
    (void)context;
    if (!CGPreflightPostEventAccess()) return 0;
    if (!step.x && !step.y) return 1;
    CGEventRef event = CGEventCreateScrollWheelEvent(NULL, kCGScrollEventUnitPixel, 2, step.y, step.x);
    if (!event) return 0;
    CGEventPost(kCGSessionEventTap, event);
    CFRelease(event);
    return 1;
}

int hengePixelConnected(void) { return atomic_load(&connected); }

/* Called by the existing menu app only when requested by Henge. Never prompt
   from a network callback. Permission requests require a local menu click. */
void hengePixelConnectIfNeeded(void) {
    if (atomic_load(&running) || !CGPreflightPostEventAccess() || atomic_exchange(&running, 1)) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            int on = 1;
            struct timeval timeout = {.tv_sec = 25};
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
            struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(80)};
            inet_pton(AF_INET, HV_SHARE_ADDR, &address.sin_addr);
            if (!connect(fd, (struct sockaddr *)&address, sizeof address)) hengePixelStream(fd, postScroll, NULL);
            close(fd);
        }
        atomic_store(&running, 0);
    });
}
