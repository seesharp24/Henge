#include "pixel_scroll.h"
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>

/* Independent of the shared folder and clipboard locks. No network writes, sleeps
   or allocations in the callback. At saturation keep the newest 128 records. */
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static struct {
    unsigned long session;
    int enabled, fd, ready;
    uint64_t seq, dropped, batches;
    uint64_t rate_start, rate_last;
    uint32_t rate_source, rate_count, rate;
    unsigned head, count, lost;
    HvPixelSample ring[HV_PIXEL_CAP];
} state = {.fd = -1};

static uint64_t now_us(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000; }

static void disconnect_locked(void) {
    if (state.fd >= 0) shutdown(state.fd, SHUT_RDWR); /* share.c owns close */
    state.fd = -1;
    state.ready = 0;
    state.head = state.count = state.lost = 0;
    state.rate_start = state.rate_last = 0;
    state.rate = 0;
    pthread_cond_broadcast(&changed);
}

void hv_pixel_reset(unsigned long session) {
    pthread_mutex_lock(&mu);
    disconnect_locked();
    state.session = session;
    state.seq = state.batches = state.dropped = 0;
    pthread_mutex_unlock(&mu);
}

void hv_pixel_enable(int enabled) {
    pthread_mutex_lock(&mu);
    if (!enabled) disconnect_locked();
    state.enabled = !!enabled;
    pthread_mutex_unlock(&mu);
}

static int ready_locked(void) {
    if (!state.ready) return 0;
    char c;
    ssize_t n = recv(state.fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
    if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) disconnect_locked();
    return state.ready;
}

int hv_pixel_ready(void) {
    pthread_mutex_lock(&mu);
    int ready = ready_locked();
    pthread_mutex_unlock(&mu);
    return ready;
}

uint32_t hv_pixel_stats(uint64_t *samples, uint64_t *lost, uint64_t *batches) {
    pthread_mutex_lock(&mu);
    *samples = state.seq;
    *lost = state.dropped;
    *batches = state.batches;
    uint32_t rate = state.rate;
    pthread_mutex_unlock(&mu);
    return rate;
}

int hv_pixel_push(uint32_t source, float dx, float dy, float scale, double timestamp) {
    if (!source || !isfinite(dx) || !isfinite(dy) || !isfinite(scale) || fabsf(scale) > 5.01f || !scale) return 0;
    uint64_t now = now_us();
    uint64_t stamp = isfinite(timestamp) && timestamp > 0 && timestamp <= now / 1e6 ? (uint64_t)(timestamp * 1e6) : now;
    pthread_mutex_lock(&mu);
    if (!ready_locked()) {
        pthread_mutex_unlock(&mu);
        return 0;
    }
    /* Nonzero axis callbacks in a continuous quarter-second window. This
       measures delivery on our queue, including any batching by iPadOS. */
    if (dx || dy) {
        if (state.rate_source != source || now - state.rate_last > 100000) {
            state.rate_source = source;
            state.rate_start = now;
            state.rate_count = state.rate = 0;
        } else {
            state.rate_count++;
        }
        if (now - state.rate_start >= 250000) {
            state.rate = state.rate_count * 1000000ULL / (now - state.rate_start);
            state.rate_start = now;
            state.rate_count = 0;
        }
        state.rate_last = now;
    }
    if (state.count == HV_PIXEL_CAP) {
        state.head = (state.head + 1) % HV_PIXEL_CAP;
        state.count--;
        state.dropped++;
        state.lost++;
    }
    unsigned index = (state.head + state.count) % HV_PIXEL_CAP;
    state.ring[index] = (HvPixelSample){++state.seq, stamp, now, source, dx, dy, scale};
    if (state.count++ == 0) pthread_cond_signal(&changed);
    pthread_mutex_unlock(&mu);
    return 1;
}

static int send_all(int fd, const void *bytes, size_t count) {
    const char *p = bytes;
    while (count) {
        ssize_t n = send(fd, p, count, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        count -= (size_t)n;
    }
    return 0;
}

int hv_pixel_serve(int fd, unsigned long session) {
    pthread_mutex_lock(&mu);
    /* The existing client might have exited during a pending long wait. */
    ready_locked();
    if (!state.enabled || state.session != session || state.fd != -1) {
        pthread_mutex_unlock(&mu);
        return -1;
    }
    state.fd = fd;
    pthread_mutex_unlock(&mu);
    struct timeval timeout = {.tv_sec = 3};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    if (send_all(fd, HV_PIXEL_HELLO, sizeof(HV_PIXEL_HELLO) - 1)) goto done;
    for (;;) {
        char credit;
        if (recv(fd, &credit, 1, 0) != 1 || (credit != 'S' && credit != 'T')) break;
        uint64_t began = now_us();
        pthread_mutex_lock(&mu);
        if (state.fd != fd) { pthread_mutex_unlock(&mu); break; }
        state.ready = 1;
        while (credit == 'S' && !state.count && state.fd == fd) {
            struct timespec timeout = {.tv_sec = 20};
            if (pthread_cond_timedwait_relative_np(&changed, &mu, &timeout)) break;
        }
        if (state.fd != fd) { pthread_mutex_unlock(&mu); break; }
        struct { HvPixelHeader h; HvPixelSample samples[HV_PIXEL_CAP]; } packet;
        packet.h = (HvPixelHeader){.count = state.count, .lost = state.lost};
        for (unsigned i = 0; i < state.count; ++i)
            packet.samples[i] = state.ring[(state.head + i) % HV_PIXEL_CAP];
        if (state.count) state.batches++;
        state.head = state.count = state.lost = 0;
        packet.h.sent_us = now_us();
        packet.h.held_us = packet.h.sent_us - began;
        pthread_mutex_unlock(&mu);
        if (send_all(fd, &packet, sizeof packet.h + packet.h.count * sizeof packet.samples[0])) break;
    }
done:
    pthread_mutex_lock(&mu);
    if (state.fd == fd) disconnect_locked();
    pthread_mutex_unlock(&mu);
    return 0;
}
