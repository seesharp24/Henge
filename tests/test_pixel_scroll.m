/* Real share server and guest reader, isolated socket, no permission checks or CGEventPost. */
#include "guest-scroll.h"
#include "share.h"
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static int checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static HvPixelSample sample(uint64_t seq, uint64_t stamp, float x, float y) {
    return (HvPixelSample){seq, stamp, stamp, 1, x, y, 1};
}

static void motion(void) {
    HengePixel p = {0};
    HengeScrollStep step;
    uint64_t t = 5000000;
    HvPixelHeader h = {t, 4000000, 1, 0};
    HvPixelSample a[4] = {sample(1, t, 0, 1)};
    // Separate clock epochs. A parked request does not age a fresh notch.
    CHECK(hengePixelBatch(&p, &h, a, 0, 4001000, &step) && step.x == 0 && step.y == -10 && !p.coast);
    h.held_us = 0;
    h.sent_us = t += 110000;
    a[0] = sample(2, t, 1, 0);
    a[0].scale = -2;
    CHECK(hengePixelBatch(&p, &h, a, t, t, &step) && step.x == 20 && step.y == 0);
    h.sent_us = t += 110000;
    a[0] = sample(3, t, 50, 100);
    CHECK(hengePixelBatch(&p, &h, a, t, t, &step) && step.x == -32 && step.y == -64 && p.clipped == 1);
    h.count = 0;
    CHECK(hengePixelBatch(&p, &h, a, t, t + 33333, &step) && !step.x && !step.y);
    h.count = 1;
    h.sent_us = t += 110000;
    a[0] = sample(4, t, 0, 100);
    CHECK(hengePixelBatch(&p, &h, a, t, t + 300000, &step) && !step.y && p.stale == 1);
    a[0] = sample(5, t - 80000, 0, 100);
    a[0].arrival_us = t;
    a[1] = sample(6, t, 0, -1);
    h.count = 2;
    CHECK(hengePixelBatch(&p, &h, a, t, t, &step) && step.y == 10 && p.stale == 2);
    // A burst of distinct callbacks at 120 Hz. Follow with a reversal during the tail.
    h.count = 4;
    for (int i = 0; i < 4; i++) a[i] = sample(i + 7, t += 8333, 0, -4);
    h.sent_us = t;
    CHECK(hengePixelBatch(&p, &h, a, t, t, &step) && step.y == 64 && p.coast);
    h.count = 1;
    h.sent_us = t += 33000;
    a[0] = sample(11, t, 0, 1);
    CHECK(hengePixelBatch(&p, &h, a, t, t, &step) && step.y < 0 && !p.coast);
    // Old device and missing observations cannot drive the new device.
    h.count = 2;
    a[0] = sample(12, t, 0, -50);
    a[1] = sample(13, t, 1, 0);
    a[1].source = 2;
    CHECK(hengePixelBatch(&p, &h, a, t, t, &step) && step.x == -10 && !step.y);
    h.count = 1;
    h.lost = 12;
    a[0] = sample(26, t, 0, 1);
    a[0].source = 2;
    CHECK(hengePixelBatch(&p, &h, a, t, t, &step) && step.y == -10 && p.missing == 12);
    CHECK(!hengePixelBatch(&p, &h, a, t, t, &step)); // duplicate
    a[0] = sample(27, t, NAN, 1);
    CHECK(!hengePixelBatch(&p, &h, a, t, t, &step));
    a[0] = sample(27, t + 1, 0, 1);
    CHECK(!hengePixelBatch(&p, &h, a, t, t, &step));
    h.count = HV_PIXEL_CAP + 1;
    CHECK(!hengePixelBatch(&p, &h, a, t, t, &step));

    // Sustained diagonal input, then vertical only. No sideways drift in
    // the tail. Three quiet ticks end output even after a fast swipe.
    p = (HengePixel){0};
    h = (HvPixelHeader){.count = 4};
    for (int i = 0; i < 4; i++) a[i] = sample(i + 1, t += 8333, 2, 3);
    h.sent_us = t;
    CHECK(hengePixelBatch(&p, &h, a, t, t, &step) && step.x && step.y && p.coast);
    h.count = 1;
    a[0] = sample(5, t += 8333, 0, 3);
    h.sent_us = t;
    CHECK(hengePixelBatch(&p, &h, a, t, t, &step) && !step.x && step.y && p.coast);
    h.count = 0;
    for (int i = 1; i <= 4; i++) {
        h.sent_us = t += HV_PIXEL_TICK_US;
        CHECK(hengePixelBatch(&p, &h, a, t, t, &step) && !step.x);
        CHECK(i == 1 || i == 4 ? !step.y : step.y < 0);
    }
    CHECK(!p.coast);
    // A delay at either end of the stream can make the combined age too old.
    h.count = 1;
    a[0] = sample(6, t - 40000, 0, 2);
    CHECK(hengePixelBatch(&p, &h, a, t, t + 40000, &step) && !step.y && p.stale == 1);
    a[0] = sample(7, t, 0, 1);
    a[0].source = 0;
    CHECK(!hengePixelBatch(&p, &h, a, t, t, &step));
}

static struct sockaddr_un addr = {.sun_family = AF_UNIX};
static int client(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0), on = 1;
    struct timeval tv = {.tv_sec = 3};
    CHECK(fd >= 0);
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
    return fd;
}

static void rejected(const char *extra, int code) {
    int fd = client();
    char data[512];
    int len = snprintf(data, sizeof data, "GET " HV_PIXEL_PATH " HTTP/1.1\r\nHost: " HV_SHARE_ADDR "\r\n%s\r\n", extra);
    CHECK(send(fd, data, len, 0) == len);
    CHECK(recv(fd, data, 12, MSG_WAITALL) == 12);
    data[12] = 0;
    CHECK(atoi(data + 9) == code);
    close(fd);
}

typedef struct {
    int fd, result;
    atomic_int frames, paused;
    HengeScrollStep steps[8];
} Sink;

static int capture(HengeScrollStep step, void *context) {
    Sink *sink = context;
    int i = atomic_load(&sink->frames);
    if (i >= 8) return 0;
    sink->steps[i] = step;
    atomic_store(&sink->frames, i + 1);
    while (atomic_load(&sink->paused)) usleep(1000);
    return 1;
}

static void *receive(void *context) {
    Sink *sink = context;
    sink->result = hengePixelStream(sink->fd, capture, sink);
    close(sink->fd);
    return NULL;
}

#define AWAIT(x) do { for (int n = 0; n < 1500 && !(x); n++) usleep(1000); CHECK(x); } while (0)
#define VALID "X-Henge-Helper: 1.test\r\nConnection: Upgrade\r\nUpgrade: " HV_PIXEL_UPGRADE "\r\n"

static void stream(void) {
    char folder[] = "/tmp/henge-scroll-XXXXXX";
    CHECK(mkdtemp(folder));
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s/share.sock", folder);
    hv_share_reset_session();
    hv_share_set_helper(NULL, "1.test");
    CHECK(hv_share_start(folder, addr.sun_path, NULL, NULL, NULL) == 0);
    rejected(VALID, 409);
    CHECK(!hv_pixel_push(1, 0, 1, 1, 0));
    hv_pixel_enable(1);
    CHECK(!hv_pixel_push(1, 0, 1, 1, 0));
    rejected("X-Henge-Helper: 1.old\r\nConnection: Upgrade\r\nUpgrade: " HV_PIXEL_UPGRADE "\r\n", 400);
    rejected("X-Henge-Helper: 1.test\r\n", 400);
    rejected(VALID "Content-Length: 1\r\n", 400);
    Sink sink = {.fd = client(), .paused = 1};
    pthread_t reader;
    CHECK(!pthread_create(&reader, NULL, receive, &sink));
    AWAIT(hv_pixel_ready() && hengePixelConnected());
    rejected(VALID, 409);
    CHECK(!hv_pixel_push(1, NAN, 0, 1, 0));
    CHECK(hv_pixel_push(1, 0, 1, 1, 0));
    AWAIT(atomic_load(&sink.frames) == 1);
    CHECK(sink.steps[0].y == -10);
    // Hold the consumer inside its callback. Flood, let old input expire, then
    // add one recent notch. The ring must retain the newest end of the burst.
    for (int i = 0; i < HV_PIXEL_CAP + 9; i++) CHECK(hv_pixel_push(1, 0, 30, 1, 0));
    usleep(125000);
    CHECK(hv_pixel_push(1, 0, -1, 1, 0));
    atomic_store(&sink.paused, 0);
    AWAIT(atomic_load(&sink.frames) == 2);
    CHECK(sink.steps[1].y == 10 && !sink.steps[1].x);
    uint64_t samples, dropped, batches;
    hv_pixel_stats(&samples, &dropped, &batches);
    CHECK(samples == HV_PIXEL_CAP + 11 && dropped == 10 && batches == 2);
    uint64_t received, stale, clipped;
    hengePixelStats(&received, &stale, &clipped);
    CHECK(received == HV_PIXEL_CAP + 1 && stale == HV_PIXEL_CAP - 1 && !clipped);
    usleep(80000);
    CHECK(atomic_load(&sink.frames) == 2);
    hv_pixel_enable(0);
    CHECK(!pthread_join(reader, NULL) && sink.result && !hengePixelConnected());
    CHECK(!hv_pixel_ready() && !hv_pixel_push(1, 0, 1, 1, 0));
    hv_pixel_enable(1);
    sink.fd = client();
    CHECK(!pthread_create(&reader, NULL, receive, &sink));
    AWAIT(hv_pixel_ready());
    atomic_store(&sink.paused, 1);
    for (int i = 0; i < 34; i++) {
        CHECK(hv_pixel_push(2, 0, 1, 1, 0));
        usleep(9000);
    }
    uint32_t rate = hv_pixel_stats(&samples, &dropped, &batches);
    CHECK(rate > 0 && rate < 200);
    hv_share_reset_session();
    atomic_store(&sink.paused, 0);
    CHECK(!pthread_join(reader, NULL) && !hv_pixel_ready());
    hv_pixel_stats(&samples, &dropped, &batches);
    CHECK(!samples && !dropped && !batches);
    // The helper can quit during an idle long poll. Recognize EOF on the
    // first input, without waiting for the 20-second idle check.
    sink.fd = client();
    CHECK(!pthread_create(&reader, NULL, receive, &sink));
    AWAIT(hv_pixel_ready());
    CHECK(!shutdown(sink.fd, SHUT_RDWR));
    CHECK(!pthread_join(reader, NULL));
    CHECK(!hv_pixel_push(1, 0, 1, 1, 0) && !hv_pixel_ready());
    sink.fd = client();
    CHECK(!pthread_create(&reader, NULL, receive, &sink));
    AWAIT(hv_pixel_ready());
    hv_pixel_enable(0);
    CHECK(!pthread_join(reader, NULL) && !hv_pixel_ready());
    CHECK(!unlink(addr.sun_path) && !rmdir(folder));
}

int main(void) {
    motion();
    stream();
    printf("pixel scroll: %d checks passed\n", checks);
    return 0;
}
