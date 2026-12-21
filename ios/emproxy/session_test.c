// SPDX-License-Identifier: GPL-2.0-or-later
// Standalone test for the helper's serial request policy. Simulated endpoint
// and VPN, no access to device services. The Rust tests cover real UDP I/O.
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include <assert.h>
#include <stdio.h>
#include "../HengeJITHelper/HengeEMProxy.c"
static int occupied, fail, replies_at, starts, stops, probes, waits;
int32_t henge_wg_start(void) {
    ++starts;
    return fail ? -1 : (starts <= occupied);
}
void henge_wg_stop(void) { ++stops; }
static bool probe(unsigned idx, int timeout) {
    assert(idx == 7 && timeout == 250);
    return ++probes >= replies_at;
}
static void delay(void) { ++waits; }
static HengeEMProxySession test(int busy, int failed, int reply_at) {
    occupied = busy; fail = failed; replies_at = reply_at;
    starts = stops = probes = waits = 0;
    HengeEMProxySession s = acquire(7, henge_wg_start, probe, delay);
    assert(stops == 0);
    henge_emproxy_end(s);
    return s;
}
int main(void) {
    HengeEMProxySession s = acquire(0, henge_wg_start, probe, delay);
    henge_emproxy_end(s);
    assert(!s.owned && s.ready && !starts && !stops && !probes);
    s = test(0, 0, 1);
    assert(s.owned && s.ready && starts == 1 && stops == 1 && !waits);
    s = test(0, 0, 4);
    assert(s.owned && s.ready && starts == 1 && probes == 4 && waits == 3 && stops == 1);
    s = test(20, 0, 1);
    assert(!s.owned && s.ready && starts == 1 && !stops);
    s = test(2, 0, 5);
    assert(s.owned && s.ready && starts == 3 && probes == 5 && stops == 1);
    s = test(20, 0, 99);
    assert(!s.owned && !s.ready && starts == 20 && probes == 20 && !stops && waits == 19);
    s = test(0, 0, 99);
    assert(s.owned && !s.ready && starts == 1 && probes == 20 && stops == 1 && waits == 19);
    s = test(0, 1, 1);
    assert(!s.owned && !s.ready && starts == 1 && !probes && !stops && !waits);
    puts("EMProxy PASS: 8 session and cleanup cases.");
    return 0;
}
