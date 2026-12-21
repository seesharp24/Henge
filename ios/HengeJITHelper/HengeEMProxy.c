// SPDX-License-Identifier: GPL-2.0-or-later
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include "HengeEMProxy.h"
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

// Rust owns its UDP socket and worker. 0 = started, 1 = in use, -1 = error.
extern int32_t henge_wg_start(void);
extern void henge_wg_stop(void);

#define EMP_CLIENT 0x0a07000au  // 10.7.0.10, standard Loopback/SideStore profile
#define EMP_DEVICE 0x0a070001u  // 10.7.0.1

static unsigned profile_index(void) {
    struct ifaddrs *all = NULL;
    unsigned idx = 0;
    if (getifaddrs(&all) != 0) return 0;
    for (const struct ifaddrs *p = all; p; p = p->ifa_next) {
        if (!p->ifa_addr || !p->ifa_name || !(p->ifa_flags & IFF_UP) ||
            p->ifa_addr->sa_family != AF_INET || strncmp(p->ifa_name, "utun", 4)) continue;
        if (ntohl(((const struct sockaddr_in *)p->ifa_addr)->sin_addr.s_addr) == EMP_CLIENT) {
            idx = if_nametoindex(p->ifa_name);
            break;
        }
    }
    freeifaddrs(all);
    return idx;
}

// Send a random datagram to our own ephemeral port through the VPN. The
// connected socket only accepts a reply from that IP and port. No pairing
// bytes, developer-service connections or probes of unrelated hosts.
static bool echo_once(unsigned index, int wait_ms) {
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return false;
    bool ok = false;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
#ifdef __APPLE__
    addr.sin_len = sizeof(addr);
    if (setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index))) goto done;
#else
    (void)index;
#endif
    addr.sin_addr.s_addr = htonl(EMP_CLIENT);
    socklen_t size = sizeof(addr);
    if (bind(fd, (struct sockaddr *)&addr, size) ||
        getsockname(fd, (struct sockaddr *)&addr, &size)) goto done;
    addr.sin_addr.s_addr = htonl(EMP_DEVICE);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) goto done;
    uint8_t challenge[16], reply[17];
    arc4random_buf(challenge, sizeof(challenge));
    if (send(fd, challenge, sizeof(challenge), MSG_DONTWAIT) != (ssize_t)sizeof(challenge)) goto done;
    struct pollfd p = { .fd = fd, .events = POLLIN };
    if (poll(&p, 1, wait_ms) > 0 && (p.revents & POLLIN) &&
        recv(fd, reply, sizeof(reply), MSG_DONTWAIT) == (ssize_t)sizeof(challenge))
        ok = memcmp(challenge, reply, sizeof(challenge)) == 0;
done:
    close(fd);
    return ok;
}

static void backoff(void) {
    const struct timespec delay = {0, 75000000};
    (void)nanosleep(&delay, NULL);
}

// Only the stock WireGuard route needs an EMProxy. Bind before sending a probe
// so a fresh WireGuard handshake isn't lost while the endpoint is still down.
// A busy port is never stolen. Recheck in case SideStore is just releasing it.
static HengeEMProxySession acquire(unsigned index,
                                  int32_t (*start)(void),
                                  bool (*probe)(unsigned, int),
                                  void (*pause_between)(void)) {
    if (!index) return (HengeEMProxySession){false, true, "other route; original helper"};
    bool owned = false;
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (!owned) {
            int32_t rc = start();
            if (rc < 0) return (HengeEMProxySession){false, false, "could not start the loopback endpoint"};
            owned = rc == 0;
        }
        if (probe(index, 250))
            return (HengeEMProxySession){owned, true, owned ? "internal ready" : "external ready"};
        if (attempt < 19) pause_between();
    }
    return (HengeEMProxySession){owned, false, owned ? "no reply through WireGuard" :
        "port 51820 is occupied and the existing proxy did not reply"};
}

HengeEMProxySession henge_emproxy_begin(void) {
    return acquire(profile_index(), henge_wg_start, echo_once, backoff);
}

void henge_emproxy_end(HengeEMProxySession session) {
    if (session.owned) henge_wg_stop();
}
