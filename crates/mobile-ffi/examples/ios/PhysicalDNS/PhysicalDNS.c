#include "PhysicalDNS.h"
#include <arpa/inet.h>
#include <dns_sd.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <resolv.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

struct answers {
    char *out;
    size_t capacity;
    uint32_t index;
    int done;
};

static void append(struct answers *a, const struct sockaddr *addr) {
    char host[NI_MAXHOST];
    if (!addr || (addr->sa_family != AF_INET && addr->sa_family != AF_INET6)) return;
    if (getnameinfo(addr, addr->sa_len, host, sizeof(host), NULL, 0, NI_NUMERICHOST)) return;
    if (strchr(host, '%') || !strncmp(host, "198.19.", 7) || !strncmp(host, "127.", 4) ||
        !strcmp(host, "::1") || !strcmp(host, "0.0.0.0") || !strcmp(host, "::")) return;
    size_t used = strlen(a->out);
    if (used + strlen(host) + 2 <= a->capacity)
        snprintf(a->out + used, a->capacity - used, "%s\n", host);
}

void pagalink_nameservers(char *out, int capacity) {
    if (capacity < 1) return;
    *out = 0;
    struct __res_state state = {0};
    if (res_ninit(&state) != 0) return;
    union res_sockaddr_union servers[32] = {0};
    int n = res_getservers(&state, servers, 32);
    struct answers a = {out, (size_t)capacity, 0, 0};
    for (int i = 0; i < n && i < 32; ++i)
        append(&a, (const struct sockaddr *)&servers[i]);
    res_ndestroy(&state);
}

void pagalink_lan(uint32_t index, char *out, int capacity) {
    if (capacity < 1) return;
    *out = 0;
    struct ifaddrs *list;
    if (!index || getifaddrs(&list)) return;
    for (struct ifaddrs *i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || !i->ifa_netmask ||
            !(i->ifa_flags & IFF_UP) || i->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT) ||
            if_nametoindex(i->ifa_name) != index) continue;
        int family = i->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6) continue;
        size_t offset = family == AF_INET ? offsetof(struct sockaddr_in, sin_addr)
                                         : offsetof(struct sockaddr_in6, sin6_addr);
        size_t bytes = family == AF_INET ? 4 : 16;
        if (i->ifa_addr->sa_len < offset + bytes) continue;
        const uint8_t *addr = (const uint8_t *)i->ifa_addr + offset;
        const uint8_t *mask = (const uint8_t *)i->ifa_netmask;
        uint8_t network[16] = {0};
        int length = 0;
        for (size_t n = 0; n < bytes; ++n) {
            // Darwin masks can omit trailing zero octets.
            uint8_t m = offset + n < i->ifa_netmask->sa_len ? mask[offset + n] : 0;
            int bits = __builtin_popcount(m);
            if ((m && length != (int)n * 8) || m != (uint8_t)(0xff << (8 - bits))) {
                length = -1;
                break;
            }
            length += bits;
            network[n] = addr[n] & m;
        }
        if (family == AF_INET && (length < 8 || (network[0] == 169 && network[1] == 254))) continue;
        if (family == AF_INET6 && (length < 32 ||
            ((network[0] & 0xe0) != 0x20 && (network[0] & 0xfe) != 0xfc))) continue;
        char host[INET6_ADDRSTRLEN];
        if (!inet_ntop(family, network, host, sizeof(host))) continue;
        size_t used = strlen(out);
        if (used + strlen(host) + 6 <= (size_t)capacity)
            snprintf(out + used, capacity - used, "%s/%d\n", host, length);
    }
    freeifaddrs(list);
}

static void reply(DNSServiceRef ref, DNSServiceFlags flags, uint32_t index,
                  DNSServiceErrorType error, const char *host, const struct sockaddr *addr,
                  uint32_t ttl, void *context) {
    (void)ref; (void)host; (void)ttl;
    struct answers *a = context;
    if (!error && (flags & kDNSServiceFlagsAdd) && (!index || index == a->index))
        append(a, addr);
    a->done = !(flags & kDNSServiceFlagsMoreComing) && *a->out;
}

// Synchronous callback invoked on a Rust blocking thread. Scope the lookup to
// the physical interface and fail without a second, unscoped resolver.
void pagalink_resolve(uint32_t index, const char *host, char *out, int capacity) {
    if (capacity < 1) return;
    *out = 0;
    if (!index || !host || !*host) return;
    DNSServiceRef ref = NULL;
    struct answers a = {out, (size_t)capacity, index, 0};
    if (DNSServiceGetAddrInfo(&ref, 0, index, 0, host, reply, &a)) return;
    struct pollfd fd = {DNSServiceRefSockFD(ref), POLLIN, 0};
    uint64_t end = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 3000000000ULL;
    while (!a.done && fd.fd >= 0) {
        uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        if (now >= end || poll(&fd, 1, (int)((end - now) / 1000000)) <= 0 ||
            !(fd.revents & POLLIN) || DNSServiceProcessResult(ref)) break;
    }
    DNSServiceRefDeallocate(ref);
}
