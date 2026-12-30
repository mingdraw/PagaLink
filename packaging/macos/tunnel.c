// PagaLink's manually installed, socket-activated macOS network service.
// Only fixed interface/route commands are run. User data is limited to a
// private control socket, validated DNS names and binary IP prefixes. No
// argument from a VPN resource is passed to ifconfig or route.
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_LIST (2u * 1024 * 1024)
#define MAX_ROUTES 16384u
#define PREFIX_SIZE 5u
#define MAX_ROUTES6 4096u
#define PREFIX6_SIZE 17u
#define UTUN_V6 "fd7a:7061:6761:6c69::1"

static int command(char *const argv[]) {
    pid_t pid;
    int status = 0;
    char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
    if (posix_spawn(&pid, argv[0], NULL, NULL, argv, env) != 0) return -1;
    while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return -1;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

#include "network-service.h"

static int create_tun(char *name) {
    struct ctl_info info = {0};
    strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name));
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) return -1;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || ioctl(fd, CTLIOCGINFO, &info)) goto fail;
    struct sockaddr_ctl addr = {.sc_len = sizeof(addr), .sc_family = AF_SYSTEM,
        .ss_sysaddr = AF_SYS_CONTROL, .sc_id = info.ctl_id, .sc_unit = 0};
    socklen_t length = IFNAMSIZ;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
        getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &length) ||
        !memchr(name, 0, IFNAMSIZ) || strncmp(name, "utun", 4) || !name[4] ||
        strspn(name + 4, "0123456789") != strlen(name + 4)) goto fail;
    return fd;
fail:
    close(fd);
    return -1;
}

static int send_device(int channel, int device) {
    char tag = 'T';
    struct iovec vec = {.iov_base = &tag, .iov_len = 1};
    union {struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))];} rights = {0};
    struct msghdr msg = {.msg_iov=&vec, .msg_iovlen=1, .msg_control=rights.data,
                         .msg_controllen=sizeof(rights.data)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &device, sizeof(device));
    return sendmsg(channel, &msg, 0) == 1 ? 0 : -1;
}

static bool valid_domain(const char *name) {
    size_t length = strlen(name), label = 0;
    if (length == 0 || length > 253) return false;
    for (size_t i = 0; i < length; ++i) {
        unsigned char ch = name[i];
        if (ch == '.') {
            if (!label || name[i-1] == '-') return false;
            label = 0;
        } else {
            if ((!isalnum(ch) && ch != '-') || (ch == '-' && !label) || ++label > 63) return false;
        }
    }
    return label && name[length-1] != '-';
}

// A fresh session owns each temporary key. Publish its replacement before
// releasing the old session; a crash also releases the temporary DNS policy.
static int dns_update(char *data, SCDynamicStoreRef *previous, bool full) {
    static unsigned serial = 0;
    if (!*data) {
        if (*previous) CFRelease(*previous);
        *previous = NULL;
        return 0;
    }
    CFMutableArrayRef domains = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    if (!domains) return -1;
    char *line;
    while ((line = strsep(&data, "\n"))) {
        // A single leading dot is a host-only marker for the supplemental
        // default resolver. A split route request never authorizes it.
        bool root = full && !CFArrayGetCount(domains) && !strcmp(line, ".");
        if ((!root && !valid_domain(line)) || CFArrayGetCount(domains) >= 16384) {
            CFRelease(domains);
            return -1;
        }
        CFStringRef value = CFStringCreateWithCString(NULL, root ? "" : line, kCFStringEncodingASCII);
        if (!value) {CFRelease(domains); return -1;}
        CFArrayAppendValue(domains, value);
        CFRelease(value);
    }
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("PagaLink"), NULL, NULL);
    CFStringRef key = CFStringCreateWithFormat(NULL, NULL,
          CFSTR("State:/Network/Service/PagaLink-%d-%u/DNS"), getpid(), ++serial);
    const void *server = CFSTR("198.19.0.2");
    CFArrayRef servers = CFArrayCreate(NULL, &server, 1, &kCFTypeArrayCallBacks);
    int yes = 1;
    CFNumberRef no_search = CFNumberCreate(NULL, kCFNumberIntType, &yes);
    const void *keys[] = {kSCPropNetDNSServerAddresses, kSCPropNetDNSSupplementalMatchDomains,
                          CFSTR("SupplementalMatchDomainsNoSearch")};
    const void *values[] = {servers, domains, no_search};
    CFDictionaryRef config = (servers && no_search) ? CFDictionaryCreate(NULL, keys, values, 3,
                    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks) : NULL;
    bool ok = store && key && config && SCDynamicStoreAddTemporaryValue(store, key, config);
    if (config) CFRelease(config);
    if (no_search) CFRelease(no_search);
    if (servers) CFRelease(servers);
    if (key) CFRelease(key);
    CFRelease(domains);
    if (!ok) {if (store) CFRelease(store); return -1;}
    if (*previous) CFRelease(*previous);
    *previous = store;
    return 0;
}

static bool read_all(int fd, void *out, size_t size) {
    unsigned char *bytes = out;
    while (size) {
        ssize_t n = read(fd, bytes, size);
        if (n <= 0) return false;
        size -= n;
        bytes += n;
    }
    return true;
}

static CFStringRef ipv4_text(uint32_t ip) {
    struct in_addr addr = {.s_addr = htonl(ip)};
    char text[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &addr, text, sizeof(text))) return NULL;
    return CFStringCreateWithCString(NULL, text, kCFStringEncodingASCII);
}

static bool valid_routes(const uint8_t *data, uint32_t count, bool full) {
    if (count > MAX_ROUTES) return false;
    uint32_t last = 0, prev = 0, prev_bits = 0;
    uint64_t total = 0;
    for (uint32_t i = 0; i < count; ++i, data += PREFIX_SIZE) {
        uint32_t raw;
        memcpy(&raw, data, sizeof(raw));
        uint32_t first = ntohl(raw), bits = data[4];
        if (bits < 4 || bits > 32) return false;
        uint32_t hosts = 1u << (32 - bits);
        uint32_t end = first | (hosts - 1);
        total += hosts;
        // Full mode keeps more-specific business routes alongside the
        // general unicast ranges. Split mode never permits overlap.
        if ((first & (hosts - 1)) || (!full && (first <= last || total > (1u << 28)))
            || first < prev || (first == prev && bits <= prev_bits)
            || first < 0x01000000u || end >= 0xe0000000u
            || (first <= 0x7fffffffu && end >= 0x7f000000u)
            || (first <= 0xa9feffffu && end >= 0xa9fe0000u)
            || (first <= 0xc613ffffu && end >= 0xc6130000u)) return false;
        last = end;
        prev = first;
        prev_bits = bits;
    }
    return true;
}

static bool valid_routes6(const uint8_t *data, uint32_t count, bool full) {
    if (count > MAX_ROUTES6) return false;
    __uint128_t budget[2] = {(__uint128_t)1 << 124, (__uint128_t)1 << 120};
    __uint128_t last = 0;
    for (uint32_t i = 0; i < count; ++i, data += PREFIX6_SIZE) {
        unsigned bits = data[16];
        if (bits > 128 || !(((data[0] & 0xe0) == 0x20 && bits >= 3)
                          || ((data[0] & 0xfe) == 0xfc && bits >= 7))) return false;
        __uint128_t first = 0, size = (__uint128_t)1 << (128 - bits);
        for (unsigned j = 0; j < 16; ++j) first = (first << 8) | data[j];
        if (first <= last || (first & (size - 1))) return false;
        if (!full) {
            unsigned ula = (data[0] & 0xfe) == 0xfc;
            if (size > budget[ula]) return false;
            budget[ula] -= size;
        }
        last = first + size - 1;
    }
    return true;
}

// One temporary service for the entire route set. Never publish a Router
// or DestAddresses: either would also create a default route on this utun.
static CFDictionaryRef route_config(const char *name, const uint8_t *data, uint32_t count,
                                    bool v6, bool full) {
    if (!count || (v6 ? !valid_routes6(data, count, full) : !valid_routes(data, count, full)))
        return NULL;
    CFMutableArrayRef routes = CFArrayCreateMutable(NULL, count, &kCFTypeArrayCallBacks);
    if (!routes) return NULL;
    for (uint32_t i = 0; i < count; ++i, data += v6 ? PREFIX6_SIZE : PREFIX_SIZE) {
        CFStringRef ip = NULL;
        CFTypeRef mask;
        if (v6) {
            char text[INET6_ADDRSTRLEN];
            if (inet_ntop(AF_INET6, data, text, sizeof(text)))
                ip = CFStringCreateWithCString(NULL, text, kCFStringEncodingASCII);
            int bits = data[16];
            mask = CFNumberCreate(NULL, kCFNumberIntType, &bits);
        } else {
            uint32_t raw;
            memcpy(&raw, data, sizeof(raw));
            ip = ipv4_text(ntohl(raw));
            mask = ipv4_text(UINT32_MAX << (32 - data[4]));
        }
        const void *keys[] = {CFSTR("DestinationAddress"), v6 ? CFSTR("PrefixLength") : CFSTR("SubnetMask")};
        const void *values[] = {ip, mask};
        CFDictionaryRef route = (ip && mask) ? CFDictionaryCreate(NULL, keys, values, 2,
                  &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks) : NULL;
        if (ip) CFRelease(ip);
        if (mask) CFRelease(mask);
        if (!route) {CFRelease(routes); return NULL;}
        CFArrayAppendValue(routes, route);
        CFRelease(route);
    }
    const void *address = v6 ? CFSTR(UTUN_V6) : CFSTR("198.19.0.1");
    CFArrayRef addresses = CFArrayCreate(NULL, &address, 1, &kCFTypeArrayCallBacks);
    CFStringRef iface = CFStringCreateWithCString(NULL, name, kCFStringEncodingASCII);
    const void *keys[] = {CFSTR("InterfaceName"), v6 ? kSCPropNetIPv6Addresses : kSCPropNetIPv4Addresses,
                          CFSTR("AdditionalRoutes")};
    const void *values[] = {iface, addresses, routes};
    CFDictionaryRef config = (addresses && iface) ? CFDictionaryCreate(NULL, keys, values, 3,
                &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks) : NULL;
    if (addresses) CFRelease(addresses);
    if (iface) CFRelease(iface);
    CFRelease(routes);
    return config;
}

static bool add_routes(SCDynamicStoreRef store, unsigned serial, const char *name,
                       const uint8_t *data, uint32_t count, bool v6, bool full) {
    if (!count) return true;
    CFDictionaryRef config = route_config(name, data, count, v6, full);
    if (!config) return false;
    CFStringRef key = CFStringCreateWithFormat(NULL, NULL,
        CFSTR("State:/Network/Service/PagaLink-%d-r-%u/IPv%d"), getpid(), serial, v6 ? 6 : 4);
    bool ok = key && SCDynamicStoreAddTemporaryValue(store, key, config);
    if (key) CFRelease(key);
    CFRelease(config);
    return ok;
}

// Only keep our /128 while IPv6 routes are installed. If another interface
// already owns the address, fail before changing either family's routes.
static bool set_ipv6(char *name, bool enable, bool *present) {
    if (enable == *present) return true;
    if (enable) {
        struct ifaddrs *list = NULL;
        struct in6_addr local;
        if (inet_pton(AF_INET6, UTUN_V6, &local) != 1 || getifaddrs(&list)) return false;
        bool available = true;
        for (struct ifaddrs *i = list; i; i = i->ifa_next) {
            if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET6 &&
                IN6_ARE_ADDR_EQUAL(&((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr, &local)) {
                available = false;
                break;
            }
        }
        freeifaddrs(list);
        if (!available || command((char *[]){"/sbin/ifconfig",name,"inet6",UTUN_V6,"prefixlen","128","alias",NULL}))
            return false;
    } else if (command((char *[]){"/sbin/ifconfig",name,"inet6",UTUN_V6,"-alias",NULL})) {
        return false;
    }
    *present = enable;
    return true;
}

// Request consists of both counts followed by fixed-size, network-order prefixes.
// A rejected complete frame leaves the old policy in place for a safe rollback.
static int update_routes(int fd, char *name, SCDynamicStoreRef *previous, bool full, bool *has_v6) {
    static unsigned serial = 0;
    uint32_t counts[2];
    if (!read_all(fd, counts, sizeof(counts))) return -1;
    uint32_t n4 = ntohl(counts[0]), n6 = ntohl(counts[1]);
    if (n4 > MAX_ROUTES || n6 > MAX_ROUTES6) return -1;
    if (!n4 && !n6) {
        if (!set_ipv6(name, false, has_v6)) return -1;
        if (*previous) CFRelease(*previous);
        *previous = NULL;
        return 1;
    }
    size_t len = n4 * PREFIX_SIZE + n6 * PREFIX6_SIZE;
    uint8_t *data = malloc(len);
    if (!data) return -1;
    if (!read_all(fd, data, len)) {free(data); return -1;}
    // Reject the whole request before changing an address or publishing
    // either family. A rejected update keeps the last known good routes.
    if (!valid_routes(data, n4, full) || !valid_routes6(data + n4 * PREFIX_SIZE, n6, full)) {
        free(data);
        return 0;
    }
    bool had_v6 = *has_v6;
    if (n6 && !set_ipv6(name, true, has_v6)) {
        free(data);
        return 0;
    }
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("PagaLink routes"), NULL, NULL);
    ++serial;
    bool ok = store && add_routes(store, serial, name, data, n4, false, full)
                   && add_routes(store, serial, name, data + n4 * PREFIX_SIZE, n6, true, full);
    free(data);
    if (!ok || (!n6 && !set_ipv6(name, false, has_v6))) {
        if (store) CFRelease(store);
        return set_ipv6(name, had_v6, has_v6) ? 0 : -1;
    }
    if (*previous) CFRelease(*previous);
    *previous = store;
    return 1;
}

static int supervise(int fd, int device, char *name) {
    if (command((char *[]){"/sbin/ifconfig",name,"inet","198.19.0.1","198.19.0.2",
                     "netmask","255.255.255.255","mtu","1400","up",NULL})) return 1;
    uint32_t index = htonl(if_nametoindex(name));
    if (!index || send_device(fd, device) || write(fd,&index,sizeof(index)) != sizeof(index)) return 1;
    SCDynamicStoreRef store = NULL, routes = NULL;
    bool ready = false, has_v6 = false, full = false, root_dns = false;
    int result = 1;
    for (;;) {
        uint32_t size;
        if (!read_all(fd,&size,sizeof(size))) {result = ready ? 0 : 1; break;}
        size = ntohl(size);
        if (size == UINT32_MAX && ready) continue; // application heartbeat
        if ((size == UINT32_MAX - 1 || size == UINT32_MAX - 2) && ready) {
            if (root_dns && size != UINT32_MAX - 2) break;
            int applied = update_routes(fd,name,&routes,size == UINT32_MAX - 2,&has_v6);
            if (applied == 1) full = size == UINT32_MAX - 2 && routes;
            if (applied < 0 || write(fd,applied ? "K" : "N",1) != 1) break;
            continue;
        }
        if (size > MAX_LIST) break;
        char *list = calloc(size + 1, 1);
        if (!list) break;
        bool ok = read_all(fd,list,size) && !memchr(list,0,size);
        if (ok && !ready) {
            // The reserved DNS pool is the sole fixed route. Closing this
            // interface retires it, even if the user process exits abruptly.
            ok = !command((char *[]){"/sbin/route","-n","add","-inet","-net",
                                    "198.19.0.0/16","-interface",name,NULL});
        }
        if (ok) {
            bool root = list[0] == '.';
            ok = dns_update(list,&store,full) == 0;
            if (ok) {
                root_dns = root;
            } else if (ready && full && root && write(fd,"N",1) == 1) {
                // The previous DNS store is still intact. Let the client
                // explicitly withdraw the full plan and restore split DNS.
                free(list);
                continue;
            }
        }
        free(list);
        if (!ok || write(fd,"K",1) != 1) break;
        ready = true;
    }
    if (store) CFRelease(store);
    if (routes) CFRelease(routes);
    return result;
}

static bool test_routes(void) {
    const uint8_t valid[] = {10, 32, 0, 0, 12, 192, 0, 2, 25, 32};
    const uint8_t invalid[][5] = {
        {0,0,0,0,0}, {128,0,0,0,1}, {10,0,0,0,33}, {10,0,0,1,24},
        {127,0,0,0,8}, {169,254,0,0,16}, {198,19,0,0,16}, {224,0,0,1,32}
    };
    for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); i++)
        if (valid_routes(invalid[i], 1, false) || valid_routes(invalid[i], 1, true)) return false;
    const uint8_t broad[] = {16,0,0,0,4,64,0,0,0,4};
    if (valid_routes((uint8_t[]){10,0,0,0,8,10,1,0,0,16}, 2, false)
        || valid_routes(broad,2,false) || !valid_routes(broad,2,true)
        || valid_routes(valid, MAX_ROUTES + 1,false)) return false;
    uint8_t net6[PREFIX6_SIZE] = {0x20, [16]=3};
    CFDictionaryRef v6 = route_config("utun42", net6, 1, true, true);
    if (!v6) return false;
    CFArrayRef routes6 = CFDictionaryGetValue(v6, CFSTR("AdditionalRoutes"));
    CFDictionaryRef first = routes6 && CFArrayGetCount(routes6) == 1 ? CFArrayGetValueAtIndex(routes6, 0) : NULL;
    CFNumberRef length = first ? CFDictionaryGetValue(first, CFSTR("PrefixLength")) : NULL;
    int prefix = 0;
    bool valid6 = length && CFNumberGetValue(length, kCFNumberIntType, &prefix) && prefix == 3
        && CFEqual(CFDictionaryGetValue(first, CFSTR("DestinationAddress")), CFSTR("2000::"))
        && !CFDictionaryContainsKey(v6, kSCPropNetIPv6Router)
        && !CFDictionaryContainsKey(v6, kSCPropNetIPv6DestAddresses);
    CFRelease(v6);
    if (!valid6) return false;
    uint8_t adjacent[2 * PREFIX6_SIZE] = {0xfc, [16]=8, [17]=0xfd, [33]=8};
    if (valid_routes6(net6,1,false) || valid_routes6(adjacent,2,false)
        || !valid_routes6(adjacent,1,false) || !valid_routes6(adjacent,2,true)) return false;
    adjacent[17] = 0xfc; adjacent[18] = 1; adjacent[33] = 16;
    if (valid_routes6(adjacent,2,true)) return false;
    net6[16] = 1;
    if (valid_routes6(net6,1,true)) return false;
    net6[16] = 3; net6[15] = 1;
    if (valid_routes6(net6,1,true)) return false;
    CFDictionaryRef cfg = route_config("utun42", valid, 2, false, false);
    if (!cfg) return false;
    CFArrayRef routes = CFDictionaryGetValue(cfg, CFSTR("AdditionalRoutes"));
    bool ok = !CFDictionaryContainsKey(cfg, kSCPropNetIPv4Router)
        && !CFDictionaryContainsKey(cfg, kSCPropNetIPv4DestAddresses)
        && CFEqual(CFDictionaryGetValue(cfg, CFSTR("InterfaceName")), CFSTR("utun42"))
        && routes && CFArrayGetCount(routes) == 2
        && CFEqual(CFDictionaryGetValue(CFArrayGetValueAtIndex(routes,0),CFSTR("SubnetMask")),
                   CFSTR("255.240.0.0"))
        && CFEqual(CFDictionaryGetValue(CFArrayGetValueAtIndex(routes,1),CFSTR("DestinationAddress")),
                   CFSTR("192.0.2.25"));
    CFRelease(cfg);
    return ok;
}

static int serve_connection(int channel, uid_t owner, const char *hash) {
    struct timeval deadline = {.tv_sec = 20};
    if (fcntl(channel,F_SETFD,FD_CLOEXEC) || fcntl(channel,F_SETFL,0) ||
        setsockopt(channel,SOL_SOCKET,SO_RCVTIMEO,&deadline,sizeof(deadline)) ||
        setsockopt(channel,SOL_SOCKET,SO_SNDTIMEO,&deadline,sizeof(deadline)) ||
        !peer_allowed(channel,owner,hash)) return 2;
    uint8_t protocol;
    if (!read_all(channel,&protocol,1)) return 2;
    if (protocol == '?') return write(channel,"K",1) != 1;
    if (protocol != 'S') return 2;
    char name[IFNAMSIZ] = {0};
    int device = create_tun(name);
    if (device < 0) return 1;
    int result = supervise(channel,device,name);
    // The desktop also drops its duplicate on cancellation, setup failure
    // or EOF. Bringing down just our interface handles an unresponsive peer.
    command((char *[]){"/sbin/ifconfig",name,"down",NULL});
    close(device);
    return result;
}

int main(int argc, char **argv) {
#ifdef PAGALINK_NETWORK_VERSION
    if (argc == 3 && !strcmp(argv[1], "--check-component-version"))
        return strcmp(argv[2], PAGALINK_NETWORK_VERSION) != 0;
#endif
    if (argc == 2 && !strcmp(argv[1], "--self-test")) {
        return !(service_tests() && test_routes() && valid_domain("db.corp.test") && !valid_domain("") &&
                 !valid_domain("a..b") && !valid_domain("bad;value") && !valid_domain("a.b-"));
    }
    if (argc == 3 && !strcmp(argv[1],"--inspect")) return inspect_service(argv[2],argv[0]);
    uid_t owner;
    if (geteuid() != 0 || argc != 4 || !parse_owner(argv[2],&owner) || !valid_hash(argv[3])) return 2;
    signal(SIGPIPE,SIG_IGN);
    umask(022);
    if (!strcmp(argv[1],"--install") || !strcmp(argv[1],"--remove"))
        return manage_service(!strcmp(argv[1],"--remove"),owner,argv[3]);
    if (strcmp(argv[1],"--serve") || !job_matches(owner,argv[3]) || !matches_self(HELPER_PATH)) return 2;
    int listener = activate_listener();
    if (listener < 0) return 2;
    struct pollfd ready = {.fd=listener,.events=POLLIN};
    // One live lease per desktop. Keep the listener briefly after cleanup to
    // support an immediate stop/start without another process or password.
    while (poll(&ready,1,15000) == 1 && (ready.revents & POLLIN)) {
        int client = accept(listener,NULL,NULL);
        if (client < 0) break;
        int lock = usage_lock(false);
        if (lock >= 0) {
            (void)serve_connection(client,owner,argv[3]);
            close(lock);
        }
        close(client);
    }
    close(listener);
    return 0;
}
