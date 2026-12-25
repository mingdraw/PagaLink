// Read a single production route frame. Don't open a control channel, acquire
// privileges, configure an interface or write to the system dynamic store.
#define main pagalink_helper_main
#include "../../../packaging/macos/tunnel.c"
#undef main

int main(void) {
    uint32_t header[3];
    if (!read_all(STDIN_FILENO, header, sizeof header)) return 1;
    uint32_t op = ntohl(header[0]), n4 = ntohl(header[1]), n6 = ntohl(header[2]);
    bool full = op == UINT32_MAX - 2;
    if ((!full && op != UINT32_MAX - 1) || n4 > MAX_ROUTES || n6 > MAX_ROUTES6
        || (!full && n6)) return 1;
    uint8_t data[MAX_ROUTES * PREFIX_SIZE + MAX_ROUTES6 * PREFIX6_SIZE], extra;
    if (!read_all(STDIN_FILENO, data, n4 * PREFIX_SIZE + n6 * PREFIX6_SIZE)
        || read(STDIN_FILENO, &extra, 1) != 0) return 1;
    for (int family = 0; family < 2; ++family) {
        uint32_t count = family ? n6 : n4;
        if (!count) continue;
        CFDictionaryRef config = route_config("utun42", data + (family ? n4 * PREFIX_SIZE : 0),
                                              count, family != 0, full);
        if (!config) return 1;
        CFArrayRef routes = CFDictionaryGetValue(config, CFSTR("AdditionalRoutes"));
        bool valid = routes && CFArrayGetCount(routes) == count;
        CFRelease(config);
        if (!valid) return 1;
    }
    return 0;
}
