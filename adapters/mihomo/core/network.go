// SPDX-License-Identifier: AGPL-3.0-only
package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef int (*bind_callback)(uintptr_t, const char *, int);
typedef int (*lookup_callback)(const char *, uint8_t *, int);
static int bind_socket(bind_callback fn, uintptr_t fd, const char *address, int v6) {
    return fn(fd, address, v6);
}
static int lookup_host(lookup_callback fn, const char *host, uint8_t *bytes, int count) {
    return fn(host, bytes, count);
}
*/
import "C"

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/miekg/dns"
)

type originalDNS struct{}

var resolveHost C.lookup_callback

//export PLNetwork
func PLNetwork(bind C.bind_callback, resolve C.lookup_callback) {
	resolveHost = resolve
	if bind == nil {
		return
	}
	dialer.DefaultSocketHook = func(network, address string, c syscall.RawConn) error {
		v6 := C.int(0)
		if strings.HasSuffix(network, "6") {
			v6 = 1
		}
		addr := C.CString(address)
		defer C.free(unsafe.Pointer(addr))
		var status C.int
		if err := c.Control(func(fd uintptr) { status = C.bind_socket(bind, C.uintptr_t(fd), addr, v6) }); err != nil {
			return err
		}
		if status != 0 {
			return syscall.ENETUNREACH
		}
		return nil
	}
}

func lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if host == "" || strings.ContainsRune(host, 0) {
		return nil, resolver.ErrIPNotFound
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if netip.MustParsePrefix("198.19.0.0/16").Contains(ip.Unmap()) {
			return nil, resolver.ErrIPNotFound
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if resolveHost != nil {
		// Use the same pre-utun resolver as PagaLink's other outer connections.
		var bytes [32][4]byte
		name := C.CString(host)
		defer C.free(unsafe.Pointer(name))
		n := int(C.lookup_host(resolveHost, name, (*C.uint8_t)(&bytes[0][0]), C.int(len(bytes))))
		if n <= 0 || n > len(bytes) {
			return nil, resolver.ErrIPNotFound
		}
		for _, ip := range bytes[:n] {
			ips = append(ips, netip.AddrFrom4(ip))
		}
	} else {
		var err error
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return nil, err
		}
	}
	for _, ip := range ips {
		if !ip.Unmap().Is4() || netip.MustParsePrefix("198.19.0.0/16").Contains(ip.Unmap()) {
			return nil, resolver.ErrIPNotFound
		}
	}
	if len(ips) == 0 {
		return nil, resolver.ErrIPNotFound
	}
	return ips, ctx.Err()
}

func (originalDNS) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return lookup(ctx, host)
}
func (originalDNS) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil && !ip.Unmap().Is4() {
		return nil, resolver.ErrIPNotFound
	}
	return lookup(ctx, host)
}
func (originalDNS) LookupIPv6(_ context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() && !ip.Is4In6() {
		return []netip.Addr{ip}, nil
	}
	return nil, resolver.ErrIPv6Disabled
}
func (originalDNS) ResolveECH(context.Context, string) ([]byte, error) {
	return nil, resolver.ErrIPNotFound
}
func (originalDNS) ExchangeContext(context.Context, *dns.Msg) (*dns.Msg, error) {
	return nil, resolver.ErrIPNotFound
}
func (originalDNS) Invalid() bool    { return true }
func (originalDNS) ClearCache()      {}
func (originalDNS) ResetConnection() {}

func init() {
	r := originalDNS{}
	resolver.SystemResolver = r
	resolver.DefaultResolver = r
	resolver.ProxyServerHostResolver = r
	resolver.DirectHostResolver = r
	// IPv6 literals can be dialed directly or via a node. Keep hostname
	// lookups on the same bounded, pre-utun IPv4 resolver as before.
	resolver.DisableIPv6 = false
}
