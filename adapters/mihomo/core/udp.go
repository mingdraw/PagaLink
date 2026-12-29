// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"net"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	M "github.com/metacubex/sing/common/metadata"
)

var udpUnsupported = errors.New("UDP unavailable for selected path")

// Bind one IPC flow to the same target that was authorized and matched. Do
// not accept an address from the data plane or learn a new peer from replies.
type packetPeer struct {
	C.PacketConn
	peer *net.UDPAddr
	host string
}

func listenUDP(ctx context.Context, a C.Proxy, m *C.Metadata) (net.Conn, error) {
	host := m.Host
	pc, err := a.ListenPacketContext(ctx, m)
	if err != nil {
		return nil, err
	}
	if !m.Resolved() {
		if err := pc.ResolveUDP(ctx, m); err != nil {
			_ = pc.Close()
			return nil, err
		}
	}
	peer := m.UDPAddr()
	if peer == nil || peer.Port == 0 || peer.IP.IsUnspecified() || peer.IP.IsMulticast() {
		_ = pc.Close()
		return nil, invalid
	}
	return &packetPeer{PacketConn: pc, peer: peer, host: host}, nil
}

// Some proxy transports return the original domain as a SOCKS address.
// Accept it only for this association. Never resolve an address from a reply.
func (p *packetPeer) matches(from net.Addr) bool {
	switch src := from.(type) {
	case *net.UDPAddr:
		return src != nil && src.Port == p.peer.Port && src.IP.Equal(p.peer.IP)
	case *M.Socksaddr:
		return src != nil && p.matches(*src)
	case M.Socksaddr:
		if int(src.Port) != p.peer.Port {
			return false
		}
		if src.IsIP() {
			return src.Fqdn == "" && src.Addr.Unmap() == p.peer.AddrPort().Addr().Unmap()
		}
		return p.host != "" && strings.EqualFold(strings.TrimSuffix(src.Fqdn, "."), strings.TrimSuffix(p.host, "."))
	default:
		return false
	}
}

func (p *packetPeer) RemoteAddr() net.Addr        { return p.peer }
func (p *packetPeer) Write(b []byte) (int, error) { return p.WriteTo(b, p.peer) }
func (p *packetPeer) Read(b []byte) (int, error) {
	for {
		n, from, err := p.ReadFrom(b)
		if err != nil {
			return 0, err
		}
		if p.matches(from) {
			return n, nil
		}
	}
}
