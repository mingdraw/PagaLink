// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"slices"
	"testing"
	"time"

	M "github.com/metacubex/sing/common/metadata"
)

const udpProfile = `
proxies:
  - {name: TcpOnly, type: http, server: 127.0.0.1, port: 31001}
  - {name: Both, type: socks5, server: 127.0.0.1, port: 31002, udp: true}
proxy-groups:
  - {name: Local, type: select, proxies: [DIRECT, Both]}
  - {name: Quic, type: select, proxies: [Local, TcpOnly]}
  - {name: Disabled, type: select, disable-udp: true, proxies: [Local]}
  - {name: Via, type: select, proxies: [Disabled]}
rules:
  - DOMAIN,blocked.test,REJECT
  - DOMAIN,tcp-only.test,TcpOnly
  - NETWORK,UDP,Quic
  - MATCH,REJECT
`

func TestUDPTraceAndFixedPeer(t *testing.T) {
	p := loadProfile(t, udpProfile)
	listen := func() *net.UDPConn {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		s.SetDeadline(time.Now().Add(3 * time.Second))
		return s
	}
	server, other := listen(), listen()
	addr := server.LocalAddr().String()
	check(t, p, addr, "REJECT")
	var d decision
	client, err := dialNetwork(context.Background(), addr, &d, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	if d.Rule == nil || d.Rule.Index != 3 || !slices.Equal(d.Groups, []string{"Quic", "Local"}) || d.Exit != "direct" {
		t.Fatal("lost actual UDP decision", d)
	}
	buf := make([]byte, 65536)
	for _, b := range [][]byte{[]byte("first"), {}, bytes.Repeat([]byte{42}, 1372)} {
		if n, err := client.Write(b); err != nil || n != len(b) {
			t.Fatal("write", n, err)
		}
		n, from, err := server.ReadFrom(buf)
		if err != nil || !bytes.Equal(b, buf[:n]) {
			t.Fatal("server", n, err)
		}
		if _, err = other.WriteTo([]byte("unexpected source"), from); err != nil {
			t.Fatal(err)
		}
		if _, err = server.WriteTo(b, from); err != nil {
			t.Fatal(err)
		}
		if n, err = client.Read(buf); err != nil || !bytes.Equal(b, buf[:n]) {
			t.Fatal("reply", n, err)
		}
	}
}

func TestUDPReplyAddress(t *testing.T) {
	p := &packetPeer{peer: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, host: "video.test"}
	for _, tc := range []struct {
		host string
		port uint16
		want bool
	}{
		{"192.0.2.1", 443, true},
		{"192.0.2.2", 443, false},
		{"VIDEO.test.", 443, true},
		{"video.test", 8443, false},
		{"cdn.video.test", 443, false},
	} {
		src := M.ParseSocksaddrHostPort(tc.host, tc.port)
		if p.matches(src) != tc.want || p.matches(&src) != tc.want {
			t.Fatalf("wrong reply acceptance for %s", src)
		}
	}
	p.host = ""
	if p.matches(M.ParseSocksaddrHostPort("video.test", 443)) || p.matches(nil) {
		t.Fatal("literal peer accepted an unrelated source")
	}
}

func TestUDPNoFallback(t *testing.T) {
	loadProfile(t, udpProfile)
	for _, tc := range []struct {
		host, group string
		want        error
		exit        any
		path        []string
	}{
		{"blocked.test:443", "", rejected, "reject", nil},
		{"tcp-only.test:443", "", udpUnsupported, map[string]string{"node": "TcpOnly"}, nil},
		{"example.test:443", "Via", udpUnsupported, "direct", []string{"Via", "Disabled", "Local"}},
		{"example.test:443", "Missing", choiceMissing, "reject", nil},
	} {
		var bound *string
		if tc.group != "" {
			bound = &tc.group
		}
		var d decision
		c, err := dialNetwork(context.Background(), tc.host, &d, bound, true)
		if c != nil || !errors.Is(err, tc.want) || !reflect.DeepEqual(d.Exit, tc.exit) || !slices.Equal(d.Groups, tc.path) {
			t.Fatalf("unexpected decision for %s via %s: %v %+v", tc.host, tc.group, err, d)
		}
	}
}
