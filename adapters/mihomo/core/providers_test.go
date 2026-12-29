// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestRuleProviderThroughChosenGroupChecksTargetAndNeverFallsBack(t *testing.T) {
	server, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	observed := make(chan string, 1)
	go func() {
		s, e := server.Accept()
		if e != nil {
			return
		}
		defer s.Close()
		_ = s.SetDeadline(time.Now().Add(3 * time.Second))
		req, e := http.ReadRequest(bufio.NewReader(s))
		if e != nil {
			return
		}
		observed <- req.Method + " " + req.Host
		_, _ = s.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	}()
	raw := fmt.Sprintf(`
proxies:
  - {name: Local, type: http, server: 127.0.0.1, port: %d}
proxy-groups:
  - {name: Data, type: select, proxies: [REJECT, Local]}
rules:
  - MATCH,REJECT
`, server.Addr().(*net.TCPAddr).Port)
	p := loadProfile(t, raw)
	d := download{via: p.proxies["Data"]}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := d.dial(ctx, "tcp", "192.0.2.2:443"); !errors.Is(err, providerError) {
		t.Fatal("group rejection ignored")
	}
	if p.choose(0, 1) != nil {
		t.Fatal("select")
	}
	if _, err := d.dial(ctx, "tcp", "127.0.0.1:443"); !errors.Is(err, providerError) {
		t.Fatal("unapproved local provider")
	}
	s, err := d.dial(ctx, "tcp", "192.0.2.2:443")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	select {
	case v := <-observed:
		if v != "CONNECT 192.0.2.2:443" {
			t.Fatal(v)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for _, bad := range []string{
		"rule-providers: {test: {type: http, url: 'https://example.test', behavior: domain, proxy: unknown}}",
		"proxy-providers: {test: {type: http, url: 'https://example.test', proxy: unknown}}",
	} {
		if _, err := compile(ctx, []byte(raw+bad)); !errors.Is(err, providerError) {
			t.Fatal("missing download proxy silently ignored")
		}
	}
}

func TestNativeGroupRoutingBeforeHealthProbes(t *testing.T) {
	// Compile without publishing, so the native health check timers never
	// start. Round-robin must advance only once per business connection.
	p, err := compile(context.Background(), []byte(`
proxies:
  - {name: A, type: socks5, server: 127.0.0.1, port: 31001}
  - {name: B, type: socks5, server: 127.0.0.1, port: 31002}
proxy-groups:
  - {name: Balanced, type: load-balance, strategy: round-robin, proxies: [A, B]}
  - {name: Order, type: fallback, proxies: [B, A]}
  - {name: Speed, type: url-test, proxies: [A]}
rules:
  - DOMAIN,order.test,Order
  - DOMAIN,speed.test,Speed
  - MATCH,Balanced
`))
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	check(t, p, "order.test:80", "B")
	check(t, p, "speed.test:80", "A")
	for _, name := range []string{"A", "B", "A", "B"} {
		check(t, p, "balance.test:443", name)
	}
	for _, want := range []string{"A", "B", "A", "B"} {
		d := observed(t, p, "balance.test:443")
		if d.Exit.(map[string]string)["node"] != want || len(d.Groups) != 1 || d.Groups[0] != "Balanced" || d.Rule.Index != 3 {
			t.Fatal("a diagnostic changed the selection or skipped a node")
		}
	}
}
