// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/base64"
	"github.com/metacubex/mihomo/component/resolver"
	"net/netip"
	"strings"
	"testing"
)

type failedLookup struct {
	originalDNS
	calls int
}

func (d *failedLookup) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	d.calls++
	return nil, resolver.ErrIPNotFound
}

func TestIPLookupFailureStillEvaluatesSubsequentRules(t *testing.T) {
	stub := &failedLookup{}
	original := resolver.DefaultResolver
	resolver.DefaultResolver = stub
	defer func() { resolver.DefaultResolver = original }()
	p := loadProfile(t, `
proxies:
  - {name: Test, type: socks5, server: 127.0.0.1, port: 31001}
rules:
  - IP-CIDR,198.51.100.0/24,REJECT,no-resolve
  - DOMAIN,early.test,Test
  - IP-CIDR,192.0.2.0/24,REJECT
  - IP-CIDR,203.0.113.0/24,REJECT
  - DOMAIN,late.test,Test
  - MATCH,REJECT
`)
	check(t, p, "early.test:80", "Test")
	if stub.calls != 0 {
		t.Fatal("no-resolve forced a DNS request")
	}
	check(t, p, "late.test:80", "Test")
	if stub.calls != 1 {
		t.Errorf("expected a single lookup, got %d", stub.calls)
	}
}

func TestProviderFiltersBeforeParsingAndAppliesSafeOverrides(t *testing.T) {
	p := loadProfile(t, `
proxy-providers:
  branch:
    type: inline
    filter: '^(HK|JP)'
    exclude-type: wireguard
    override: {additional-prefix: 'Test-', additional-suffix: '-1'}
    payload:
      - {name: HK, type: socks5, server: 127.0.0.1, port: 31001}
      - {name: JP, type: wireguard}
      - {name: Other, type: unsupported}
proxy-groups:
  - {name: Route, type: select, use: [branch], filter: '^Test-'}
rules:
  - MATCH,Route
`)
	check(t, p, "service.test:443", "Test-HK-1")
	if p.nodes != 1 {
		t.Fatal("excluded providers were counted")
	}
}

func TestRejectMalformedOrLocallyPrivilegedOptions(t *testing.T) {
	for _, bad := range []string{
		"proxies: [{name: X, type: ss, plugin-opts: {private-key: /not-a-file}}]",
		"proxies: [{name: X, type: vless, xhttp-opts: {nested: [{certificate: invalid}]}}]",
		"proxy-groups: [{name: Test, type: select, filter: '[', proxies: [DIRECT]}]\nrules: [MATCH,Test]",
		"proxy-providers: {lab: {type: inline, override: {interface-name: en0}, payload: [{name: T, type: socks5, server: 127.0.0.1, port: 31001}]}}",
		"proxy-providers: {lab: {type: inline, override: {override-expr: [invalid]}, payload: [{name: T, type: socks5, server: 127.0.0.1, port: 31001}]}}",
		"trojan://test-only@proxy.example.test:443#First\nrules: ['MATCH,DIRECT'",
	} {
		if p, e := compile(context.Background(), []byte(bad)); e == nil {
			p.close()
			t.Fatal("invalid policy accepted")
		}
	}
}

func TestURLSafeNodeListAndBase64Document(t *testing.T) {
	uri := "trojan://test-only@proxy.example.test:443#東京"
	p := loadProfile(t, base64.RawURLEncoding.EncodeToString([]byte(uri)))
	check(t, p, "other.test:443", "東京")
	p = loadProfile(t, base64.StdEncoding.EncodeToString([]byte(subscription)))
	check(t, p, "blocked.site.test:80", "REJECT")
	if strings.Contains(label(uri), "://") {
		t.Fatal("unsafe subscription label")
	}
}

func TestPriorityAndNestedPass(t *testing.T) {
	p := loadProfile(t, `
proxies:
  - {name: One, type: socks5, server: 127.0.0.1, port: 31001}
proxy-groups:
  - {name: Skip, type: select, proxies: [PASS, REJECT]}
sub-rules:
  inner:
    - DOMAIN-SUFFIX,example.test,One
    - MATCH,REJECT
rules:
  - DOMAIN-SUFFIX,example.test,Skip
  - SUB-RULE,(DST-PORT,8443),inner
  - MATCH,DIRECT
`)
	check(t, p, "db.example.test:8443", "One")
	check(t, p, "db.example.test:443", "DIRECT")
	check(t, p, "other.test:8443", "REJECT")
	if p.choose(0, 1) != nil {
		t.Fatal("failed to select reject")
	}
	check(t, p, "db.example.test:8443", "REJECT")
}
