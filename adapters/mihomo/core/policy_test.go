// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func loadProfile(t *testing.T, config string) *policy {
	t.Helper()
	p, err := compile(context.Background(), []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	publish(p)
	t.Cleanup(func() { PLStop() })
	return active.p
}

func check(t *testing.T, p *policy, target, want string) {
	t.Helper()
	m := &C.Metadata{NetWork: C.TCP, Type: C.INNER}
	if e := m.SetRemoteAddress(target); e != nil {
		t.Fatal(e)
	}
	got, e := p.route(context.Background(), m)
	if want == "REJECT" && errors.Is(e, rejected) {
		return
	}
	if e != nil || got == nil || got.Name() != want {
		t.Fatalf("%s: expected %s, got %v, err=%v", target, want, got, e)
	}
}

const subscription = `
mixed-port: 7890
external-controller: 127.0.0.1:19999
allow-lan: true
tun: {enable: true, auto-route: true}
proxies:
  - {name: One, type: socks5, server: 127.0.0.1, port: 31001}
  - {name: Two, type: http, server: 127.0.0.1, port: 31002}
proxy-groups:
  - {name: Traffic, type: select, proxies: [Media, DIRECT, REJECT]}
  - {name: Media, type: select, proxies: [One, Two]}
rule-providers:
  intranet:
    type: inline
    behavior: domain
    payload: ['+.intranet.test']
rules:
  - DOMAIN,blocked.site.test,REJECT
  - DOMAIN-SUFFIX,site.test,Traffic
  - DOMAIN-KEYWORD,keyword,Two
  - RULE-SET,intranet,DIRECT
  - IP-CIDR,192.0.2.0/24,Two,no-resolve
  - GEOIP,LAN,DIRECT,no-resolve
  - AND,((NETWORK,TCP),(DST-PORT,8443)),REJECT-DROP
  - MATCH,One
`

func TestOrderedClashPolicy(t *testing.T) {
	p := loadProfile(t, subscription)
	tests := map[string]string{
		"blocked.site.test:80": "REJECT", "site.test:443": "One",
		"media.site.test:8443": "One", "not-site.test:8443": "REJECT",
		"keyword.test:443": "Two", "intranet.test:80": "DIRECT",
		"app.intranet.test:443": "DIRECT", "192.0.2.3:8080": "Two",
		"10.1.2.3:443": "DIRECT", "unresolved.test:80": "One",
		"198.51.100.3:8443": "REJECT",
	}
	for target, want := range tests {
		check(t, p, target, want)
	}
	if err := p.choose(1, 1); err != nil {
		t.Fatal(err)
	}
	check(t, p, "site.test:80", "Two")
	if err := p.choose(0, 2); err != nil {
		t.Fatal(err)
	}
	check(t, p, "site.test:80", "REJECT")
	if p.choose(99, 0) == nil || p.choose(0, 999) == nil {
		t.Fatal("accepted stale selection")
	}
	if p.choose(-1, 2) != nil {
		t.Fatal("direct mode")
	}
	check(t, p, "blocked.site.test:80", "DIRECT")
	if p.choose(-1, 1) != nil || p.choose(2, 3) != nil {
		t.Fatal("global mode")
	}
	check(t, p, "blocked.site.test:80", "Two")
	if p.choose(-1, 0) != nil {
		t.Fatal("rule mode")
	}
	check(t, p, "blocked.site.test:80", "REJECT")
	if p.state().Nodes != 2 || p.state().Rules != 8 {
		t.Fatal("bad counts")
	}
}

func TestNodeListAndInlineProviders(t *testing.T) {
	uri := "trojan://test-only@proxy.example.test:443#First"
	for _, data := range []string{uri, base64.StdEncoding.EncodeToString([]byte(uri)), `proxies: [{name: First, type: socks5, server: 127.0.0.1, port: 42001}]`} {
		p := loadProfile(t, data)
		check(t, p, "unresolved.test:443", "First")
	}
	p := loadProfile(t, `
proxy-providers:
  fleet:
    type: inline
    payload:
      - {name: P1, type: socks5, server: 127.0.0.1, port: 31001}
      - {name: P2, type: socks5, server: 127.0.0.1, port: 31002}
proxy-groups:
  - {name: Auto, type: select, use: [fleet], filter: P2}
rule-providers:
  blocked:
    type: inline
    behavior: classical
    payload: ['DOMAIN-SUFFIX,blocked.test']
  ips:
    type: inline
    behavior: ipcidr
    payload: ['192.0.2.0/24']
rules:
  - RULE-SET,blocked,REJECT
  - RULE-SET,ips,DIRECT,no-resolve
  - MATCH,Auto
`)
	check(t, p, "blocked.test:443", "REJECT")
	check(t, p, "192.0.2.3:80", "DIRECT")
	check(t, p, "other.test:443", "P2")
}

func TestInvalidPolicyCannotAcquireDirectAccess(t *testing.T) {
	for _, bad := range []string{
		"", "not a subscription", "proxies: []", "rules: ['MATCH,missing']",
		"proxy-providers: {x: {type: file, path: /etc/hosts}}",
		"proxies: [{name: unsafe, type: tailscale}]",
		"proxies: [{name: unsafe, type: http, dialer-proxy: duck}]",
		"rules: ['UNSUPPORTED,whatever,DIRECT']",
		"rules: ['RULE-SET,undefined,DIRECT']",
		"proxy-groups: [{name: loop, type: select, proxies: [loop]}]\nrules: ['MATCH,loop']",
		"rule-providers: {a: {type: http, url: 'http://example.test/rules', behavior: domain}}\nrules: ['MATCH,DIRECT']",
	} {
		if p, e := compile(context.Background(), []byte(bad)); e == nil {
			p.close()
			t.Errorf("accepted invalid input %q", bad)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.1", "169.254.0.1", "100.64.0.1", "198.19.0.1"} {
		if public(netip.MustParseAddr(ip)) {
			t.Fatalf("allowed local provider %s", ip)
		}
	}
	p := loadProfile(t, strings.Replace(subscription, "proxies: [One, Two]", "include-all-proxies: true, filter: nomatch", 1))
	check(t, p, "site.test:443", "REJECT")
}

func TestReloadPreservesValidChoiceAndInvalidatesChangedPolicy(t *testing.T) {
	p := loadProfile(t, subscription)
	if err := p.choose(1, 1); err != nil {
		t.Fatal(err)
	}
	same, e := compile(context.Background(), []byte(subscription))
	if e != nil || publish(same) {
		t.Fatal("unexpected change")
	}
	check(t, active.p, "site.test:443", "Two")
	updated, e := compile(context.Background(), []byte(strings.Replace(subscription, "MATCH,One", "MATCH,REJECT", 1)))
	if e != nil || !publish(updated) {
		t.Fatal("didn't replace subscription")
	}
	check(t, active.p, "site.test:443", "Two")
	check(t, active.p, "new.test:443", "REJECT")
}

func TestReloadFollowsSubscriptionModeUntilUserSelectsOne(t *testing.T) {
	p := loadProfile(t, "mode: direct\n"+subscription)
	check(t, p, "blocked.site.test:443", "DIRECT")
	p = loadProfile(t, subscription)
	check(t, p, "blocked.site.test:443", "REJECT")
	if err := p.choose(-1, 1); err != nil {
		t.Fatal(err)
	}
	for _, doc := range []string{"mode: direct\n" + subscription, subscription} {
		p = loadProfile(t, doc)
		if p.state().Mode != "global" {
			t.Fatal("lost explicit mode on reload")
		}
		check(t, p, "blocked.site.test:443", "One")
	}
}

func TestRemovedManualChoiceCannotSilentlyFallBackToDirect(t *testing.T) {
	p := loadProfile(t, subscription)
	if err := p.choose(1, 1); err != nil {
		t.Fatal(err)
	}
	missing := strings.Replace(subscription, "proxies: [One, Two]", "proxies: [DIRECT, One]", 1)
	for _, data := range []string{missing, missing + "\n#next"} {
		p = loadProfile(t, data)
		check(t, p, "site.test:443", "REJECT")
		check(t, p, "another.test:443", "One")
		if p.state().Groups[1].Selected != nil {
			t.Fatal("missing choice presented as available")
		}
	}
	p = loadProfile(t, subscription)
	check(t, p, "site.test:443", "Two")
	p = loadProfile(t, missing)
	if err := p.choose(1, 0); err != nil {
		t.Fatal(err)
	}
	check(t, p, "site.test:443", "DIRECT")
}
