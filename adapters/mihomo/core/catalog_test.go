// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMaskedChoicesSurviveReorderWithoutAliasCollisions(t *testing.T) {
	const masked = "https://proxy.example.test/private"
	doc := strings.ReplaceAll(subscription, "Two", masked)
	doc = strings.ReplaceAll(doc, "Media", strings.Repeat("M", 257))
	p := loadProfile(t, doc)
	g := p.state().Groups[1]
	want := g.Members[1]
	if g.Name == "" || len(g.Name) > 256 || strings.Contains(want, "://") || want == label(want) {
		t.Fatal("masked identities must not collide with literal names")
	}
	d := defaults{Choices: map[string]string{choiceKey(g.Name): choiceKey(want)}}
	p = loadProfile(t, strings.Replace(doc, "[One, "+masked+"]", "["+masked+", One]", 1))
	if err := p.applyDefaults(d); err != nil {
		t.Fatal(err)
	}
	check(t, p, "site.test:443", masked)
	if got := p.state().Groups[1]; got.Selected == nil || *got.Selected != 0 || got.Members[0] != want {
		t.Fatal("choice incorrectly depended on the previous position")
	}
}

func TestCatalogIncludesAutomaticGroupsAndReferencedTablesOnly(t *testing.T) {
	p := loadProfile(t, `
proxies:
  - {name: One, type: socks5, server: 127.0.0.1, port: 31001}
proxy-groups:
  - {name: Auto, type: fallback, proxies: [One, DIRECT]}
sub-rules:
  inner:
    - IP-CIDR6,2001:db8::/48,Auto,no-resolve
    - MATCH,REJECT
  unused:
    - MATCH,REJECT
rules:
  - SUB-RULE,(NETWORK,TCP),inner
  - MATCH,DIRECT
`)
	c := p.catalog
	if len(c.Automatic) != 1 || c.Automatic[0].Name != "Auto" || c.Automatic[0].Total != 2 ||
		!slices.Equal(c.Automatic[0].Members, []string{"One", "DIRECT"}) {
		t.Fatalf("missing automatic groups: %+v", c.Automatic)
	}
	if c.Truncated || len(c.Routes) != 4 || c.Routes[2].Target != "Auto" ||
		*c.Routes[2].Hit != (hit{"inner", 1, "IP-CIDR6,2001:db8::/48,Auto,no-resolve"}) {
		t.Fatal("missing or out of order policy table")
	}
}

func TestTruncatedCatalogKeepsBothEndsWithOriginalNumbers(t *testing.T) {
	for _, length := range []int{1, 16, 17, 4096, 4097, 9134, maxCatalogRows, maxCatalogRows + 1} {
		config := "rules:\n" + strings.Repeat("  - DOMAIN,example.test,REJECT\n", length-1) + "  - MATCH,DIRECT\n"
		p := loadProfile(t, config)
		rows := p.catalog.Routes
		if len(rows) != min(length, maxCatalogRows) || p.catalog.Truncated != (length > maxCatalogRows) ||
			rows[0].Hit.Index != 1 || rows[len(rows)-1].Hit.Index != length ||
			rows[len(rows)-1].Hit.Text != "MATCH,DIRECT" || len(p.rules) != length {
			t.Fatalf("wrong length or endpoints for %d", length)
		}
		for i := 1; i < len(rows); i++ {
			if rows[i-1].Hit.Index >= rows[i].Hit.Index {
				t.Fatalf("duplicate or out of order at %d", i)
			}
		}
	}
}

func TestDirectIPv6LiteralUsesIPv6Socket(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback not available")
	}
	defer listener.Close()
	loadProfile(t, "rules: ['IP-CIDR6,::1/128,DIRECT,no-resolve','MATCH,REJECT']")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var trace decision
	conn, err := dial(ctx, listener.Addr().String(), &trace)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if trace.Rule == nil || trace.Rule.Index != 1 || trace.Exit != "direct" || conn.RemoteAddr().String() != listener.Addr().String() {
		t.Fatal("wrong IPv6 route or outcome")
	}
	if _, err := (originalDNS{}).LookupIPv4(ctx, "::1"); err == nil {
		t.Fatal("IPv6 literal returned for an IPv4 lookup")
	}
}
