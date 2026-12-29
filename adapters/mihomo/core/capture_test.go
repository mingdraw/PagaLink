// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"os"
	"slices"
	"testing"

	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
	"google.golang.org/protobuf/proto"
)

func TestHintsOnlyForReferencedDestinationRules(t *testing.T) {
	p := loadProfile(t, `
mode: Rule
rule-providers:
  work: {type: inline, behavior: domain, payload: ['+.example.test','.children.test','exact.test']}
  unused: {type: inline, behavior: domain, payload: ['unrelated.test']}
  v4: {type: inline, behavior: ipcidr, payload: ['203.0.113.0/24','198.18.0.0/15']}
  list: {type: inline, behavior: classical, payload: ['DOMAIN-SUFFIX,blocked.test','IP-CIDR,192.0.2.0/24']}
rules:
  - RULE-SET,work,DIRECT
  - RULE-SET,v4,DIRECT,no-resolve
  - RULE-SET,list,REJECT
  - PROCESS-NAME,example,REJECT
  - IP-CIDR,0.0.0.0/0,DIRECT,no-resolve
  - MATCH,REJECT
`)
	want := []string{"example.test", "*.example.test", "*.children.test", "exact.test", "203.0.113.0/24", "blocked.test", "*.blocked.test", "192.0.2.0/24"}
	if !slices.Equal(want, p.capture) || !p.state().Limited {
		t.Fatalf("wrong projection %v / %v", p.capture, p.state().Limited)
	}
	check(t, p, "host.example.test:443", "DIRECT")
	check(t, p, "unused.test:443", "REJECT")
	check(t, p, "198.19.0.7:443", "DIRECT")
}

func TestModeAndNestedSelectionAreSharedWithNativeGroups(t *testing.T) {
	p := loadProfile(t, "mode: global\n"+subscription)
	check(t, p, "blocked.site.test:443", "One")
	if p.choose(1, 1) != nil {
		t.Fatal("choice refused")
	}
	if current := p.proxies["Media"].Unwrap(nil, false); current.Name() != "Two" {
		t.Fatal("stale nested selection")
	}
	check(t, p, "blocked.site.test:443", "Two")
	if p.choose(2, 0) != nil {
		t.Fatal("cannot select DIRECT")
	}
	check(t, p, "blocked.site.test:443", "DIRECT")
	if p.choose(2, 1) != nil {
		t.Fatal("cannot select REJECT")
	}
	check(t, p, "site.test:443", "REJECT")
	if p.choose(-1, 0) != nil || p.choose(-1, 1) != nil {
		t.Fatal("cannot return to global mode")
	}
	p = loadProfile(t, "mode: direct\nrules: ['MATCH,REJECT']")
	// The live user mode wins over a replacement document.
	if p.mode != "global" {
		t.Fatal("reload erased current mode")
	}
	check(t, p, "site.test:443", "REJECT")
	PLStop()
	p = loadProfile(t, "mode: direct\nrules: ['MATCH,REJECT']")
	check(t, p, "site.test:443", "DIRECT")
}

func TestBoundedNativeMRS(t *testing.T) {
	for behavior, doc := range map[P.RuleBehavior]string{
		P.Domain: "+.example.test\none.test\ntwo.test\n",
		P.IPCIDR: "192.0.2.0/24\n203.0.113.7/32\n",
	} {
		var out bytes.Buffer
		if err := RP.ConvertToMrs([]byte(doc), behavior, P.TextRule, &out); err != nil {
			t.Fatal(err)
		}
		raw := out.Bytes()
		if !validMRS(raw, behavior) || validMRS(raw[:len(raw)/2], behavior) || validMRS(raw, P.Classical) {
			t.Fatalf("unexpected preflight outcome for %v", behavior)
		}
		p := loadProfile(t, `
rule-providers:
  lab: {type: inline, behavior: domain, payload: [unused.test]}
rules:
  - RULE-SET,lab,REJECT,no-resolve
  - MATCH,DIRECT
`)
		set := ruleSource{Type: "http", Behavior: "domain", Format: "mrs"}
		target, hint := "www.example.test:80", "*.example.test"
		if behavior == P.IPCIDR {
			set.Behavior = "ipcidr"
			target, hint = "192.0.2.48:443", "192.0.2.0/24"
		}
		cfg := profile{Sets: map[string]ruleSource{"lab": set}, Rules: []string{"RULE-SET,lab,REJECT,no-resolve"}}
		if err := p.loadSets(context.Background(), cfg, map[string][]byte{"rlab": raw}, nil); err != nil {
			t.Fatal(err)
		}
		tunnel.UpdateRules(p.rules, p.sub, p.sets)
		p.capture = nil
		p.captureHints(cfg)
		if !slices.Contains(p.capture, hint) {
			t.Fatalf("MRS missing capture hint %q in %v", hint, p.capture)
		}
		check(t, p, target, "REJECT")
		check(t, p, "not-example.test:80", "DIRECT")
		PLStop()
	}
}

func TestNativeGeoSiteUsesSessionDirectory(t *testing.T) {
	old := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	t.Cleanup(func() { C.SetHomeDir(old) })
	raw, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{
		{CountryCode: "CN", Domain: []*router.Domain{{Type: router.Domain_Domain, Value: "region.test"}}},
		{CountryCode: "DEMO", Domain: []*router.Domain{{Type: router.Domain_Full, Value: "exact.test"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(C.Path.GeoSite(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	p := loadProfile(t, "rules: ['GEOSITE,CN,REJECT','GEOSITE,DEMO,REJECT','MATCH,DIRECT']")
	check(t, p, "www.region.test:443", "REJECT")
	check(t, p, "exact.test:443", "REJECT")
	check(t, p, "www.exact.test:443", "DIRECT")
}

func TestProviderHeaderRestrictions(t *testing.T) {
	d := download{url: "https://assets.example.test/policy", header: mapping{"User-Agent": []any{"PagaLink-test"}, "Authorization": "test-only"}}
	req, err := d.request(context.Background())
	if err != nil || req.UserAgent() != "PagaLink-test" || req.Header.Get("Authorization") != "test-only" {
		t.Fatal("provider headers dropped")
	}
	for _, header := range []mapping{{"Host": "example.test"}, {"X-Test": "a\nb"}, {"Transfer-Encoding": "chunked"}} {
		d.header = header
		if _, err := d.request(context.Background()); err == nil {
			t.Fatal("unsafe header accepted")
		}
	}
}
