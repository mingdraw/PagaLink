// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func observed(t *testing.T, p *policy, target string) decision {
	t.Helper()
	m := &C.Metadata{NetWork: C.TCP, Type: C.INNER}
	if err := m.SetRemoteAddress(target); err != nil {
		t.Fatal(err)
	}
	var d decision
	actual, err := p.routeWithTrace(context.Background(), m, &d)
	if actual == nil {
		if !errors.Is(err, rejected) || (d.Exit != "reject" && d.Exit != "reject-drop") {
			t.Fatalf("inconsistent rejection: %+v, %v", d, err)
		}
	} else {
		var want any = map[string]string{"node": actual.Name()}
		if actual.Type() == C.Direct {
			want = "direct"
		}
		if err != nil || !reflect.DeepEqual(d.Exit, want) {
			t.Fatalf("selection and trace differ: %+v, %v", d, err)
		}
	}
	return d
}

func TestIPv6RoutesAndProviderHints(t *testing.T) {
	p := loadProfile(t, `
rule-providers:
  local:
    type: inline
    behavior: ipcidr
    payload: ['fd01::/48']
rules:
  - IP-CIDR6,2001:db8::/32,DIRECT,no-resolve
  - RULE-SET,local,REJECT,no-resolve
  - IP-CIDR6,::/0,REJECT,no-resolve
  - MATCH,DIRECT
`)
	if !slices.Contains(p.capture, "fd01::/48") || !slices.Contains(p.capture, "2001:db8::/32") || slices.Contains(p.capture, "::/0") {
		t.Fatal(p.capture)
	}
	for i, host := range []string{"[2001:db8::1]:443", "[fd01::1]:443", "[2001:db9::1]:80", "192.0.2.1:80"} {
		d := observed(t, p, host)
		if d.Rule == nil || d.Rule.Index != i+1 {
			t.Fatalf("bad trace for %s: %+v", host, d)
		}
	}
}

func TestTraceKeepsOrderedRuleAndGroupPath(t *testing.T) {
	p := loadProfile(t, subscription)
	for _, tc := range []struct {
		host   string
		index  int
		groups []string
		exit   any
	}{
		{"blocked.site.test:80", 1, nil, "reject"},
		{"site.test:443", 2, []string{"Traffic", "Media"}, map[string]string{"node": "One"}},
		{"keyword.test:443", 3, nil, map[string]string{"node": "Two"}},
		{"a.intranet.test:80", 4, nil, "direct"},
		{"192.0.2.4:443", 5, nil, map[string]string{"node": "Two"}},
		{"10.0.0.1:80", 6, nil, "direct"},
		{"no-match.test:8443", 7, nil, "reject-drop"},
		{"other.test:443", 8, nil, map[string]string{"node": "One"}},
	} {
		d := observed(t, p, tc.host)
		if d.Mode != "rule" || d.Rule == nil || d.Rule.Index != tc.index || d.Rule.Text != p.lines[tc.index-1] || d.SubRule != nil || !slices.Equal(d.Groups, tc.groups) || !reflect.DeepEqual(d.Exit, tc.exit) {
			t.Fatalf("%s: %+v, rule=%+v", tc.host, d, d.Rule)
		}
	}
	if p.choose(0, 1) != nil {
		t.Fatal("selector direct")
	}
	d := observed(t, p, "site.test:443")
	if d.Exit != "direct" || !slices.Equal(d.Groups, []string{"Traffic"}) || d.Rule.Index != 2 {
		t.Fatal("group exit")
	}
	for mode, name := range []string{"rule", "global", "direct"} {
		if mode == 0 {
			continue
		}
		if p.choose(-1, mode) != nil {
			t.Fatal("mode")
		}
		d := observed(t, p, "blocked.site.test:443")
		if d.Mode != name || d.Rule != nil || d.SubRule != nil || (name == "direct" && (len(d.Groups) != 0 || d.Exit != "direct")) ||
			(name == "global" && (len(d.Groups) == 0 || d.Groups[0] != "GLOBAL")) {
			t.Fatalf("mode: %+v", d)
		}
	}
	p = loadProfile(t, "rules: ['DOMAIN,other.test,REJECT']")
	d = observed(t, p, "unmatched.test:443")
	if d.Rule != nil || d.Exit != "direct" {
		t.Fatalf("implicit direct: %+v", d)
	}
}

func TestConcurrentSubRuleTracesAreScopedToOneFlow(t *testing.T) {
	p := loadProfile(t, `
proxies:
  - {name: A, type: socks5, server: 127.0.0.1, port: 31001}
proxy-groups:
  - {name: Skip, type: select, proxies: [PASS, REJECT]}
  - {name: Web, type: select, proxies: [A, DIRECT]}
sub-rules:
  inner:
    - DOMAIN-SUFFIX,example.test,Web
    - MATCH,REJECT
rules:
  - DOMAIN-SUFFIX,example.test,Skip
  - SUB-RULE,(DST-PORT,8443),inner
  - MATCH,DIRECT
`)
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			d := observed(t, p, "db.example.test:8443")
			if d.Rule == nil || d.Rule.Index != 2 || d.SubRule == nil || *d.SubRule != (hit{"inner", 1, "DOMAIN-SUFFIX,example.test,Web"}) || !slices.Equal(d.Groups, []string{"Web"}) {
				t.Errorf("nested Web rule: %+v, sub=%+v", d, d.SubRule)
			}
			d = observed(t, p, "other.test:8443")
			if d.SubRule == nil || d.SubRule.Index != 2 || d.Exit != "reject" {
				t.Error("nested reject")
			}
			d = observed(t, p, "db.example.test:443")
			if d.Rule == nil || d.Rule.Index != 3 || d.SubRule != nil || len(d.Groups) > 0 || d.Exit != "direct" {
				t.Error("skipped PASS group retained")
			}
		})
	}
	wg.Wait()
	p.pending.Range(func(_, _ any) bool { t.Fatal("retained flow metadata"); return false })
}

func TestSubRuleBalancesOnceAndPassRuleContinuesWithinTable(t *testing.T) {
	p, err := compile(context.Background(), []byte(`
proxies:
  - {name: A, type: socks5, server: 127.0.0.1, port: 31111}
proxy-groups:
  - {name: RR, type: load-balance, strategy: round-robin, proxies: [A, PASS-RULE]}
sub-rules:
  inner:
    - MATCH,RR
    - MATCH,REJECT
rules:
  - SUB-RULE,(NETWORK,TCP),inner
  - MATCH,DIRECT
`))
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	for i := range 6 {
		d := observed(t, p, "app.test:443")
		if d.Rule == nil || d.Rule.Index != 1 || d.SubRule == nil || d.SubRule.Index != 1+i%2 ||
			(i%2 == 1 && (d.Exit != "reject" || len(d.Groups) != 0)) || (i%2 == 0 && !slices.Equal(d.Groups, []string{"RR"})) {
			t.Fatalf("flipped or leaked group: %+v", d)
		}
	}
}

func TestBoundGroupPrecedesMatchOnlyInRuleMode(t *testing.T) {
	p, err := compile(context.Background(), []byte(`
proxies:
  - {name: A, type: socks5, server: 127.0.0.1, port: 31001}
  - {name: B, type: socks5, server: 127.0.0.1, port: 31002}
proxy-groups:
  - {name: Main, type: select, proxies: [A, B]}
  - {name: RR, type: load-balance, strategy: round-robin, proxies: [B, A]}
  - {name: Via, type: select, proxies: [RR]}
  - {name: Local, type: select, proxies: [DIRECT]}
  - {name: Skip, type: select, proxies: [PASS-RULE]}
  - {name: 'https://group.example.test/private', type: select, proxies: [REJECT]}
rules:
  - MATCH,DIRECT
`))
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	bound := func(name string, want string, failure error, groups ...string) {
		t.Helper()
		var d decision
		m := &C.Metadata{NetWork: C.TCP, Type: C.INNER, Host: "app.site.test", DstPort: 443}
		a, err := p.routeBound(context.Background(), m, &d, &name)
		if !errors.Is(err, failure) || d.Rule != nil || d.SubRule != nil || d.Mode != p.mode ||
			!slices.Equal(d.Groups, groups) || (failure == nil && (a == nil || a.Name() != want)) ||
			(failure != nil && (a != nil || d.Exit != "reject")) {
			t.Fatalf("unexpected bound result: %v %v %+v", a, err, d)
		}
	}
	for _, expect := range []string{"B", "A", "B", "A"} {
		bound("Via", expect, nil, "Via", "RR")
	}
	bound("Local", "DIRECT", nil, "Local")
	bound("Skip", "", rejected, "Skip")
	masked := label("https://group.example.test/private")
	bound(masked, "", rejected, masked)
	bound("DIRECT", "DIRECT", nil)
	bound("REJECT", "", rejected)
	bound("GLOBAL", "A", nil, "GLOBAL", "Main")
	for _, name := range []string{"", "A", "removed"} {
		bound(name, "", choiceMissing)
	}
	check(t, p, "app.site.test:443", "DIRECT")
	p.mode = "global"
	bound("Via", "A", nil, "GLOBAL", "Main")
	p.mode = "direct"
	bound("Via", "DIRECT", nil)
}

func TestTraceRestrictsUnsafeDisplayLabels(t *testing.T) {
	for _, line := range []string{"DOMAIN-REGEX,https://fixture.test/x,Web", "DOMAIN," + strings.Repeat("x", 600) + ",Web", "MATCH,unsafe\nsecond", "https://fixture.test"} {
		h := displayRule("", 23, line)
		if h.Index != 23 || len(h.Text) > 512 || strings.Contains(h.Text, "://") || strings.Contains(h.Text, "\n") || !strings.HasSuffix(h.Text, ",…") {
			t.Fatal("unsafe display rule")
		}
	}
}
