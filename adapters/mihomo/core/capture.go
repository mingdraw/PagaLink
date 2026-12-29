// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"net/netip"
	"regexp"
	"strings"

	P "github.com/metacubex/mihomo/constant/provider"
	RC "github.com/metacubex/mihomo/rules/common"
)

var needsSource = regexp.MustCompile(`(?i)(?:^|\()\s*(?:PROCESS-[A-Z-]+|SRC-[A-Z-]+|IN-[A-Z-]+|UID|DSCP)\s*,`)

// These are only hints for split capture and conflict presentation. They never
// choose a proxy. The actual decision uses the full, ordered list, including
// rules which cannot be expressed as a host or a prefix.
func (p *policy) captureHints(cfg profile) {
	const max = 8192
	size := 0
	seen := map[string]bool{}
	add := func(name string) {
		if len(p.capture) >= max || name == "" || len(name) > 255 || size+len(name) > 512<<10 || seen[name] {
			return
		}
		seen[name] = true
		size += len(name)
		p.capture = append(p.capture, name)
	}
	domain := func(name string, suffix bool) {
		if name == "" || strings.ContainsAny(name, "+*/:") {
			return
		}
		if _, e := netip.ParseAddr(name); e == nil {
			return
		}
		add(name)
		if suffix {
			add("*." + name)
		}
	}
	prefix := func(body string) {
		// Never publish a default route or a collision with the synthetic
		// pool, e.g. the common Clash fake-ip range 198.18.0.0/15.
		if cidr, e := netip.ParsePrefix(body); e == nil && cidr.Addr().Is4() && cidr.Bits() >= 4 &&
			!cidr.Overlaps(netip.MustParsePrefix("198.19.0.0/16")) {
			add(cidr.Masked().String())
		} else if e == nil && cidr.Addr().Is6() && !cidr.Addr().Is4In6() &&
			((cidr.Bits() > 3 && netip.MustParsePrefix("2000::/3").Contains(cidr.Addr())) ||
				(cidr.Bits() > 7 && cidr.Addr().IsPrivate())) {
			add(cidr.Masked().String())
		}
	}
	sets := []string{}
	used := map[string]bool{}
	rule := func(line string, withTarget bool) {
		typ, body, _, params := RC.ParseRulePayload(line, withTarget)
		if src, _ := RC.ParseParams(params); src {
			p.limited = true
			return
		}
		switch typ {
		case "DOMAIN", "DOMAIN-SUFFIX":
			domain(body, typ == "DOMAIN-SUFFIX")
		case "IP-CIDR", "IP-CIDR6":
			prefix(body)
		case "RULE-SET":
			if withTarget && !used[body] {
				sets = append(sets, body)
				used[body] = true
			}
		}
	}
	// Give explicit rules priority in the bounded snapshot. Large providers
	// should not crowd out the user's individual domain rules.
	for _, line := range cfg.Rules {
		rule(line, true)
	}
	for _, name := range sets {
		if len(p.capture) >= max {
			break
		}
		set := cfg.Sets[name]
		provider := p.sets[name]
		visit := func(key string) bool {
			switch provider.Behavior() {
			case P.Domain:
				if strings.HasPrefix(key, ".") {
					add("*" + key)
				} else {
					domain(strings.TrimPrefix(key, "+."), strings.HasPrefix(key, "+."))
				}
			case P.IPCIDR:
				prefix(key)
			case P.Classical:
				rule(key, false)
			}
			return len(p.capture) < max
		}
		if set.Type == "http" && set.Format == "mrs" {
			// DumpMrs expands the whole domain trie before iterating. Large
			// sets stay in the native matcher only.
			if dump, ok := provider.Strategy().(interface{ DumpMrs(func(string) bool) }); ok && provider.Count() <= max {
				dump.DumpMrs(visit)
			}
		} else {
			for _, key := range set.Payload {
				if !visit(strings.TrimSpace(key)) {
					break
				}
			}
		}
	}
}
