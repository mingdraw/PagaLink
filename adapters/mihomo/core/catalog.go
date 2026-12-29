// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"

	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
)

// No subscription text, endpoints or provider URLs are passed through the
// settings channel. An index from a preview is never valid after a reload.
type defaults struct {
	Mode    string            `json:"mode"`
	Choices map[string]string `json:"choices"`
}

var choiceMissing = errors.New("saved selection is no longer available")

func choiceKey(name string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
}

func (p *policy) applyDefaults(d defaults) error {
	switch d.Mode {
	case "":
	case "rule", "global", "direct":
		p.mode, p.modeChosen = d.Mode, true
	default:
		return invalid
	}
	if len(d.Choices) == 0 {
		return nil
	}
	// A removed group or member must never change the exit to the first
	// advertised node (which could be DIRECT).
	found := 0
	for i, s := range p.selectors {
		wanted, ok := d.Choices[choiceKey(label(s.Name()))]
		if !ok {
			continue
		}
		for j, member := range s.Proxies() {
			if choiceKey(label(member.Name())) == wanted {
				if err := p.choose(i, j); err != nil {
					return err
				}
				found++
				break
			}
		}
	}
	if found != len(d.Choices) {
		return choiceMissing
	}
	return nil
}

type routeInfo struct {
	Target string `json:"target"`
	Hit    *hit   `json:"hit"`
}
type automaticInfo struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Members []string `json:"members"`
	Total   int      `json:"total"`
}
type catalog struct {
	Automatic []automaticInfo `json:"automatic"`
	Routes    []routeInfo     `json:"routes"`
	Truncated bool            `json:"truncated"`
}

// The plugin negotiates the host's smaller IPC 27/28 projection later in Rust.
const (
	maxCatalogRows  = 16 << 10
	maxCatalogBytes = 1 << 20
)

// This is a bounded explanation of the parsed policy. Never call Match,
// Unwrap or Now on an automatic group to render a preview.
func (p *policy) describe(cfg profile) catalog {
	out := catalog{Automatic: []automaticInfo{}, Routes: []routeInfo{}}
	cost, members := 0, 0
	for _, item := range cfg.Groups {
		name, _ := item["name"].(string)
		kind, _ := item["type"].(string)
		g := p.proxies[name].Adapter()
		if _, ok := g.(*selector); ok {
			continue
		}
		a := automaticInfo{Name: label(name), Kind: kind, Members: []string{}}
		cost += len(a.Name) + len(a.Kind) + 16
		if group, ok := g.(interface{ Proxies() []C.Proxy }); ok {
			proxies := group.Proxies()
			a.Total = len(proxies)
			for j, proxy := range proxies {
				m := label(proxy.Name())
				if j == 32 || members+len(m)+2 > 32<<10 {
					break
				}
				a.Members = append(a.Members, m)
				members += len(m) + 2
			}
		}
		out.Automatic = append(out.Automatic, a)
	}
	cost += members
	// Reserve the end of the main table first. Large subscriptions commonly
	// put GEOIP and MATCH there. Keep original indices and order in the UI.
	appendTable := func(table string, lines []string, offset int) {
		for i, raw := range lines {
			index := offset + i + 1
			if table == "" && len(p.lines) == 0 {
				index = 0
			}
			_, _, target, _ := RC.ParseRulePayload(raw, true)
			h := displayRule(table, index, raw)
			name := label(target)
			cost += len(name) + len(h.Table) + len(h.Text) + 16
			if len(out.Routes) >= maxCatalogRows || cost > maxCatalogBytes {
				out.Truncated = true
				return
			}
			out.Routes = append(out.Routes, routeInfo{name, h})
		}
	}
	end := max(0, len(cfg.Rules)-16)
	appendTable("", cfg.Rules[end:], end)
	tail := len(out.Routes)
	appendTable("", cfg.Rules[:end], 0)
	// Rotate the reserved rows back behind the prefix.
	if len(out.Routes) > tail {
		rows := slices.Clone(out.Routes[:tail])
		copy(out.Routes, out.Routes[tail:])
		copy(out.Routes[len(out.Routes)-tail:], rows)
	}
	for _, table := range slices.Sorted(maps.Keys(p.sub)) {
		if out.Truncated {
			break
		}
		if len(p.sub[table]) > 0 {
			appendTable(table, cfg.SubRules[table], 0)
		}
	}
	return out
}
