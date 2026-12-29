// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"strings"
	"sync"
	"unicode"

	C "github.com/metacubex/mihomo/constant"
)

// Captured during the single real rule walk and proxy selection. Never
// re-evaluate health checks, round-robin counters or DNS for diagnostics.
type decision struct {
	Mode    string   `json:"mode"`
	Rule    *hit     `json:"rule"`
	SubRule *hit     `json:"sub_rule"`
	Groups  []string `json:"groups"`
	Exit    any      `json:"exit"`
}

type hit struct {
	Table string `json:"table"`
	Index int    `json:"index"`
	Text  string `json:"text"`
}

func displayRule(table string, index int, raw string) *hit {
	raw = strings.TrimSpace(raw)
	if len(raw) > 512 || strings.Contains(raw, "://") || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		kind, _, _ := strings.Cut(raw, ",")
		if kind == "" || len(kind) > 32 || strings.IndexFunc(kind, func(r rune) bool { return (r < 'A' || r > 'Z') && r != '-' && !unicode.IsDigit(r) }) >= 0 {
			kind = "RULE"
		}
		raw = kind + ",…"
	}
	if table != "" {
		table = label(table)
	}
	return &hit{table, index, raw}
}

// Native SUB-RULE calls the nested rules itself. Decorate those matches
// rather than walking them a second time. The metadata pointer belongs to
// this one synchronous invocation and is removed before leaving route().
type observedSubRule struct {
	C.Rule
	pending *sync.Map
	table   string
	index   int
	raw     string
}

func (r *observedSubRule) Match(m *C.Metadata, h C.RuleMatchHelper) (bool, string) {
	ok, name := r.Rule.Match(m, h)
	if ok {
		if item, exists := r.pending.Load(m); exists {
			item.(*decision).SubRule = displayRule(r.table, r.index, r.raw)
		}
	}
	return ok, name
}

func (d *decision) setExit(a C.Proxy) {
	switch a.Type() {
	case C.Direct:
		d.Exit = "direct"
	case C.RejectDrop:
		d.Exit = "reject-drop"
	case C.Reject, C.Pass, C.PassRule, C.Compatible:
		d.Exit = "reject"
	default:
		d.Exit = map[string]string{"node": label(a.Name())}
	}
}
