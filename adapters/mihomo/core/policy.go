// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	group "github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/common/convert"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules"
	RC "github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/tunnel"
	"go.yaml.in/yaml/v3"
)

// Decode only outbound policy. A subscription cannot configure listeners, a
// controller, user accounts, TUN, scripts, UI, an updater or a second DNS stub.
type mapping = map[string]any
type profile struct {
	Mode     string                `yaml:"mode"`
	Proxies  []mapping             `yaml:"proxies"`
	Groups   []mapping             `yaml:"proxy-groups"`
	Rules    []string              `yaml:"rules"`
	SubRules map[string][]string   `yaml:"sub-rules"`
	Sources  map[string]mapping    `yaml:"proxy-providers"`
	Sets     map[string]ruleSource `yaml:"rule-providers"`
}

type selection struct {
	Name     string   `json:"name"`
	Members  []string `json:"members"`
	Selected *int     `json:"selected"`
}
type state struct {
	Limited bool        `json:"limited"`
	Mode    string      `json:"mode"`
	Nodes   int         `json:"nodes"`
	Rules   int         `json:"rules"`
	Groups  []selection `json:"groups"`
}

type policy struct {
	defaults defaults
	catalog  catalog
	proxies  map[string]C.Proxy
	// Only groups, keyed by the same display labels sent to Rust.
	groups     map[string]C.Proxy
	disableUDP map[string]bool
	providers  map[string]P.ProxyProvider
	sets       map[string]P.RuleProvider
	sub        map[string][]C.Rule
	rules      []C.Rule
	lines      []string
	pending    sync.Map
	selectors  []*selector
	nodes      int
	mode       string
	modeChosen bool
	capture    []string
	limited    bool
	digest     hash.Hash
}

var (
	invalid       = errors.New("invalid subscription")
	providerError = errors.New("provider unavailable")
	rejected      = errors.New("rule denied")
	active        struct {
		sync.RWMutex
		p *policy
	}
)

func (p *policy) close() {
	for _, provider := range p.providers {
		if c, ok := provider.(io.Closer); ok {
			_ = c.Close()
		}
	}
	for _, provider := range p.sets {
		if c, ok := provider.(io.Closer); ok {
			_ = c.Close()
		}
	}
	for _, proxy := range p.proxies {
		_ = proxy.Close()
	}
}

func decode(data []byte) (profile, error) {
	var cfg profile
	if len(data) == 0 || len(data) > 8<<20 {
		return cfg, invalid
	}
	data = bytes.TrimSpace(data)
	if !bytes.Contains(data, []byte(":")) {
		if raw, err := convert.TryDecodeBase64(string(data)); err == nil {
			data = bytes.TrimSpace(raw)
		}
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		// Never interpret a malformed YAML policy as a node-only subscription.
		for line := range strings.SplitSeq(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			scheme, _, ok := strings.Cut(line, "://")
			if !ok || scheme == "" || strings.ContainsAny(scheme, ": #[]{}\t") {
				return profile{}, invalid
			}
		}
		nodes, err := convert.ConvertsV2Ray(data)
		if err != nil || len(nodes) == 0 {
			return profile{}, invalid
		}
		cfg = profile{Proxies: nodes}
	}
	return boundedProfile(cfg)
}

func boundedProfile(cfg profile) (profile, error) {
	if len(cfg.Rules) > 100000 || len(cfg.Groups) > 255 || len(cfg.Sets)+len(cfg.Sources) > 128 ||
		len(cfg.Proxies) > 4096 || len(cfg.SubRules) > 128 {
		return profile{}, invalid
	}
	return cfg, nil
}

// These adapters do not start a local device or read a user-supplied key file.
// Disable per-node interface/routing overrides. The socket hook is authoritative.
func checkNode(node mapping) error {
	switch node["type"] {
	case "ss", "ssr", "vmess", "vless", "trojan", "socks5", "http", "snell", "anytls", "hysteria2", "tuic":
	default:
		return invalid
	}
	if !safeOptions(node, 0) {
		return invalid
	}
	name, _ := node["name"].(string)
	if strings.TrimSpace(name) == "" || len(name) > 512 {
		return invalid
	}
	return nil
}

// TLS keys and socket overrides can also be nested under plugin-opts, xhttp
// and similar protocol-specific mappings. Never interpret local paths.
func safeOptions(value any, depth int) bool {
	if depth > 16 {
		return false
	}
	switch v := value.(type) {
	case mapping:
		for k, child := range v {
			switch strings.ToLower(k) {
			case "routing-mark", "interface-name", "dialer-proxy", "certificate", "private-key", "ca", "ca-str", "client-certificate", "client-key":
				return false
			}
			if !safeOptions(child, depth+1) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !safeOptions(child, depth+1) {
				return false
			}
		}
	case map[any]any:
		return false
	case string:
		return !strings.ContainsRune(v, 0)
	}
	return true
}

func compile(ctx context.Context, data []byte) (result *policy, failure error) {
	return compileConfigured(ctx, data, defaults{})
}

func compileConfigured(ctx context.Context, data []byte, saved defaults) (result *policy, failure error) {
	return compileArchive(ctx, data, saved, nil)
}

func compileArchive(ctx context.Context, data []byte, saved defaults, archive *sourceArchive) (result *policy, failure error) {
	// A malformed upstream option may panic instead of returning an error.
	// Do not let it escape the load boundary or publish a partial policy.
	defer func() {
		if recover() != nil {
			result, failure = nil, invalid
		}
	}()
	if archive != nil {
		if archive.replay {
			archive.data = data
			var err error
			data, err = archive.take("", 8<<20)
			if err != nil {
				return nil, err
			}
		} else {
			archive.add("", data)
		}
	}
	cfg, err := decode(data)
	if err != nil {
		return nil, err
	}
	p := &policy{
		defaults: saved,
		proxies: map[string]C.Proxy{
			"DIRECT":      adapter.NewProxy(outbound.NewDirect()),
			"REJECT":      adapter.NewProxy(outbound.NewReject()),
			"REJECT-DROP": adapter.NewProxy(outbound.NewRejectDrop()),
			"PASS":        adapter.NewProxy(outbound.NewPass()),
			"PASS-RULE":   adapter.NewProxy(outbound.NewPassRule()),
		},
		providers: make(map[string]P.ProxyProvider), sets: make(map[string]P.RuleProvider),
		sub:  make(map[string][]C.Rule),
		mode: "rule", digest: sha256.New(),
	}
	ok := false
	defer func() {
		if !ok {
			p.close()
		}
	}()
	p.digest.Write(data)
	switch strings.ToLower(cfg.Mode) {
	case "", "rule":
	case "global", "direct":
		p.mode = strings.ToLower(cfg.Mode)
	default:
		return nil, invalid
	}
	var names []string
	for _, node := range cfg.Proxies {
		if err = checkNode(node); err != nil {
			return nil, err
		}
		proxy, e := adapter.ParseProxy(node)
		if e != nil {
			return nil, invalid
		}
		if p.proxies[proxy.Name()] != nil || proxy.Name() == "GLOBAL" {
			_ = proxy.Close()
			return nil, invalid
		}
		names = append(names, proxy.Name())
		p.proxies[proxy.Name()] = proxy
	}
	p.nodes = len(names)
	if err = p.sources(ctx, cfg, names, archive); err != nil {
		return nil, err
	}
	if p.nodes == 0 && len(cfg.Rules) == 0 {
		return nil, invalid
	}
	p.lines = cfg.Rules
	if len(cfg.Rules) == 0 {
		// Node lists have no Clash routing document. Offer a real selector,
		// with the first configured node as the initial default.
		target := "GLOBAL"
		if len(cfg.Groups) > 0 {
			target, _ = cfg.Groups[0]["name"].(string)
		}
		cfg.Rules = []string{"MATCH," + target}
	}
	for name := range cfg.SubRules {
		p.sub[name] = nil
	}
	visiting := map[string]bool{}
	var parse func(string, []string) ([]C.Rule, error)
	parse = func(name string, lines []string) ([]C.Rule, error) {
		if visiting[name] || len(lines) == 0 || len(lines) > 100000 {
			return nil, invalid
		}
		visiting[name] = true
		defer delete(visiting, name)
		var result []C.Rule
		for i, line := range lines {
			p.limited = p.limited || needsSource.MatchString(line)
			if len(line) > 8192 || strings.Count(line, "(") > 128 {
				return nil, invalid
			}
			typ, body, target, params := RC.ParseRulePayload(line, true)
			if typ == "SUB-RULE" {
				if target == "" {
					return nil, invalid
				}
				if p.sub[target] == nil {
					nested, e := parse(target, cfg.SubRules[target])
					if e != nil {
						return nil, e
					}
					p.sub[target] = nested
				}
			} else if p.proxies[target] == nil {
				return nil, invalid
			}
			if err := ensureGeo(ctx, line, archive); err != nil {
				return nil, err
			}
			r, e := rules.ParseRule(typ, body, target, params, p.sub)
			if e != nil {
				return nil, invalid
			}
			for _, ref := range r.ProviderNames() {
				if _, declared := cfg.Sets[ref]; !declared || p.sets[ref] == nil {
					return nil, invalid
				}
			}
			if name != "" && typ != "SUB-RULE" {
				r = &observedSubRule{r, &p.pending, name, i + 1, line}
			}
			result = append(result, r)
		}
		return result, nil
	}
	p.rules, err = parse("", cfg.Rules)
	if err != nil {
		return nil, err
	}
	if archive != nil && archive.replay && len(archive.data) != 0 {
		return nil, invalid
	}
	if archive == nil || !archive.omitCapture {
		p.captureHints(cfg)
	}
	p.catalog = p.describe(cfg)
	if !p.presentable() {
		return nil, invalid
	}
	ok = true
	return p, nil
}

func (p *policy) buildGroups(groups []mapping, names []string) error {
	allProviders := slices.Sorted(maps.Keys(p.providers))
	specs := map[string]mapping{}
	var order []string
	for _, g := range groups {
		name, _ := g["name"].(string)
		if name == "" || specs[name] != nil || p.proxies[name] != nil {
			return invalid
		}
		specs[name] = g
		order = append(order, name)
	}
	if specs["GLOBAL"] == nil {
		// Offer the built-ins as well as nodes and groups. Node-only feeds
		// must start with an actual proxy, never an implicit direct route.
		candidates := append(append([]string{"DIRECT", "REJECT"}, names...), order...)
		g := mapping{"name": "GLOBAL", "type": "select", "proxies": candidates, "use": allProviders}
		if len(order) > 0 {
			g["default-selected"] = order[0]
		} else if len(names) > 0 {
			g["default-selected"] = names[0]
		} else if len(allProviders) > 0 {
			g["default-selected"] = p.providers[allProviders[0]].Proxies()[0].Name()
		}
		specs["GLOBAL"] = g
		order = append(order, "GLOBAL")
	}
	names = slices.Sorted(slices.Values(names))
	visiting := map[string]bool{}
	var build func(string) error
	build = func(name string) error {
		if p.proxies[name] != nil {
			return nil
		}
		g := specs[name]
		if g == nil || visiting[name] {
			return invalid
		}
		visiting[name] = true
		if list, ok := g["proxies"].([]any); ok {
			for _, entry := range list {
				ref, ok := entry.(string)
				if !ok || build(ref) != nil {
					return invalid
				}
			}
		}
		if err := checkGroup(g); err != nil {
			return err
		}
		// Never allow a filtered or empty provider to turn into COMPATIBLE
		// (a direct connection) without a rule explicitly requesting DIRECT.
		if _, ok := g["empty-fallback"]; !ok {
			g["empty-fallback"] = "REJECT"
		}
		proxy, err := group.ParseProxyGroup(g, p.proxies, p.providers, names, allProviders)
		if err != nil {
			return invalid
		}
		if s, ok := proxy.(*group.Selector); ok {
			proxy = &selector{Selector: s, reject: p.proxies["REJECT"]}
		}
		p.proxies[name] = adapter.NewProxy(proxy)
		delete(visiting, name)
		return nil
	}
	p.groups = make(map[string]C.Proxy, len(order))
	p.disableUDP = make(map[string]bool)
	decoder := structure.NewDecoder(structure.Option{TagName: "group", WeaklyTypedInput: true})
	for _, name := range order {
		if err := build(name); err != nil {
			return err
		}
		key := label(name)
		if p.groups[key] != nil {
			return invalid
		}
		p.groups[key] = p.proxies[name]
		// Use the same group option decoder as Mihomo. Calling SupportUDP
		// on the group here could consult a different leaf than the trace.
		var options group.GroupCommonOption
		if err := decoder.Decode(specs[name], &options); err != nil {
			return invalid
		}
		if options.DisableUDP {
			p.disableUDP[key] = true
		}
		if g, ok := p.proxies[name].Adapter().(*selector); ok {
			p.selectors = append(p.selectors, g)
		}
	}
	return nil
}

// Provider health checks can run concurrently with user choices. Publish an
// immutable selection instead of mutating the native selector's unguarded
// string. Both nested URL tests and normal dials see the same member.
type selector struct {
	*group.Selector
	reject C.Proxy
	choice atomic.Pointer[manualChoice]
}

type manualChoice struct {
	name string
	// Missing after a refresh. The native selector would pick its first
	// member (possibly DIRECT) until the user notices the change.
	selected *group.Selector
}

func (s *selector) current() *group.Selector {
	if chosen := s.choice.Load(); chosen != nil {
		return chosen.selected
	}
	return s.Selector
}
func (s *selector) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	if current := s.current(); current != nil {
		return current.DialContext(ctx, m)
	}
	return nil, rejected
}
func (s *selector) SupportUDP() bool {
	current := s.current()
	return current != nil && current.SupportUDP()
}
func (s *selector) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	if current := s.current(); current != nil && current.SupportUDP() {
		return current.ListenPacketContext(ctx, m)
	}
	return nil, udpUnsupported
}
func (s *selector) Unwrap(m *C.Metadata, touch bool) C.Proxy {
	if current := s.current(); current != nil {
		return current.Unwrap(m, touch)
	}
	return s.reject
}

// No endpoint, key, provider path or URL is part of the desktop state.
func label(s string) string {
	// A masked name is also used to restore a preview choice. Reserve the
	// namespace so a literal proxy name cannot impersonate a masked one.
	const masked = "选项 · "
	if strings.HasPrefix(s, masked) || strings.TrimSpace(s) == "" || len(s) > 256 || strings.Contains(s, "://") || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return masked + choiceKey(s)[:24]
	}
	return s
}

func (p *policy) state() state {
	result := state{Mode: p.mode, Nodes: p.nodes, Rules: len(p.rules), Groups: []selection{}, Limited: p.limited}
	for _, s := range p.selectors {
		g := selection{Name: label(s.Name())}
		current := ""
		if sel := s.current(); sel != nil {
			current = sel.Now()
		}
		for j, member := range s.Proxies() {
			g.Members = append(g.Members, label(member.Name()))
			if member.Name() == current && g.Selected == nil {
				g.Selected = &j
			}
		}
		result.Groups = append(result.Groups, g)
	}
	return result
}

func (p *policy) presentable() bool {
	count := 0
	for _, s := range p.selectors {
		n := len(s.Proxies())
		count += n
		if n == 0 || count > 32768 {
			return false
		}
	}
	state := p.state()
	total := 0
	for _, g := range state.Groups {
		total += len(g.Name)
		for _, m := range g.Members {
			total += len(m)
		}
	}
	if total > 768<<10 {
		return false
	}
	data, err := json.Marshal(state)
	return err == nil && len(data) <= 1<<20
}

func (p *policy) choose(index, member int) error {
	if index == -1 {
		modes := []string{"rule", "global", "direct"}
		if member < 0 || member >= len(modes) {
			return invalid
		}
		p.mode = modes[member]
		p.modeChosen = true
		return nil
	}
	if index < 0 || index >= len(p.selectors) {
		return invalid
	}
	s := p.selectors[index]
	ps := s.Proxies()
	if member < 0 || member >= len(ps) {
		return invalid
	}
	selected := *s.Selector
	selected.ForceSet(ps[member].Name())
	s.choice.Store(&manualChoice{name: ps[member].Name(), selected: &selected})
	return nil
}

// Resolve a group once per flow. Calling the group dialer again after Unwrap
// could select a different member of a round-robin group, including DIRECT.
func unwrap(a C.Proxy, m *C.Metadata, touch bool) C.Proxy {
	return selectLeaf(a, m, touch, nil)
}

func selectLeaf(a C.Proxy, m *C.Metadata, touch bool, trace *decision) C.Proxy {
	// At most 255 declared groups plus the implicit GLOBAL selector.
	for depth := 0; a != nil && depth <= 256; depth++ {
		next := a.Unwrap(m, touch)
		if next == nil {
			return a
		}
		if trace != nil {
			trace.Groups = append(trace.Groups, label(a.Name()))
		}
		a = next
	}
	return nil
}

func (p *policy) route(ctx context.Context, m *C.Metadata) (C.Proxy, error) {
	return p.routeWithTrace(ctx, m, nil)
}

func (p *policy) routeWithTrace(ctx context.Context, m *C.Metadata, trace *decision) (C.Proxy, error) {
	return p.routeBound(ctx, m, trace, nil)
}

func (p *policy) routeBound(ctx context.Context, m *C.Metadata, trace *decision, bound *string) (C.Proxy, error) {
	// Inspect the selected path, never unwrap a load balancer a second time.
	if m.NetWork == C.UDP && trace == nil {
		trace = &decision{}
	}
	if trace != nil {
		*trace = decision{Mode: p.mode, Groups: []string{}}
		if bound == nil && p.mode == "rule" && len(p.sub) > 0 {
			p.pending.Store(m, trace)
			defer p.pending.Delete(m)
		}
	}
	var a C.Proxy
	// Mihomo checks PASS-RULE inside SUB-RULE before returning the target.
	// Reuse that exact selection even if another flow advances a balancer.
	var selected C.Proxy
	var selectedName string
	selectOnce := func(name string) C.Proxy {
		if selected == nil || selectedName != name {
			if trace != nil {
				trace.Groups = trace.Groups[:0]
			}
			selectedName = name
			selected = selectLeaf(p.proxies[name], m, true, trace)
		}
		return selected
	}
	attempted := false
	var resolveErr error
	helper := C.RuleMatchHelper{
		ResolveIP: func() {
			if m.Resolved() || attempted || m.Host == "" {
				return
			}
			attempted = true
			m.DstIP, resolveErr = resolver.ResolveIPv4(ctx, m.Host)
		},
		CheckPassRule: func(name string) bool {
			if leaf := selectOnce(name); leaf != nil && leaf.Type() == C.PassRule {
				selected = nil
				return true
			}
			return false
		},
	}
	switch p.mode {
	case "global":
		a = selectLeaf(p.proxies["GLOBAL"], m, true, trace)
		if a == nil {
			return nil, invalid
		}
	case "rule":
		// A manual rule overrides the subscription only for this one dial.
		// An unknown label (including a node with the old group's name)
		// must never fall through to MATCH or the implicit direct exit.
		if bound != nil {
			switch *bound {
			case "DIRECT", "REJECT", "REJECT-DROP":
				a = p.proxies[*bound]
			default:
				// Includes GLOBAL and automatic groups, never a bare node.
				a = selectLeaf(p.groups[*bound], m, true, trace)
			}
			if a == nil {
				if trace != nil {
					trace.setExit(p.proxies["REJECT"])
				}
				return nil, choiceMissing
			}
			break
		}
		for i, r := range p.rules {
			if trace != nil && r.RuleType() == C.SubRules {
				trace.SubRule = nil
			}
			yes, name := r.Match(m, helper)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !yes {
				selected = nil
				continue
			}
			a = selectOnce(name)
			if a == nil {
				return nil, invalid
			}
			if a.Type() == C.Pass || a.Type() == C.PassRule {
				if trace != nil {
					trace.Groups = trace.Groups[:0]
					trace.SubRule = nil
				}
				a = nil
				selected = nil
				continue
			}
			if trace != nil {
				if r.RuleType() != C.SubRules {
					trace.SubRule = nil
				}
				if len(p.lines) == 0 {
					trace.Rule = displayRule("", 0, "MATCH,"+name)
				} else {
					trace.Rule = displayRule("", i+1, p.lines[i])
				}
			}
			break
		}
	}
	if a == nil {
		a = p.proxies["DIRECT"]
		if trace != nil {
			trace.Groups = trace.Groups[:0]
			trace.SubRule = nil
		}
	}
	if trace != nil {
		trace.setExit(a)
	}
	// A failed IP lookup must not suppress a later DOMAIN/MATCH rule.
	// Do not implicitly retry that DNS lookup on a direct exit.
	if a.Type() == C.Direct && resolveErr != nil {
		return nil, resolveErr
	}
	switch a.Type() {
	case C.Reject, C.RejectDrop, C.Pass, C.PassRule, C.Compatible:
		return nil, rejected
	}
	if m.NetWork == C.UDP {
		for _, name := range trace.Groups {
			if p.disableUDP[name] {
				return nil, udpUnsupported
			}
		}
		if !a.SupportUDP() {
			return nil, udpUnsupported
		}
	}
	return a, nil
}

func dial(ctx context.Context, address string, trace *decision) (net.Conn, error) {
	return dialBound(ctx, address, trace, nil)
}

func dialBound(ctx context.Context, address string, trace *decision, bound *string) (net.Conn, error) {
	return dialNetwork(ctx, address, trace, bound, false)
}

func dialNetwork(ctx context.Context, address string, trace *decision, bound *string, udp bool) (net.Conn, error) {
	m := &C.Metadata{NetWork: C.TCP, Type: C.INNER}
	if udp {
		m.NetWork = C.UDP
	}
	if err := m.SetRemoteAddress(address); err != nil {
		return nil, err
	}
	a, err := func() (C.Proxy, error) {
		active.RLock()
		defer active.RUnlock()
		if active.p == nil {
			return nil, invalid
		}
		return active.p.routeBound(ctx, m, trace, bound)
	}()
	if err != nil {
		return nil, err
	}
	// Preserve the original name when proxying. DIRECT must use the same IP
	// that matched an IP rule if it was already resolved.
	if a.Type() == C.Direct && m.Resolved() {
		m.Host = ""
	}
	if udp {
		return listenUDP(ctx, a, m)
	}
	return a.DialContext(ctx, m)
}

// Apply choices before loading a rule set through a group. The session
// serializes user commands with subscription refreshes.
func (p *policy) inheritChoices() {
	active.RLock()
	defer active.RUnlock()
	if active.p == nil {
		return
	}
	for i, s := range p.selectors {
		previous := active.p.proxies[s.Name()]
		if previous == nil {
			continue
		}
		oldGroup, ok := previous.Adapter().(*selector)
		if !ok || oldGroup.choice.Load() == nil {
			continue
		}
		chosen := oldGroup.choice.Load().name
		s.choice.Store(&manualChoice{name: chosen})
		for j, a := range s.Proxies() {
			if a.Name() == chosen {
				_ = p.choose(i, j)
				break
			}
		}
	}
}

func publish(p *policy) bool {
	active.Lock()
	defer active.Unlock()
	old := active.p
	if old != nil {
		if bytes.Equal(old.digest.Sum(nil), p.digest.Sum(nil)) {
			p.close()
			return false
		}
		// Only a user override outlives the subscription revision. A feed
		// moving away from direct mode must restore its rules immediately.
		if old.modeChosen {
			p.mode, p.modeChosen = old.mode, true
		}
	}
	tunnel.UpdateRules(p.rules, p.sub, p.sets)
	active.p = p
	for _, provider := range p.providers {
		_ = provider.Initial()
	}
	if old != nil {
		old.close()
	}
	return true
}
