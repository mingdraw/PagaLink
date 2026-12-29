// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/sha256"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dlclark/regexp2"
	AP "github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
	"go.yaml.in/yaml/v3"
)

type ruleSource struct {
	Type     string   `yaml:"type"`
	Behavior string   `yaml:"behavior"`
	Format   string   `yaml:"format"`
	URL      string   `yaml:"url"`
	Proxy    string   `yaml:"proxy"`
	Header   mapping  `yaml:"header"`
	Payload  []string `yaml:"payload"`
}

// A static, in-memory vehicle lets Mihomo load binary MRS sets without a
// provider cache, file watcher, or refresh goroutine outside the session epoch.
type memoryVehicle []byte

func (v memoryVehicle) Read(context.Context, utils.HashType) ([]byte, utils.HashType, error) {
	return v, utils.MakeHash(v), nil
}
func (memoryVehicle) Write([]byte) error  { return nil }
func (memoryVehicle) Path() string        { return "" }
func (memoryVehicle) Url() string         { return "" }
func (memoryVehicle) Proxy() string       { return "" }
func (memoryVehicle) Type() P.VehicleType { return P.Inline }

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !netip.MustParsePrefix("198.18.0.0/15").Contains(ip)
}

func external(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// A secondary URL is supplied by a remote party, not by the user. Resolve
// once, reject local addresses, and pin the TCP dial to the checked IP.
type download struct {
	url    string
	header mapping
	via    C.Proxy
}

func (d download) request(ctx context.Context) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", d.url, nil)
	if err != nil || !external(req.URL) {
		return nil, providerError
	}
	req.Header.Set("User-Agent", "Mihomo/1.19.36")
	size := 0
	for key, items := range d.header {
		name := http.CanonicalHeaderKey(key)
		if name != "Authorization" && name != "User-Agent" && name != "Accept" && !strings.HasPrefix(name, "X-") {
			return nil, providerError
		}
		values, ok := items.([]any)
		if !ok {
			values = []any{items}
		}
		req.Header.Del(name)
		for _, item := range values {
			value, ok := item.(string)
			size += len(value) + len(name)
			if !ok || size > 16384 || strings.ContainsAny(value, "\r\n\x00") {
				return nil, providerError
			}
			req.Header.Add(name, value)
		}
	}
	return req, nil
}

func (d download) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, providerError
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, providerError
	}
	direct := net.Dialer{Control: dialer.DefaultSocketHook, Timeout: 5 * time.Second}
	for _, ip := range ips {
		if !public(ip) {
			continue
		}
		address := net.JoinHostPort(ip.String(), port)
		if d.via != nil {
			// TLS still verifies the original hostname. Even through a proxy
			// only the validated destination IP may be used for this download.
			m := &C.Metadata{NetWork: C.TCP, Type: C.INNER}
			if m.SetRemoteAddress(address) != nil {
				return nil, providerError
			}
			proxy := unwrap(d.via, m, true)
			if proxy == nil {
				return nil, providerError
			}
			switch proxy.Type() {
			case C.Reject, C.RejectDrop, C.Pass, C.PassRule, C.Compatible:
				return nil, providerError
			}
			return proxy.DialContext(ctx, m)
		}
		if c, e := direct.DialContext(ctx, network, address); e == nil {
			return c, nil
		}
	}
	return nil, providerError
}

func (d download) fetch(ctx context.Context, limit int64) ([]byte, error) {
	req, err := d.request(ctx)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DisableKeepAlives: true, MaxResponseHeaderBytes: 65536, TLSHandshakeTimeout: 6 * time.Second,
		DialContext: d.dial,
	}
	client := &http.Client{Transport: transport, Timeout: 12 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 3 || !external(r.URL) {
				return providerError
			}
			// Do not forward the source URL (possibly with a token) or
			// provider-specific credentials to a different site.
			r.Header.Del("Referer")
			if !strings.EqualFold(req.URL.Host, r.URL.Host) {
				r.Header = http.Header{"User-Agent": []string{"Mihomo/1.19.36"}}
			}
			return nil
		}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, providerError
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.ContentLength > limit {
		return nil, providerError
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return nil, providerError
	}
	return data, nil
}

func filters(item mapping, key string) ([]*regexp2.Regexp, error) {
	var compiled []*regexp2.Regexp
	if raw, ok := item[key]; ok {
		text, ok := raw.(string)
		if !ok || len(text) > 4096 {
			return nil, invalid
		}
		if text == "" {
			return nil, nil
		}
		for part := range strings.SplitSeq(text, "\x60") {
			re, err := regexp2.Compile(part, regexp2.None)
			if err != nil || len(compiled) >= 64 {
				return nil, invalid
			}
			compiled = append(compiled, re)
		}
	}
	return compiled, nil
}

func checkGroup(g mapping) error {
	for _, key := range []string{"filter", "exclude-filter"} {
		if _, err := filters(g, key); err != nil {
			return err
		}
	}
	if g["type"] == "select" {
		delete(g, "interval")
		delete(g, "url")
		return nil
	}
	if v, ok := g["url"]; ok {
		raw, ok := v.(string)
		u, err := url.Parse(raw)
		if !ok || err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return invalid
		}
		if ip, e := netip.ParseAddr(u.Hostname()); (e == nil && !public(ip)) || strings.EqualFold(u.Hostname(), "localhost") {
			return invalid
		}
	}
	for _, k := range []string{"interval", "timeout"} {
		if val, ok := g[k]; ok {
			n, e := strconv.Atoi(fmtValue(val))
			if e != nil || n < 0 || n > 86400 {
				return invalid
			}
			if k == "interval" && n > 0 && n < 30 {
				g[k] = 30
			}
		}
	}
	return nil
}

// Use the provider's filter order, exclusions and first-name-wins semantics
// before validating adapter options. An excluded node is never constructed.
func providerNodes(item mapping, nodes []mapping) ([]mapping, error) {
	include, err := filters(item, "filter")
	if err != nil {
		return nil, err
	}
	exclude, err := filters(item, "exclude-filter")
	if err != nil {
		return nil, err
	}
	if len(include) == 0 {
		include = append(include, nil)
	}
	excludeType, _ := item["exclude-type"].(string)
	excluded := strings.Split(strings.ToLower(excludeType), "|")
	var kept []mapping
	seen := map[string]bool{}
	for _, allow := range include {
	next:
		for _, node := range nodes {
			name, _ := node["name"].(string)
			kind, _ := node["type"].(string)
			if seen[name] || (excludeType != "" && slices.Contains(excluded, strings.ToLower(kind))) {
				continue
			}
			for _, deny := range exclude {
				hit, e := deny.MatchString(name)
				if e != nil {
					return nil, invalid
				}
				if hit {
					continue next
				}
			}
			if allow != nil {
				hit, e := allow.MatchString(name)
				if e != nil {
					return nil, invalid
				}
				if !hit {
					continue
				}
			}
			if err := checkNode(node); err != nil {
				return nil, err
			}
			kept = append(kept, node)
			seen[name] = true
		}
	}
	return kept, nil
}

func fmtValue(value any) string {
	switch v := value.(type) {
	case int:
		return strconv.Itoa(v)
	case string:
		return v
	}
	return ""
}

func (p *policy) sources(ctx context.Context, cfg profile, names []string, archive *sourceArchive) error {
	// Keep the aggregate size and fan-out bounded. Group loading order and
	// content hashes must be stable even when maps iterate differently.
	links := map[string]download{}
	for name, item := range cfg.Sources {
		if item["type"] == "http" {
			// Proxy providers must bootstrap from an already declared node.
			proxy, ok := item["proxy"].(string)
			if (!ok && item["proxy"] != nil) || (proxy != "" && p.proxies[proxy] == nil) {
				return providerError
			}
			link, _ := item["url"].(string)
			header, ok := item["header"].(mapping)
			if !ok && item["header"] != nil {
				return providerError
			}
			links["p"+name] = download{link, header, p.proxies[proxy]}
		}
	}
	for name, set := range cfg.Sets {
		if set.Type == "http" && (set.Proxy == "" || set.Proxy == "DIRECT") {
			links["r"+name] = download{url: set.URL, header: set.Header}
		}
	}
	data := map[string][]byte{}
	if err := archive.providers(ctx, links, data); err != nil {
		return err
	}
	if err := p.loadProviders(cfg, data); err != nil {
		return err
	}
	if err := p.buildGroups(cfg.Groups, names); err != nil {
		return err
	}
	if err := archive.defaults(p); err != nil {
		return err
	}
	if err := p.applyDefaults(p.defaults); err != nil {
		return err
	}
	p.inheritChoices()
	clear(links)
	for name, set := range cfg.Sets {
		if set.Type != "http" || set.Proxy == "" || set.Proxy == "DIRECT" {
			continue
		}
		via := p.proxies[set.Proxy]
		if via == nil {
			return providerError
		}
		links["r"+name] = download{set.URL, set.Header, via}
	}
	if err := archive.providers(ctx, links, data); err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(data)) {
		sum := sha256.Sum256(data[key])
		p.digest.Write(sum[:])
	}
	return p.loadSets(ctx, cfg, data, archive)
}

func (p *policy) loadProviders(cfg profile, data map[string][]byte) error {
	for name, item := range cfg.Sources {
		var nodes []mapping
		switch item["type"] {
		case "http":
			src, err := decode(data["p"+name])
			if err != nil {
				return providerError
			}
			nodes = src.Proxies
		case "inline":
			list, _ := item["payload"].([]any)
			for _, raw := range list {
				node, ok := raw.(mapping)
				if !ok {
					return invalid
				}
				nodes = append(nodes, node)
			}
		default:
			return providerError
		}
		nodes, err := providerNodes(item, nodes)
		if err != nil || len(nodes) == 0 || p.nodes+len(nodes) > 4096 {
			return invalid
		}
		cleaned := mapping{"type": "inline", "payload": nodes}
		if item["dialer-proxy"] != nil {
			return invalid
		}
		if overrides, ok := item["override"].(mapping); ok {
			if !safeOptions(overrides, 0) || overrides["override-expr"] != nil {
				return invalid
			}
			cleaned["override"] = overrides
		}
		if hc, ok := item["health-check"].(mapping); ok {
			if err := checkGroup(hc); err != nil {
				return err
			}
			cleaned["health-check"] = hc
		}
		pd, err := AP.ParseProxyProvider(name, cleaned, tunnel.Tunnel)
		if err != nil || pd.Count() == 0 {
			return providerError
		}
		p.nodes += pd.Count()
		p.providers[name] = pd
	}
	return nil
}

func (p *policy) loadSets(ctx context.Context, cfg profile, data map[string][]byte, archive *sourceArchive) error {
	// The first use of each geographic database determines its archive order.
	for _, name := range slices.Sorted(maps.Keys(cfg.Sets)) {
		set := cfg.Sets[name]
		behavior, err := P.ParseBehavior(set.Behavior)
		if err != nil {
			return invalid
		}
		payload := set.Payload
		switch set.Type {
		case "inline":
		case "http":
			raw := data["r"+name]
			switch set.Format {
			case "", "yaml":
				var doc RP.RulePayload
				if yaml.Unmarshal(raw, &doc) != nil {
					return providerError
				}
				payload = append(doc.Payload, doc.Rules...)
			case "text":
				payload = nil
				for line := range strings.SplitSeq(string(raw), "\n") {
					line = strings.TrimSpace(line)
					if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "//") {
						payload = append(payload, line)
					}
				}
			case "mrs":
				if !validMRS(raw, behavior) {
					return providerError
				}
				provider := RP.NewRuleSetProvider(name, behavior, P.MrsRule, 0, memoryVehicle(raw), nil, nil, rules.ParseRule)
				p.sets[name] = provider
				if provider.Initial() != nil || provider.Count() == 0 {
					return providerError
				}
				continue
			default:
				return providerError
			}
		default:
			return providerError
		}
		if len(payload) == 0 || len(payload) > 500000 {
			return providerError
		}
		if behavior == P.Classical {
			for _, line := range payload {
				p.limited = p.limited || needsSource.MatchString(line)
				if len(line) > 8192 || strings.Count(line, "(") > 128 {
					return invalid
				}
				if err := ensureGeo(ctx, line, archive); err != nil {
					return err
				}
			}
		}
		pd := RP.NewInlineProvider(name, behavior, payload, rules.ParseRule)
		if pd.Count() == 0 || (behavior == P.Classical && pd.Count() != len(payload)) {
			return providerError
		}
		p.sets[name] = pd
		set.Payload = payload
		cfg.Sets[name] = set
	}
	return nil
}

func fetchAll(ctx context.Context, links map[string]download, results map[string][]byte) error {
	if len(links) == 0 {
		return nil
	}
	type entry struct {
		key  string
		data []byte
		err  error
	}
	finished := make(chan entry, 4)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pending, total := 0, 0
	for _, data := range results {
		total += len(data)
	}
	tasks := slices.Sorted(maps.Keys(links))
	for len(tasks) > 0 || pending > 0 {
		for pending < 4 && len(tasks) > 0 {
			key := tasks[0]
			tasks = tasks[1:]
			pending++
			go func() {
				data, err := links[key].fetch(ctx, 8<<20)
				finished <- entry{key, data, err}
			}()
		}
		result := <-finished
		pending--
		total += len(result.data)
		if result.err != nil || total > 32<<20 {
			cancel()
			// Finish all users of the candidate proxies before closing them.
			for range pending {
				<-finished
			}
			return providerError
		}
		results[result.key] = result.data
	}
	return nil
}

var geoType = regexp.MustCompile(`(?i)(?:^|\()\s*(GEOIP|GEOSITE|IP-ASN|SRC-GEOIP|SRC-IP-ASN)\s*,\s*([^,)]*)`)

// Only public rule databases may be written, in this session's private temp
// directory. Never accept geox-url or paths from a subscription.
func ensureGeo(ctx context.Context, line string, archive *sourceArchive) error {
	for _, m := range geoType.FindAllStringSubmatch(line, -1) {
		var name, path string
		switch strings.ToUpper(m[1]) {
		case "GEOSITE":
			name, path = "geosite.dat", C.Path.GeoSite()
		case "IP-ASN", "SRC-IP-ASN":
			name, path = "GeoLite2-ASN.mmdb", C.Path.ASN()
		default:
			country := strings.TrimSpace(m[2])
			if strings.EqualFold(country, "lan") {
				continue
			}
			if err := ensureCN(); err != nil {
				return err
			}
			if strings.EqualFold(strings.TrimPrefix(country, "!"), "cn") {
				continue
			}
			name, path = "geoip.dat", C.Path.GetAssetLocation(otherCountries)
		}
		if archive != nil && archive.geo[name] {
			continue
		}
		if err := loadGeo(ctx, name, path, archive); err != nil {
			return providerError
		}
		if archive != nil {
			if archive.geo == nil {
				archive.geo = make(map[string]bool)
			}
			archive.geo[name] = true
		}
	}
	return nil
}

// Only the three fixed public databases selected above are written to the
// private session directory. Replays never fall through to a remote download.
func loadGeo(ctx context.Context, name, path string, archive *sourceArchive) error {
	const limit = 64 << 20
	if archive != nil && archive.replay {
		data, err := archive.take("g"+name, limit)
		if err != nil {
			return err
		}
		return installGeo(path, data)
	}
	if _, err := os.Stat(path); err == nil {
		if archive == nil {
			return nil
		}
		// An in-session refresh reuses the exact database the matcher uses.
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 || len(data) > limit {
			return providerError
		}
		archive.add("g"+name, data)
		return nil
	}
	src := download{url: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/" + name}
	data, err := src.fetch(ctx, limit)
	if err != nil || installGeo(path, data) != nil {
		return providerError
	}
	if archive != nil {
		archive.add("g"+name, data)
	}
	return nil
}
