// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"testing"
)

func TestArchivePreservesSourceAndOverlaysSavedChoice(t *testing.T) {
	doc := []byte(`
proxies:
  - {name: One, type: socks5, server: 127.0.0.1, port: 31001}
  - {name: Two, type: socks5, server: 127.0.0.1, port: 31002}
proxy-groups:
  - {name: Web, type: select, proxies: [One, Two]}
rules: ["MATCH,Web"]
`)
	a := &sourceArchive{}
	saved := defaults{Choices: map[string]string{choiceKey("Web"): choiceKey("Two")}}
	p, err := compileArchive(context.Background(), doc, saved, a)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if a.baseMode != "rule" || len(a.selected) == 0 || a.selected[0] != 0 {
		t.Fatal("missing source selection")
	}
	check(t, p, "app.test:80", "Two")
	for _, example := range []struct {
		overrides defaults
		want      string
	}{{defaults{}, "One"}, {saved, "Two"}} {
		restored, err := compileArchive(context.Background(), a.data, example.overrides, &sourceArchive{replay: true})
		if err != nil {
			t.Fatal(err)
		}
		check(t, restored, "app.test:80", example.want)
		restored.close()
	}
}

func TestArchiveReplaysExternalProvidersWithoutNetwork(t *testing.T) {
	var a sourceArchive
	a.add("", []byte(`
proxy-providers:
  feed: {type: http, url: "https://127.0.0.1:1/sub"}
proxy-groups:
  - {name: Web, type: select, use: [feed]}
rule-providers:
  first: {type: http, behavior: domain, url: "https://127.0.0.1:1/a"}
  second: {type: http, behavior: domain, url: "https://127.0.0.1:1/b", proxy: Web}
rules: ["RULE-SET,first,Web", "RULE-SET,second,DIRECT", "MATCH,REJECT"]
`))
	offset := len(a.data)
	a.add("pfeed", []byte(`proxies: [{name: One, type: socks5, server: 127.0.0.1, port: 31001}]`))
	a.add("rfirst", []byte("payload: ['one.test']"))
	a.add("rsecond", []byte("payload: ['two.test']"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	restore := func(data []byte) (*policy, error) {
		return compileArchive(ctx, data, defaults{}, &sourceArchive{replay: true})
	}
	p, err := restore(a.data)
	if err != nil {
		t.Fatal(err)
	}
	publish(p)
	defer PLStop()
	check(t, p, "one.test:80", "One")
	check(t, p, "two.test:80", "DIRECT")
	check(t, p, "other.test:80", "REJECT")
	wrong := bytes.Clone(a.data)
	wrong[offset] ^= 1
	for _, bad := range [][]byte{nil, a.data[:offset], a.data[:len(a.data)-1], wrong, append(bytes.Clone(a.data), 1)} {
		if got, err := restore(bad); err == nil || got != nil {
			t.Fatal("accepted missing, corrupt or extra provider")
		}
	}
}
