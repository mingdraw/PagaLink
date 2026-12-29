// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"google.golang.org/protobuf/proto"
)

func geoHome(t *testing.T) {
	t.Helper()
	old := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	geodata.ClearGeoIPCache()
	t.Cleanup(func() {
		geodata.ClearGeoIPCache()
		C.SetHomeDir(old)
	})
}

func TestGeoIPCNOfflineDualStack(t *testing.T) {
	geoHome(t)
	// A canceled context makes a fetch fail even on machines with Internet access.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ensureGeo(ctx, "GEOIP,LAN,DIRECT", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(C.Path.GeoIP()); !os.IsNotExist(err) {
		t.Fatal("LAN should not require a database")
	}
	if err := ensureGeo(ctx, "SRC-GEOIP,cn,DIRECT", nil); err != nil {
		t.Fatal(err)
	}
	if hash := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ReplaceAll(cnPrefixes, "\r\n", "\n")))); hash != "f45964f0a57a8cccb3c149105120574a6198c527425374a03e6f7d0055b2f5c1" {
		t.Fatal("unexpected china46 snapshot")
	}
	raw, err := os.ReadFile(C.Path.GeoIP())
	var db router.GeoIPList
	if err != nil || proto.Unmarshal(raw, &db) != nil || len(db.Entry) != 1 ||
		db.Entry[0].CountryCode != "CN" || len(db.Entry[0].Cidr) != 5398 {
		t.Fatal("incomplete native database")
	}
	p := loadProfile(t, "rules: ['GEOIP,CN,DIRECT,no-resolve','MATCH,REJECT']")
	for _, addr := range []string{"223.5.5.5:443", "[2400:3200::1]:443"} {
		d := observed(t, p, addr)
		if d.Rule == nil || d.Rule.Index != 1 || d.Rule.Text != "GEOIP,CN,DIRECT,no-resolve" || d.Exit != "direct" {
			t.Fatalf("wrong GeoIP decision: %+v", d)
		}
	}
	for _, addr := range []string{"192.0.2.1:443", "[2001:db8::1]:443", "unresolved.example.test:443"} {
		d := observed(t, p, addr)
		if d.Rule == nil || d.Rule.Index != 2 || d.Exit != "reject" {
			t.Fatalf("wrong fallback: %+v", d)
		}
	}
	if _, err := os.Stat(C.Path.GetAssetLocation(otherCountries)); !os.IsNotExist(err) {
		t.Fatal("unexpected dependency on external country data")
	}
}

func TestGeoIPCNInLogicalAndClassicalRules(t *testing.T) {
	geoHome(t)
	p := loadProfile(t, `
rule-providers:
  domestic:
    type: inline
    behavior: classical
    payload: ['GEOIP,CN,no-resolve']
rules:
  - AND,((GEOIP,CN,no-resolve),(DST-PORT,8443)),REJECT
  - RULE-SET,domestic,DIRECT,no-resolve
  - MATCH,REJECT
`)
	for i, addr := range []string{"223.5.5.5:8443", "[2400:3200::1]:443", "192.0.2.1:443"} {
		if d := observed(t, p, addr); d.Rule == nil || d.Rule.Index != i+1 {
			t.Fatalf("incorrect order: %+v", d)
		}
	}
}

func TestGeoIPExtraCountriesDoNotReplaceCN(t *testing.T) {
	geoHome(t)
	p := loadProfile(t, "rules: ['GEOIP,CN,REJECT','MATCH,DIRECT']")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ensureGeo(ctx, "GEOIP,DE,DIRECT", nil); !errors.Is(err, providerError) {
		t.Fatal("missing country data must fail loading")
	}
	check(t, p, "223.5.5.5:443", "REJECT")
	raw, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{
		{CountryCode: "DE", Cidr: []*router.CIDR{{Ip: []byte{192, 0, 2, 0}, Prefix: 24}}},
	}})
	if err != nil || installGeo(C.Path.GetAssetLocation(otherCountries), raw) != nil {
		t.Fatal("failed to stage test data")
	}
	geodata.ClearGeoIPCache()
	p = loadProfile(t, "rules: ['GEOIP,DE,DIRECT','GEOIP,CN,REJECT','MATCH,DIRECT']")
	for i, addr := range []string{"192.0.2.1:443", "223.5.5.5:443", "[2001:db8::1]:443"} {
		if d := observed(t, p, addr); d.Rule == nil || d.Rule.Index != i+1 {
			t.Fatalf("incorrect region: %+v", d)
		}
	}
	if _, err := compile(context.Background(), []byte("rules: ['GEOIP,ZZ,REJECT','MATCH,DIRECT']")); err == nil {
		t.Fatal("unknown region must not silently fall through")
	}
}

func TestArchiveReplaysNonCNGeographyInFreshSession(t *testing.T) {
	geoHome(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{
		{CountryCode: "DE", Cidr: []*router.CIDR{{Ip: []byte{192, 0, 2, 0}, Prefix: 24}}},
	}})
	if err != nil || installGeo(C.Path.GetAssetLocation(otherCountries), raw) != nil {
		t.Fatal("fixture setup")
	}
	doc := []byte("rule-providers: {de: {type: inline, behavior: classical, payload: ['GEOIP,DE,no-resolve']}}\nrules: ['RULE-SET,de,DIRECT,no-resolve','GEOIP,DE,REJECT','MATCH,REJECT']")
	saved := &sourceArchive{}
	p, err := compileArchive(ctx, doc, defaults{}, saved)
	if err != nil {
		t.Fatal(err)
	}
	p.close()
	if len(saved.data) != len(doc)+len(raw)+2*36 {
		t.Fatal("expected exactly one copy of the country database")
	}
	geoHome(t)
	if p, err := compileArchive(ctx, saved.data[:len(saved.data)-1], defaults{}, &sourceArchive{replay: true}); err == nil || p != nil {
		t.Fatal("truncated geography must not fall through")
	}
	restored, err := compileArchive(ctx, saved.data, defaults{}, &sourceArchive{replay: true})
	if err != nil {
		t.Fatal(err)
	}
	publish(restored)
	defer PLStop()
	check(t, restored, "192.0.2.33:80", "DIRECT")
	check(t, restored, "203.0.113.1:80", "REJECT")
}
