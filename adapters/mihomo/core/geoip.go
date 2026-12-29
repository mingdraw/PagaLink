// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	_ "embed"
	"net/netip"
	"os"
	"strings"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"google.golang.org/protobuf/proto"
)

// The CN list is a pinned dual-stack snapshot from china-operator-ip.
// See geoip/README.md and geoip/LICENSE-MIT.
//
//go:embed geoip/china46.txt
var cnPrefixes string

const otherCountries = "GeoIP-full.dat"

// A session can refresh from a CN-only profile to one with other countries.
// Keep the same native GeoIP matcher mode and immutable data paths throughout.
// Changing the process-wide mode during a refresh would affect active rules.
type sessionGeoLoader struct{ geodata.LoaderImplementation }

func (l sessionGeoLoader) LoadIPByPath(file, country string) ([]*router.CIDR, error) {
	if !strings.EqualFold(country, "cn") {
		file = otherCountries
	}
	return l.LoaderImplementation.LoadIPByPath(file, country)
}

func init() {
	geodata.RegisterGeoDataLoaderImplementationCreator("pagalink", func() geodata.LoaderImplementation {
		// The rules package registers the native streaming loader before init.
		loader, err := geodata.GetGeoDataLoader("memconservative")
		if err != nil {
			panic("missing native Mihomo geodata loader")
		}
		return sessionGeoLoader{loader}
	})
	geodata.SetLoader("pagalink")
	geodata.SetGeodataMode(true)
}

// InitGeoIP requires a real GeoIP.dat containing CN even if the first
// GEOIP rule uses another country. Construct it only for policies needing it.
func ensureCN() error {
	path := C.Path.GeoIP()
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	cn := &router.GeoIP{CountryCode: "CN"}
	for line := range strings.Lines(cnPrefixes) {
		p, err := netip.ParsePrefix(strings.TrimSpace(line))
		if err != nil || p != p.Masked() || p.Bits() == 0 {
			return providerError
		}
		cn.Cidr = append(cn.Cidr, &router.CIDR{Ip: p.Addr().AsSlice(), Prefix: uint32(p.Bits())})
	}
	data, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{cn}})
	if err != nil || len(cn.Cidr) == 0 {
		return providerError
	}
	return installGeo(path, data)
}

// Only a complete file may be observed by another rule or the next refresh.
// The parent directory is private to this session and inputs are public data.
func installGeo(path string, data []byte) error {
	stage := path + ".tmp"
	if path == "" || os.WriteFile(stage, data, 0600) != nil || os.Rename(stage, path) != nil {
		if path != "" {
			_ = os.Remove(stage)
		}
		return providerError
	}
	return nil
}
