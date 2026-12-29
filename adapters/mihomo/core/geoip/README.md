# Offline GEOIP,CN database

This directory contains the unmodified [china46.txt](https://github.com/gaoyifan/china-operator-ip/blob/aacde8b11d4b545105e5257817d3e5be64f07b23/china46.txt) snapshot from gaoyifan/china-operator-ip, dated 2026-12-28 UTC. See [LICENSE-MIT](LICENSE-MIT) for copyright and license terms.

- Source commit `aacde8b11d4b545105e5257817d3e5be64f07b23`
- Git blob `317e5d5ae118f614857904b802f0327de0d03324`
- SHA-256 with LF line endings `f45964f0a57a8cccb3c149105120574a6198c527425374a03e6f7d0055b2f5c1`
- 4,109 IPv4 and 1,289 IPv6 prefixes

The Mihomo plugin embeds the text and builds a native GeoIP entry in the session directory when needed. The plugin uses the pinned CN list even if a different rule needs a full external database. Other regions, GEOSITE and ASN data are downloaded separately on demand.

When refreshing the snapshot, verify the upstream commit, file hash and license. Update this file, the date and source in `scripts/mihomo.py`, and the digest and record count in `geoip_test.go`. Run the Go tests and check the packaged notices.
