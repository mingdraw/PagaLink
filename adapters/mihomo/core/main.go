// SPDX-License-Identifier: AGPL-3.0-only
// The archive runs inside one pagalink-session-mihomo. No controller, listener,
// external executable, or shared Mihomo configuration is involved.
package main

import (
	"github.com/dlclark/regexp2"
	"github.com/metacubex/mihomo/log"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/sirupsen/logrus"
	"io"
	"time"
)

func init() {
	// stdout is the authenticated IPC stream. Neither it nor stderr can carry
	// upstream log records, including parse failures with subscription data.
	log.SetLevel(log.SILENT)
	logrus.SetOutput(io.Discard)
	regexp2.DefaultMatchTimeout = 500 * time.Millisecond
	RP.SetTunnel(tunnel.Tunnel)
}

func main() {}
