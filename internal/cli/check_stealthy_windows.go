//go:build windows

package cli

import (
	"errors"
	"net/netip"
	"time"
)

// errLocalProbeUnsupported is returned by `raven check stealthy` on Windows
// when it would probe from the local host. The Unix probe is a raw ICMP
// socket, which on Windows needs Administrator and has not been tested
// there, and its TCP fallback sets IP_TTL through a Unix fd. The Windows
// way to send a TTL=1 echo and learn who answered is IcmpSendEcho2 in
// iphlpapi.dll, which golang.org/x/sys/windows does not wrap.
// --probe-via only runs `docker exec`, so it works here.
var errLocalProbeUnsupported = errors.New(
	"raven check stealthy: local probing is not supported on Windows; " +
		"use --probe-via <container> to probe from inside a Docker container, " +
		"or run raven on Linux or macOS")

// checkLocalProbeSupport reports whether this platform can probe from the
// local host. It cannot on Windows.
func checkLocalProbeSupport() error { return errLocalProbeUnsupported }

// runProbes is never reached on Windows: runCheckStealthy calls
// checkLocalProbeSupport first. It is here so the shared code compiles.
func runProbes(netip.Addr, int, time.Duration) ([]probeResult, bool, error) {
	return nil, false, errLocalProbeUnsupported
}
