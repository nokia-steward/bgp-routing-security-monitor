//go:build unix

package cli

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// protocolICMP is the IANA protocol number for ICMPv4.
const protocolICMP = 1

// checkLocalProbeSupport reports whether this platform can probe from the
// local host (raw ICMP, or the TCP TTL=1 fallback). It can on Unix.
func checkLocalProbeSupport() error { return nil }

// ─── Probing ─────────────────────────────────────────────────────────────────

func runProbes(target netip.Addr, count int, timeout time.Duration) ([]probeResult, bool, error) {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		if isPermissionErr(err) {
			results, terr := runTCPProbes(target, count, timeout)
			if terr != nil {
				return nil, true, fmt.Errorf(
					"probe failed: insufficient permissions. Run with sudo or grant CAP_NET_RAW to the raven binary.\n  (ICMP: %v) (TCP: %v)", err, terr)
			}
			return results, true, nil
		}
		return nil, false, fmt.Errorf("ICMP listen failed: %w", err)
	}
	defer conn.Close()

	pc4 := conn.IPv4PacketConn()
	if err := pc4.SetTTL(1); err != nil {
		return nil, false, fmt.Errorf("set TTL=1: %w", err)
	}

	dst := &net.IPAddr{IP: target.AsSlice()}
	results := make([]probeResult, 0, count)
	for i := 1; i <= count; i++ {
		results = append(results, sendOneICMP(conn, dst, i, timeout))
	}
	return results, false, nil
}

func sendOneICMP(conn *icmp.PacketConn, dst *net.IPAddr, seq int, timeout time.Duration) probeResult {
	id := os.Getpid() & 0xffff
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho, Code: 0,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("raven-stealthy")},
	}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return probeResult{Index: seq, TimedOut: true}
	}
	if _, err := conn.WriteTo(wb, dst); err != nil {
		return probeResult{Index: seq, TimedOut: true}
	}

	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)
	rb := make([]byte, 1500)
	for {
		n, peer, err := conn.ReadFrom(rb)
		if err != nil {
			return probeResult{Index: seq, TimedOut: true}
		}
		rm, perr := icmp.ParseMessage(protocolICMP, rb[:n])
		if perr != nil {
			if time.Now().After(deadline) {
				return probeResult{Index: seq, TimedOut: true}
			}
			continue
		}
		switch rm.Type {
		case ipv4.ICMPTypeTimeExceeded, ipv4.ICMPTypeEchoReply, ipv4.ICMPTypeDestinationUnreachable:
			return probeResult{Index: seq, RespondedIP: peer.String()}
		}
		if time.Now().After(deadline) {
			return probeResult{Index: seq, TimedOut: true}
		}
	}
}

// runTCPProbes is a best-effort fallback when ICMP raw sockets are unavailable.
// It sets IP_TTL=1 on a TCP socket so the SYN expires at the first hop. The
// responder IP is not recoverable through standard socket APIs without
// IP_RECVERR, so probes here can only detect blackholes, not identify hops.
func runTCPProbes(target netip.Addr, count int, timeout time.Duration) ([]probeResult, error) {
	results := make([]probeResult, 0, count)
	for i := 1; i <= count; i++ {
		results = append(results, sendOneTCP(target, i, timeout))
	}
	return results, nil
}

func sendOneTCP(target netip.Addr, seq int, timeout time.Duration) probeResult {
	dialer := net.Dialer{
		Timeout: timeout,
		Control: func(_, _ string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, 1)
			}); err != nil {
				return err
			}
			return serr
		},
	}
	conn, err := dialer.Dial("tcp4", net.JoinHostPort(target.String(), "80"))
	if err != nil {
		return probeResult{Index: seq, TimedOut: true, Label: "tcp ttl=1 fallback — no source IP available"}
	}
	_ = conn.Close()
	return probeResult{Index: seq, TimedOut: true, Label: "tcp connected unexpectedly"}
}

func isPermissionErr(err error) bool {
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return true
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "permission denied") || strings.Contains(m, "operation not permitted")
}
