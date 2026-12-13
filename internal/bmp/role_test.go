package bmp

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// roleCap is a BGP Role capability (RFC 9234 §4.1) with the given value
// bytes: one byte, 0 provider to 4 peer, unless a test wants a wrong length.
func roleCap(value ...byte) []byte {
	return append([]byte{bgpCapRole, byte(len(value))}, value...)
}

// Real Peer Up messages from FRR 10.7.1 (see testdata/README.md): the Sent
// OPEN carries the monitored router's role, the Received OPEN the peer's.
func TestPeerUpRolesFromFRR(t *testing.T) {
	for _, tc := range []struct {
		file          string
		peer          netip.Addr
		peerASN       uint32
		local, remote types.BGPRole
	}{
		{"frr-10.7.1-peer-up-both-roles.bmp", netip.MustParseAddr("10.0.1.2"), 64501, types.RoleCustomer, types.RoleProvider},
		{"frr-10.7.1-peer-up-local-role.bmp", netip.MustParseAddr("10.0.2.2"), 64502, types.RoleProvider, types.RoleNone},
		{"frr-10.7.1-peer-up-remote-role.bmp", netip.MustParseAddr("10.0.3.2"), 64503, types.RoleNone, types.RolePeer},
		{"frr-10.7.1-peer-up-route-server.bmp", netip.MustParseAddr("10.0.4.2"), 64504, types.RoleRSClient, types.RoleRS},
		{"frr-10.7.1-peer-up-ibgp.bmp", netip.MustParseAddr("10.0.5.2"), 64500, types.RoleNone, types.RoleNone},
		{"frr-10.7.1-peer-up-loc-rib.bmp", netip.IPv4Unspecified(), 64500, types.RoleNone, types.RoleNone},
	} {
		t.Run(tc.file, func(t *testing.T) {
			msg, err := os.ReadFile(filepath.Join("testdata", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			if msg[5] != MsgTypePeerUp {
				t.Fatalf("message type %d, want Peer Up", msg[5])
			}
			pu, err := ParsePeerUp(msg[CommonHeaderLen:])
			if err != nil {
				t.Fatal(err)
			}
			if pu.PerPeer.PeerAddr != tc.peer || pu.PerPeer.PeerASN != tc.peerASN || pu.LocalASN != 64500 {
				t.Errorf("peer %s AS%d local AS%d, want %s AS%d local AS64500",
					pu.PerPeer.PeerAddr, pu.PerPeer.PeerASN, pu.LocalASN, tc.peer, tc.peerASN)
			}
			if pu.LocalRole != tc.local || pu.RemoteRole != tc.remote {
				t.Errorf("roles %q/%q, want %q/%q", pu.LocalRole, pu.RemoteRole, tc.local, tc.remote)
			}
		})
	}
}

// RFC 9234 gives no rule for a wrong length or an unassigned value, and a
// router rejects a session whose OPEN has two different roles (§4.2): RAVEN
// keeps all three as invalid rather than guess a role.
func TestOpenRoleCapability(t *testing.T) {
	as4 := []byte{bgpCap4ByteASN, 4, 0, 0, 0xfb, 0xf4}
	for _, tc := range []struct {
		name string
		caps [][]byte
		want types.BGPRole
	}{
		{"none", nil, types.RoleNone},
		{"provider", [][]byte{roleCap(0)}, types.RoleProvider},
		{"rs", [][]byte{roleCap(1)}, types.RoleRS},
		{"rs-client", [][]byte{roleCap(2)}, types.RoleRSClient},
		{"customer", [][]byte{as4, roleCap(3)}, types.RoleCustomer},
		{"peer", [][]byte{roleCap(4), as4}, types.RolePeer},
		{"unassigned value", [][]byte{roleCap(5)}, types.RoleInvalid},
		{"empty", [][]byte{roleCap()}, types.RoleInvalid},
		{"two bytes", [][]byte{roleCap(3, 0)}, types.RoleInvalid},
		{"same value twice", [][]byte{roleCap(3), roleCap(3)}, types.RoleCustomer},
		{"two values", [][]byte{roleCap(3), roleCap(0)}, types.RoleInvalid},
		{"invalid then valid", [][]byte{roleCap(9), roleCap(4)}, types.RoleInvalid},
		{"valid then invalid", [][]byte{roleCap(4), roleCap(4, 4)}, types.RoleInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for format, open := range map[string][]byte{
				"classic":  openMsg(64500, tc.caps...),
				"RFC 9072": extendedOpen(64500, tc.caps...),
			} {
				o, err := parseOpen(open)
				if err != nil {
					t.Fatalf("%s: %v", format, err)
				}
				if o.role != tc.want {
					t.Errorf("%s: role %q, want %q", format, o.role, tc.want)
				}
			}
		})
	}
}

// Each OPEN gives its own side's role, and an OPEN that cannot be parsed
// gives none.
func TestPeerUpRoles(t *testing.T) {
	peer := netip.MustParseAddr("80.81.194.180")
	msg := peerUpWithOpens(peer, 0, openMsg(64500, roleCap(4)), openMsg(64501, roleCap(5)))
	pu, err := ParsePeerUp(msg[CommonHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if pu.LocalRole != types.RolePeer || pu.RemoteRole != types.RoleInvalid {
		t.Errorf("roles %q/%q, want peer/invalid", pu.LocalRole, pu.RemoteRole)
	}

	bad := openMsg(64501, roleCap(3))
	bad[18] = 2 // an UPDATE where the Received OPEN should be
	msg = peerUpWithOpens(peer, 0, openMsg(64500, roleCap(0)), bad)
	pu, err = ParsePeerUp(msg[CommonHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if pu.LocalRole != types.RoleProvider || pu.RemoteRole != types.RoleNone {
		t.Errorf("roles %q/%q with a bad Received OPEN, want provider and none", pu.LocalRole, pu.RemoteRole)
	}
}
