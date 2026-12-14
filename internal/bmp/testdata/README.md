# BMP test fixtures

Real BMP messages used as fixtures by `internal/bmp/role_test.go`. Each file is one whole BMP message, common header included, as the router sent it.

## FRR 10.7.1 Peer Up messages

Captured on 13 December 2026 in the [raven_bgp_role lab](https://github.com/antoinekh/labs/tree/master/raven_bgp_role): the FRR 10.7.1 router `edge` (AS64500, router ID 10.255.0.1) sends its BMP stream to a capture node, which writes it as raw bytes; `./scenario.sh peerups` extracts each Peer Up. Every neighbor also runs FRR 10.7.1.

| File | Peer | Sent OPEN role (edge) | Received OPEN role (peer) |
|---|---|---|---|
| `frr-10.7.1-peer-up-both-roles.bmp` | 10.0.1.2, AS64501 | customer | provider |
| `frr-10.7.1-peer-up-local-role.bmp` | 10.0.2.2, AS64502 | provider | none |
| `frr-10.7.1-peer-up-remote-role.bmp` | 10.0.3.2, AS64503 | none | peer |
| `frr-10.7.1-peer-up-route-server.bmp` | 10.0.4.2, AS64504 | rs-client | rs (`local-role rs-server` in FRR) |
| `frr-10.7.1-peer-up-ibgp.bmp` | 10.0.5.2, AS64500 (iBGP) | none | none: FRR refuses a role on iBGP |
| `frr-10.7.1-peer-up-loc-rib.bmp` | Loc-RIB instance `global` | none | none (fabricated OPENs, RFC 9069) |

The lab sets each FRR container's kernel domain name to `lab.example`, which FRR sends in the FQDN capability.

The files are kept as captured. Do not edit them; add a new file for a new capture.
