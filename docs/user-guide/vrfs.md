# Named VRFs

RAVEN tells the global routing table (GRT) and each VRF apart, so you can
ask "which routes are in the GRT?" and "which are in VRF internet-mobile?"
and get the same answer in `raven routes`, `raven watch`, `raven explain`,
`raven peers`, `raven status`, `raven audit`, `raven rtr impact`, the API,
webhooks and the metrics.

## Where the VRF comes from

A route's VRF comes from the BMP per-peer header the router sends with it
([RFC 7854 §4.2](https://www.rfc-editor.org/rfc/rfc7854#section-4.2); for a
Loc-RIB instance [RFC 9069 §4.1](https://www.rfc-editor.org/rfc/rfc9069#section-4.1)):
its **peer type** and **Peer Distinguisher**. RAVEN never guesses it from
the route itself.

- Distinguisher **0** is the global table, named **`global`**, whatever the
  peer type (global instance, or a Loc-RIB instance with distinguisher 0).
- Any other distinguisher is an instance with that RD. The `vrfs` config
  names RDs. An RD that no entry names is **not dropped or merged**: its
  routes keep their raw RD everywhere (`peer_distinguisher`, the VRF column
  shows the RD) and are grouped as **`unnamed`** only for the `vrf` filter
  and the `vrf` metric label.

RFC 9069 lets a router put a local value instead of the RD in a Loc-RIB
instance's distinguisher. RAVEN matches whatever the router sends. A
Loc-RIB's VRF/Table Name (`table_name` in `raven peers --format json`) is
shown but not used for naming.

!!! warning "The GRT/VRF split is only as good as the router's per-peer header"
    RAVEN puts a route in `global` when the router says distinguisher 0. A
    router that reports a VRF's BGP peers with distinguisher 0 makes those
    routes look like GRT routes, and a "default route must never be in the
    GRT" rule then fires on them.

    **FRR 10.2.5 does this.** Its BMP code sends the VRF's RD only for a
    VRF's Loc-RIB instance, and only when `rd vpn export` is set for that
    address family (without it, the distinguisher is `0:<kernel VRF id>`,
    which changes when the VRF is re-created: don't name it). Every BGP
    peer's Adj-RIB-In, Peer Up and Peer Down go out as peer type global
    with distinguisher 0, a VRF's peers included. FRR also needs a separate
    `bmp targets` block, and so a separate BMP session, per BGP instance.

    On such routers, monitor VRFs through their Loc-RIB (`bmp monitor ipv4
    unicast loc-rib` in the VRF's target) and not their Adj-RIB-In.

    `raven serve` logs a WARN, once per BMP session, when a session sends a
    VRF Loc-RIB (non-zero distinguisher) and global-instance Adj-RIB-In
    routes but no RD-instance peer at all: the FRR pattern. A router that
    sends RD-instance peers (peer type 1), as RFC 7854 intends, splits its
    VRFs itself and is not warned about.

    ```text
    level=WARN msg="BMP session sends a VRF Loc-RIB but only global-instance Adj-RIB-In peers: ..." loc_rib_distinguisher=65000:100
    ```

## Configuration

```yaml
vrfs:                                  # in order: the first entry that matches names the instance
  - name: internet-mobile
    rds: ["65000:100", "65000:1*"]     # an RD, or a pattern
    routers: ["upe-*", "10.0.0.0/24"]  # optional: only on these routers
  - name: internet-residential
    rds: ["65000:200"]
```

- **`name`**: letters, digits, `.`, `_` and `-`; no `:`, so a name never
  reads as an RD. `global` and `unnamed` are reserved. Names are unique.
- **`rds`**: at least one. An RD is written as RAVEN prints it:
  `ASN:n` (type 0), `IPv4:n` (type 1) or `ASNL:n` (type 2, a 4-byte AS; an
  AS above 65535 without the `L`, as router configs write it, is read as
  type 2 too). A pattern has `*` and `?` after the colon only, so whose RD
  it is is always spelt out: `65000:1*` matches `65000:1`, `65000:100` and
  `65000:1999`, but not `65001:100`. The zero RD is refused: it is `global`.
- **`routers`** (optional): the entry applies only to routes from these
  monitored routers. Each is an address or CIDR, or a BMP sysName glob. A
  **sysName pattern applies once the router's BMP Initiation has been
  seen**: before that (for example for routes restored from a snapshot
  before the router reconnects) the entry does not match by sysName, and
  the route counts as unnamed. RAVEN re-resolves a router's instances each
  time its Initiation arrives. Address and CIDR patterns always apply.

The config is checked at startup and by `raven config check`; a bad RD,
pattern, router or name stops `raven serve` with the entry's index and name.
The config is not reloaded at run time.

## Filtering

Every command that lists routes or peers takes `--vrf` and `--rd`; the API
takes the same as `vrf` and `rd` query parameters. Both take several values,
comma-separated (or, in the API, repeated). Within one, any value matches;
given together, both must match, as every other filter.

| Value | Matches |
|---|---|
| `--vrf internet-mobile` | the instances that entry names |
| `--vrf global` | distinguisher 0 |
| `--vrf unnamed` | every instance whose RD no entry names |
| `--rd 65000:300` | that RD, named or not |
| `--rd '65000:3*'` | an RD pattern, as in the config |

An unknown VRF name is refused with the known ones, so a typo never reads
as "no routes":

```console
$ raven routes --vrf internet-mobil
Error: unknown VRF "internet-mobil": want one of internet-mobile, global, unnamed
```

| Command | `--vrf` | `--rd` |
|---|---|---|
| `raven routes`, `GET /api/v1/routes` | yes | yes |
| `raven watch`, `GET /api/v1/watch` | yes | yes |
| `raven explain`, `GET /api/v1/routes/explain` | yes | yes |
| `raven peers`, `GET /api/v1/peers` | yes | yes |
| `raven status`, `GET /api/v1/status` (its peer list) | yes | yes |
| `raven audit`, `GET /api/v1/audit` | yes | yes |
| `raven rtr impact`, `GET /api/v1/rtr/impact` | yes: limits each record's `by_peer` | no |

`--router` takes an address or CIDR, or a BMP sysName or sysName glob
(`--router 'upe-*'`), on the same commands.

There is no RD index. With `--vrf` or `--rd` alone, a query scans the
default view; with `--prefix` it uses the prefix index first. On a
synthetic table of one million routes (600k in `global`), selecting
`--vrf global` took about 0.15 s; answering the whole query took 2.5–4.5 s,
the same as listing those 600k routes without a VRF filter: the time goes
to encoding the answer, not to the filter. Use `--prefix`, `--limit` or a
narrower `--vrf` for interactive use on large tables.

## Output

Wherever a route or peer is identified, its VRF is given.

**JSON** (routes, watch events, explain's `route`, peers, audit's peer
rows, rtr impact's `by_peer`, webhooks): a `vrf` field, always present:
the configured name, `global`, or `""` when no entry names the RD, which
`peer_distinguisher` then gives.

```json
{"prefix": "0.0.0.0/0", "router": "10.0.0.1", "router_name": "upe1",
 "vrf": "internet-mobile", "peer_distinguisher": "65000:100",
 "peer_type": "loc-rib", "peer": "0.0.0.0", "rib": "loc-rib", ...}
```

Webhook payloads also carry `peer_type`. Event `log` actions log `vrf`.
Event rules can be kept to VRFs with a `vrf` condition, which also
matches the `peer_down` event of a session in the VRF; see
[Default-route rules](active-response.md#default-route-rules).

**Tables**: a `VRF` column with the name, or the raw RD when no entry
names the instance (`raven routes`, `raven peers`, `raven status`,
`raven audit`, `raven rtr impact`):

```text
PREFIX         ROUTER  VRF              PEER       RIB             ORIGIN   ROV       ASPA     POSTURE
0.0.0.0/0      upe1    internet-mobile  -          loc-rib         AS64530  NotFound  Unknown  unverified
0.0.0.0/0      upe1    global           192.0.2.9  adj-rib-in-pre  AS64530  NotFound  Unknown  unverified
100.64.0.0/22  upe1    65000:300        10.20.0.5  adj-rib-in-pre  AS64530  NotFound  Unknown  unverified
```

`raven watch` lines name the router and VRF:

```text
[unverified] 0.0.0.0/0 via 192.0.2.9 router:upe1 vrf:global rib:adj-rib-in-pre origin:AS64530 ...
```

`raven explain`'s first line names the VRF and its RD:

```text
0.0.0.0/0   vrf internet-mobile (rd 65000:100)   peer - (AS65000)   router upe1 (10.0.0.1)   loc-rib
```

`raven status` adds a line per VRF, counting the default view
(`route_table.by_vrf` in the API, every label present):

```text
By VRF (default view):
  internet-mobile      2
  global               1
  unnamed              1
```

`raven rtr impact` shows each peer's VRF and a `by VRF` line
(`impact.by_vrf` in the API: routes changed per VRF label). `by_peer` keeps
one entry per peer instance: the same address in two VRFs, or two VRFs'
Loc-RIBs, are separate entries.

## Metrics

`raven_routes_total` and `raven_route_table_size` have a `vrf` label. Its
values are the configured names, `global` and `unnamed`, never a raw RD, so
the number of series is fixed by the config: 36 `raven_routes_total`
series per value. Every series exists at 0 from startup.

```promql
sum by (posture) (raven_routes_total{rib="loc-rib", vrf="internet-mobile"})
sum without (vrf) (raven_routes_total{rib="adj-rib-in-pre"})   # as before the label
```

The OpenTelemetry `raven.peer.routes` metric has a `vrf` attribute with the
same values. Other metrics are unchanged; `raven_bmp_peer_state` already has
the raw RD.
