# CLI Reference

RAVEN is CLI-first. Every command connects to a running RAVEN daemon via the
API (default: `localhost:11020`). Use `--address` to target a remote
instance; that instance must set
[`api.listen`](configuration.md#api-section) to an address you can reach,
because the API binds to loopback by default.

## Global Flags

These persistent flags are accepted by every command:

| Flag | Default | Description |
|---|---|---|
| `--address` | `localhost:11020` | RAVEN daemon address for CLI queries |
| `--config` | `./raven.yaml` | Config file path (search order: `./raven.yaml`, then `/etc/raven/raven.yaml`). Read by `serve`, `config check` and `check global` |
| `--log-level` | `info` | Log level: `debug`, `info`, `warn`, `error` |
| `--log-format` | `json` | Log format: `json` or `text` |

!!! note
    `--format` is **not** a global flag. It is a per-command flag: `table` or
    `json` on most commands, `wide` as well on `raven routes`, and `markdown`
    on `raven audit`. `raven status`, `raven peers` and `raven validate` have
    no `--format`.
    Each command's flag table below lists whether it accepts `--format`.

!!! note "VRF filters"
    `raven routes`, `watch`, `explain`, `peers`, `status` and `audit` take
    `--vrf` (configured VRF names, `global`, `unnamed`; comma-separated) and
    `--rd` (raw RDs or RD patterns); `raven rtr impact` takes `--vrf`. Their
    tables have a `VRF` column: the VRF name, or the raw RD when no
    configured VRF names the instance. `--router` takes an address or CIDR,
    or a BMP sysName or sysName glob. See [Named VRFs](vrfs.md).

---

## raven serve

Start the RAVEN daemon — BMP listener, RTR client, validation engine, and all
configured outputs.

```bash
raven serve
raven serve --config /etc/raven/raven.yaml
raven serve --config raven.yaml
```

| Flag | Default | Description |
|---|---|---|
| `--demo` | `false` | Use three built-in test VRPs instead of the RTR caches |

RAVEN runs in the foreground. Use systemd, screen, or tmux for production.

**What happens on startup:**

1. Loads config file
2. Starts Prometheus metrics endpoint
3. Starts API server
4. Connects to RTR caches — downloads VRPs and ASPA data
5. Starts BMP listener — waits for router connections
6. As routers connect, receives table dumps and begins validation

---

## raven config check

Check a config file the way `raven serve` loads it, without starting the
daemon. Exits 1 if `raven serve` would not start. See
[Unknown keys](configuration.md#unknown-keys-and-raven-config-check).

```bash
raven config check --config /etc/raven/raven.yaml
```

---

## raven status

Show the route table summary, RPKI state and every BMP peer.

```bash
raven status
raven status --router edge1
```

**Flags:**

| Flag | Description |
|---|---|
| `--router` | List only this monitored router's peers: its BMP source address or its BMP sysName. The route table and RPKI totals stay daemon-wide |

`raven status` has no `--format` flag. For JSON, read the API directly on
the monitoring host:

```bash
curl -s http://127.0.0.1:11020/api/v1/status
```

**Example output:**

```text
RAVEN dev  uptime 2h14m5s

Route Table: 4 routes in the default view (adj-rib-in-pre + loc-rib)
  origin-only          3
  origin-invalid       1
By RIB:
  adj-rib-in-pre       1
  loc-rib              3

RPKI: 2 VRPs (serial 4821)

BMP Peers: 2
  ROUTER  PEER          TYPE     ASN    STATE  ROUTES
  rr1     198.51.100.7  global   64500  up     1
  rr1     loc-rib       loc-rib  64499  up     3
```

Here `rr1` (AS64499, at 192.0.2.3) exports both its pre-policy Adj-RIB-In and its
Loc-RIB; see [Loc-RIB Monitoring](loc-rib.md).

**Route Table** and its posture breakdown count the
[default view](../getting-started/concepts.md#which-rib-to-monitor):
Adj-RIB-In pre-policy plus Loc-RIB, the RIBs the header names, which are
the routes `raven routes` lists without `--rib`. A router that sends both
counts most of its routes twice, once per RIB; a router that sends only its
Loc-RIB no longer shows 0. v0.4.0 counted Adj-RIB-In pre-policy only. The
postures are listed best to worst, in the order of
[Security Postures](security-postures.md): `secured`, `origin-only`,
`path-only`, `unverified`, `not-evaluated`, `pending`, `path-suspect`,
`origin-invalid`, each only when it has routes. A route not validated yet
counts as `pending`. **By RIB** lists every RIB that has routes, in the
order `adj-rib-in-pre`, `adj-rib-in-post`, `loc-rib`, `adj-rib-out-pre`,
`adj-rib-out-post`.

**BMP Peers** columns:

| Column | Meaning |
|---|---|
| `ROUTER` | The monitored router: its BMP sysName, or its BMP source address when it sent none |
| `PEER` | The BGP peer's address. A peer in a VRF shows the VRF's route distinguisher, as in `2001:db8::2 rd 65000:100`. A Loc-RIB instance shows `loc-rib`, with the RD of a VRF instance, as in `loc-rib rd 64499:100` |
| `TYPE` | The BMP peer type: `global`, `rd` (a VRF peer), `local`, or `loc-rib` (the router's Loc-RIB instance, RFC 9069) |
| `ASN` | The peer's ASN; for a Loc-RIB instance, the router's own AS |
| `STATE` | `up` or `down` |
| `ROUTES` | A BGP peer's Adj-RIB-In pre-policy routes, or a Loc-RIB instance's Loc-RIB routes, now in the table |
| `OUT` | The peer's Adj-RIB-Out pre-policy routes: what your router sends that peer (RFC 8671). Shown only when some peer has Adj-RIB-Out routes |

The API's `/api/v1/status` and `/api/v1/peers` give each peer a
`peer_type` and, for a Loc-RIB instance that sent a Peer Up, a
`table_name`: its VRF/Table Name, `global` for the default instance.
`/api/v1/status` also names the default view's RIBs in `route_table`:

```json
"route_table": {
  "total_routes": 4,
  "default_view": ["adj-rib-in-pre", "loc-rib"],
  "by_posture": {"origin-invalid": 1, "origin-only": 3},
  "by_rib": {"adj-rib-in-pre": 1, "loc-rib": 3}
}
```

The same peer address on two routers, or in two VRFs of one router, is two
rows, because RAVEN keys peers by router, peer distinguisher and address.
`ROUTES` and `OUT` stay in separate columns so that received and sent routes
are never added together.

---

## raven peers

List every BMP peer with session metadata.

```bash
raven peers
raven peers --router edge1
```

**Flags:**

| Flag | Description |
|---|---|
| `--router` | List only this monitored router's peers: its BMP source address or its BMP sysName |

`raven peers` has no `--format` flag; for JSON, read
`http://127.0.0.1:11020/api/v1/peers` on the monitoring host.

**Example output:**

```text
ROUTER  PEER          TYPE     ASN    ROUTER ID     STATE  ROUTES  UP SINCE
rr1     198.51.100.7  global   64500  198.51.100.7  up     1       2026-10-18T09:12:44Z
rr1     loc-rib       loc-rib  64499  192.0.2.3     up     3       2026-10-18T09:12:44Z
```

The `ROUTER`, `PEER`, `TYPE`, `ASN`, `ROUTES` and `OUT` columns mean the
same as in [`raven status`](#raven-status). `ROUTER ID` is the peer's BGP
identifier (for a Loc-RIB instance, the router's own) and `UP SINCE` the
time its session came up (RFC 3339, UTC); for a Loc-RIB instance that sent
no Peer Up, the time RAVEN registered it from its first routes.

The API's `/api/v1/peers` output for a Loc-RIB instance:

```json
{
  "router": "192.0.2.3",
  "router_name": "rr1",
  "peer_type": "loc-rib",
  "table_name": "global",
  "addr": "0.0.0.0",
  "asn": 64499,
  "router_id": "192.0.2.3",
  "state": "up",
  "route_count": 3,
  "routes_by_rib": {
    "loc-rib": 3
  },
  "up_since": "2026-10-18T09:12:44Z",
  "last_msg": "2026-10-18T09:12:44Z"
}
```

`table_name` is omitted for a VRF instance that sent no Peer Up (FRR 10.2
sends none for its Loc-RIB); the default instance is `global` either way.
`peer_distinguisher` is omitted for the default instance.

### The LOCAL ROLE and REMOTE ROLE columns

When a peer's session carries a BGP Role (RFC 9234), `raven peers` adds the `LOCAL ROLE` and `REMOTE ROLE` columns after `ROUTER ID`. `LOCAL ROLE` is the role the monitored router announced to the peer, `REMOTE ROLE` the role the peer announced, both from the session's Peer Up; `-` is a side that announced none:

```text
ROUTER  VRF     PEER          TYPE     ASN    ROUTER ID   LOCAL ROLE  REMOTE ROLE  STATE  ROUTES  UP SINCE
border  global  loc-rib       loc-rib  64500  10.255.0.1  -           -            up     11      2026-12-13T16:39:18Z
border  global  10.0.3.2      global   64503  10.255.0.5  provider    -            up     1       2026-12-13T16:39:30Z
border  global  172.31.94.41  global   64504  10.255.0.4  customer    provider     up     0       2026-12-13T16:39:29Z
```

A role is `provider`, `rs`, `rs-client`, `customer`, `peer`, or `invalid` for a capability RAVEN cannot use. iBGP sessions and Loc-RIB instances have no role. The API's `/api/v1/peers` output carries them as `local_role` and `remote_role`, omitted for a side with no role. See [BGP Roles](../architecture/data-model.md#bgp-roles).

### The ROLE MISMATCH column

When the `neighbor-role` configured for a peer, in [`aspa-peers`](configuration.md#validationaspa-peers) or a [peer group](configuration.md#peer-groups), is not the one its session's BGP Roles give, `raven peers` adds a `ROLE MISMATCH` column, with `-` for the other peers:

```text
ROUTER  VRF     PEER      TYPE    ASN    ROUTER ID   LOCAL ROLE  REMOTE ROLE  STATE  ROUTES  UP SINCE              ROLE MISMATCH
edge10  global  10.1.1.2  global  64501  10.254.0.1  customer    provider     up     1       2026-12-24T18:03:02Z  -
edge10  global  10.1.8.2  global  64508  10.254.0.8  customer    provider     up     1       2026-12-24T18:03:02Z  configured customer (config-asn), negotiated provider
```

ASPA verification uses the configured role, so a wrong one gives wrong results: here a provider's ordinary routes read as leaks. In `/api/v1/peers` the peer has a `role_mismatch` object with `configured`, `source` (`config-address`, `config-asn` or `peer-group`), `peer_group` (the group's name, for `peer-group` only) and `negotiated`.

### The MALFORMED column

When a peer has sent a malformed UPDATE that RFC 7606 answers with a
session reset, `raven peers` adds a `MALFORMED` column. It shows the reason
for that peer and `-` for every other peer:

```text
ROUTER  PEER          TYPE    ASN    ROUTER ID     STATE  ROUTES  UP SINCE              MALFORMED
edge1   198.51.100.1  global  64500  198.51.100.1  up     2       2026-10-18T09:12:44Z  mp_reach_next_hop
edge1   198.51.100.2  global  64496  198.51.100.2  up     1       2026-10-18T09:12:44Z  -
```

A marked peer's routes in RAVEN may be incomplete: RAVEN withdrew what it
could parse from the bad UPDATE and expects the router to reset the BGP
session. The mark clears when the router reports the peer up again (BMP
Peer Up). The reason is a `raven_bmp_malformed_updates_total` reason, and
the API's `/api/v1/peers` output carries it as `malformed_input`,
`malformed_reason` and `malformed_since`. See
[Malformed BGP Input](../troubleshooting.md#malformed-bgp-input).

---

## raven routes

Query the route table. Without filters, RAVEN returns every route in the
[default view](../getting-started/concepts.md#which-rib-to-monitor):
Adj-RIB-In pre-policy and Loc-RIB.

```bash
raven routes
raven routes --prefix 203.0.113.0/24
raven routes --prefix 203.0.113.128/25 --match covering
raven routes --prefix 203.0.112.0/22 --match longer
raven routes --origin-asn 64502
raven routes --peer 198.51.100.1
raven routes --router edge1
raven routes --posture path-suspect
raven routes --prefix 203.0.113.0/24 --peer 198.51.100.1
raven routes --posture path-suspect --format wide
raven routes --rib adj-rib-out-pre --posture origin-invalid
raven routes --rib loc-rib
raven routes --vrf global --prefix 0.0.0.0/0          # a default route in the global table
raven routes --vrf internet-mobile --rib loc-rib
raven routes --rd 65000:300                           # an RD no configured VRF names
raven routes --rib pre-policy,post-policy --prefix 203.0.113.0/24
raven routes --format json
raven routes --rib loc-rib --posture origin-invalid --limit 10000
```

**Flags:**

| Flag | Description |
|---|---|
| `--prefix` | Filter by prefix: exactly this prefix, unless `--match` says otherwise |
| `--match` | How `--prefix` matches: `exact` (default), `covering` (the prefix and every less specific prefix in the table that covers it) or `longer` (the prefix and every more specific prefix within it). Needs `--prefix` |
| `--origin-asn` | Filter by origin ASN |
| `--peer` | Filter by BMP peer address. An IPv4 peer matches in plain or IPv4-mapped form |
| `--router` | Filter by monitored router: its BMP source address or its BMP sysName |
| `--posture` | Filter by security posture |
| `--afi` | Filter by address family: `ipv4` or `ipv6` (`v4` and `v6` also work). Default: both. An IPv4-mapped IPv6 prefix is IPv6 |
| `--rib` | The RIBs to list, comma-separated: `adj-rib-in-pre` (or `pre-policy`), `adj-rib-in-post` (or `post-policy`), `loc-rib`, `adj-rib-out-pre`, `adj-rib-out-post`. Default: the default view, `adj-rib-in-pre` and `loc-rib` |
| `--limit` | List at most this many routes, in prefix order. Default: all |
| `--after` | List the routes after this cursor, the one the previous page names on stderr |
| `--format` | Output format: `table` (default), `wide` or `json` |

Every filter you give applies, so `--prefix 203.0.113.0/24 --peer
198.51.100.1` returns that prefix from that one peer. Earlier releases
honored only the first filter present and silently ignored the rest.
`--router` with a sysName matches every router that reported that name.
The daemon applies the filters, `--afi` included (the API's `afi`
parameter).

When `--peer` finds no routes in the RIBs listed but the peer has routes in
others, `raven routes` says so on stderr and names the `--rib` that lists
them. A router that reports its own address as a local-instance peer and
sends that peer's routes post-policy only is the common case: `raven peers`
shows the peer with 0 routes, because the default view holds none of them.

```text
no routes from peer 135.92.55.33 in adj-rib-in-pre, loc-rib; it has 31 in adj-rib-in-post (list them with --rib adj-rib-in-post)
```

Without `--rib`, `raven routes` lists the default view: Adj-RIB-In
pre-policy, what your peers actually sent before your import policy
changed or filtered it, and Loc-RIB, the best paths your routers selected.
A router that sends only its Loc-RIB still shows its routes, and a router
that sends both shows a prefix once per RIB; the `RIB` column tells them
apart. `--rib` names the RIBs to list instead, one or several separated by
commas, and every other filter applies within them. Use `--rib loc-rib` for
the routes your routers use, `--rib adj-rib-in-post` to see what survived
your import policy, and `--rib adj-rib-out-pre` to check what your router
advertises, for example `origin-invalid` routes your network is sending to
its peers. A RIB shows routes only if your routers export it over BMP.

v0.4.0 listed Adj-RIB-In pre-policy only without `--rib`, and took one RIB
per query.

The API takes the same filter as the `rib` query parameter on
`/api/v1/routes` and `/api/v1/watch`, with the same values, comma-separated
or repeated (`rib=loc-rib,adj-rib-in-post` or
`rib=loc-rib&rib=adj-rib-in-post`). Without it, both return the default
view. An unknown value returns HTTP 400, for example for `rib=adj-rib-in`:

```text
invalid rib: unknown RIB "adj-rib-in": want adj-rib-in-pre (or pre-policy), adj-rib-in-post (or post-policy), loc-rib, adj-rib-out-pre or adj-rib-out-post
```

A large table is best listed a page at a time: `--limit` lists at most that many routes, in prefix order, and when more routes follow, `raven routes` names the `--after` that lists the next page on stderr. Give it with the same filters and `--limit`. The API takes them as the `limit` and `after` query parameters on `/api/v1/routes`. A page with more routes after it has a `Link` header with the next page's URL, the same query with its `after` cursor; the last page has none. Pages follow the route key, not a position, so a route withdrawn or added between two requests does not repeat or skip another one. A walk is not a snapshot: a route added before the cursor is not listed. A cursor is opaque. An invalid `limit` or `after` returns HTTP 400. Without `limit` or `after`, the answer is every route, in no set order.

**Posture values for `--posture`:**

`secured` `origin-only` `path-only` `unverified` `not-evaluated` `pending` `path-suspect` `origin-invalid`

A route not validated yet has posture `pending` in `raven routes` and
`/api/v1/routes`; `--posture pending` lists such routes.

### --match

`--prefix` alone is an exact match: `--prefix 203.0.113.0/24` returns
routes for `203.0.113.0/24` and nothing else, not the `/16` that covers it
or the `/25`s inside it. That is the default, as it always was. `--match`
widens it:

- `--match covering` returns the prefix and every less specific prefix in
  the table that covers it, least specific first. Use it to see what
  traffic to an address or a more-specific would follow if that route were
  withdrawn or rejected: `--prefix 203.0.113.7/32 --match covering`. The
  prefix itself need not be in the table.
- `--match longer` returns the prefix and every more specific prefix
  within it, in address order: `--prefix 203.0.112.0/22 --match longer`
  lists the `/22` and every `/23`, `/24` and longer inside it, for example
  more-specifics hijacking part of your space.

Both use the route table's prefix index rather than scanning the table,
and every other filter applies to the routes they return. Host bits in
`--prefix` are ignored with `covering` and `longer`. The API takes the same
values as the `match` query parameter on `/api/v1/routes` and
`/api/v1/watch`; an unknown value, or `covering` or `longer` without
`prefix`, returns HTTP 400.

**Example output:**

```text
PREFIX                    ROUTER     PEER                             RIB             ORIGIN   ROV       ASPA     POSTURE
203.0.113.0/24            edge1      198.51.100.1                     adj-rib-in-pre  AS64502  Valid     Invalid  path-suspect
198.51.100.0/24           edge1      192.0.2.250                      adj-rib-in-pre  AS64503  NotFound  Valid    path-only
2001:db8:2000::/36        edge1      198.51.100.1                     adj-rib-in-pre  AS64503  NotFound  Invalid  path-suspect
203.0.113.0/24            edge1      198.51.100.2                     adj-rib-in-pre  AS64502  Valid     Valid    secured
2001:db8:3000::/36        192.0.2.2  2001:db8::2 rd 65000:100 path 2  adj-rib-in-pre  AS64504  NotFound  Unknown  unverified
```

`ROUTER` is the router's sysName, or its address when it sent none. `PEER`
adds the VRF's route distinguisher for a peer in a VRF, and the path ID
when the peer uses ADD-PATH (RFC 7911), as in
`2001:db8::2 rd 65000:100 path 2`, because the peer can send several paths
for one prefix and RAVEN keeps each one. `RIB` is the route's RIB.

A Loc-RIB route has no peer, so `PEER` shows `-` (followed by `rd` and the
RD for a VRF's Loc-RIB). Here `rr1` (AS64499, at 192.0.2.3) sends its
pre-policy Adj-RIB-In and its Loc-RIB, which holds two routes of its own:

```text
PREFIX                    ROUTER  PEER          RIB             ORIGIN   ROV      ASPA     POSTURE
203.0.113.0/24            rr1     198.51.100.7  adj-rib-in-pre  AS64502  Valid    Unknown  origin-only
2001:db8:ffff::1/128      rr1     -             loc-rib         AS64499  Invalid  Unknown  origin-invalid
2001:db8:100::/48         rr1     -             loc-rib         AS64499  Valid    Unknown  origin-only
203.0.113.0/24            rr1     -             loc-rib         AS64502  Valid    Unknown  origin-only
```

`2001:db8:100::/48` is a prefix `rr1` originates, and `2001:db8:ffff::1/128`
a loopback it learned over iBGP. Both have an empty AS_PATH, so their
origin is `rr1`'s own AS (see
[The origin AS](../architecture/validation-engine.md#the-origin-as)). The
loopback is `Invalid` because it is more specific than the maxLength (/48)
of the ROA for `2001:db8::/32`; see
[Internal routes show as Invalid](../troubleshooting.md#internal-routes-show-as-invalid).

### --format wide

`--format wide` adds the VRP that decided each route's ROV result, three
columns that explain its ASPA result, and the peer groups the route's peer
matched (shown here without that last column, which is `-` for every
route of a config without `peer-groups`):

```text
PREFIX                    ROUTER     PEER                             RIB             ORIGIN   ROV       ASPA     POSTURE       VRP                        ASPA PROCEDURE  PROCEDURE SOURCE  FAILING HOP
203.0.113.0/24            edge1      198.51.100.1                     adj-rib-in-pre  AS64502  Valid     Invalid  path-suspect  203.0.113.0/24-24 AS64502  upstream        config-asn        64501->64500
198.51.100.0/24           edge1      192.0.2.250                      adj-rib-in-pre  AS64503  NotFound  Valid    path-only     -                          upstream        config-address    -
2001:db8:2000::/36        edge1      198.51.100.1                     adj-rib-in-pre  AS64503  NotFound  Invalid  path-suspect  -                          upstream        config-asn        -
203.0.113.0/24            edge1      198.51.100.2                     adj-rib-in-pre  AS64502  Valid     Valid    secured       203.0.113.0/24-24 AS64502  downstream      config-address    -
2001:db8:3000::/36        192.0.2.2  2001:db8::2 rd 65000:100 path 2  adj-rib-in-pre  AS64504  NotFound  Unknown  unverified    -                          upstream        default           -
```

| Column | Meaning |
|---|---|
| `VRP` | The VRP that decided the route's ROV result, as `prefix-maxLength ASn`, or `-` when none covers it (`NotFound`). For `Valid`, the VRP that matched; for an `Invalid` route the one its `rov_reason` names (see [ROV reasons](#rov-reasons)) |
| `ASPA PROCEDURE` | `upstream` or `downstream`: the verification procedure RAVEN used for this route |
| `PROCEDURE SOURCE` | Where the procedure came from: `config-address` (an `aspa-peers` entry for the peer address), `config-asn` (an `aspa-peers` entry for the peer ASN; for a Loc-RIB route, for the neighbor AS in its path), `peer-group` (the `neighbor-role` of one of the peer's [peer groups](configuration.md#peer-groups)), `bgp-role` (the session's BGP Roles, with [`aspa-default-procedure: auto`](configuration.md#aspa-auto)) or `default` (`aspa-default-procedure`) |
| `FAILING HOP` | For an ASPA `Invalid`, the hop that failed, as `customer->provider`: the customer AS's ASPA record does not list that provider. `-` when no hop failed |
| `PEER GROUPS` | The [peer groups](configuration.md#peer-groups) the route's peer matched, in config order, comma-separated; `-` for none. `raven explain` says which one supplied each setting |

In the example, the first route is a leak: AS64501's ASPA record does not
list AS64500, so the hop `64501->64500` fails. The third route is `Invalid`
with no failing hop because it failed the neighbor-AS check; `--format json`
shows the reason in `aspa_reason`. The route from the transit provider
(`198.51.100.2`) is verified `downstream` because an `aspa-peers` entry maps
that address to `neighbor-role: provider`. See
[ASPA Path Verification](../getting-started/concepts.md#aspa-path-verification)
and [`validation.aspa-peers`](configuration.md#validationaspa-peers).

### --format json

`--format json` prints the API's response unchanged: an array of route
objects. This is the leaking route from the examples above:

```json
[
  {
    "prefix": "203.0.113.0/24",
    "router": "192.0.2.1",
    "router_name": "edge1",
    "peer_type": "global",
    "peer": "198.51.100.1",
    "peer_asn": 64500,
    "rib": "adj-rib-in-pre",
    "origin_asn": 64502,
    "as_path": [
      64500,
      64501,
      64502
    ],
    "next_hop": "198.51.100.1",
    "communities": [
      "64500:120"
    ],
    "rov": "Valid",
    "rov_reason": "matches VRP {203.0.113.0/24, AS64502, /24}",
    "rov_reason_code": "valid",
    "rov_vrps": {
      "matched": [
        {
          "prefix": "203.0.113.0/24",
          "asn": 64502,
          "max_length": 24
        }
      ],
      "unmatched_as": [],
      "unmatched_length": []
    },
    "rov_deciding_vrp": {
      "prefix": "203.0.113.0/24",
      "asn": 64502,
      "max_length": 24
    },
    "aspa": "Invalid",
    "aspa_procedure": "upstream",
    "aspa_procedure_source": "config-asn",
    "aspa_failing_hop": {
      "customer_asn": 64501,
      "provider_asn": 64500
    },
    "posture": "path-suspect",
    "timestamp": "2026-10-18T14:02:31Z"
  }
]
```

A route from a VRF peer with ADD-PATH carries `peer_distinguisher` and
`path_id`; a route that failed the neighbor-AS check carries `aspa_reason`:

```json
{
  "prefix": "2001:db8:3000::/36",
  "router": "192.0.2.2",
  "peer_distinguisher": "65000:100",
  "peer_type": "rd",
  "peer": "2001:db8::2",
  "peer_asn": 64505,
  "path_id": 2,
  "rib": "adj-rib-in-pre",
  ...
}
```

A Loc-RIB route has `peer_type` `loc-rib`, the zero peer address, and the
router's own AS as `peer_asn`. This is `rr1`'s loopback from the example
above, from `raven routes --rib loc-rib --format json`:

```json
{
  "prefix": "2001:db8:ffff::1/128",
  "router": "192.0.2.3",
  "router_name": "rr1",
  "peer_type": "loc-rib",
  "peer": "0.0.0.0",
  "peer_asn": 64499,
  "rib": "loc-rib",
  "origin_asn": 64499,
  "as_path": null,
  ...
  "rov": "Invalid",
  "rov_reason": "prefix length /128 exceeds maxLength /48 of VRP 2001:db8::/32 AS64499; origin is the router's own AS: empty AS_PATH (RFC 6811 §2)",
  "rov_reason_code": "invalid_length",
  "rov_vrps": {
    "matched": [],
    "unmatched_as": [],
    "unmatched_length": [
      {
        "prefix": "2001:db8::/32",
        "asn": 64499,
        "max_length": 48
      }
    ]
  },
  ...
  "aspa": "Unknown",
  "aspa_procedure": "upstream",
  "aspa_procedure_source": "default",
  "aspa_reason": "not ASPA-verified: empty AS_PATH; the route is locally originated or iBGP-learned without an AS_PATH",
  "posture": "origin-invalid",
  ...
}
```

```json
{
  "prefix": "2001:db8:2000::/36",
  ...
  "aspa": "Invalid",
  "aspa_procedure": "upstream",
  "aspa_procedure_source": "config-asn",
  "aspa_reason": "neighbor-AS check failed: first AS in AS_PATH is AS64511, peer is AS64500",
  ...
}
```

**Route fields:**

| Field | Description |
|---|---|
| `prefix` | The route's prefix |
| `router` | The monitored router: the source address of its BMP session |
| `router_name` | The router's BMP Initiation sysName. Omitted when the router sent none |
| `peer_distinguisher` | The peer's VRF route distinguisher, from the BMP per-peer header. Omitted for peers in the global instance |
| `peer_type` | The BMP peer type: `global`, `rd`, `local`, or `loc-rib` for a Loc-RIB route (RFC 9069) |
| `peer` | The BGP peer's address; `0.0.0.0` for a Loc-RIB route |
| `peer_asn` | The BGP peer's ASN; the router's own AS for a Loc-RIB route |
| `peer_groups` | The [peer groups](configuration.md#peer-groups) the route's peer matched, in config order. Omitted when it matched none |
| `path_id` | The ADD-PATH path identifier (RFC 7911). Omitted when ADD-PATH is not in effect for that peer and address family |
| `rib` | The RIB the route is in: `adj-rib-in-pre`, `adj-rib-in-post`, `loc-rib`, `adj-rib-out-pre` or `adj-rib-out-post`, always one of the RIBs you asked for with `--rib` (the default view's without it) |
| `origin_asn` | The origin AS (RFC 6811 §2): the last AS of the AS_PATH's final AS_SEQUENCE, or the router's own AS for an empty AS_PATH or one ending in a confederation segment (see [The origin AS](../architecture/validation-engine.md#the-origin-as)). `0` when the route has no origin (a path ending in an AS_SET, origin NONE) or RAVEN does not know the router's AS. The table shows `-` |
| `as_path` | The AS_PATH, neighbor first, origin last |
| `next_hop` | The BGP next hop |
| `communities` | The route's BGP communities (RFC 1997) as `high:low`, for example `65535:666` (BLACKHOLE, RFC 7999). Omitted when it has none |
| `large_communities` | The route's large communities (RFC 8092) as `global:local1:local2`, for example `6695:1911:172`. Omitted when it has none |
| `rov` | `Valid`, `Invalid` or `NotFound`; `NotEvaluated` with ROV switched off for the peer, by `validation.rov: false` or a peer group's `rov: false` (`rov_reason` `ROV disabled`) |
| `rov_reason` | Why ROV reached its result, naming the VRP that decided it (see [ROV reasons](#rov-reasons)) |
| `rov_reason_code` | The reason as a code: `valid`, `not_found`, `invalid_length`, `invalid_origin`, `invalid_as0` or `invalid_as_set`. Omitted for a route restored from a snapshot that RAVEN has not revalidated yet |
| `validated_origin` | The AS ROV validated the route as when that is not `origin_asn`: a private origin replaced per the peer's `private-origin-as` and `private-origin-mode` (see [Private origins](configuration.md#private-origins)); `rov_reason` says why. Omitted otherwise |
| `rov_vrps` | The VRPs covering the route, split as Routinator's validity API splits them: `matched` (the route's origin AS, maxLength at least its prefix length), `unmatched_as` (another AS, AS0 included) and `unmatched_length` (the route's origin AS, maxLength shorter than its prefix). Each entry is `{prefix, asn, max_length}`. Each list shows at most 16 VRPs; a longer one has its full length in `matched_count`, `unmatched_as_count` or `unmatched_length_count`, which are omitted otherwise |
| `rov_deciding_vrp` | `{prefix, asn, max_length}`: the VRP `rov_reason` names, the `VRP` column of `--format wide`. Omitted for `not_found` |
| `aspa` | `Valid`, `Invalid`, `Unknown` or `Unverifiable`; `NotEvaluated` with ASPA switched off for the peer, by `validation.aspa: false` or a peer group's `aspa: false` (`aspa_reason` `ASPA disabled`) |
| `aspa_procedure` | `upstream` or `downstream` |
| `aspa_procedure_source` | `config-address`, `config-asn`, `peer-group`, `bgp-role` or `default` |
| `aspa_reason` | Why ASPA reached its result when no hop explains it: the neighbor-AS check failed; or RAVEN did not verify the route because it is an Adj-RIB-Out route, its AS_PATH has confederation segments, an AS_SET (`not ASPA-verified: AS_PATH segment 2 is an AS_SET {64500 64501}`) or is empty, RAVEN has no ASPA data yet (`no ASPA data (no RTR v2 session)`) or ASPA is disabled (`ASPA disabled`). Omitted otherwise |
| `aspa_failing_hop` | `{customer_asn, provider_asn}`: the hop that made ASPA `Invalid`. Omitted when no hop failed |
| `posture` | The combined [security posture](security-postures.md) |
| `timestamp` | When the monitored router received the route, from the BMP per-peer header, in RFC 3339 UTC. If the router sends a zero timestamp, RAVEN uses the time it received the BMP message instead |

### ROV reasons

RAVEN classifies each ROV result the way RFC 6811 and Routinator's validity
API do, and `rov_reason_code` and `rov_reason` say which case applied:

| `rov_reason_code` | `rov` | When | Example `rov_reason` |
|---|---|---|---|
| `valid` | `Valid` | A covering VRP has the route's origin AS and a maxLength at least its prefix length | `matches VRP {94.177.129.0/24, AS202744, /24}` |
| `not_found` | `NotFound` | No VRP covers the prefix, or RAVEN does not know the origin | `no covering VRPs found` |
| `invalid_length` | `Invalid` | A covering VRP has the route's origin AS, but the prefix is longer than its maxLength. This wins over `invalid_origin` when other VRPs name other ASes: the holder authorized this AS, just not this length | `prefix length /32 exceeds maxLength /24 of VRP 94.177.129.0/24 AS202744` |
| `invalid_origin` | `Invalid` | Covering VRPs exist, none has the route's origin AS, and not all are AS0. The reason names the most specific one | `origin AS64666 not authorized by any covering VRP; nearest VRP 203.0.113.0/24 AS64502 maxLength /24` |
| `invalid_as0` | `Invalid` | Every covering VRP is AS0 (RFC 6483 §4): the holder says the prefix should not be routed | `every covering VRP is AS0 (RFC 6483 §4); nearest VRP 192.0.2.0/24 AS0 maxLength /24` |
| `invalid_as_set` | `Invalid` | The AS_PATH ends in an AS_SET, so the origin is NONE (RFC 6811 §2), which no VRP matches | `origin is NONE: AS_PATH ends in an AS_SET (RFC 6811 §2), which no covering VRP can match` |

When the origin is your router's own AS, the reason ends with why, as in
the Loc-RIB example above.

Earlier releases reported every `Invalid` route with a known origin as
`origin ASn not authorized by any covering VRP`, including the far more
common case of a more-specific announced by the right AS but beyond its
ROA's maxLength. The `rov` state and the posture were right; only the
reason was wrong.

RAVEN stores only the code with each route. `rov_vrps` and
`rov_deciding_vrp` are looked up in the VRP store when you list the route,
so right after an RTR update, before revalidation has reached the route,
they can reflect the new VRPs while `rov`, `rov_reason` and
`rov_reason_code` still show the result from before it.

`timestamp` comes from the router, not from RAVEN's clock: it is when the
monitored router received the route (RFC 7854 §4.2), not when RAVEN read
it. When RAVEN restarts or a BMP session reconnects, the router resends its
whole table, and a timestamp taken by RAVEN would make every route look
seconds old. The router's timestamp keeps the route's age, so for an
`origin-invalid` route it tells you how long the hijacked prefix has been in
your router's table, which is what you need to judge impact. The router
decides what it puts in this field, and a router that sends 0 gets RAVEN's
receive time instead; compare a few routes against the router's own
"received" time before you rely on it for route age.

---

## raven explain

Explain why a route has its ROV state, ASPA state and posture: the covering
VRPs and which one decided, the ASPA procedure and where it came from, every
hop with the customer's providers, the failing hop and the ramps that
decided, the posture's matrix row, and which RTR cache supplied the deciding
data, with its serial and data age.

```bash
raven explain --prefix <prefix> [--peer <addr>] [--router <name|addr>] [--rib <ribs>] [--format table|json]
```

| Flag | Meaning |
|---|---|
| `--prefix` | The prefix, matched exactly (required) |
| `--peer`, `--router`, `--rib`, `--vrf`, `--rd` | Filter as on `raven routes`; the default view is the same (Adj-RIB-In pre-policy and Loc-RIB). The first line names the route's VRF and RD |
| `--format` | `table` (default) or `json`, the answer of `/api/v1/routes/explain` |

There is one section per matching route: a prefix heard from three peers has
three. When the route's peer matched [peer groups](configuration.md#peer-groups),
the section names them and where each setting came from:

```text
  peer groups mobile-no-rov, mobile-customers
    rov off from peer group mobile-no-rov   aspa on from validation.aspa   neighbor-role customer from peer group mobile-customers
```

With `private-origin-as` set, a third line gives it and
`private-origin-mode`, and a route whose private origin was replaced shows
`validated   as AS64500` under its origin in the ROV section, with the
reason in the ROV line (see [Private origins](configuration.md#private-origins)).

`--format json` has the same in `settings`, for every route:
`peer_groups`, and `rov`, `aspa`, `neighbor_role`, `private_origin_as`
and `private_origin_mode`, each a `value` and where it came `from`
(`peer group <name>`, `validation.rov`, `validation.aspa`,
`validation.aspa-peers address <addr>`, `validation.aspa-peers asn <n>`,
`the session's BGP Roles`, `validation.aspa-default-procedure`, `not set`, `default`). The rov
check's detail has `origin_source: substituted` and
`validated_origin_asn` for a replaced origin. RAVEN validates each route again against the current RPKI data. If the
stored annotation differs, because revalidation after an RTR update has not
reached the route yet, the section says so and shows the stored states. A
prefix with no route exits 1.

The lab's route leak:

```text
$ raven explain --prefix 145.102.136.0/22
145.102.136.0/22   peer 10.0.0.1 (AS65000)   router edge (172.20.20.2)   adj-rib-in-pre
  AS_PATH 65001 65000 1199   origin AS1199   next hop 10.0.0.1   received 2026-12-02T20:30:44Z
  evaluated 2026-12-02T20:30:52.782138817Z against current RPKI data; matches the stored annotation

  POSTURE  path-suspect      row 4: ROV Valid x ASPA Invalid -> path-suspect

  1 rov   Valid     valid: matches VRP {145.102.136.0/22, AS1199, /22}
          origin      AS1199, last AS of AS_PATH
          covering    2 VRPs
            145.102.0.0/16     max /24   AS1103   as_mismatch              localhost:3323
            145.102.136.0/22   max /22   AS1199   matched       DECIDING   localhost:3323
          data        localhost:3323  serial 0  RTR v2  last serial change 2026-12-02T20:30:27.599523621Z  age 25s  (deciding_vrp)

  2 aspa  Invalid   hop_not_authorized: hop AS1199 -> AS65000: AS65000 is not among AS1199's providers
          procedure   upstream   from the default: validation.aspa-default-procedure: upstream; no aspa-peers entry for 10.0.0.1 or AS65000
          hint        no aspa-peers entry for 10.0.0.1; if it is a provider, set neighbor-role: provider
          neighbor-AS check  not applied: the neighbor's role is not known; a neighbor-role other than rs enables it
          received    65001 65000 1199
          verified    65000 1199   N=2
          note        leading AS65001 stripped: router's own AS, FRR BMP encoding
          hops  ramp  customer  provider  result         customer's providers  
                up    AS1199    AS65000   NotAuthorized  AS1103                <- FAILING
          ramps       max_up_ramp 1 < N 2 -> Invalid
          data        localhost:3323  serial 0  RTR v2  last serial change 2026-12-02T20:30:27.599523621Z  age 25s  (aspa:AS1199)
```

- **`received` and `verified`.** These are the AS_PATH as the router
  reported it and as ASPA verified it. The note says why they differ: FRR puts
  the router's own AS first in what it sends over BMP, and RAVEN removes it
  before verifying.
- **`procedure … from the default`.** No `validation.aspa-peers` entry
  matched the peer. The `hint` line follows: a session to a provider needs
  `neighbor-role: provider` (downstream verification), and verifying it
  upstream can report a route leak where there is none, or miss one.
- **`hops`.** One line per customer→provider check: the ramp (`up` from the
  origin, `down` from the neighbor for downstream verification), the result,
  and for `NotAuthorized` the providers the customer's ASPA does list.
  `<- ASPA gap` marks a customer with no ASPA object; the `gaps` line counts
  them.
- **`ramps`.** The draft's §5.3 ramp lengths, and the test that decided the
  state.
- **`data`.** The RTR cache holding the deciding record, its serial, when its
  serial last changed, and the data's age.
  - Attribution is exact. RAVEN records which cache holds each VRP and ASPA
    record, and reads that from the same published data it validated with.
  - `absence` means the cache holds no covering VRP; `absence:AS<n>` means it
    holds no ASPA for that AS.

The JSON has the same content, and its timestamp and duration fields use the
units of the [NDJSON v1 contract](../reference/telemetry-ndjson.md):

- the response is `{schema_version, evaluated_at, routes}`;
- each route is `{route, checks, posture, hints, stored}`;
- each check is `{kind, name, source, state, verdict, reason_code, reason,
  provenance}`, plus a `rov` or `aspa` detail keyed by its kind;
- each provenance cache is `{cache_id, serial, last_serial_change_at,
  data_age_ns, rtr_version, supplied}`.

---

## raven validate

Show how RAVEN validated the routes it holds for one prefix, with the reason
for each ROV result. Use it to answer "why is this prefix `origin-invalid`?"
from the daemon's live state. With `--origin-asn`, it also answers "what
would ROV say if this AS announced this prefix?", whether or not any router
has sent such a route.

```bash
raven validate --prefix 203.0.113.0/24
raven validate --prefix 203.0.113.0/24 --origin-asn 64511
```

`raven validate` asks a running daemon, so it needs `raven serve` running.
Without `--origin-asn` it reads the daemon's route table: for a prefix the
routers have not sent, it prints `no routes found for prefix 203.0.113.0/24`.

`raven validate` clears host bits in `--prefix` before it asks anything, so
the verdict and the route table are about the same prefix, and says so on
a first line:

```text
note: checking 203.0.113.0/24 (host bits of 203.0.113.77/24 cleared)
```

This differs from `raven routes`, whose default exact match keeps host bits
and so lists no routes for `203.0.113.77/24`.

**Flags:**

| Flag | Description |
|---|---|
| `--prefix` | Prefix to look up, exact match (required). Host bits are cleared first (see below) |
| `--origin-asn` | Origin AS to check the prefix for: print the ROV verdict for the pair and every covering VRP, then only the routes held for the prefix with this origin (see [What-if lookup](#what-if-lookup)) |
| `--rtr` | Not supported yet: `raven validate` exits with an error if you pass it |

`--rtr` is reserved for one-shot validation against an RTR cache, which
does not exist yet. Earlier releases accepted it and silently ignored it;
RAVEN now refuses it so that you never read a result from a cache you did
not ask. With it, `raven validate` prints, and exits with status 1:

```text
Error: --rtr is not supported yet; validate reads the running daemon's routes for --prefix
```

`raven validate` has no `--format` flag. For JSON, use
`raven routes --prefix 203.0.113.0/24 --format json`.

**Example output:**

```text
PREFIX                    PEER          ORIGIN   ROV      POSTURE         REASON
203.0.113.0/24            198.51.100.1  AS64502  Valid    secured         matches VRP {203.0.113.0/24, AS64502, /24}
203.0.113.0/24            198.51.100.9  AS64511  Invalid  origin-invalid  origin AS64511 not authorized by any covering VRP; nearest VRP 203.0.113.0/24 AS64502 maxLength /24
```

There is one row per route RAVEN holds for the prefix: one per peer, per
router and per ADD-PATH path. `REASON` is the ROV reason (see
[ROV reasons](#rov-reasons)), naming the VRP that decided it, or
`no covering VRPs found`, followed for a route whose origin is the
router's own AS by why it is (see
[The origin AS](../architecture/validation-engine.md#the-origin-as)).
Like `raven routes` without `--rib`, it lists the default view, Adj-RIB-In
pre-policy and Loc-RIB. It has no `RIB` column: a Loc-RIB route shows the
peer `0.0.0.0`, as the second row here, `rr1`'s Loc-RIB route for the
prefix:

```text
PREFIX                    PEER          ORIGIN   ROV    POSTURE      REASON
203.0.113.0/24            198.51.100.7  AS64502  Valid  origin-only  matches VRP {203.0.113.0/24, AS64502, /24}
203.0.113.0/24            0.0.0.0       AS64502  Valid  origin-only  matches VRP {203.0.113.0/24, AS64502, /24}
```

### What-if lookup

With `--origin-asn`, `raven validate` first validates the pair against the
daemon's VRPs as they are now (RFC 6811), as a route with that prefix whose
AS_PATH ends in that AS would be validated. No route needs to exist: use it
to check a prefix before it is announced, or what a hijack from another AS
would look like. A private origin AS is checked as it is; peer groups'
`private-origin-as` does not apply, since no peer is named.

```bash
raven validate --prefix 203.0.113.128/25 --origin-asn 64502
```

```text
ROV for 203.0.113.128/25 from AS64502: Invalid (invalid_length)
  prefix length /25 exceeds maxLength /24 of VRP 203.0.113.0/24 AS64502

COVERING VRP              ASN      MAXLEN  ASN MATCH  LENGTH OK
203.0.0.0/16              AS64500  /24     no         no
203.0.113.0/24            AS64502  /24     yes        no

no routes found for prefix 203.0.113.128/25 with origin AS64502
```

The first line is the verdict, `Valid`, `Invalid` or `NotFound` as `ROV`
gives it for a route, with its reason code (see [ROV reasons](#rov-reasons));
the second, the reason, as `REASON` gives it. A prefix is `Valid` when a
covering VRP has both `ASN MATCH` and `LENGTH OK`. The table lists every
covering VRP, shortest prefix first; a prefix no VRP covers prints
`no covering VRPs`.

Then come the routes RAVEN holds for the prefix with that origin, in the
table above, or `no routes found for prefix <prefix> with origin AS<asn>`.

`--origin-asn 0` is refused: AS0 originates nothing (RFC 7607).

The verdict comes from `GET /api/v1/rov?prefix=<prefix>&origin-asn=<asn>`:

```json
{
  "prefix": "203.0.113.128/25",
  "origin_asn": 64502,
  "state": "Invalid",
  "code": "invalid_length",
  "reason": "prefix length /25 exceeds maxLength /24 of VRP 203.0.113.0/24 AS64502",
  "deciding_vrp": {"prefix": "203.0.113.0/24", "asn": 64502, "max_length": 24},
  "covering_vrps": [
    {"prefix": "203.0.0.0/16", "asn": 64500, "max_length": 24, "asn_match": false, "length_ok": false},
    {"prefix": "203.0.113.0/24", "asn": 64502, "max_length": 24, "asn_match": true, "length_ok": false}
  ]
}
```

| Field | Meaning |
|---|---|
| `prefix` | The prefix checked, host bits cleared (as `/api/v1/routes` clears them for `match=covering` and `match=longer`) |
| `origin_asn` | The origin AS checked |
| `state` | `Valid`, `Invalid` or `NotFound` (RFC 6811), spelt as `rov` on a route |
| `code` | Why: `valid`, `not_found`, `invalid_length`, `invalid_origin` or `invalid_as0`, as `rov_reason_code` on a route |
| `reason` | The reason, as `rov_reason` on a route |
| `deciding_vrp` | The VRP the reason names. Omitted for `NotFound` |
| `covering_vrps` | Every VRP covering the prefix, shortest prefix first, never cut short; `[]` when none does. `asn_match`: the VRP names the origin AS. `length_ok`: the prefix is no longer than its `max_length` |

A missing or invalid `prefix`, or an `origin-asn` that is missing, not a
number from 1 to 4294967295, or 0, is answered `400 Bad Request` with the
reason as plain text, for example `origin-asn is required`. Any method other
than GET is answered `405`.

---

## raven watch

Stream route updates to your terminal as RAVEN validates them. Runs until you
press Ctrl+C.

```bash
raven watch
raven watch --once --posture origin-invalid   # in a script: exit when the stream ends
raven watch --posture path-suspect
raven watch --router edge1 --posture origin-invalid
raven watch --vrf global --prefix 0.0.0.0/0     # each line names router: and vrf:
raven watch --peer 198.51.100.1
raven watch --prefix 203.0.113.0/24 --origin-asn 64502
raven watch --rib loc-rib --posture origin-invalid
```

**Flags:**

| Flag | Description |
|---|---|
| `--prefix` | Only stream routes for this prefix |
| `--origin-asn` | Only stream routes with this origin ASN |
| `--peer` | Only stream routes from this BMP peer |
| `--router` | Only stream routes from this monitored router: its address or BMP sysName |
| `--posture` | Only stream routes with this posture |
| `--afi` | Only stream routes of this address family: `ipv4` or `ipv6`. Default: both |
| `--rib` | Only stream routes of these RIBs, comma-separated, with the same names as [`raven routes --rib`](#raven-routes). Default: the default view, `adj-rib-in-pre` and `loc-rib` |
| `--once` | Do not reconnect. Exit 1, with the reason on stderr, when the stream ends or fails or the first connect fails |
| `--heartbeat` | Ask the daemon for a heartbeat at this interval, held to 5s–5m. A stream that sends nothing, heartbeats included, for 3 intervals is presumed dead. `0` turns heartbeats off. Default: `15s`. See [Heartbeats and dropped events](#heartbeats-and-dropped-events) |

Every filter you give applies, as with `raven routes`. Earlier releases sent
only `--posture` to the daemon and ignored the other filters. Without
`--rib`, the stream carries the default view; v0.4.0 streamed every RIB,
Adj-RIB-Out included, when no RIB was given.

### Reconnecting

When the stream from the daemon ends or fails (`raven serve` restarted, the
network dropped), or the first connect fails, `raven watch` keeps running:

- It prints the reason to stderr and tries again after 1 s. Each failed
  try doubles the wait, up to 30 s, less a little jitter so that many
  watchers do not all reconnect at the same moment. A failure that repeats
  is printed once.
- When the stream is back it prints one stderr line with the gap's length.
  Events sent during the gap are not replayed: run
  [`raven routes`](#raven-routes) to see the current state.
- It sends the same filters on every reconnect.
- A daemon that refuses the watch with a 4xx, such as an invalid
  `--prefix`, would refuse it again, so `raven watch` prints the answer
  and exits 1.

```text
raven watch: stream ended: the daemon closed it; reconnecting
raven watch: reconnect failed: connect to daemon at localhost:11020: Get "http://localhost:11020/api/v1/watch": dial tcp [::1]:11020: connect: connection refused; retrying
raven watch: reconnected to localhost:11020 after 4.2s; events during the gap were not replayed
```

Ctrl+C, SIGTERM and SIGHUP exit at once with status 0, also while
`raven watch` waits to reconnect.

stdout carries only events, one line each. Everything else, including the
`watching for route events...` line, goes to stderr, so
`raven watch > events.log` holds events alone.

With `--once`, `raven watch` does not reconnect. A stream that ends or
fails, or a first connect that fails, prints the reason to stderr and
exits 1, so a script can tell that the daemon went away. Only Ctrl+C or a
shutdown signal exits 0. Before this release, `raven watch` always
behaved like this, and exited when the daemon restarted.

### Heartbeats and dropped events

A quiet stream and a dead one look the same, and a watcher that cannot
keep up loses events at the daemon (see
[Available Metrics](observability.md#available-metrics)). So
`raven watch` asks the daemon for a heartbeat every `--heartbeat` (15 s by
default; the daemon holds the interval to 5 s–5 min). Heartbeats are not
printed. Each one carries how many events the daemon has dropped for this
stream since it started:

- When that count rises, `raven watch` prints one line to stderr with how
  many more were dropped. The count starts again from 0 after a reconnect.
- When nothing at all, not even a heartbeat, arrives for three intervals,
  the stream is presumed dead. `raven watch` closes it and reconnects as
  above. With `--once` it exits 1 instead.

```text
raven watch: 312 events dropped by the server (subscriber too slow)
raven watch: no data from server for 45s; stream presumed dead; reconnecting
```

A daemon older than this release sends no heartbeats, and `raven watch`
never presumes its stream dead. `--heartbeat 0` asks for none, and the
stream is then exactly as before.

On the wire, heartbeats are opt-in: `GET /api/v1/watch?heartbeat=<seconds>`
(missing or `0`: none; a value that is not a whole number gets a 400). The
answer then has a `Raven-Heartbeat-Interval` header with the interval used,
after the 5–300 s clamp. The stream carries frames like this:

```text
event: heartbeat
data: {"sent_at":"2026-11-29T14:02:15.123456789Z","dropped_events":312}
```

Route events stay unnamed `data:` frames, so a client that ignores named
events, or does not ask for heartbeats, sees the stream unchanged.

**Example output** (stderr, then stdout):

```text
watching for route events... (Ctrl+C to stop)
[path-suspect] 203.0.113.0/24 via 198.51.100.1 rib:adj-rib-in-pre origin:AS64502 AS_PATH:[64500 64501 64502] rov:Valid ASPA:Invalid hop(64501→64500) posture:path-suspect
[origin-invalid] 2001:db8:ffff::1/128 via loc-rib rib:loc-rib origin:AS64499 AS_PATH:[] rov:Invalid ASPA:Unknown posture:origin-invalid
```

`rib:` is the route's RIB. A Loc-RIB route shows `via loc-rib`, since it
has no peer.

An ASPA Invalid shows the hop that failed as `hop(C→P)`: AS C, nearer the
origin, has an ASPA that does not list P, the next AS toward you.

!!! tip
    Run `raven watch --posture path-suspect` in a spare terminal during an
    incident. It shows leaked routes the moment RAVEN validates them.

---

## raven aspa

Show ASPA records for a specific ASN from the local ASPA store.

```bash
raven aspa --asn 13335
raven aspa --asn 13335 --format json
```

**Flags:**

| Flag | Description |
|---|---|
| `--asn` | ASN to look up (required) |
| `--format` | Output format: `table` or `json` |

**Example output:**

```text
ASPA RECORD — AS13335
─────────────────────────────────
Provider set (3):
AS174
AS1299
AS3356
```

If the ASN has no ASPA record in the current RTR cache, RAVEN will say so.

---

## raven aspa recommend

Analyse observed AS_PATHs from your BMP feeds and suggest which ASPA objects
your neighbours should create. Based on heuristics — verify with your peers
before acting on suggestions.

```bash
raven aspa recommend
raven aspa recommend --peer 192.168.1.1
raven aspa recommend --asn 64500
raven aspa recommend --min-observations 10
raven aspa recommend --top 20
raven aspa recommend --format json
```

**Flags:**

| Flag | Description |
|---|---|
| `--peer` | Restrict analysis to routes from a specific peer IP |
| `--asn` | Show suggestions for a specific customer ASN |
| `--min-observations` | Minimum route observations to include a relationship (default: 1) |
| `--top` | Show top N suggestions, default 20 (0 = all) |
| `--include-existing` | Include ASNs that already have complete ASPA coverage |
| `--format` | Output format: `table` or `json` |

**Example output:**

```text
ASPA OBJECT RECOMMENDATIONS (3)
Note: heuristic — based on observed AS_PATHs only. Verify with your peers.
┌─ AS64500  [no ASPA record]  confidence: 80%  observations: 1423
│  SUGGESTED PROVIDER    OBSERVED      STATUS
│  AS1299                892 routes    ✗ MISSING
│  AS3356                531 routes    ✗ MISSING
└──────────────────────────────────────────────────
┌─ AS64501  [existing ASPA (1 providers)]  confidence: 70%  observations: 203
│  SUGGESTED PROVIDER    OBSERVED      STATUS
│  AS174                 203 routes    ✗ MISSING
│  AS1299                203 routes    ✓ in ASPA
└──────────────────────────────────────────────────
```

**Confidence score** is a heuristic based on observation count and provider
count. Higher is more reliable. Scores above 70% are generally trustworthy.
Always verify with your peers before creating ASPA objects.

---

## raven what-if

Simulate the impact of deploying routing security policies without changing
anything on your routers.

Both simulations run on the routes your routers received before import
policy, Adj-RIB-In pre-policy, unless `--rib` names others:

| Flag | Description |
|---|---|
| `--rib` | `adj-rib-in-pre` (default, or `pre-policy`), `adj-rib-in-post` (or `post-policy`), `loc-rib`, several of them comma-separated, or `all` (all three). A route reported in several of the RIBs counts once per RIB. Adj-RIB-Out is refused: it holds what a router sends, not what an import policy sees |
| `--peer` | Only routes from this BMP peer |
| `--format` | `table` (default) or `json` |

Each summary's first line, `RIBs covered`, names the RIBs it counted
(`ribs` in the JSON). The by-peer table counts the same routes as
`raven routes --peer PEER --rib` with those RIBs; `raven routes` without
`--rib` lists its default view (`adj-rib-in-pre` and `loc-rib`), which is
not what-if's. Releases before v0.4.0 counted every RIB together, post-policy
included, so a router's local-instance peer with only post-policy routes was
counted in what-if but not found by `raven routes --peer`.

### --reject-invalid

Simulate deploying reject-invalid ROV policy:

```bash
raven what-if --reject-invalid
raven what-if --reject-invalid --peer 192.168.1.1
raven what-if --reject-invalid --format json
```

**Example output:**

```text
REJECT-INVALID IMPACT SUMMARY
─────────────────────────────────────────────────
RIBs covered:                  adj-rib-in-pre
Routes currently received:     1044293
Routes that would be rejected: 2341 (0.22%)
Prefixes affected:             1892
Unique origin ASNs affected:   487
Carrying BLACKHOLE (RFC 7999): 37 routes, 21 prefixes

REJECTED BY ROV REASON
REASON           ROUTES   PREFIXES
invalid_length   2104     1702
invalid_origin   219      176
invalid_as0      12       9
invalid_as_set   6        5

TOP AFFECTED ORIGIN ASNs
ORIGIN ASN   ROUTES   PREFIXES   REASON
AS64666      142      61         invalid_origin
AS64667      89       44         invalid_length
AS64668      71       35         invalid_length (68), invalid_origin (3)
```

Rejected routes are broken down by [ROV reason](#rov-reasons): routes, and
the distinct prefixes they are for. `invalid_length` is usually most of
them: more-specifics announced by the right AS beyond their ROA's
maxLength, often traffic engineering or DDoS-mitigation /32s and /128s.
The BLACKHOLE line counts rejected routes that carry the BLACKHOLE
community (`65535:666`, RFC 7999): remote-triggered blackhole requests,
typically host routes, which a reject-invalid policy would drop before your
blackhole policy sees them. Accept them ahead of ROV in your import policy
if you honour them.

`REASON` in the top-origins table lists the origin's reason codes, most
common first, with counts when there is more than one. `PREFIXES` is the
origin's distinct rejected prefixes; earlier releases repeated the route
count there and showed one route's reason for the whole origin.

`--format json` gives the same breakdowns as `by_reason`
(`{reason_code, route_count, prefix_count}`), `blackhole_routes` and
`blackhole_prefixes`, and for each top origin its `reason_code`,
`reason_codes` (counts by code) and `reason`, the `rov_reason` of one of its
routes with that code.

### --aspa-enforce

Simulate dropping all path-suspect routes:

```bash
raven what-if --aspa-enforce
raven what-if --aspa-enforce --format json
```

**Example output:**

```text
ASPA ENFORCEMENT IMPACT SUMMARY
─────────────────────────────────────────────────
RIBs covered:                  adj-rib-in-pre
Routes currently received:     1,044,293
Routes with path-suspect:      12 (0.00%) ← would be dropped
Routes with no ASPA coverage:  891,203 (85.3%) ← unverifiable today
Prefixes affected:             10
Unique origin ASNs affected:   8
TOP FAILING AS_PATH HOPS
CUSTOMER ASN    UNAUTH PROVIDER  ROUTES AFFECTED
AS3356          AS7018           8
AS1299          AS3257           4
```

**Flags:**

| Flag | Description |
|---|---|
| `--reject-invalid` | Simulate reject-invalid ROV policy |
| `--aspa-enforce` | Simulate ASPA enforcement policy |
| `--peer` | Restrict simulation to routes from a specific peer |
| `--format` | Output format: `table` or `json` |

---

## raven version

Show RAVEN version and build information.

```bash
raven version
```

```text
raven version v0.1.0 (commit: abc1234, built: 2026-04-15T00:00:00Z)
```

---

## raven config check

Check a config file the way `raven serve` loads it, without starting the
daemon. See
[Unknown keys and `raven config check`](configuration.md#unknown-keys-and-raven-config-check)
for which file it reads and what it reports.

```bash
raven config check --config /etc/raven/raven.yaml
```

It prints every unknown key and the first invalid value, then the warnings
`raven serve` logs at startup about the config: a
[peer group](configuration.md#peer-groups) that can never supply a setting
(it sets none, or an earlier group covering every peer it matches already
sets each of its settings):

```text
/etc/raven/raven.yaml: warning: peer group "mobile" never supplies a setting: rov by "all", earlier groups that match every peer it matches
/etc/raven/raven.yaml: OK, 1 warning
```

| Exit code | When |
|---|---|
| `0` | `raven serve` would accept the config: `file: OK`, or `file: OK, N warnings` |
| `1` | Unknown keys or an invalid value (`raven serve` would not start), or no config file to check |

Warnings never change the exit code, and there is no `--strict` flag (or
other option) that makes them fail the check.

---

## raven audit

Generate a read-only security posture report for a router. Shows ROV/ASPA
coverage, per-peer posture breakdown, top offending ASNs, and actionable
recommendations.

```bash
raven audit --router 198.51.100.1
raven audit --router 198.51.100.1 --format json
raven audit --router 198.51.100.1 --format markdown
raven audit --router 192.0.2.3 --rib loc-rib
```

**Flags:**

| Flag | Description |
|---|---|
| `--router` | The address to audit (required): a BGP peer's address, or for `--rib loc-rib`, the monitored router's address, since a Loc-RIB has no peer address |
| `--rib` | The one RIB to audit: `adj-rib-in-pre` (default, or `pre-policy`), `adj-rib-in-post` (or `post-policy`), `loc-rib`, `adj-rib-out-pre` or `adj-rib-out-post` |
| `--format` | Output format: `table`, `json`, or `markdown` |

`raven audit` reports on one RIB, so a router that sends several RIBs never
has its routes counted twice; v0.4.0 added every RIB up. The API takes the
same parameters, `/api/v1/audit?router=192.0.2.3&rib=loc-rib`. An unknown
RIB is an HTTP 400, which `raven audit` reports:

```text
Error: audit: unknown RIB "bogus": want adj-rib-in-pre (or pre-policy), adj-rib-in-post (or post-policy), loc-rib, adj-rib-out-pre or adj-rib-out-post
```

**Example output**, for the Loc-RIB of `rr1` in the
[`raven routes`](#raven-routes) example:

```text
  ROUTER AUDIT REPORT
  ─────────────────────────────────────────────────
  Router ID:     192.0.2.3
  RIB:           loc-rib
  Generated At:  2026-10-20 01:55:01 UTC
  Total Routes:  3
  ROV Coverage:  100.0%
  ASPA Coverage: 0.0%

  POSTURE SUMMARY
  POSTURE          COUNT   %
  origin-only      2       66.7%
  origin-invalid   1       33.3%

  PEERS
  PEER                   ASN       ROUTES   ROV    ASPA
  loc-rib of 192.0.2.3   AS64499   3        100%   0%

  TOP OFFENDERS
  ORIGIN ASN   COUNT   WORST POSTURE    EXAMPLE PREFIXES
  AS64499      1       origin-invalid   2001:db8:ffff::1/128

  RECOMMENDATIONS
  1. 1 origin-invalid route(s) detected — consider deploying a reject-invalid ROV policy to drop these.
  2. No ASPA coverage detected — enable an RTR v2 cache to start AS Path Validation.
```

The `PEERS` table has one row per router, instance and peer address: a
peer in a VRF adds ` rd ` and its route distinguisher, and a Loc-RIB row
reads `loc-rib of` and the router's address. The JSON report names the
RIB in `rib`, and each `peers` entry carries `router` and
`peer_distinguisher` (always present, `""` for the global instance):

```json
{
  "router_id": "192.0.2.3",
  "rib": "loc-rib",
  ...
  "peers": [
    {
      "router": "192.0.2.3",
      "peer_addr": "0.0.0.0",
      "peer_distinguisher": "",
      "peer_asn": 64499,
      "total_routes": 3,
      ...
    }
  ],
  ...
}
```

The top offender here is the router's own AS: the `origin-invalid` route
is `rr1`'s loopback, which is more specific than its ROA allows. A Loc-RIB
audit counts your internal routes, so read its `origin-invalid` routes and
its recommendation to reject invalids with that in mind; see
[Internal routes show as Invalid](../troubleshooting.md#internal-routes-show-as-invalid).


!!! tip
    Run `raven audit` weekly in a cron job with `--format json` to track
    your security posture over time. Use `--format markdown` for NOC reports
    and incident post-mortems.

---

## raven check stealthy

Detects stealthy BGP hijacks by comparing the control-plane BMP RIB view
against actual data-plane forwarding using probes. A diverging first-hop ASN
indicates traffic is being routed through a different network than BGP
advertises — invisible to the control plane alone.

```bash
raven check stealthy --prefix 203.0.113.0/24
raven check stealthy --prefix 203.0.113.0/24 --probe-via clab-raven-demo-edge
raven check stealthy --prefix 203.0.113.0/24 --probe-count 5 --timeout 5s
raven check stealthy --prefix 203.0.113.0/24 --format json
```

**Flags:**

| Flag | Default | Description |
|---|---|---|
| `--prefix` | required | Prefix to probe (CIDR) |
| `--probe-count` | 3 | Number of probes to send |
| `--timeout` | 3s | Probe timeout per probe |
| `--probe-via` | — | Run traceroute from inside a Docker container (for topologies where the host is outside BGP forwarding) |
| `--format` | table | Output format: `table` or `json` |

**Verdicts:**

| Verdict | Meaning |
|---|---|
| `CLEAN` | Data-plane first hop matches BMP RIB expected AS |
| `STEALTHY HIJACK DETECTED` | First hop AS differs from BMP RIB — traffic diverted |
| `DIVERGENCE` | First hop not in BMP peer table — unconfirmed divergence |
| `INCONCLUSIVE` | All probes timed out |

**RIB state** (the `RIB state` line, `rib_state` in JSON) is what RPKI
says about the route probed, from its posture:

| RIB state | Postures |
|---|---|
| `CLEAN` | `secured`, `origin-only`, `path-only`, `unverified` |
| `SUSPICIOUS` | `path-suspect`, `origin-invalid`, or a posture this CLI does not know |
| `UNCHECKED` | `not-evaluated` (ROV switched off) and `pending` (not validated yet): neither clean nor suspicious |

The RIB state is shown only: the verdict and the exit code do not depend
on it.

The expected AS is the neighbor the router learned the route from: the
BMP peer's AS, or for a Loc-RIB route, which has no peer, the first AS of
its AS_PATH after any leading copy of the router's own AS. A Loc-RIB
instance is never matched as the BGP neighbor a probe reached.
`raven check global` reports a Loc-RIB route's neighbor AS the same way.

**Example — clean baseline:**

```text
$ raven check stealthy --prefix 203.0.113.0/24 --probe-via clab-raven-demo-edge
Checking control/data-plane divergence for 203.0.113.0/24...
Control plane (BMP/RIB):
  Route    : 203.0.113.0/24 via AS65000 (origin-only)
  RIB state: CLEAN — ROV Valid, no path violations
Data plane probe (traceroute from clab-raven-demo-edge to 203.0.113.1):
  Probe 1  : TTL-exceeded at 10.0.0.1 (AS65000 — expected)
  Probe 2  : TTL-exceeded at 10.0.0.1 (AS65000 — expected)
  Probe 3  : TTL-exceeded at 10.0.0.1 (AS65000 — expected)
╔══════════════════════════════════════════════════════╗
║ CLEAN: Data-plane path matches BMP RIB               ║
║ RIB says: AS65000 │ Traffic goes to: AS65000         ║
╚══════════════════════════════════════════════════════╝
```

**Example — stealthy hijack detected:**

```text
$ raven check stealthy --prefix 203.0.113.0/24 --probe-via clab-raven-demo-edge
Checking control/data-plane divergence for 203.0.113.0/24...
Control plane (BMP/RIB):
  Route    : 203.0.113.0/24 via AS65000 (origin-only)
  RIB state: CLEAN — ROV Valid, no path violations
Data plane probe (traceroute from clab-raven-demo-edge to 203.0.113.1):
  Probe 1  : TTL-exceeded at 10.0.3.2 (AS65099 — ATTACKER)
  Probe 2  : TTL-exceeded at 10.0.3.2 (AS65099 — ATTACKER)
  Probe 3  : TTL-exceeded at 10.0.3.2 (AS65099 — ATTACKER)
╔═════════════════════════════════════════════════════════╗
║ STEALTHY HIJACK DETECTED: control/data-plane divergence ║
║ RIB says: AS65000 │ Traffic goes to: AS65099            ║
╚═════════════════════════════════════════════════════════╝
```

**Note on permissions:** Raw ICMP requires `CAP_NET_RAW` or root. Grant it
without sudo:

```bash
sudo setcap cap_net_raw=eip ./raven
```

If ICMP fails, RAVEN automatically falls back to TCP SYN probes on port 80.
Use `--probe-via` to run probes from inside a container that is part of the
BGP topology.

**Windows:** local probing (ICMP and the TCP fallback) is not supported on
Windows. Without `--probe-via`, `raven check stealthy` exits with
`local probing is not supported on Windows` before it queries the daemon.
`--probe-via` works on Windows, since it only runs `docker exec`.

---

## raven check global

Correlates a prefix's local BMP-observed origin against the origin ASNs that
third-party route collectors see for it, via the
[RIPEstat looking-glass data call](https://stat.ripe.net/docs/02.data-api/looking-glass.html).

RAVEN's ROV and ASPA validation is local-vantage-point only: it knows what
your own BMP-attached routers received. That cannot tell you whether a
suspicious route is a real hijack the rest of the internet also sees, or a
purely local leak or misconfiguration. This check answers that question.

```bash
raven check global --prefix 203.0.113.0/24
raven check global --prefix 203.0.113.0/24 --origin-asn 64511
raven check global --prefix 203.0.113.0/24 --format json
```

**Flags:**

| Flag | Default | Description |
|---|---|---|
| `--prefix` | required | Prefix to correlate (CIDR) |
| `--origin-asn` | — | Origin ASN to compare against. Defaults to the daemon's BMP-observed origin for the prefix |
| `--format` | table | Output format: `table` or `json` |

**Verdicts:**

| Verdict | Meaning |
|---|---|
| `MATCH` | The local origin is the single most-observed origin globally — the route looks the same from outside |
| `DIVERGENT` | The world's majority origin is not the local origin, or the local origin is only tied for most-observed (a MOAS conflict) |
| `LOCAL_ONLY` | No collector sees this prefix at all — points at a local leak or misconfiguration, not a propagated hijack |
| `INCONCLUSIVE` | The query failed, timed out, returned malformed data, or there was no local origin to compare against |

`MATCH` requires a strict majority. A tie between the local origin and
another ASN is reported as `DIVERGENT`: a MOAS conflict at equal global
visibility still warrants a look.

**Example — global match:**

```text
$ raven check global --prefix 8.8.8.0/24
Correlating global visibility for 8.8.8.0/24...

Local view (BMP/RIB):
  Route   : 8.8.8.0/24 via AS15169 (secured)
  Peer    : 10.0.0.1 (AS65000), 1 route(s) in RIB
  Local   : ROV Valid, ASPA Valid

Global view (RIPEstat looking-glass, https://stat.ripe.net):
  ORIGIN   COLLECTOR PEERS  SHARE  NOTE
  AS15169  368              100%   matches local
  368 collector peer observations in 608ms

╔═══════════════════════════════════════════════════════════════════════════════════╗
║ GLOBAL MATCH: Global majority origin matches local BMP view (368 collector peers) ║
║ Local RIB says: AS15169 │ The internet says: AS15169                              ║
╚═══════════════════════════════════════════════════════════════════════════════════╝
```

**Example — global divergence (the hijack is real and propagated):**

```text
$ raven check global --prefix 203.0.113.0/24
Correlating global visibility for 203.0.113.0/24...

Local view (BMP/RIB):
  Route   : 203.0.113.0/24 via AS64511 (origin-invalid)
  Peer    : 10.0.3.2 (AS65099), 1 route(s) in RIB
  Local   : ROV Invalid, ASPA Unknown

Global view (RIPEstat looking-glass, https://stat.ripe.net):
  ORIGIN   COLLECTOR PEERS  SHARE  NOTE
  AS65000  18               82%
  AS64511  4                18%    matches local
  22 collector peer observations in 512ms

╔════════════════════════════════════════════════════════════════════════════════════════╗
║ GLOBAL DIVERGENCE DETECTED: MOAS conflict — 2 origins seen globally, most-observed ...  ║
║ Local RIB says: AS64511 │ The internet says: AS65000                                    ║
╚════════════════════════════════════════════════════════════════════════════════════════╝
```

**Example — local-only route (a leak, not a hijack):**

```text
$ raven check global --prefix 203.0.113.0/24 --origin-asn 64511
Global view (RIPEstat looking-glass, https://stat.ripe.net):
  no observations — no route collector carries this prefix

╔═════════════════════════════════════════════════════════════════════════════════════════════════════════════╗
║ LOCAL-ONLY ROUTE: No collector sees this prefix — a local leak or misconfiguration, not a propagated hijack  ║
║ Local RIB says: AS64511 │ The internet says: nobody                                                         ║
╚═════════════════════════════════════════════════════════════════════════════════════════════════════════════╝
```

**Notes:**

- The looking-glass call is **exact-match**. A more-specific prefix that no
  collector carries returns no observations, which is exactly the
  `LOCAL_ONLY` signal — not a query failure.
- **Collector peers, not collectors.** Counts are in units of one
  (route collector, peer address) pair, so a single RIS collector peering
  with 30 networks contributes up to 30 observations.
- This command reads `external.ripestat` from `raven.yaml` for the base URL,
  timeout, cache TTL and rate limit, but does **not** require
  `external.ripestat.enabled: true` — invoking it is itself the explicit
  opt-in. The `enabled` flag gates only the Event Engine's automatic
  correlation. See
  [Configuration → External Correlation](configuration.md#external-correlation-ripestat).
- Without `--origin-asn` the baseline comes from the daemon's RIB, so
  `raven serve` must be reachable. With `--origin-asn` the check works
  against no daemon at all.
- It is **fail-open**: an unreachable or malformed RIPEstat degrades to
  `INCONCLUSIVE` and exits 0. The result is a standalone annotation and does
  not change the route's [security posture](security-postures.md).

---

## raven flowspec list

Show all active Flowspec mitigation rules in RAVEN's registry. Displays
the rule key, action, dry-run state, remaining TTL, and insertion time.

```bash
raven flowspec list
raven flowspec list --format json
```

**Flags:**

| Flag | Description |
|---|---|
| `--format` | Output format: `table` or `json` |

**Example output:**

```text
RAVEN Flowspec Rules
════════════════════════════════════════════════════════
KEY                            ACTION  DRY-RUN  TTL        INSERTED
192.0.2.0/24|drop              drop    yes      4m50s      2026-05-06 14:23:01
10.10.0.0/24|drop              drop    yes      3m55s      2026-05-06 14:24:23
2 active rules  (dry-run mode — no live injection)
```

Rules are created automatically by the Event Engine when a route matches
a configured `flowspec` action. Rules in `dry-run` mode are tracked but
not injected into GoBGP until toggled live with `raven flowspec toggle`.

---

## raven flowspec toggle

Toggle a Flowspec rule between dry-run and live GoBGP injection. When
toggled to live, RAVEN calls GoBGP's AddPath API to inject the rule.
Toggle again to withdraw and return to dry-run.

If the rule's action has an [approval
webhook](active-response.md#approval-webhook), going live waits for its
approval, for up to `approval_timeout`. If it is rejected, or if you interrupt
the command, the rule stays in dry-run. Returning to dry-run needs no approval.

```bash
raven flowspec toggle "192.0.2.0/24|drop"
```

**Arguments:**

| Argument | Description |
|---|---|
| `<key>` | Rule key as shown in `raven flowspec list` (required) |

**Example — toggling to live:**

```text
Rule: 192.0.2.0/24|drop
Dry-run: yes → LIVE
⚠  Live injection enabled. Flowspec rule is now active in GoBGP.
Run 'raven flowspec toggle "192.0.2.0/24|drop"' again to
withdraw and return to dry-run mode.
```

**Example — withdrawing:**

```text
Rule: 192.0.2.0/24|drop
Dry-run: LIVE → yes (withdrawn from GoBGP)
```

**Example — approval rejected:**

```text
Error: flowspec toggle: injection denied by approval webhook: status 403
```

!!! warning
    Live injection sends a Flowspec route to GoBGP which will propagate
    it to any configured BGP peers. Only toggle to live when you intend
    to apply the mitigation. The rule will auto-expire after the
    configured TTL (default: 1 hour).

---

## raven rtr

Parent command group for RTR (RPKI-to-Router) cache session tools. It has no
action of its own — run it bare to list the subcommands.

```bash
raven rtr
```

**Subcommands:**

| Command | Description |
|---|---|
| `raven rtr monitor` | Observe one or more RTR cache sessions, log telemetry to NDJSON, detect anomalies, and compare caches |
| `raven rtr seed-baseline` | Build an anomaly-detector baseline snapshot from recorded telemetry |
| `raven rtr dump` | Write the VRPs and ASPAs a cache serves as JSON, to compare caches with a plain diff |
| `raven rtr impact` | Show which routes each RTR update `raven serve` applied changed, and how |

`monitor`, `seed-baseline` and `dump` are **standalone**: they connect
directly to an RTR cache and do not require a running `raven serve` daemon
or a config file. `impact` reads from `raven serve` (`--address`).

---

## raven rtr monitor

Connect to one or more RTR caches, record session lifecycle and sync events
as NDJSON, and run the adaptive anomaly detector over the sync stream. It
keeps an in-memory VRP/ASPA set per cache — no BMP ingestion or route
validation happens here. Every setting comes from flags; no config file is
read.

```bash
raven rtr monitor --cache localhost:3323 --log-file rtr-telemetry.ndjson
raven rtr monitor --cache rpki.example.com:3323 --transport tls
raven rtr monitor --log-file /tmp/rtr.ndjson --prometheus :9595
raven rtr monitor --anomaly-snapshot ~/.raven/anomaly-baseline.json --prometheus :9595
raven rtr monitor --cache routinator.example.net:3323 --cache fort.example.net:323 --cache rpki-client.example.net:8282
```

Runs in the foreground until you press Ctrl+C, or until SIGTERM or SIGHUP (a
closed terminal or SSH session, `tmux kill-session`). Each shuts it down the
same way: a `disconnected` record (`shutdown`) per cache, and a final save of
`--anomaly-snapshot`. SIGUSR1 does not stop it: with several caches and
`--divergence-dir` it writes what every compared cache disagrees with the
others on at that moment (see *Comparing several caches* below); otherwise
it logs that there is nothing to list. A SIGUSR1 that arrives while the
files of an earlier one are still being written is ignored, with a log
line.

**Output:** the NDJSON written to `--log-file` is a versioned contract: every
record type, field and value is documented in
[Telemetry NDJSON](../reference/telemetry-ndjson.md), with a JSON Schema and
the compatibility policy. Build parsers against that page.

**Running instance:** [ASPA Explorer](https://aspa.ping6.it/statistics.html#rtr-title), a public service of the Department of Information Engineering at the University of Padova, runs `raven rtr monitor` against its own Routinator and Fort validators and several public RTR servers, and publishes a summary of the telemetry every five minutes (also available as [JSON](https://aspa.ping6.it/api/v1/rtr.json)).

**Flags:**

| Flag | Default | Description |
|---|---|---|
| `--cache` | `localhost:3323` | RTR cache address. Repeat to monitor several caches in one process and compare them (see below); each gets its own session, data set, anomaly baseline and NDJSON records |
| `--compare-settle` | `0` (automatic) | With several caches: how long a difference between them must last before it is reported. Automatic: twice the slowest cache's median refresh interval, at least `10m`, and `30m` until every cache's interval is known |
| `--divergence-dir` | — | With several caches: directory (created if absent) where the list of a cache's differences (at most `--divergence-max-items`) is written, one JSON file a list: when a divergence episode opens, when a cache returns to earlier data (`data_regressed`), and for every compared cache on SIGUSR1. Empty writes no files |
| `--divergence-max-items` | `100000` | With `--divergence-dir`: the most differences a file lists, taken from each kind in turn; its counts are of all of them. 0: no cap |
| `--divergence-keep` | `0` | With `--divergence-dir`: remove the files last modified longer ago than this (e.g. `168h` for a week), at startup and then every tenth of it, at least `1m` and at most `1h` apart. 0: keep them all |
| `--log-file` | `rtr-telemetry.ndjson` | Path to the NDJSON telemetry output file (created if absent, appended if present) |
| `--transport` | `tcp` | RTR transport: `tcp` or `tls` |
| `--rtr-version` | `auto` | RTR protocol version. `auto` starts at 2 and falls back one version at a time (2, 1, 0) when the cache rejects one with Error Report code 4 or closes the connection before answering; `0`, `1` or `2` pins the session to that version, with no fallback and no re-probe |
| `--prometheus` | — | Prometheus listen address (e.g. `:9595`); empty disables the metrics endpoint |
| `--anomaly-snapshot` | `~/.raven/anomaly-baseline.json` | Path to the adaptive anomaly-detector baseline snapshot (JSON) |
| `--stale-threshold` | `0` (learned) | How long a cache's data may go without changing before it is reported `stale`. Learned per cache: max(4 x median, 3 x 90th percentile of its gaps between data changes, `30m`), and `4h` until 20 gaps are known, at most `4h` until 100 |

**Anomaly detection:**

- The detector **warm-starts** from the baseline snapshot at `--anomaly-snapshot`
  if one exists. A missing or unreadable snapshot degrades to a cold start —
  it never blocks startup. Seed a snapshot ahead of time with
  `raven rtr seed-baseline` to skip the live warm-up.
- Each incremental sync is scored against rolling per-metric windows
  (`serial_change_interval_ns`, `sync_duration_ns`, `vrp_announced`,
  `vrp_withdrawn`, `aspa_announced`, `aspa_withdrawn`) using median/MAD
  adaptive thresholds. `serial_change_interval_ns` is the time between two
  syncs that changed the serial in one session: a poll that finds the serial
  unchanged is not scored, however soon it comes after the last (a cache's
  End of Data refresh decides that).
  The four counts are the sync's net change (the record's `vrp_added`,
  `vrp_removed`, `aspa_added`, `aspa_removed`), not the PDUs received: a
  cache that re-announces records it holds is reported as a
  `protocol_error`, not also as a burst of announcements.
- **Full resyncs are recorded but not evaluated** — a full table dump reports
  nearly the entire VRP/ASPA set as "announced", which is not comparable to
  incremental deltas and would trip a false positive.
- When an anomaly fires it is written to the NDJSON sink as an `anomaly` record
  and, if `--prometheus` is set, increments `raven_rtr_anomaly_total{cache,severity}`
  and sets `raven_rtr_anomaly_last_timestamp{cache}`. See
  [Observability & Metrics](observability.md) for the metric reference.
- The baseline is saved periodically and again on graceful shutdown, so a
  restarted monitor resumes from where it left off.

**Stale data and returns to earlier data:** the monitor also watches
whether each cache's data changes, whatever its serial:

- Every `sync` record carries `data_fingerprint`, an order-independent
  fingerprint of the cache's VRPs and ASPA records.
- A cache whose data stays the same for longer than its threshold (see
  `--stale-threshold`) gets one `stale` record for the episode, and one
  `stale_resolved` when its data changes again. The age is checked at every
  sync and every 15 seconds, so a cache that stops syncing goes stale too.
  A reconnect that lands on the same data does not reset the clock.
- A sync that returns to one of the cache's recent sets (the last 50, from
  the last 7 days) is a `data_regressed`, not a change, if that set was
  current in all, or has been gone, for longer than the threshold. This
  happens, for example, when a reconnect to an anycast address lands on a
  lagging node. A briefer return (churn: records added and removed again)
  is a normal change.
- `stale` and `data_regressed` each come with a structural `anomaly`
  (`data_stale`, `data_regressed`).
- With several caches, `stale` says whether every compared cache went stale
  together (`scope` `upstream`) or not (`local`).
- With `--prometheus`: `raven_rtr_data_age_seconds{cache}`,
  `raven_rtr_stale{cache,cache_state}` and
  `raven_rtr_data_regressions_total{cache}`.
- `stale` says whether the cache was `connected` (serving frozen data) or
  `disconnected` (unreachable while its last data ages), as `cache_state`;
  `stale_resolved` says how it ended, as `resolution`.
- The learned gaps are saved in `--anomaly-snapshot`. A cache it holds none
  for (a snapshot from an earlier release, or none) has them rebuilt at
  startup from the `sync` records already in `--log-file`; the log line
  `seeded gaps between data changes from the log file` gives how many. The
  `serial_change_interval_ns` window is seeded the same way
  (`seeded intervals between serial changes from the log file`), and an
  older snapshot's `interval_since_ns` window is dropped on load.

See [Data Staleness](../reference/data-staleness.md).

**Comparing several caches:** with more than one `--cache`, the monitor
compares the caches' VRP and ASPA sets after every sync, to tell a problem
upstream of every validator (every cache loses the same objects at once)
from a problem at one validator (stuck, behind, misconfigured):

- A cache that persistently disagrees with the others (longer than the
  settle window) gets one `divergence` record for the episode, saying per
  kind how many VRPs or ASPA customers it is **missing** (the majority has
  them), has **extra** (only a minority has them), or is **split** on (no
  majority, as with two caches), with up to 20 samples; and one
  `divergence_resolved` when it agrees again. Caches below RTR version 2 are
  compared on VRPs only, and a disconnected cache is left out until it
  syncs again.
- The record names at most 20 of the items, and only those that had settled
  when the episode opened. With `--divergence-dir` the monitor also writes
  **the items**, up to `--divergence-max-items` (100,000 by default), to a
  file in that directory, in the format of the record's samples, with when
  each difference was first seen and whether it has settled, and how many
  there are in all: when the episode opens (the record names the file as
  `items_file`), when a cache returns to earlier data (`data_regressed`),
  and for every compared cache each time the monitor gets SIGUSR1
  (`kill -USR1 <pid>`), which is how to list the items that began to differ
  later in an episode. The NDJSON stream stays one short line a record
  whatever the size of the incident. At startup the monitor removes the
  temporary files a run stopped mid-write left there, and with
  `--divergence-keep` it removes the files older than that; give each
  monitor a directory of its own. See
  [Divergence files](../reference/telemetry-ndjson.md#divergence-files).
- The same large change (one that trips the anomaly detector) at every
  cache within the settle window is one `upstream_change` record, alongside
  each cache's `anomaly`. A large change at one cache only is never called
  upstream.
- `upstream_change` needs a warmed-up anomaly detector at every compared
  cache: 100 incremental syncs each (about 17 hours at a 10-minute refresh
  interval), unless `--anomaly-snapshot` holds a baseline for each `--cache`
  or one was seeded with `raven rtr seed-baseline`. After a fresh start, a
  real upstream event shows only as per-cache `anomaly` records.
- Caches with different Trust Anchor sets or local exceptions (SLURM) hold
  different data on purpose and show a standing divergence that never
  resolves, by design.
- Memory: about 316 MB per cache at 1M VRPs, of which about 80 MB is the
  comparison's copy of the cache's set (the rest is the VRP store the
  session needs anyway).
- With `--prometheus`, `raven_rtr_divergent_items{cache,kind}` is the
  number of items each cache persistently disagrees on, and
  `raven_rtr_compared{cache}` is 1 while the cache is in the comparison.
  The item counts keep their last values while a cache is out of it; see
  [Observability](observability.md) for an alert that joins the two. With
  `--divergence-dir`, `raven_rtr_divergence_files_total{cache,reason,result}`
  counts the lists written, failed and dropped.

The details are in
[Telemetry NDJSON → Comparing caches](../reference/telemetry-ndjson.md#comparing-caches).
With a single `--cache` none of this runs and the output is as before.

**Watching for anomalies live:**

```bash
tail -f rtr-telemetry.ndjson | grep '"event_type":"anomaly"'
tail -f rtr-telemetry.ndjson | grep -E '"event_type":"(divergence|divergence_resolved|upstream_change)"'
tail -f rtr-telemetry.ndjson | grep -E '"event_type":"(stale|stale_resolved|data_regressed)"'
```

---

## raven rtr seed-baseline

Replay a recorded NDJSON telemetry file through the anomaly detector's rolling
windows and write the resulting baseline snapshot. Run it once against an
existing collection to produce a reusable baseline that
`raven rtr monitor --anomaly-snapshot` loads on startup, skipping the live
warm-up period.

```bash
raven rtr seed-baseline --input rtr-baseline.ndjson
raven rtr seed-baseline --input rtr-baseline.ndjson --output ~/.raven/anomaly-baseline.json
```

Only **sync** records populate the windows; connected/disconnected and
structural (reset/error) records are ignored, and full syncs are skipped. The
input is treated as ground-truth-normal, so no anomalies are reported during
seeding.

**Flags:**

| Flag | Default | Description |
|---|---|---|
| `--input` | required | Path to the recorded NDJSON telemetry file to seed from |
| `--output` | `~/.raven/anomaly-baseline.json` | Path to write the baseline snapshot to |

**Example output:**

```text
lines processed: 40320
sync records:    1342 (7 full syncs skipped)
window fill levels for localhost:3323:
  serial_change_interval_ns: 500/500 (full)
  sync_duration_ns: 500/500 (full)
  vrp_announced: 500/500 (full)
  vrp_withdrawn: 500/500 (full)
  aspa_announced: 500/500 (full)
  aspa_withdrawn: 500/500 (full)
gaps between data changes for localhost:3323: 500/500, stale threshold 1h0m0s (learned)
output: /home/user/.raven/anomaly-baseline.json
```

Every sync record, full syncs included, also teaches the staleness
threshold: the last line gives each cache's learned gaps between data changes
and the threshold they give (`default`, 4h, below 20 gaps, and below 100
when the learned one is above 4h).

A window that reaches its cap (500 samples) reports `(full)` — the detector has
a complete baseline for that metric. Partially-filled windows still work but
give the detector less history to reason about.

!!! tip
    The typical workflow is: record telemetry with `raven rtr monitor` over a
    representative period, run `raven rtr seed-baseline` against that file once,
    then start the live monitor with `--anomaly-snapshot` pointed at the seeded
    baseline so it detects from the first sync.

---

## raven rtr dump

Open one RTR session with a cache, wait for the first complete sync (End of
Data), write the VRPs and ASPAs the cache served, and exit. Use it to find
which records two caches disagree on: `raven rtr monitor` tells that they
differ and names a sample of the records, a dump of each lists them all.

```bash
raven rtr dump --cache rtr1.example.net:3323 > rtr1.json
raven rtr dump --cache rtr2.example.net:3323 -o rtr2.json
diff rtr1.json rtr2.json
```

The output follows the layout of Routinator's `json` output format, one
record a line, with a metadata block first:

```json
{
  "metadata": {
    "generated": 1795542434,
    "generatedTime": "2026-11-24T17:47:14Z",
    "cache": "rtr1.example.net:3323",
    "sessionID": 60474,
    "serial": 590,
    "protocolVersion": 2,
    "dataFingerprint": "42449f031b182d67cca1a93eac139882",
    "aspasAvailable": true
  },
  "roas": [
    { "asn": "AS13335", "prefix": "1.0.0.0/24", "maxLength": 24 },
    ...
  ],
  "aspas": [
    { "customer": "AS43", "providers": ["AS293"] },
    ...
  ]
}
```

- **Sorted and without duplicates**, so that two dumps compare line by line:
  VRPs by address family (IPv4 first), address, prefix length, maximum length
  and AS number; ASPAs by customer AS, each with its providers sorted (AS0
  included, as the cache sent it).
- **`dataFingerprint`** is the same value that `raven rtr monitor` writes as
  `data_fingerprint` in its sync records: a dump can be matched to the sync of
  the telemetry it was taken at, and two dumps with the same fingerprint hold
  the same set.
- **No ASPA below RTR version 2.** When the session runs at version 0 or 1
  (the cache speaks no higher, or `--rtr-version` pins it), the `aspas` list
  is left out and the metadata has `"aspasAvailable": false` and
  `aspasUnavailableReason`. An empty `aspas` list always means a cache that
  holds no ASPA.
- **No trust anchor.** RTR does not carry the trust anchor of a record, so
  the records have no `ta`. To find the trust anchor and the repository of a
  record, look it up in a validator's `jsonext` export, for example with
  Routinator:

```bash
curl -s https://validator.example.net/jsonext \
  | jq -c '.roas[] | select(.asn == "AS64500" and .prefix == "192.0.2.0/24")
           | {ta: .source[0].tal, uri: .source[0].uri}'
```

**Flags:**

| Flag | Default | Description |
|---|---|---|
| `--cache` | `localhost:3323` | RTR cache address (`host:port`) |
| `--transport` | `tcp` | RTR transport: `tcp` or `tls` |
| `--rtr-version` | `auto` | RTR protocol version: `auto` negotiates from 2 down to what the cache speaks; `0`, `1` or `2` pins it |
| `-o`, `--output` | `-` | File to write the JSON to (`-` for standard output) |
| `--timeout` | `5m` | Give up when the first sync has not ended by then (`0` waits forever) |

A summary goes to standard error:

```text
rtr1.example.net:3323: session 60474, serial 590, RTR version 2, 1039199 VRPs, 4308 ASPAs
```

Before it, standard error has a line when the session opens and then, every
10 seconds while it is open, the count of records received so far: a slow
transfer does not look like a hang. A cache that is still building its data
answers with No Data Available (Error Report 2) and ends the session; the
dump says so and tries again until `--timeout`:

```text
rtr1.example.net:3323: session ended before End of Data: cache has no data available yet (Running initial validation); trying again
rtr1.example.net:3323: session open at RTR version 2, waiting for the first End of Data
rtr1.example.net:3323: 412300 records received so far
```

---

## raven rtr impact

Show, for the RTR updates `raven serve` applied, what each one changed and
which routes it moved. Unlike the other `raven rtr` commands it reads from
`raven serve` (`--address`, `GET /api/v1/rtr/impact`): impact needs the
route table.

```bash
raven rtr impact                                     # the last 20 updates, newest first
raven rtr impact --cache rpki.example.net:3323 --since 24h --min-routes 1
raven rtr impact --cache rpki.example.net:3323 --serial 1342   # one update in detail
raven rtr impact --limit 1 --format json
```

| Flag | Meaning |
|---|---|
| `--cache` | Only this cache, by its `cache_id` (the `rtr.caches[].address`) |
| `--session` | Only this RTR session ID (after a reset, with `--serial`) |
| `--serial` | Only the update to this serial, shown in detail |
| `--since` | Only updates since a duration ago (`1h`) or an RFC 3339 time |
| `--min-routes` | Only updates that changed at least this many routes |
| `--limit` | At most this many updates (default 20; 0 for all). `--limit 1` shows the update in detail |
| `--vrf` | List only these VRFs' peers in each update's `by_peer` (configured names, `global`, `unnamed`; comma-separated). Other lists stay whole; `by_vrf` always counts every VRF |
| `--format` | `table` (default) or `json` (the API's answer, `schema/rtr-impact.v1.json`) |

An update is a cache's End of Data that brought a new serial, or any full
sync: a reconnect, a Cache Reset, a self-healing resync. A full sync is
reported against the state before it. The pass that turns ASPA verification
on or off is reported too, as `aspa_availability`.

The list has one line per update:

```text
END OF DATA           CACHE           SESSION  SERIAL  SYNC         VRP +/-    ASPA +/~/-  MASKED  ROUTES  TOP TRANSITION
2026-12-05 15:21:51Z  localhost:3323  3933     4→5     incremental  +545/-474  +4/~9/-5    0       2       rov not_found→invalid (2)
2026-12-04 20:15:17Z  localhost:3323  3933     3→4     incremental  +20/-9     +3/~1/-0    0       2       rov invalid→not_found (2)
```

The detail view has four parts:

- **Records**: the VRPs announced and withdrawn and the ASPA records added,
  changed and removed at the update's cache, with this cache's totals and
  data fingerprint before and after. An ASPA change is shown as the
  providers gained and lost. Lists hold up to `rtr.impact.items`; the
  counts are exact.
- **Masked**: changes the union of caches did not see, because another
  cache still holds the record (or already held it). No route moves because
  of them; they are a cross-cache divergence. With one cache: "nothing to
  compare".
- **Route impact**: the routes whose ROV state, ASPA state or posture
  changed, by transition and class: `coverage_lost` (ROV valid or invalid
  to not_found, ASPA valid or invalid to unknown: a hijack that stops being
  flagged counts here), `newly_invalid`, `coverage_gained`,
  `invalid_cleared`.
- **Top lists**: the records that moved the most routes, by router and
  peer, top prefixes and origin ASNs. A top list marked **(approx.)** came
  from a bounded counter that had to evict, so its counts may be
  overestimates.

`attribution` is `exact` when the update's revalidation pass covered it
alone, or when the pass covered several updates and no route this record
counts could be another's. Otherwise it is `shared`.

Updates are kept in memory, the last `rtr.impact.history` (default 256);
they do not survive a restart.
