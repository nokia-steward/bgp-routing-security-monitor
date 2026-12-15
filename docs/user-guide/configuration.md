# Configuration

RAVEN is configured via a YAML file. Every section is optional — RAVEN uses
sensible defaults for anything not specified. A key RAVEN does not know is
an error: see [Unknown keys and `raven config check`](#unknown-keys-and-raven-config-check).

## Minimal Configuration

```yaml
bmp:
  listen: ":11019"

rtr:
  caches:
    - address: "localhost:3323"
```

This is enough to get RAVEN running — BMP listener on port 11019, RTR
connecting to a local Routinator instance.

## Unknown keys and `raven config check`

`raven serve` refuses to start on a config that sets a key RAVEN does not
read, a misspelt one or one left over from an older release, and names
every such key at once, with its file and line:

```text
Error: config: 3 unknown config keys in /etc/raven/raven.yaml:
  /etc/raven/raven.yaml:5:3: validation.rvo
  /etc/raven/raven.yaml:9:7: rtr.caches[0].preferance
  /etc/raven/raven.yaml:23:13: events.rules[0].trigger.triggers[0].prefixs
```

Earlier releases ignored unknown keys, so a typo silently left a setting at
its default, or an event rule that should have fired never did. Keys are
matched ignoring case, as before. The keys under `headers` and
`resource_attributes` are free-form.

A key that exists but means nothing for its trigger or action type, such as
`postures` on a `prefix` trigger, is not reported yet.

To check a config without starting the daemon, before an upgrade or a
restart, run:

```bash
raven config check --config /etc/raven/raven.yaml
```

It reads the file as `raven serve` does (without `--config`: `./raven.yaml`,
then `/etc/raven/raven.yaml`), with `RAVEN_*` environment variables applied,
and prints every unknown key as `file:line:column: path: unknown key`, then
the first invalid value, if any. It also prints, as
`file: warning: ...`, the warnings `raven serve` logs at startup about the
config (a [peer group](#peer-groups) that can never supply a setting). It
prints `file: OK` (or `file: OK, N warnings`) and exits 0 when
`raven serve` would accept the config, warnings or not, and exits 1
otherwise, or when there is no config file to check. No flag makes
warnings fail the check. Environment variables that are not RAVEN keys
are not reported.

## Full Configuration Reference

```yaml
# raven.yaml

bmp:
  listen: ":11019"                  # BMP listener address (default: :11019)
  allowed-routers:                  # accept BMP only from these sources (default: any)
    - 192.0.2.10
    - 198.51.100.0/28
    - 2001:db8:100::1

api:
  listen: "127.0.0.1:11020"         # API for the raven CLI (default: 127.0.0.1:11020)

rtr:
  caches:
    - address: "rpki1.example.com:3323"
      preference: 1                 # Lower = higher preference
      transport: tcp                # tcp | tls
    - address: "rpki2.example.com:3323"
      preference: 2
      transport: tls
      tls:
        ca: "/etc/raven/rpki-ca.pem"
        tls-min-version: "1.2"      # 1.2 (default) | 1.3
  rtr-version: auto                 # auto | 0 | 1 | 2: highest version to try (default: auto, i.e. 2)
  expire-interval: 7200             # Override every cache's Expire Interval (600-172800 s; default: the cache's own)
  stale-threshold: 0s               # How long data may go unchanged before rtr_stale (default 0: learned per cache)
  impact:                           # RTR update impact (raven rtr impact, /api/v1/rtr/impact)
    history: 256                    # Updates kept in memory
    items: 50                       # Records per item list of an update (counts are exact)
    top: 10                         # Entries per top list

validation:
  rov: true                         # Enable ROV annotation (default: true); false: ROV NotEvaluated, ASPA still runs
  aspa: true                        # Enable ASPA annotation (default: true); false: ASPA NotEvaluated
  aspa-default-procedure: upstream  # upstream (default) | downstream | auto
  aspa-as-set-behavior: unverifiable # unverifiable | best-effort
  aspa-peers:                       # per-peer ASPA procedure (default: none)
    - address: 192.0.2.1
      neighbor-role: provider       # provider | customer | peer | rs | rs-client
    - asn: 64500
      neighbor-role: customer

outputs:
  prometheus:
    listen: ":9595"                 # Prometheus metrics endpoint
    path: "/metrics"
  otel:                             # optional OTLP export (see below)
    enabled: false

external:                           # optional third-party correlation (see below)
  ripestat:
    enabled: false
  # kafka:                          # optional event sink
  #   brokers: ["localhost:9092"]
  #   topic: "raven-events"
  # file:                           # optional event sink
  #   path: "/var/log/raven/events.ndjson"

logging:
  level: info                       # debug | info | warn | error
  format: text                      # text | json

debug:
  pprof:
    listen: ""                      # e.g. "localhost:6060"; empty = disabled (default)

vrfs:                               # optional; see Named VRFs
  - name: internet-mobile
    rds: ["65000:100", "65000:1*"]  # RDs or patterns (* and ? after the colon)
    routers: ["upe-*"]              # optional: address, CIDR or sysName glob

peer-groups:                        # optional; see Peer Groups
  - name: mobile-no-rov
    match: {vrfs: [internet-mobile]} # routers, vrfs, rds, peers, asns; empty: every peer
    rov: false                      # overrides validation.rov for these peers
    # aspa: true                    # overrides validation.aspa
    # neighbor-role: customer       # ASPA procedure, as in aspa-peers
    # private-origin-as: 64500      # AS a private-origin route is announced as
    # private-origin-mode: nearest-public # nearest-public (default) | all-private
```

Before you expose RAVEN beyond the monitoring host, read
[Deployment Hardening](../deployment/hardening.md).

## Configuration Options Explained

### VRFs Section

`vrfs` names VRFs by the route distinguisher in the BMP per-peer header.
Distinguisher 0 is always `global`; an RD no entry names keeps its raw RD
and counts as `unnamed`. Entries are matched in order. See
[Named VRFs](vrfs.md) for the syntax, how the GRT/VRF split depends on the
router (FRR 10.2.5 reports VRF peers as global instance), the `--vrf`
filters and the `vrf` metric label.

### BMP Section

**`bmp.listen`** — The address and port RAVEN listens on for incoming BMP
sessions from routers. Use `0.0.0.0:11019` to listen on all interfaces,
or `192.0.2.10:11019` to bind to a specific interface.

!!! warning
    The BMP listener is unauthenticated TCP. It should be reachable only from
    your routers, never from the internet. Set `bmp.allowed-routers` and
    filter the port in your host firewall; see
    [Deployment Hardening](../deployment/hardening.md#restrict-bmp-sources).

<a id="bmpallowed-routers"></a>
**`bmp.allowed-routers`** — The sources RAVEN accepts BMP connections from.
Each entry is an IP address (a single router) or a prefix, IPv4 or IPv6:

```yaml
bmp:
  allowed-routers:
    - 192.0.2.10
    - 198.51.100.0/28
    - 2001:db8:100::1
```

RAVEN checks the source address as soon as it accepts a connection, before
it reads a byte or starts a TLS handshake. A connection from any other
source is closed, logged at WARN (`BMP connection rejected: source not in
bmp.allowed-routers`) and counted in
[`raven_bmp_rejected_connections_total`](observability.md#bmp-ingest-health).
Checking at accept means an unlisted source never reaches the BMP decoder
and never makes RAVEN do TLS work on its behalf.

- An IPv4 router that connects to a dual-stack listener arrives as an
  IPv4-mapped IPv6 address. RAVEN matches it against your IPv4 entries, so
  list routers by their IPv4 address. An IPv4-mapped entry
  (`::ffff:192.0.2.10`) is read as IPv4, and an IPv4-mapped prefix must be
  /96 or longer.
- Host bits in a prefix are ignored: `198.51.100.5/28` means
  `198.51.100.0/28`.
- Hostnames and zoned addresses (`fe80::1%eth0`) are not accepted.
- RAVEN refuses to start when an entry cannot be parsed, and the error names
  it, for example `bmp.allowed-routers[1]: "router-2" is not an IP address
  or prefix`.
- Empty or absent (the default) accepts BMP from any source. RAVEN then logs
  a startup WARN if the listener is not on a loopback address, because
  anything that can reach the port can feed routes into your route table.

### RTR Section

**`rtr.caches`** — List of RPKI validators to connect to. RAVEN connects to
all configured caches and uses the one with the lowest preference number as
primary. If the primary fails, it falls back to the next.

**`rtr.stale-threshold`** — How long a cache's data (its VRPs and ASPAs,
whatever its serial) may go without changing before RAVEN reports it stale:
`raven_rtr_stale`, a WARN log line and one `rtr_stale` event per episode. The
default, `0`, learns the threshold per cache from its gaps between data
changes: max(4 x median, 3 x 90th percentile, 30m), and 4h until 20 gaps are
known (at most 4h until 100). See [Data Staleness](../reference/data-staleness.md).

**`rtr.impact`** — RTR update impact: for each RTR update, the records it
changed at its cache and the routes it moved (`raven rtr impact`,
`GET /api/v1/rtr/impact`, the `rtr_update_impact` event). `history` is how
many updates `raven serve` keeps in memory (default 256: a record with every
list full is about 56 KiB, so at most about 14 MiB). `items` is how many
records each item list of an update holds (default 50). `top` is how many
entries each top list shows (default 10). Each must be at least 1.

**`rtr.rtr-version`** — The highest RTR protocol version to try. RAVEN
opens each cache's session at this version and falls back to lower ones
when the validator does not support it: on Error Report code 4
(Unsupported Protocol Version), or when the validator closes the
connection before answering. It then re-probes this version every
`rtr.version-reprobe-interval` (default one hour) and moves back up once
the validator supports it. RTR v2 gives ASPA data; v1 and v0 give VRPs
only.

- `auto` (default) — Try version 2, the same as `2`.
- `2` — Try version 2, falling back to 1, then 0.
- `1` — Try version 1, falling back to 0. Never asks for version 2, so no
  ASPA data.
- `0` — Version 0 only (VRPs only, no ASPA, no End of Data timing).

No value of `rtr.rtr-version` pins the version: `serve` always falls back.
`raven rtr monitor --rtr-version 0|1|2` is different: it pins the session
to that version, with no fallback and no re-probe (see the
[CLI reference](cli-reference.md#raven-rtr-monitor)).

**`rtr.expire-interval`** — Overrides the Expire Interval, in seconds, for
every RTR cache. The Expire Interval is how long RPKI data from a cache
stays usable without a successful sync; once it passes,
`raven_rtr_data_expired` goes to 1 (RAVEN keeps validating with the data it
has). Without this key, or with 0, RAVEN uses the interval each cache sends
in its End of Data PDU, or 7200 seconds if the cache sends none.

Set it when you want the expiry alert on your own schedule rather than your
validator's, for example a shorter interval so that a stalled cache alerts
sooner. RFC 8210 limits the Expire Interval to 600–172800 seconds, so
RAVEN clamps a value outside that range to the nearest limit.

At startup RAVEN logs which interval applies:

```json
{"time":"2026-10-18T23:45:08.703251144-04:00","level":"INFO","msg":"RTR expire interval: each cache's own (End of Data)","expire_interval":"cache"}
```

```json
{"time":"2026-10-18T23:45:12.674034682-04:00","level":"INFO","msg":"RTR expire interval: rtr.expire-interval overrides each cache's","expire_interval":3600}
```

and, for `expire-interval: 300`:

```json
{"time":"2026-10-18T23:45:15.651935592-04:00","level":"WARN","msg":"rtr.expire-interval outside RFC 8210's 600-172800 s; clamped","configured":300,"expire_interval":600}
```

Each `RTR sync complete` log line also reports the cache's own value
(`expire`) beside the one in effect (`expire_effective`).

### Peer Groups Section

`peer-groups` sets validation per BMP peer: `rov`, `aspa`,
`neighbor-role`, `private-origin-as` and `private-origin-mode` for the
peers each group's `match` accepts. See [Peer Groups](#peer-groups) below.

### Validation Section

RAVEN picks the ASPA verification procedure for each route from the BMP
peer that sent it, highest precedence first:

1. an `aspa-peers` entry for the peer's address (`config-address`);
2. an `aspa-peers` entry for the peer's ASN (`config-asn`);
3. the `neighbor-role` of the peer's [peer groups](#peer-groups)
   (`peer-group`);
4. with `aspa-default-procedure: auto`, the neighbor's role by the
   session's BGP Roles (`bgp-role`);
5. `aspa-default-procedure` (`default`).

`aspa-peers` names single sessions, so it wins over a peer group, which may
cover a whole VRF. The name in brackets is the route's
`aspa_procedure_source`. See
[ASPA Path Verification](../getting-started/concepts.md#upstream-and-downstream-verification)
for what the two procedures check and why the choice matters.

**`validation.rov`** — With `true` (the default), RAVEN validates every
route's origin against the VRPs. A [peer group](#peer-groups)'s `rov`
overrides it for the group's peers. With `false`, RAVEN does not run ROV:
every route's ROV state is `NotEvaluated` with the reason `ROV disabled`, routes
have no VRP trace (`rov_vrps`), and an RTR update gives no route an ROV
state. Routes have the posture
[`not-evaluated`](security-postures.md#not-evaluated); ASPA still runs, so a
route leak still shows as `path-suspect` (for it, ROV `NotEvaluated` counts
as `NotFound`). Earlier releases skipped ASPA
too with `rov: false`, and then assigned ROV states anyway on the next RTR
update.

**`validation.aspa`** — With `true` (the default), RAVEN verifies ASPA once
an RTR cache has synced at protocol version 2, the first with ASPA data;
until then every route's ASPA state is `Unknown` with the reason
`no ASPA data (no RTR v2 session)`. A [peer group](#peer-groups)'s `aspa`
overrides it for the group's peers, either way; RAVEN tracks ASPA data
whenever ASPA is on for some peer. With `false`, RAVEN does not verify
ASPA, and every route's ASPA state is `NotEvaluated` with the reason
`ASPA disabled` (it was `Unknown` before); for posture it counts as
`Unknown`. See
[ASPA without ASPA data](../architecture/validation-engine.md#aspa-without-aspa-data).

<a id="validationaspa-peers"></a>
**`validation.aspa-peers`** — Maps BMP peers to the neighbor's role, which
selects the procedure for routes learned from that peer. The role is what
the neighbor is to your monitored router:

| `neighbor-role` | The neighbor is your... | Procedure |
|---|---|---|
| `provider` | transit provider | `downstream` |
| `customer` | customer | `upstream` |
| `peer` | lateral (settlement-free) peer | `upstream` |
| `rs` | route server at an exchange | `upstream`, without the neighbor-AS check |
| `rs-client` | route-server client (you operate the route server) | `upstream` |

```yaml
validation:
  aspa-peers:
    - address: 192.0.2.1            # one session to a transit provider
      neighbor-role: provider
    - asn: 64500                    # every session with this customer AS
      neighbor-role: customer
    - address: 2001:db8::6777       # the exchange's route server
      neighbor-role: rs
```

Each entry sets exactly one of `address` (the BMP peer address) or `asn`
(the peer's ASN). An address entry wins over an ASN entry for the same peer,
so you can map a whole AS by ASN and override one session by address. An
`address` entry matches that peer address on every monitored router. RAVEN
refuses to start on an entry with both or neither of `address` and `asn`, an
unknown role, an unparseable address, or a repeated address or ASN.

For every peer an entry maps, except `rs`, RAVEN also runs the draft's
neighbor-AS check: the first AS in the AS_PATH must be the peer's ASN, or
the route is ASPA `Invalid` with the reason in `aspa_reason`. A route server
is left out because it does not add its own AS to the AS_PATH, so the check
would fail on every route it sends. RAVEN skips the check for routes with an
empty AS_PATH or an unknown peer ASN.

Some routers put their own AS first in the AS_PATHs they report over BMP:
FRR 10.2 does it on Adj-RIB-In, pre- and post-policy. On an Adj-RIB-In route
from an eBGP peer, RAVEN removes a first AS that is the router's own (from
the BMP Peer Up's sent OPEN) before verifying the path and before the
neighbor-AS check. Nothing is removed for an iBGP peer. The route keeps its
AS_PATH as received; `raven_bmp_leading_local_as_stripped_total` counts these
routes per router.

Loc-RIB routes (BMP peer type 3, RFC 9069) have no neighbor address: their
procedure comes from an `asn` entry for the neighbor AS, the first AS of
the AS_PATH, then `aspa-default-procedure`. `address` entries never match
them, and the neighbor-AS check does not apply. A leading copy of the
router's own AS, which FRR 10.2 puts in Loc-RIB paths, is removed first.
For a best path learned over iBGP, the first AS is the neighbor of the
border router that learned the route, not of the monitored router. See
[ASPA on Loc-RIB routes](loc-rib.md#aspa-on-loc-rib-routes).

RAVEN reads `aspa-peers` once at startup; restart it to apply changes.

<a id="validationaspa-default-procedure"></a>
**`validation.aspa-default-procedure`** — The procedure for peers that no
`aspa-peers` entry maps and no peer group gives a `neighbor-role`:

- `upstream` (default) — Verify every unmapped peer as a customer, lateral
  peer or route server. A provider's ordinary transit routes can fail this
  procedure, so map your providers in `aspa-peers`.
- `downstream` — Verify every unmapped peer as a provider. Use this when
  most of your BMP peers are transit providers and you map the rest.
- `auto` — Take the neighbor's role from the BGP Roles (RFC 9234) of its
  session, as `neighbor-role` would give it, and `upstream` for a session
  without any. See [BGP Roles](#aspa-auto) below.

Routes verified with the default report `aspa_procedure_source: default`.
RAVEN never runs the neighbor-AS check on them, because it does not know
what the neighbor is.

<a id="aspa-auto"></a>
**BGP Roles with `auto`.** RAVEN reads the BGP Role that each side of a
session announced from the session's Peer Up:

| The monitored router announced | The neighbor announced | The neighbor is | Procedure | Neighbor-AS check |
|---|---|---|---|---|
| `customer` | `provider` or none | `provider` | `downstream` | yes |
| `provider` | `customer` or none | `customer` | `upstream` | yes |
| `peer` | `peer` or none | `peer` | `upstream` | yes |
| `rs-client` | `rs` or none | `rs` | `upstream` | no |
| `rs` | `rs-client` or none | `rs-client` | `upstream` | yes |
| none | `provider` | not confirmed | `upstream` | no |
| none | any other role | that role | as above | as above |
| none | none | not known | `upstream` | no |
| `invalid` | any | not known | `upstream` | no |

These routes report `aspa_procedure_source: bgp-role`. Things to know:

- **Configuration wins.** An `aspa-peers` entry or a peer group's
  `neighbor-role` still decides for its peers. When it differs from the BGP
  Roles, one of the two is wrong: RAVEN logs a WARN once per session, shows
  the peer in [`raven peers`](cli-reference.md#the-role-mismatch-column) and
  counts it in
  [`raven_bgp_role_mismatch`](observability.md#bgp-roles). It does so with
  every `aspa-default-procedure`, not only `auto`.
- **A role only the neighbor announced is its own claim.** The router does
  not check it. So a neighbor that calls itself `provider` does not get the
  `downstream` procedure, which finds fewer leaks: its routes report
  `aspa_procedure_source: default`. If it is your provider, its ordinary
  routes can then be `Invalid`: configure a role on your router (`local-role
  customer` in FRR), or map the peer in `aspa-peers`.
  `raven_bgp_role_sessions{state="remote"}` counts the sessions where only the
  neighbor announced a role.
- **iBGP sessions and Loc-RIB routes have no BGP Role**, so `auto` verifies
  them upstream. A best path learned from a provider can then be `Valid` in
  Adj-RIB-In and `Invalid` in Loc-RIB. Map your providers with `aspa-peers`
  `asn` entries, which cover both.
- **The neighbor-AS check needs the neighbor's AS first in the path.** RAVEN
  removes one leading copy of the router's own AS, no more. The check fails
  for the routes of a session with `local-as` on FRR, which reports both its
  ASes in front (not with `replace-as`), and for post-policy routes whose
  import policy prepends to the AS_PATH. The same holds for a role from `aspa-peers` or a peer group.
- **After a restart**, routes restored from a snapshot keep their neighbor's
  role and procedure. The neighbor-AS check resumes when the router sends
  them again, as with a peer group.

**`validation.aspa-as-set-behavior`** — How to handle AS_PATHs containing AS_SET segments:

- `unverifiable` (default) — Mark the route as ASPA Unverifiable. Safe and correct.
- `best-effort` — Validate AS_SEQUENCE segments, skip AS_SET segments.

<a id="peer-groups"></a>
### Peer Groups

`peer-groups` sets `rov`, `aspa`, `neighbor-role`, `private-origin-as` and
`private-origin-mode` per BMP peer. Each group has a `name`, a `match` and
the settings it sets:

| Key | Meaning |
|---|---|
| `name` | Letters, digits, `.`, `_` and `-`; unique |
| `match` | The peers the group covers: `routers` (address, CIDR or sysName glob), `vrfs` (configured names, `global`, `unnamed`), `rds`, `peers` (addresses or CIDRs), `asns` (numbers or ranges such as `64512-65534`). Every key given must match; within one, any value. An empty `match` covers every peer; an empty list (`vrfs: []`) is refused |
| `rov` | `true` or `false`: overrides `validation.rov` |
| `aspa` | `true` or `false`: overrides `validation.aspa` |
| `neighbor-role` | `provider`, `customer`, `peer`, `rs` or `rs-client`, as in `aspa-peers`: picks the ASPA procedure where no `aspa-peers` entry names the peer; not applied to iBGP peers (see below) |
| `private-origin-as` | A public AS number: the AS routes with a private origin are announced as once your border routers remove private ASes, normally your own AS. See [Private origins](#private-origins) |
| `private-origin-mode` | `nearest-public` (the default) or `all-private`: how your border routers remove private ASes. See [Private origins](#private-origins) |

**Resolution.** A peer is matched against every group, in order. Each
setting is taken from the **first matching group that sets it**; a
setting no matching group sets falls through to `validation.*` (and, for
the ASPA procedure, to the BGP Roles with `auto`, then to
`aspa-default-procedure`). So two groups can each
supply part of a peer's settings:

```yaml
peer-groups:
  - name: mobile-no-rov
    match: {vrfs: [internet-mobile]}
    rov: false
  - name: mobile-customers
    match: {vrfs: [internet-mobile], peers: ["10.20.0.0/16"]}
    neighbor-role: customer
```

A CE at 10.20.1.1 in `internet-mobile` gets `rov: false` from
`mobile-no-rov` and `neighbor-role: customer` from `mobile-customers`; its
`aspa` comes from `validation.aspa`. A later group never overrides a
setting an earlier matching group already set.

**Precedence with `aspa-peers`.** For the ASPA procedure, `aspa-peers`
entries come first (see [Validation Section](#validation-section)):

```yaml
validation:
  aspa-peers:
    - address: 192.0.2.1            # the transit provider's session
      neighbor-role: provider
peer-groups:
  - name: global-customers
    match: {vrfs: [global]}
    neighbor-role: customer
```

The transit provider at 192.0.2.1 is in the global VRF too, but its
`aspa-peers` entry wins: it is verified as a provider (`downstream`,
`config-address`), and every other global peer as a customer
(`upstream`, `peer-group`).

A Loc-RIB route has no neighbor address (RFC 9069): it matches on its
router, VRF and neighbor AS, the first AS of its path. A group whose
`match` lists `peers` never matches it.

**iBGP peers.** A group's `neighbor-role` does not apply to an iBGP peer,
one whose AS is the router's own. An iBGP peer does not add its AS to the
path, so the neighbor-AS check that a role turns on would fail every route
it sends. A group matched on a VRF covers the route reflectors too, so the
role is ignored for them: they get `aspa-default-procedure`, and
`raven explain` says that the group's role did not apply. An `aspa-peers`
entry for the peer still applies. Until the router's own AS is known from
its Peer Up (and for a route restored from a snapshot, until the router
sends it again), a group's role picks the procedure but does not turn on
the neighbor-AS check.

<a id="private-origins"></a>
**Private origins.** Customers and internal networks often originate
routes from a private AS (RFC 6996: 64512-65534 and
4200000000-4294967294). Your border routers remove private ASes before
announcing the routes, so the Internet checks them against another origin.
With `private-origin-as` set for a peer, RAVEN validates a route whose
origin AS is private as that origin, chosen by `private-origin-mode`:

- `nearest-public` (the default): from the origin end of the AS_PATH,
  skip private ASes; the first AS that is not private is the origin. If
  the whole path is private, the origin is `private-origin-as`.
- `all-private`: if the whole path is private, the origin is
  `private-origin-as`; otherwise the route is validated as it is, with its
  private origin.

Set the mode to match how your border routers remove private ASes:
`nearest-public` if they remove every private AS from the path,
`all-private` if they remove them only when the whole path is private.
For the path `64496 65001` announced by AS64500, common router options
give:

| Router option | Announced origin | Mode |
|---|---|---|
| Junos `remove-private all`; SR OS `remove-private` | AS64496 | `nearest-public` |
| Junos `remove-private`; SR OS `remove-private` with `limited`; Cisco `remove-private-as` | AS65001 | `all-private` |
| Junos `remove-private all replace`; SR OS `remove-private` with `replace` | AS64500 | not covered: these options replace every private AS with yours |

The options and their defaults vary between platforms and releases: check
what your routers actually announce, for example in their Adj-RIB-Out.

With `private-origin-as: 64500`:

| AS_PATH | `nearest-public` | `all-private` |
|---|---|---|
| `64512` | AS64500 | AS64500 |
| `64512 65001` | AS64500 | AS64500 |
| `64496 65001` | AS64496 | AS65001, as it is |
| `64496` | AS64496, as it is | AS64496, as it is |

In `nearest-public`, `64496 65001` is checked as AS64496, the AS the
Internet sees: if AS64496 has no ROA for your space, the route shows
`Invalid` instead of being hidden as your own AS.

Details: a route whose origin is not private, an empty path (locally
originated), a path ending in an AS_SET (origin NONE, RFC 6811) or in a
confederation segment (the router's own AS) is validated as it is. The walk
stops without replacing anything at an AS_SET or confederation segment
before it finds an AS that is not private. Prepends are skipped with the
AS. Leading confederation segments are skipped, since a router removes
them at the confederation border (RFC 5065). Reserved ASNs (0, 23456, 65535, 4294967295) are not private: the walk
stops at them. Copies of the router's own AS that some routers put first
in the AS_PATH (FRR 10.2, on Loc-RIB and eBGP Adj-RIB-In) are not part of
the path walked. `private-origin-as` must be public: not private, not
0, 23456, 65535, 4294967295 or 65552-131071; the documentation ASNs
(RFC 5398) are accepted. The two settings resolve independently: a broad
group can set the mode and narrower groups the AS. A mode set while no
group sets `private-origin-as` is logged as a WARN; `private-origin-as: 0`
and AS numbers that do not fit in 32 bits (or asdot such as `1.34464`)
are refused. An eBGP Adj-RIB-Out post-policy route is never substituted:
its path is the one announced, so a private AS still in it is what the
neighbor sees. ASPA verification is not changed: it checks the path as
received.

The route's `rov_reason` says what was done, for example
`...; validated as AS64496: nearest public AS before private origin AS65001
(private-origin-mode nearest-public, the default; private-origin-as from
group dia-customers)` or `...; validated as AS64500 (private-origin-as,
group dia-customers): whole path private, origin AS65001
(private-origin-mode nearest-public, the default)`, and
`validated_origin` in `/api/v1/routes` gives the AS (omitted when the
origin was not replaced).

**Where to see it.** `/api/v1/routes`, `/api/v1/watch` and
`raven routes --format json` give `peer_groups`, the groups a route's peer
matched, in order (omitted when none); `raven routes --format wide` has a
`PEER GROUPS` column. `raven explain` says which group, `aspa-peers` entry
or `validation.*` setting supplied each of `rov`, `aspa`,
`neighbor-role`, `private-origin-as` and `private-origin-mode`.

**At startup** RAVEN logs how many groups there are and how many set each
setting (`peer groups configured`), so `rov_enabled=false` in
`RAVEN started` is not taken for ROV off everywhere. It logs a WARN, also
printed by `raven config check`:

- for a group that can never supply anything: one that sets no setting, or
  whose every setting an earlier group already sets for every peer it
  matches (an earlier group with an empty `match`, say);
- for each setting that an earlier group always overrides with another
  value, as when a wide `neighbor-role: customer` group comes before a
  transit peer's `neighbor-role: provider` group. Put the specific group
  first. Overlapping groups that agree get no warning;
- for a group with an empty `match` that turns `rov` or `aspa` off: it does
  so for every peer.

The check compares matches value by value, so it warns only when it is
sure. RAVEN refuses to start on a missing, invalid or repeated name, a
malformed `match`, an empty list in a `match`, a `match` naming an
undefined VRF or using `peer-groups`, or an unknown `neighbor-role`.

RAVEN reads `peer-groups` once at startup; restart it to apply changes.

### Outputs Section

**`outputs.prometheus`** — Exposes a Prometheus `/metrics` endpoint. Point your
Prometheus scraper at this address. See [Observability & Metrics](observability.md)
for the full metrics reference.

**`outputs.otel`** — Optional OTLP metrics export alongside Prometheus. See
[OpenTelemetry Configuration](#opentelemetry-configuration) below.

**`outputs.kafka`** — Optional event sink that publishes events to a Kafka
topic (`brokers`, `topic`).

**`outputs.file`** — Optional event sink that appends events to a file
(`path`, `rotation`).

### API Section

<a id="apilisten"></a>
**`api.listen`** — The address the HTTP API binds to. The `raven` CLI
(`status`, `peers`, `routes`, `watch` and the rest) reads everything through
this API. Default: `127.0.0.1:11020`, so only processes on the monitoring
host can reach it.

!!! warning "Breaking change for remote CLI use"
    Earlier releases bound the API to port 11020 on every interface, with no
    setting to change it. The API now binds to loopback unless you set
    `api.listen`. If you run `raven --address <host>:11020` from another
    machine, set `api.listen` on the daemon to an address that machine can
    reach, and protect it: the API has no authentication. See
    [Keep the API on loopback](../deployment/hardening.md#keep-the-api-on-loopback).

```yaml
api:
  listen: "192.0.2.10:11020"        # reachable from the management network
```

The CLI's `--address` flag (default `localhost:11020`) is a **client-side**
setting: it tells the CLI where to reach a running RAVEN and does not change
the daemon's bind address. To query a remote instance, see
[Pointing the CLI at a Remote RAVEN Instance](#pointing-the-cli-at-a-remote-raven-instance)
below.

At startup RAVEN logs one `listeners bound` line with the address each
listener bound (`bmp`, `api`, `metrics` and, when enabled, `pprof`), so you
can confirm what is exposed. If the API cannot bind, RAVEN logs the error and
keeps running without it. If BMP cannot bind, RAVEN exits with a non-zero
status.

## Multiple RTR Caches

Running two RTR caches provides redundancy:

```yaml
rtr:
  caches:
    - address: "routinator1.example.com:3323"
      preference: 1
    - address: "routinator2.example.com:3323"
      preference: 2
```

RAVEN connects to both but treats preference 1 as authoritative. If it goes
down, RAVEN automatically uses preference 2 and logs a warning.

## Transport Security

RAVEN supports TLS on both its outbound RTR connection
(to your RPKI validator) and its inbound BMP listener
(from your routers).

### RTR over TLS

To encrypt the RTR session between RAVEN and your RPKI
validator, set `transport: tls` on the cache entry and
optionally provide a CA certificate to verify the
validator's identity:

```yaml
rtr:
  caches:
    - address: "rpki1.example.com:3324"
      preference: 1
      transport: tls
      tls:
        ca: "/etc/raven/rpki-ca.crt"   # verify validator cert
        # cert: "/etc/raven/client.crt" # optional: mutual TLS
        # key:  "/etc/raven/client.key"
        # tls-min-version: "1.2"        # 1.2 (default) | 1.3
```

If `ca` is omitted, RAVEN uses the system root CA pool.
Mutual TLS (client certificate) is supported by adding
`cert` and `key`. `tls-min-version` pins the minimum
negotiated TLS version — `"1.2"` (default) or `"1.3"` —
and is available on both the RTR `tls:` block above and
the BMP `tls:` block below.

**Routinator TLS setup:**

Routinator supports RTR-over-TLS natively. Start it
with the `--rtr-tls` flag (note: separate from
`--rtr-listen`):

```bash
routinator server \
  --rtr-tls 127.0.0.1:3324 \
  --rtr-tls-cert /path/to/server.crt \
  --rtr-tls-key  /path/to/server.key
```

The IANA-assigned port for RTR-over-TLS is 324; use
3324 to avoid requiring root privileges.

**Starting below RTR v2:**

If your validator does not support RTR v2, start at v1. RAVEN then never
asks it for version 2: no Error Report code 4 at each start and no hourly
version 2 re-probe. It still falls back to v0 if the validator turns v1
down:

```yaml
rtr:
  rtr-version: "1"
  caches:
    - address: "rpki1.example.com:3324"
      transport: tls
      tls:
        ca: "/etc/raven/rpki-ca.crt"
```

### BMP Listener TLS

To require TLS on incoming BMP connections from your
routers, add a `tls:` block under `bmp:`. A server
certificate and key are required; a CA is optional and
enables mutual TLS (verifying router client certs):

```yaml
bmp:
  listen: ":11019"
  tls:
    cert: "/etc/raven/bmp.crt"   # required
    key:  "/etc/raven/bmp.key"   # required
    ca:   "/etc/raven/ca.crt"    # optional: mutual TLS
    # tls-min-version: "1.2"     # 1.2 (default) | 1.3
```

Without the `tls:` block, the BMP listener accepts
plain TCP connections (default, compatible with all
BMP-capable routers including FRR and SR Linux).

> **Note:** Most routers do not currently support
> BMP-over-TLS. This option is intended for deployments
> where RAVEN is reachable across untrusted network
> segments. For lab and internal deployments, plain TCP
> is standard.

### Generating Test Certificates

For lab use, generate a self-signed CA and server cert
with v3 extensions (required by modern TLS stacks):

```bash
# CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout ca.key -out ca.crt -days 365 -nodes \
  -subj "/CN=raven-ca" \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# Server cert (for Routinator or BMP listener)
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout server.key -out server.csr -nodes \
  -subj "/CN=localhost"

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -out server.crt -days 365 \
  -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1\n\
basicConstraints=CA:false\n")
```

## Environment Variable Overrides

You can override a config key with an environment variable. This is useful
in containers and systemd units, where you want one `raven.yaml` and a
per-host setting or two. To build the variable name, take the key's full
path, prefix it with `RAVEN_`, upper-case it, and replace every dot and
dash with an underscore:

| Config key | Environment variable |
|---|---|
| `bmp.listen` | `RAVEN_BMP_LISTEN` |
| `api.listen` | `RAVEN_API_LISTEN` |
| `rtr.expire-interval` | `RAVEN_RTR_EXPIRE_INTERVAL` |
| `validation.aspa-default-procedure` | `RAVEN_VALIDATION_ASPA_DEFAULT_PROCEDURE` |
| `logging.format` | `RAVEN_LOGGING_FORMAT` |

```bash
RAVEN_API_LISTEN=192.0.2.10:11020 RAVEN_RTR_EXPIRE_INTERVAL=3600 raven serve --config /etc/raven/raven.yaml
```

An environment variable wins over the same key in `raven.yaml`. Keys inside
lists and maps have no fixed name, so you cannot set them from the
environment: the entries of `rtr.caches`, `validation.aspa-peers` and
`events.rules`, and maps such as webhook `headers` and
`outputs.otel.resource_attributes`. Set those in `raven.yaml`.

Earlier releases ignored these variables.

## Pointing the CLI at a Remote RAVEN Instance

By default the CLI connects to `localhost:11020`. To query a remote instance,
set `api.listen` on that instance to an address you can reach (see
[API Section](#api-section)), then pass `--address` on each command:

```bash
raven routes --address 192.0.2.10:11020 --posture origin-invalid
```

`--address` is a per-invocation flag — it is not read from `raven.yaml` or from
an environment variable. To avoid repeating it, wrap it in a shell alias:

```bash
alias raven-prod='raven --address 192.0.2.10:11020'
```

---

## Events Configuration

The `events` section configures the Event Engine — rules that trigger actions
when route postures change.

```yaml
events:
  rules:
    - name: "alert-origin-invalid"
      trigger:
        type: posture_change
        postures: ["origin-invalid"]
      cooldown: 60s
      actions:
        - type: log
          level: warn
        - type: webhook
          url: "https://hooks.example.com/raven"
          secret: "your-hmac-secret"
          max_attempts: 3
          timeout: 5s
        - type: flowspec
          gobgp_address: "localhost:50051"
          dry_run: true
          ttl: 5m
          rule_action: drop
          max_rules: 100
          reaper_interval: 30s

    - name: "alert-route-leak"
      trigger:
        type: posture_change
        postures: ["path-suspect"]
      cooldown: 60s
      actions:
        - type: log
          level: warn
        - type: webhook
          url: "https://hooks.example.com/raven"

    - name: "alert-any-route-via-as64496"
      trigger:
        type: asn
        asns: [64496]
        asn_match: path       # "origin" (default) or "path"
      cooldown: 60s
      actions:
        - type: log
          level: info

    - name: "alert-hijack-of-my-prefixes"
      trigger:
        type: protected_asn
        asns: [64511]
      cooldown: 60s
      actions:
        - type: log
          level: warn
        - type: webhook
          url: "https://hooks.example.com/raven"
```

**Trigger types:**

| Type | Description |
|---|---|
| `posture` | Fires whenever a route currently has one of the listed postures: any [posture](security-postures.md) but `pending`, which no event has (a route is validated before its event), so a rule with it is refused |
| `posture_change` | Fires when a route's posture *changes* to one of the listed values |
| `prefix` | Fires on routes matching `prefix` or one of `prefixes`. `match: longer` (the default) matches a listed prefix and every route more specific than it, so `0.0.0.0/0` matches every IPv4 route; `match: exact` matches the listed prefixes only |
| `asn` | Fires when a route involves one of the listed ASNs. `asn_match: origin` (default) matches the origin only; `asn_match: path` matches any ASN in the full path |
| `protected_asn` | Fires when an origin-invalid route hijacks a prefix authorised for one of the listed ASNs |
| `cache_unhealthy` | Fires when an RTR cache becomes unreachable |
| `source` | Fires on events whose change came from one of `sources`: `bmp` (a BMP announcement or withdrawal) or `rtr` (revalidation after an RTR update). Use it in a `compound` trigger to keep a rule to one kind of change. It never matches a `peer_down` event, though its payload says `source: bmp`; select those with `event` |
| `rtr_bulk_change` | Fires once for a revalidation pass that changes the posture of more routes than `events.rtr-bulk-threshold`, whether or not another rule matches them (see [RTR bulk guard](#rtr-bulk-guard)) |
| `rtr_stale` | Fires once when an RTR cache's data starts a stale episode: it syncs, but its VRPs and ASPAs have not changed for longer than its threshold (see `rtr.stale-threshold`). Notification actions only (webhook, log), never FlowSpec |
| `rtr_data_regressed` | Fires when an RTR cache returns to a data set it served earlier, e.g. a reconnect to a lagging anycast node. Notification actions only, never FlowSpec |
| `rtr_update_impact` | Fires once for an RTR update that reaches one of its thresholds: `min_coverage_lost` (routes whose ROA or ASPA coverage was lost, default 10), `min_newly_invalid` (default 10), `min_routes_changed` (default 0, off) and `min_masked` (changes another cache masked, default 0, off); `full_syncs: false` skips full syncs (default true). The defaults are provisional: validated only on an 18-route lab, to be tuned on a full-table deployment. Every threshold 0 is a configuration error. Notification actions only, never FlowSpec (see [RTR update impact](#rtr-update-impact)) |
| `rib` | Fires on routes in one of the RIBs in `ribs`: `adj-rib-in-pre` (or `pre-policy`), `adj-rib-in-post` (or `post-policy`), `loc-rib`, `adj-rib-out-pre`, `adj-rib-out-post`. Use it in a `compound` trigger to keep a rule to some RIBs. An empty `ribs` or an unknown name is a configuration error |
| `event` | Fires on the kinds of event in `events`: `announce` (`new_route`), `update` (`posture_change`), `withdraw` (`route_withdraw`) and `peer_down`. An unknown name is a configuration error |
| `vrf` | Fires on route and `peer_down` events in one of the VRFs in `vrfs`: configured names, `global` or `unnamed`. An unknown name stops RAVEN from starting |
| `peer_group` | Fires on route and `peer_down` events whose peer is in one of the peer groups in `peer_groups`; a peer in several groups matches any of them. An unknown name stops RAVEN from starting |
| `router` | Fires on route and `peer_down` events from one of the routers in `routers`: an address or CIDR, or a BMP sysName glob |
| `peer` | Fires on route and `peer_down` events whose BGP peer is one of `peers`: an address or CIDR |
| `compound` | Combines sub-`triggers` with an `operator` of `and` or `or`, or negates one with `not`. Route conditions (`prefix`, `rib`, postures, `asn`, `protected_asn`) never match a `peer_down` event, nor does `not` around them. See [Rule Conditions](active-response.md#rule-conditions) |

Each trigger reads only its own keys. A key another trigger type reads,
such as `match` on a `vrf` trigger or `postures` on a `prefix` trigger,
stops RAVEN from starting, and `raven config check` reports it with the
rule, the trigger type and the key:

```
config validation failed: events.rules[0] (default-in-global-table): trigger: sub-trigger[1]: key "match" does not apply to trigger type vrf (only to prefix)
```

**Action types:**

| Type | Description |
|---|---|
| `log` | Log the event at the specified level |
| `webhook` | HTTP POST with JSON payload, HMAC-SHA256 signed |
| `flowspec` | Generate a Flowspec drop rule, inject via GoBGP |
| `global-correlate` | Query external global BGP visibility and annotate the event. See [External Correlation](#external-correlation-ripestat) |

**Cooldown** — Minimum time between repeated firings of the same rule for
the same route: router, peer distinguisher, peer, prefix, path ID and RIB.
Prevents alert storms during flapping. Without `cooldown`, a rule has
none. A router that sends several RIBs fires a rule once per RIB; see
[Active Response](active-response.md#rule-structure).

**Webhook payload** — The JSON body sent to your webhook URL:

```json
{
  "id": "b65b80a6-...",
  "timestamp": "2026-10-18T14:23:01Z",
  "type": "posture_change",
  "rule_name": "alert-origin-invalid",
  "router_id": "192.0.2.1",
  "prefix": "203.0.113.0/24",
  "peer_addr": "198.51.100.1",
  "peer_distinguisher": "",
  "rib": "adj-rib-in-pre",
  "peer_asn": 64500,
  "origin_asn": 64496,
  "protected_asns": [64511],
  "old_posture": "origin-only",
  "new_posture": "origin-invalid",
  "rov_state": "Invalid",
  "aspa_state": "Unknown",
  "cache_name": ""
}
```

`rule_name` identifies which rule fired. `protected_asns` lists the ASNs named as
authorized originators in matched VRPs — present only when there are covering VRPs
(relevant for `protected_asn` trigger alerts). `rib` and
`peer_distinguisher` (`""` for a global-instance peer) are always present.
`source` says what made the change: `bmp` (an announcement or withdrawal)
or `rtr` (revalidation after an RTR update, which also carries the cache's
`serial`). `type` is `new_route`, `posture_change`, `route_withdraw`,
`peer_down`, `cache_unhealthy`, `rtr_bulk_change`, `rtr_stale`,
`rtr_data_regressed` or `rtr_update_impact`. `router_name` (the router's
BMP sysName) and `peer_groups` (the peer's groups, in config order) are
present when known. A `peer_down` payload names the peer instance in the
route fields, has `prefix` and `rib` `""`, and adds a `peer_down` object
with `cause` (`peer_down`, `session_end` or `session_superseded`) and
`routes_removed`; see
[Peer Down Events](active-response.md#peer-down). `update_ids` names the RTR updates an RTR event is
about, as `<cache_id>/<session_id>/<serial>`: the update an
`rtr_update_impact` event reports, the updates of an `rtr_bulk_change`
pass, and the update whose data an `rtr_stale` or `rtr_data_regressed`
event observed. The same update has the same ID in
`GET /api/v1/rtr/impact` and in `raven rtr monitor`'s NDJSON.

An `rtr_stale` or `rtr_data_regressed` payload has no route fields. It has
`cache_name`, `serial` and a `data` object. For `rtr_stale`, `data` holds
`last_change`, `gap_ns`, `threshold_ns`, `threshold_source`,
`syncs_without_change` and `cache_state` (`connected`: the cache answers,
serving frozen data; `disconnected`: it cannot be reached while its last
data ages). For `rtr_data_regressed`, it holds `serial_before`,
`serial_after`, `first_current`, `last_current` and `ago_ns`. See
[Data Staleness](../reference/data-staleness.md).

### RTR update impact

An `rtr_update_impact` rule hears about RTR updates that moved routes:

```yaml
events:
  rules:
    - name: rtr-update-impact
      trigger:
        type: rtr_update_impact
        min_coverage_lost: 10     # default 10
        min_newly_invalid: 10     # default 10
        min_routes_changed: 0     # default 0: off
        min_masked: 0             # default 0: off; masking is normal while caches catch up
        full_syncs: true          # default true
      actions:
        - type: webhook
          url: https://hooks.example.net/raven
```

The thresholds are ORed: any one reached fires the rule, once per update.
The defaults are provisional: validated only on an 18-route lab, to be tuned
on a full-table deployment. The webhook payload has no route fields. It has
`cache_name`, `serial`, `update_ids`, and an `impact` object with the
update's record without its item lists: `update_id`, `cause`, `cache_id`,
sessions and serials, `sync_type` and `full_sync_reason`, `anomaly_window`,
`records` (counts, totals and data fingerprints), `masked` (counts) and
`impact` (classes, transitions, and the top lists cut to 5). The full record
is at `GET /api/v1/rtr/impact?cache=...&serial=...`. This sits beside the
bulk guard, not in place of it: `rtr_bulk_change` still decides per pass
whether per-route actions run.

### RTR bulk guard

```yaml
events:
  rtr-bulk-threshold: 100   # default; a negative value disables the guard
```

An RTR update changes routes RAVEN already holds: a new VRP can turn routes
Invalid, a withdrawn one Valid routes NotFound, an ASPA record routes
path-suspect. Each such change is an event with `source: rtr`, and rules fire
on it as on a BMP change.

One RTR update can change thousands of routes at once. A repository outage,
or a ROA withdrawn by mistake, has turned about 400 legitimate routes Invalid
in a single update. A webhook per route pages someone hundreds of times, and
a FlowSpec rule per route can drop traffic that was legitimate all along.

So the guard counts each RTR update (one revalidation pass, normally one
End of Data) against `events.rtr-bulk-threshold` twice, for two purposes:

| Count | What it counts | When it is over the threshold |
|---|---|---|
| **matched** | Changes that match the trigger of a rule with at least one action. Each change counts once, however many rules it matches. | The per-route events of those changes are suppressed: none of their webhook, FlowSpec or log actions run, and each rule they would have fired gets one `rtr_bulk_change` event instead. |
| **changes** | Every posture change in the pass, whether or not a rule matches it. | Every rule with an `rtr_bulk_change` trigger gets one `rtr_bulk_change` event. |

Suppression counts only matched changes, so a large harmless wave, such as
500 routes going NotFound to Valid after a new ROA, cannot push an update
over the threshold and suppress the one origin-invalid alert in the same
update. The alert fires as usual. A rule with an `rtr_bulk_change` trigger
still hears about the wave, because that trigger counts every change: a mass
change is worth knowing about even when it is harmless.

Each pass produces at most one `rtr_bulk_change` event, and each rule gets it
at most once, even when both counts are over the threshold or a rule both had
its per-route events suppressed and has an `rtr_bulk_change` trigger. No other
rule sees it.

The bulk event reaches notification actions only: `webhook` and `log`. It
never reaches a `flowspec` action, so it never produces a FlowSpec rule, per
route or aggregate, and `global-correlate` does not run for it:

```json
{
  "type": "rtr_bulk_change",
  "rule_name": "alert-origin-invalid",
  "source": "rtr",
  "cache_name": "rpki1.example.com:3323",
  "serial": 4182,
  "bulk": {
    "threshold": 100,
    "suppressed": true,
    "changes": {
      "routes": 431,
      "transitions": {"origin-only->origin-invalid": 409, "unverified->origin-invalid": 3, "unverified->origin-only": 19},
      "sample_prefixes": ["203.0.113.0/24", "198.51.100.0/24", "..."]
    },
    "matched": {
      "routes": 412,
      "transitions": {"origin-only->origin-invalid": 409, "unverified->origin-invalid": 3},
      "sample_prefixes": ["203.0.113.0/24", "198.51.100.0/24", "..."]
    }
  }
}
```

`changes` is every posture change in the pass and `matched` the ones a rule
with an action matched, each with its count, transitions and up to 20 sample
prefixes. `suppressed` says whether the matched changes' per-route actions
were suppressed (`matched.routes` over `threshold`). A rule with an
`rtr_bulk_change` trigger can get the event with `suppressed: false`, when
only the total was over the threshold; the matched changes then fired their
per-route events as usual. The route fields (`prefix`, `peer_addr`, ...) are
empty. `raven watch` still shows every change, route by route.
`raven_events_rtr_bulk_changes_total` counts the bulk events sent and
`raven_events_rtr_bulk_suppressed_actions_total` the per-route actions not
run.

The default, 100, is well above what a normal update changes on a
production table, and well below an outage's hundreds. Lower it if a
FlowSpec rule per Invalid route is in place; raise it, or disable it with a
negative value, only if every per-route action is wanted however many
routes one update changes. RAVEN logs a warning at startup when the guard
is disabled. The per-route events of an update are sent
when its revalidation pass ends, so that the guard can count them first;
BMP-driven events are not delayed. If several RTR updates arrive before a
pass starts, they are revalidated together and count as one update; the
event then names every cache and the last serial.

**Flowspec options:**

| Option | Default | Description |
|---|---|---|
| `gobgp_address` | — | GoBGP gRPC management endpoint. Without one, no rule can go live |
| `dry_run` | `false` | Log rules without injecting into GoBGP |
| `ttl` | `1h` | Per-rule lifetime before auto-expiry |
| `rule_action` | `drop` | Flowspec action: `drop` or `rate-limit` |
| `max_rules` | `100` | Maximum concurrently active rules |
| `reaper_interval` | `30s` | How often to check for and expire TTL'd rules |
| `approval_webhook` | — | URL to POST each new rule to for [approval](active-response.md#approval-webhook), and again when a dry-run rule is toggled live |
| `approval_timeout` | `10s` | Time to wait for its answer before the rule or the toggle is rejected |

!!! tip
    Always start with `dry_run: true`. Use `raven flowspec list` to review
    generated rules, then toggle specific rules live with
    `raven flowspec toggle "<key>"` when you are confident they are correct.

---

## External Correlation (RIPEstat)

The `external` section configures correlation against third-party routing
data. RAVEN makes **no outbound calls** to these providers unless you opt in
here — every provider defaults to disabled.

```yaml
external:
  ripestat:
    enabled: false                 # must be true for the global-correlate action
    base-url: "https://stat.ripe.net"
    timeout: 5s
    cache-ttl: 60s
    rate-limit-per-min: 10
```

**Options:**

| Option | Default | Description |
|---|---|---|
| `enabled` | `false` | Allow the Event Engine's `global-correlate` action to query RIPEstat |
| `base-url` | `https://stat.ripe.net` | RIPEstat origin, without the data-call path. Point this at a stub or mirror for testing |
| `timeout` | `5s` | Bounds a single looking-glass query |
| `cache-ttl` | `60s` | How long a per-prefix result stays usable, so a flapping route does not re-query on every event |
| `rate-limit-per-min` | `10` | Per-instance lookup budget per minute, and the burst capacity. A good-citizen safeguard against hammering RIPEstat |

### Why This Exists

RAVEN's ROV and ASPA validation is local-vantage-point only: it knows what
your own BMP-attached routers received. That cannot distinguish a real hijack
the rest of the internet also sees from a purely local leak or
misconfiguration. Correlating against RIS route collectors closes that gap.

### The `global-correlate` Action

`enabled: true` makes a new Event Engine action type available. It queries
the looking-glass for the event's prefix and compares the globally-observed
origin ASNs against RAVEN's local BMP-observed origin.

```yaml
external:
  ripestat:
    enabled: true

events:
  rules:
    - name: "correlate-suspicious-routes"
      trigger:
        type: posture_change
        postures: ["origin-invalid", "path-suspect"]
      cooldown: 60s
      actions:
        - type: global-correlate
          cache_ttl: 60s        # optional; defaults to external.ripestat.cache-ttl
        - type: log
          level: warn
        - type: webhook
          url: "https://hooks.example.com/raven"
```

**Action options:**

| Option | Default | Description |
|---|---|---|
| `cache_ttl` | `external.ripestat.cache-ttl` | This rule's freshness requirement. A cached result younger than this is reused instead of re-querying |

`global-correlate` runs to completion **before** the rule's other actions,
so they all observe the annotation. Ordering within the `actions` list does
not matter.

When a rule includes it, the webhook payload gains a `global_visibility`
object and the `log` action gains `global_consensus`, `global_source`,
`global_collectors`, `global_majority_origin` and `global_error` keys. Rules
without the action are completely unaffected — no new webhook field, no new
log keys.

```json
{
  "id": "b65b80a6-...",
  "type": "posture_change",
  "prefix": "203.0.113.0/24",
  "origin_asn": 64511,
  "new_posture": "origin-invalid",
  "global_visibility": {
    "queried": true,
    "source": "ripestat",
    "queried_at": "2026-09-08T14:23:01Z",
    "local_origin": 64511,
    "global_origins": [
      { "asn": 65000, "collector_count": 18 },
      { "asn": 64511, "collector_count": 4 }
    ],
    "consensus": "divergent",
    "collector_count": 22,
    "latency_ns": 512000000
  }
}
```

**Consensus values:**

| Value | Meaning |
|---|---|
| `match` | The local origin is the single most-observed origin globally |
| `divergent` | The world's majority origin is not the local origin, or the local origin is only tied for most-observed (a MOAS conflict) |
| `local_only` | No collector sees this prefix at all — a local leak or misconfiguration, not a propagated hijack |
| `inconclusive` | Query failed, timed out, returned malformed data, was suppressed by the rate limiter, or there was no local origin to compare against. `error` carries the cause |

### Operational Guarantees

- **Never on the hot path.** Correlation runs in the Event Engine's own
  goroutines, never in BMP ingest or validation. There are no per-route
  external HTTP calls: it fires only on a matching rule, behind the cache
  and rate limiter.
- **Bounded.** At most 4 correlations are in flight at once, each with its
  own 10s timeout, on top of the per-minute budget.
- **Fail-open.** An unreachable, slow or malformed RIPEstat produces an
  `inconclusive` annotation. It never crashes RAVEN, fails a rule, or blocks
  any other action.
- **A separate annotation.** The result does not feed into the route's
  [security posture](security-postures.md); the ROV × ASPA matrix is
  unchanged.
- **Fails loudly on misconfiguration.** A rule using `global-correlate`
  while `external.ripestat.enabled` is `false` is rejected at startup,
  rather than silently emitting `inconclusive` annotations forever.

For the equivalent one-shot check from the command line, see
[CLI Reference → raven check global](cli-reference.md#raven-check-global).
That command does not require `enabled: true`.

!!! note
    Counts are in units of **collector peers** — one (route collector, peer
    address) pair — not collectors. A single RIS collector peering with 30
    networks contributes up to 30 observations.

---

## Persistence (Warm-Start Snapshots)

The `persistence` section configures warm-start snapshots — saving the route
table and RPKI cache to disk so RAVEN can restore state quickly on restart.

```yaml
persistence:
  enabled: true
  snapshot_dir: "/var/lib/raven/snapshots"   # directory, not a file
  stale_eviction_timeout: 5m                 # evict unconfirmed restored routes after this
```

**Options:**

| Option | Default | Description |
|---|---|---|
| `enabled` | `false` | Enable snapshot save/restore |
| `snapshot_dir` | `~/.raven/snapshots` | Directory for snapshot files (supports `~` expansion) |
| `stale_eviction_timeout` | `5m` | Routes restored from a snapshot but never confirmed by a live BMP message are evicted this long after startup |

Without persistence, RAVEN rebuilds its route table from BMP table dumps on
restart (typically 30–90 seconds). With it, the route table is available
immediately on startup while BMP reconnects in the background.

---

## OpenTelemetry Configuration

The `outputs.otel` section configures OTLP metrics export alongside Prometheus.

```yaml
outputs:
  otel:
    enabled: true
    endpoint: "otel-collector:4317"
    protocol: grpc               # grpc | http
    interval: 30s
    insecure: true              # true = no TLS on the OTLP connection
    headers:                    # optional per-request headers (e.g. auth)
      x-api-key: "secret"
    resource_attributes:        # attached to every exported metric
      service.name: "raven"
      service.version: "v0.1.0"
```

**Options:**

| Option | Default | Description |
|---|---|---|
| `enabled` | `false` | Enable OpenTelemetry export |
| `endpoint` | `localhost:4317` | OTLP collector endpoint |
| `protocol` | `grpc` | Export protocol: `grpc` or `http` |
| `interval` | `30s` | Metrics export interval |
| `insecure` | `true` | Disable TLS on the OTLP connection |
| `headers` | — | Optional map of headers sent with each OTLP request |
| `resource_attributes` | `service.name=raven`, `service.version=v0.1.0` | Resource attributes attached to exported metrics. Set the service name here — there is no separate `service_name` option |

RAVEN exports the same metrics via OTLP as via Prometheus. Both outputs
can be active simultaneously. RAVEN continues normally if the OTLP
collector is unreachable — export failures are logged but not fatal.
