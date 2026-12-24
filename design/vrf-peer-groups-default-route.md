# Design: named VRFs, peer groups, and default-route rules

Status: agreed design, to be built in five PRs (see the end).
Scope: three features for operators who run RAVEN against provider-edge
routers with many customer sessions and several Internet VRFs:

1. Named VRFs: filter routes and watch by VRF, per-VRF metrics.
2. Peer groups: per-peer ROV/ASPA settings, a real "not evaluated" state,
   and validation of private-ASN origins as the operator's own AS.
3. Default-route rules: "a default must never appear in the global table",
   and the inverse, "this VRF must always carry a default", alerted at once.

This builds on a read-only survey of the code (Nov 2026). File references
are relative to `internal/`.

Revised with PR2 (Dec 2026). Where PR2's review changed a decision, this
document says what was decided: the unnamed label (was `other`), one Scope
type, `peers` for the peer-group dimension (was `addresses`), `global` as
distinguisher 0 whatever the peer type, the warning for routers that report
VRF peers as global instance, and VRF on every output that identifies a
route.

## Scope

One type says which part of the network something applies to, in
`internal/scope`:

```go
type Scope struct {
	Routers    []RouterPattern // address or CIDR, or a BMP sysName glob
	VRFs       []string        // configured names, global, unnamed
	RDs        []RDPattern     // raw RD or a glob after the colon
	Peers      []netip.Prefix  // peer address or CIDR
	PeerASNs   []ASNRange      // AS or lo-hi
	PeerGroups []string
}

type Subject struct { // one peer instance, as one router reports it
	Router     netip.Addr
	RouterName string // BMP sysName, "" until Initiation
	VRF        string // configured name, global, or "" when unnamed
	RD         uint64
	PeerType   uint8
	Peer       netip.Addr
	PeerASN    uint32
	PeerGroup  string
}

func (s *Scope) Matches(x Subject) bool
```

Its YAML/API form, `scope.Config`, has the keys `routers`, `vrfs`, `rds`,
`peers`, `asns` and `peer-groups`. Every dimension given must match; within
one, any value matches; an empty scope matches everything.

| User | PR |
|---|---|
| `vrfs[].routers` | 2 |
| `routeFilter` (routes, watch, explain): router, peer, vrf, rd | 2 |
| peers, status, audit, rtr impact filters | 2 |
| `peer-groups[].match` is a `scope.Config` (a group's own `match` may not use `peer-groups`) | 3 |
| triggers `vrf`, `peer_group`, `router`, `peer`: each a one-dimension Scope | 4 |

A new user builds a `Subject` and calls `Matches`; it never adds a
dimension of its own. Loc-RIB routes in PR3 fill `Subject.PeerASN` from the
path; the type does not change.

## Decisions

| # | Question | Decision |
|---|---|---|
| D1 | How are VRFs named? | A config map from a VRF name to RDs or RD patterns. `global` is reserved for the zero distinguisher, whatever the peer type; `unnamed` is reserved for every RD no entry names. |
| D2 | What does a route show when ROV is turned off for its peer? | A new state, `NotEvaluated`, with its own posture `not-evaluated`, counted apart from `unverified`. |
| D3 | Customers that originate the operator's prefixes from a private ASN | Substitute: validate the route as the configured AS, and say so in the reason. |
| D4 | Default-route rules | Both directions: a default that appears where it must not, and a default that disappears (withdrawn, or the session carrying it went down) where it must be. |
| D5 | Peer-group precedence | **Revised after the #154 review; see "D5 revised" below.** Originally: first match in list order, like an ACL; then `validation.aspa-peers` (kept, deprecated); then the global defaults. Now: per-setting resolution across every matching group, and `aspa-peers` before peer groups for the ASPA procedure, not deprecated. |
| D6 | Unknown config keys | Startup error, listing the key. A typo must not silently disable a "must fire" rule. |
| D7 | How are routers, VRFs, peers and peer groups selected? | One scope type, `scope.Scope` (see "Scope"), for route filters, VRF definitions, peer-group `match` and rule conditions. |

### D5 revised (PR3b, after Antoine's #154 review)

The first version of PR3 (#154) built D5 as written. Antoine's review
found two problems, and we changed the decision:

1. **Precedence for the ASPA procedure.** `aspa-peers` names single
   sessions; a peer group may cover a whole VRF. With groups first, a
   `match: {vrfs: [global]}` customer group overrode the `aspa-peers`
   address entry of a transit provider in the same VRF, verifying the
   provider as a customer. The order is now, highest first: `aspa-peers`
   by address (`config-address`), `aspa-peers` by ASN (`config-asn`), peer
   groups (`peer-group`), the BGP Role (`bgp-role`, slot reserved for
   Antoine's #153 part 2), `aspa-default-procedure` (`default`).
2. **First match per peer.** With one profile per peer from the first
   matching group, a group that turns ROV off for a VRF and a later group
   that sets the neighbor-role of some peers in it could not both apply:
   the CE got one or the other. Resolution is now **per setting**: a peer is
   matched against every group, in order, and each setting (rov, aspa,
   neighbor-role; private-origin-as with PR3c) comes from the first
   matching group that sets it, else from `validation.*`. Which group
   supplied each setting is kept and shown (`peer_groups` on routes,
   provenance in `raven explain`).
3. **The `aspa-peers` deprecation is dropped.** It is not superseded:
   it stays the way to name single sessions, above peer groups.

Startup warns about a group that can never supply a setting (it sets none,
or an earlier group covering every peer it matches already sets each of
its settings), and logs how many groups set each setting.

## 1. Named VRFs

### Config

```yaml
vrfs:
  - name: internet-mobile
    rds: ["65000:100", "65000:1*"]   # exact RD, or a pattern
    routers: ["pe-*"]                # optional: only these routers (sysName or address, glob)
  - name: internet-residential
    rds: ["65000:200"]
```

- RD syntax is what `types.FormatRD` prints (`ASN:n`, `IPv4:n`, `ASN4L:n`).
  A pattern is a glob on that text (`*` and `?`). Patterns are validated at
  startup: each must be a well-formed RD with wildcards only in the value part.
- `global` is reserved and means distinguisher 0, whatever the peer type.
  `RouteKey`, `PeerRef` and `Withdrawal` carry the distinguisher but not the
  peer type, so the rule needs nothing they lack. It cannot be defined in
  `vrfs`.
- `unnamed` is reserved too. First match in list order wins. An RD that
  matches no entry has no VRF name: it still shows its RD everywhere (the
  `vrf` field is `""`, the table VRF column shows the RD), and the `vrf`
  filter value and metric label for it is `unnamed`.
- VRF names have no `:`, so a name never reads as an RD.
- A `routers` sysName pattern applies once the router's BMP Initiation has
  been seen; address and CIDR patterns always apply.
- RFC 9069 allows a Loc-RIB instance's distinguisher to be a local value
  rather than the RD. The map matches whatever the router sends; the docs
  say so. Loc-RIB `table_name` is shown but not used for naming.

### Resolution

Resolve `(router, distinguisher) -> vrf name` once per peer instance and
cache it (`vrf.Resolver`). There is no hot reload; a router's entries are
dropped when its BMP Initiation arrives, so a sysName that arrives or
changes after a lookup (routes restored from a snapshot, a renamed router)
applies from then on. Nothing changes on the per-route hot path except a
map lookup where a filter, an output or the metrics need it.

### Routers that report VRF peers as global instance

The split depends on the router's per-peer header. FRR 10.2.5 sends the
VRF's RD only for a VRF's Loc-RIB instance (and only with `rd vpn export`;
otherwise `0:<kernel vrf id>`), and peer type global with distinguisher 0
for every BGP peer's Adj-RIB-In, a VRF's included; it also needs one BMP
session per BGP instance. Such VRF Adj-RIB-In routes count as `global`.
`raven serve` logs a WARN once per BMP session that sends a VRF Loc-RIB
(non-zero RD) and global-instance Adj-RIB-In routes with no RD-instance
peer. A router that sends RD-instance peers is not warned about. The docs
tell FRR users to monitor VRFs through their Loc-RIB.

RAVEN accepts one BMP session per router source address (a new one
supersedes the old), so two FRR targets from one address replace each
other. That limit is tracked apart and out of this design's PRs.

### API, CLI, output

- `routeFilter` (`api/filter.go`) holds a Scope: `vrf` (names,
  comma-separated or repeated, including `global` and `unnamed`), `rd` (raw
  RDs or patterns), `router` (address, CIDR or sysName glob) and `peer`
  (address or CIDR). One change covers `/api/v1/routes`, `/api/v1/watch`,
  `/api/v1/routes/explain` and their commands. `/api/v1/peers`,
  `/api/v1/status` and `/api/v1/audit` take the same parameters (audit:
  `vrf` and `rd`); `/api/v1/rtr/impact` takes `vrf`, which limits
  `by_peer`. An unknown VRF name is a 400 listing the known ones.
- There is no RD index. With `vrf`/`rd` alone, the filter scans; combined
  with a prefix it uses the prefix index first. Measured in PR2 on a
  synthetic 1M-route table: selecting `vrf=global` (600k routes) takes
  about 0.15 s against 0.03 s for the bare scan, and the whole answer
  (2.5–4.5 s) is no slower than listing the same routes without the filter,
  since encoding dominates. Under the 1 s bar, so no index.
- Every output that identifies a route or peer gains `vrf` (always
  present; `""` when unnamed, with `peer_distinguisher` giving the RD):
  routes, watch events, explain's `route`, peers, audit peer rows, rtr
  impact `by_peer` (which now keys peers by distinguisher too, fixing a
  merge across VRFs), events (`Event.VRF`) and webhook payloads, which also
  gain `peer_type`, in PR2. Tables have a VRF column: the name, or the raw
  RD when unnamed; `raven watch` lines name router and VRF.
- `raven status` adds a by-VRF section (configured VRFs, `global`,
  `unnamed`); rtr impact adds `by_vrf`.

### Metrics

- `raven_routes_total` and `raven_route_table_size` gain a `vrf` label.
  Values: each configured name, `global`, and `unnamed`, so cardinality is
  bounded by configuration (36 series today, times VRFs + 2). Series are
  pre-created at startup, as today. The OTel `raven.peer.routes` gets a
  `vrf` attribute with the same values.
- Other metrics are unchanged. `raven_bmp_peer_state` already has the RD.
- Breaking for dashboards that read raw series. The CHANGELOG says to
  aggregate with `sum without (vrf)`. The lab dashboard gets a VRF variable.

## 2. Peer groups and validation profiles

### Config

(As revised: each setting from the first matching group that sets it; see
"D5 revised". `private-origin-as` comes with PR3c.)

```yaml
peer-groups:                       # ordered; per setting, first group that sets it
  - name: dia-customers
    match:
      routers: ["upe-*"]           # sysName or address, glob
      vrfs: [global]
      peers: ["10.20.0.0/16"]      # address or CIDR, v4 or v6
      asns: [64512-65534]          # single ASN or range
    rov: true
    aspa: true
    neighbor-role: customer        # as in aspa-peers
    private-origin-as: 65000       # see "Origin substitution"
  - name: vpn-default-only
    match:
      vrfs: [internet-mobile]
    rov: false
    aspa: false
```

- `match` is a `scope.Config` (see "Scope"): every dimension given must
  match; within a dimension, any listed value matches. An empty `match`
  matches every peer (a catch-all). `peer-groups` inside a group's own
  `match` is a startup error.
- Unset settings fall through to later matching groups, then to the global
  `validation.*` values.
- `validation.aspa-peers` keeps working, checked before `peer-groups` for
  the ASPA procedure, and is not deprecated (D5 revised).
- Group names are referenced from event triggers (`peer_group:`). Unknown
  references are a startup error.

### Identity and matching

- Match on `types.PeerRef{Router, Distinguisher, Addr}` plus the peer ASN,
  not on `(PeerAddr, PeerASN)` as `validation/aspa/select.go` does today.
  The same CE address in two VRFs or on two routers must be able to fall
  into different groups.
- Peer matching parses like `scope.ParsePeer` (unmap v4-in-v6, mask).
- Resolve once per peer instance and cache the resulting profile.
- Loc-RIB routes have no neighbor address. They match on router, VRF and,
  for `asns`, the neighbor AS taken from the path as `SelectASN` does
  (leading copies of the router's own AS removed). This is per route, not
  per peer; cache per (instance, neighbor AS).

### The `NotEvaluated` state

- Add `ROVNotEvaluated` and `ASPANotEvaluated`, and make `NotEvaluated` the
  zero value of both types, so a route that was never validated can't read
  as Valid (today the zero value of both is Valid: `types/route.go:521`, `:619`).
  Check the snapshot reader (`snapshot/reader.go:186`), the proto and the API
  for anything that depends on the numeric values.
- Posture, from the evaluated parts only:
  - ROV and ASPA both not evaluated: `not-evaluated`.
  - ROV not evaluated, ASPA Invalid: `path-suspect` (a leak still shows).
  - ROV not evaluated, ASPA anything else: `not-evaluated`.
  - ROV evaluated, ASPA not evaluated: as if ASPA were Unknown
    (`origin-only`, `unverified` or `origin-invalid`); the route's ASPA
    state still says `NotEvaluated`.
- `not-evaluated` joins the fixed posture label set (metrics, events,
  status order, API, CLI). Route-count code no longer treats posture `""`
  as unverified.
- Fix: `validation.rov: false` today skips ASPA too (`server/server.go:901`).
  It should mean ROV `NotEvaluated` with ASPA still run.

### Origin substitution

- Applies only when the route's origin comes from the path (`OriginSource`
  FromPath) and is a private ASN (64512-65534 or 4200000000-4294967294),
  and the peer's profile sets `private-origin-as`.
- Done in `rov.classify`, the one place origin and VRPs meet, through a
  per-route profile argument. New `OriginSource`: `Substituted`.
- The reason names both: "origin AS64512 is private; validated as AS65000
  per peer group dia-customers".
- `Route.OriginAS()` stays raw. It feeds the origin index, `origin_asn`,
  the ASN trigger, webhooks, what-if and audit. The API adds
  `validated_origin_asn` when it differs.
- The same profile must reach every place that re-derives ROV:
  `rov.Explain` (called per listed route in `api/api.go:647`),
  `Engine.RestoreROVReason` (`validation/engine.go:420`), revalidation, and
  what-if. A test checks that ingest, Explain, restore and revalidation agree.
- ASPA is not substituted. A one-AS private path verifies trivially, and
  no ASPA exists for private ASes. Documented.

## 3. Event engine: conditions and default-route rules

### New and changed triggers

- `prefix` gains `match: exact|longer` (default `longer`, today's behaviour,
  where `0.0.0.0/0` matches every IPv4 route).
- `event`: `announce` (new_route), `update` (attribute or posture change),
  `withdraw` (route_withdraw), `peer_down`.
- `vrf`: VRF names, including `global` and `unnamed`.
- `peer_group`: peer-group names.
- `router`: sysName glob, address or CIDR.
- `peer`: address or CIDR.
- Each of these four decodes to a one-dimension `scope.Scope` and matches
  with `Scope.Matches` on the event's route (its `Event.VRF` from PR2).
- `compound` gains `operator: not` (one sub-trigger).

### Peer down

Withdraw-all (Peer Down, session end) emits no per-route events today
(`server/server.go:860-886`). Add one `peer_down` event per peer instance,
carrying router, peer, RD, VRF, peer group, peer type and the number of
routes removed. Route conditions (`prefix`, `rib`) don't apply to it. The
"VRF must carry a default" rule pairs a `withdraw` rule with a `peer_down`
rule for the same VRF, so the alert says which of the two happened.

### Delivery

- `Engine.Emit` drops an event when its 1,000-slot queue is full, with a
  log line and no metric (`events/engine.go:97`). During a router's initial
  dump, every route emits an event, so a default-route event can be lost.
- Fix: evaluate triggers before enqueueing and queue only events that
  match at least one rule with actions. Matching is cheap and the queue
  then holds only what will fire. Add
  `raven_events_dropped_total{reason}` for anything still dropped.
- The RTR bulk guard only holds RTR-sourced events. With `match: exact`,
  a default-route rule no longer counts every RTR change towards it.

### Example rules (go in the docs)

```yaml
events:
  rules:
    - name: default-in-global-table
      trigger:
        type: compound
        operator: and
        triggers:
          - { type: prefix, prefixes: ["0.0.0.0/0", "::/0"], match: exact }
          - { type: vrf, vrfs: [global] }
          - { type: event, events: [announce] }
      actions:
        - { type: webhook, url: "https://hooks.example.com/raven" }
    - name: default-withdrawn-from-vrf
      trigger:
        type: compound
        operator: and
        triggers:
          - { type: prefix, prefixes: ["0.0.0.0/0", "::/0"], match: exact }
          - { type: vrf, vrfs: [internet-mobile] }
          - { type: event, events: [withdraw] }
      actions:
        - { type: webhook, url: "https://hooks.example.com/raven" }
    - name: vrf-session-down
      trigger:
        type: compound
        operator: and
        triggers:
          - { type: vrf, vrfs: [internet-mobile] }
          - { type: event, events: [peer_down] }
      actions:
        - { type: webhook, url: "https://hooks.example.com/raven" }
```

No cooldown on these: each occurrence alerts.

## 4. Config strictness

- `viper.Unmarshal` ignores unknown keys (`config/config.go:457`). Switch
  to strict decoding (`ErrorUnused`) and fail at startup naming the key.
- Check every config in the repo (`raven.yaml`, `lab/`, docs examples) and
  the production configs before release; the CHANGELOG lists this under
  Upgrading.

## Build order

| PR | Content | Depends on | Size |
|---|---|---|---|
| 1 | Foundations: strict config (D6); event pre-matching and `raven_events_dropped_total`; `NotEvaluated` as the zero value of ROV/ASPA state, without new config yet; `validation.rov: false` no longer skips ASPA | none | M |
| 2 | Named VRFs: Scope type, config, resolution, `vrf`/`rd` filters on API and CLI, `vrf` on every output (routes, watch, explain, peers, audit, rtr impact, events, webhooks with `peer_type`), `vrf` metric label, status line, VRF-split warning | 1 | M |
| 3 | Split after review (#154) into: 3a posture foundations (one posture list, `not-evaluated`, `pending`); 3b peer groups (config, matcher on PeerRef, per-setting resolution of rov, aspa, neighbor-role with provenance, precedence per D5 revised, `peer_groups` on routes and in explain, startup checks); 3c private-origin-as (substitution threaded through Explain/restore/revalidation/what-if). No aspa-peers deprecation | 1, 2 | L |
| 4 | Event conditions: `prefix match`, `event`, `vrf`, `peer_group`, `router`, `peer`, `not`, `peer_down` events | 2, 3 | M |
| 5 | Docs (peer groups, rule cookbook; the VRF guide came with PR2), example config, Grafana VRF variable, a lab scenario that leaks a default into the global table (on a lab VRF node added in its own PR before this one) | 1-4 | S |

Each PR keeps `make check` green and adds tests for what it introduces.
Release as v0.6.0 when all five are merged.
