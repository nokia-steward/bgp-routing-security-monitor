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

## Decisions

| # | Question | Decision |
|---|---|---|
| D1 | How are VRFs named? | A config map from a VRF name to RDs or RD patterns. `global` is reserved for the zero distinguisher. |
| D2 | What does a route show when ROV is turned off for its peer? | A new state, `NotEvaluated`, with its own posture `not-evaluated`, counted apart from `unverified`. |
| D3 | Customers that originate the operator's prefixes from a private ASN | Substitute: validate the route as the configured AS, and say so in the reason. |
| D4 | Default-route rules | Both directions: a default that appears where it must not, and a default that disappears (withdrawn, or the session carrying it went down) where it must be. |
| D5 | Peer-group precedence | First match in list order, like an ACL. Then `validation.aspa-peers` (kept, deprecated). Then the global defaults. |
| D6 | Unknown config keys | Startup error, listing the key. A typo must not silently disable a "must fire" rule. |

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
- `global` is reserved and means distinguisher 0 (peer type global, or a
  Loc-RIB instance with distinguisher 0). It cannot be defined in `vrfs`.
- First match in list order wins. An RD that matches no entry has no VRF
  name. It still shows its RD everywhere, and the metric label is `other`.
- RFC 9069 allows a Loc-RIB instance's distinguisher to be a local value
  rather than the RD. The map matches whatever the router sends; the docs
  say so. Loc-RIB `table_name` is shown but not used for naming.

### Resolution

Resolve `(router, distinguisher) -> vrf name` once per peer instance and
cache it (no hot reload, so the cache never goes stale). Nothing changes
on the per-route hot path except a map lookup where a filter needs it.

### API, CLI, output

- `routeFilter` (`api/filter.go`) gains `vrf` (names, comma-separated,
  including `global`) and `rd` (raw RD). One change covers
  `/api/v1/routes`, `/api/v1/watch`, `raven routes --vrf/--rd` and
  `raven watch --vrf/--rd`.
- There is no RD index. With `vrf`/`rd` alone, the filter scans; combined
  with a prefix it uses the prefix index first. Note the cost in the docs.
- Routes, peers and webhook payloads gain `vrf` (empty when unnamed).
  Webhooks also gain `peer_type`.
- `raven status` adds a by-VRF line for configured VRFs.

### Metrics

- `raven_routes_total` and `raven_route_table_size` gain a `vrf` label.
  Values: each configured name, `global`, and `other`, so cardinality is
  bounded by configuration (36 series today, times VRFs + 2). Series are
  pre-created at startup, as today.
- Other metrics are unchanged. `raven_bmp_peer_state` already has the RD.
- Breaking for dashboards that read raw series. The CHANGELOG says to
  aggregate with `sum without (vrf)`. The lab dashboard gets a VRF variable.

## 2. Peer groups and validation profiles

### Config

```yaml
peer-groups:                       # ordered; first match wins
  - name: dia-customers
    match:
      routers: ["upe-*"]           # sysName or address, glob
      vrfs: [global]
      addresses: ["10.20.0.0/16"]  # address or CIDR, v4 or v6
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

- Within `match`, every dimension given must match; within a dimension,
  any listed value matches. An empty `match` matches every peer (a catch-all).
- Unset settings fall back to the global `validation.*` values.
- `validation.aspa-peers` keeps working, checked after `peer-groups`.
  Startup logs a deprecation notice with the equivalent `peer-groups` entry.
- Group names are referenced from event triggers (`peer_group:`). Unknown
  references are a startup error.

### Identity and matching

- Match on `types.PeerRef{Router, Distinguisher, Addr}` plus the peer ASN,
  not on `(PeerAddr, PeerASN)` as `validation/aspa/select.go` does today.
  The same CE address in two VRFs or on two routers must be able to fall
  into different groups.
- Address matching uses a longest-match prefix lookup per group
  (parse like `config.ParseAllowedRouters`, unmap v4-in-v6, mask).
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
- `vrf`: VRF names, including `global`.
- `peer_group`: peer-group names.
- `router`: sysName or address, glob.
- `peer`: address or CIDR.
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
| 2 | Named VRFs: config, resolution, `vrf`/`rd` filters on API and CLI, `vrf` on output, `vrf` metric label, status line | 1 | M |
| 3 | Peer groups: config, matcher on PeerRef, profiles (rov, aspa, neighbor-role, private-origin-as), `not-evaluated` posture, substitution threaded through Explain/restore/revalidation/what-if, aspa-peers deprecation | 1, 2 | L |
| 4 | Event conditions: `prefix match`, `event`, `vrf`, `peer_group`, `router`, `peer`, `not`, `peer_down` events, webhook `vrf`/`peer_type` | 2, 3 | M |
| 5 | Docs (user guide for VRFs and peer groups, rule cookbook), example config, Grafana VRF variable, a lab scenario that leaks a default into the global table | 1-4 | S |

Each PR keeps `make check` green and adds tests for what it introduces.
Release as v0.6.0 when all five are merged.
