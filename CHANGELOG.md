# Changelog

All notable changes to RAVEN are recorded here.

## Unreleased

### Upgrading

What a v0.5.0 user meets on upgrade. Each item is explained in full in
the entries below.

- New optional `peer-groups` config (see Added). Without it nothing
  changes. Routes gain a `peer_groups` field in `/api/v1/routes`,
  `/api/v1/watch` and `raven routes --format json` (omitted when a peer
  matches no group), `raven routes --format wide` a last column
  `PEER GROUPS`, `raven explain --format json` a `settings` object, and
  `aspa_procedure_source` and the `source` label of
  `raven_aspa_validations_total` a value `peer-group`. Consumers must accept
  the new value.
- `validation.aspa-default-procedure: auto` now takes the procedure from the
  session's BGP Roles (RFC 9234); it always selected `upstream` before.
  Routes from a neighbor whose role is provider are verified downstream and
  can go from `Invalid` to `Valid` or `Unknown`, and the neighbor-AS check
  applies to sessions with a role, except to a route server.
  `aspa_procedure_source` and the `source` label of
  `raven_aspa_validations_total` have a value `bgp-role`, which consumers
  must accept. `upstream` and `downstream` do not change (see Added).
- `raven serve` no longer starts on a config with a key it does not know: a
  misspelt key, or one left over from an older release. Run
  `raven config check --config <file>` against every config before
  upgrading; it lists each unknown key with its line, and exits non-zero.
- With `validation.rov: false` or `validation.aspa: false`, the ROV or ASPA
  state of a route is now `NotEvaluated`. Consumers of `/api/v1/routes`,
  `/api/v1/watch`, `raven routes --format json`, `raven watch` output,
  webhook payloads and snapshots that only expect the earlier values must
  accept it (see Changed).
- Two new posture values, `not-evaluated` (ROV switched off, no leak) and
  `pending` (a route not validated yet), in `/api/v1/routes`,
  `/api/v1/watch`, `/api/v1/status` `by_posture`, `raven routes`,
  `raven status` and `raven audit` output, `raven_routes_total{posture}`
  and `raven_adj_rib_out_routes_total{posture}`, and the posture `from` and
  `to` of `/api/v1/rtr/impact` (`schema/rtr-impact.v1.json`).
  `not-evaluated` is also in webhook payloads, `raven watch` and snapshots;
  `pending` never is (no event has it, and it is never stored). Consumers
  must accept both. With `validation.rov: false`, routes that were
  `unverified` or `path-only` are now `not-evaluated`. A route not
  validated yet now counts as `pending` where it counted as `unverified`.
  `raven status` lists postures in the canonical order, `origin-only`
  before `path-only` (see Added and Changed).
- `raven check stealthy` has a new RIB state, `UNCHECKED`, for a route
  RPKI did not check (`not-evaluated` or `pending`), which read as `CLEAN`;
  a `secured` or `path-only` route now reads as `CLEAN` where it read as
  `SUSPICIOUS`. Only the `RIB state` line and `rib_state` in the JSON
  change: the verdict and the exit code do not depend on them (see Changed
  and Fixed).
- New alerts RavenEventsDropped and RavenRTRDivergenceFilesNotWritten in
  `deploy/prometheus/raven-alerts.yml`; reload the rules.
- `raven rtr monitor` NDJSON gains fields within `schema_version` 1: `sync`
  records carry `session_id` and `update_id`, and `anomaly`, `stale`,
  `stale_resolved` and `data_regressed` records carry `update_id`. Consumers
  must already ignore unknown fields; one that validates against a copy of
  `schema/rtr-monitor-ndjson.v1.json` should take the updated file (see
  Added).
- Adj-RIB-In routes from FRR 10.2 routers can change ASPA state on upgrade,
  most from `Invalid` to `Valid` or `Unknown`, and with them posture, from
  path-suspect to secured, origin-only or unverified: RAVEN no longer
  verifies the router's own AS that FRR puts first (see Fixed).
- With an `approval_webhook`, `raven flowspec toggle` now asks for approval
  before a dry-run rule goes live, so the endpoint gets a second request for
  the same `key`, with `dry_run: false`. A rule whose toggle is not approved
  stays in dry-run (see Fixed).
- `raven_routes_total` and `raven_route_table_size` have a `vrf` label
  (configured VRF names, `global`, `unnamed`). Dashboards and alerts that
  read raw series, without `sum`, now see one series per VRF: aggregate with
  `sum without (vrf) (...)` (see Added).
- Route tables in `raven routes`, `peers`, `status`, `audit` and
  `rtr impact` have a `VRF` column, and the RD moved out of the peer column
  into it; `raven watch` lines gain `router:` and `vrf:`. Scripts that parse
  the table output by column position need updating; the JSON only gains
  fields.
- `deploy/prometheus/raven-alerts.yml` no longer filters address and port
  router labels in the BMP alerts. Upgrade RAVEN before you load the new
  rules (see Fixed).
- Event rules: existing rules fire as before; `prefix` keeps matching
  longer prefixes unless a rule says `match: exact`, and no existing
  trigger matches the new `peer_down` events, `source: bmp` included.
  Webhook payloads gain `router_name` and `peer_groups` when known, and a
  rule with the new `event: [peer_down]` condition sends a new `type`,
  `peer_down`, with a `peer_down` object; consumers must accept the new
  fields and type (see Added).
- A trigger key that the trigger's type does not read, which used to be
  ignored, now stops `raven serve` from starting and fails
  `raven config check`, naming the rule, the trigger type and the key:
  `postures` on a `prefix` trigger, `asn_match` on `protected_asn`,
  `match` on anything but `prefix`, and so on. So does an unknown trigger
  type, which `raven config check` used to pass. Run `raven config check`
  against every config before upgrading (see Added).

### Added
- Named VRFs (see the [Named VRFs](docs/user-guide/vrfs.md) guide):
  - **config:** `vrfs`, an ordered list of a name, RDs or RD patterns, and
    optionally the routers it applies to (address, CIDR or sysName glob;
    sysName patterns apply once the router's BMP Initiation has been seen).
    A VRF comes from the BMP per-peer header's distinguisher: 0 is always
    `global`, and an RD no entry names keeps its raw RD and counts as
    `unnamed`. Nothing is dropped or merged.
  - **filters:** `--vrf` and `--rd` (API `vrf` and `rd`) on `raven routes`,
    `watch`, `explain`, `peers`, `status` and `audit`; `--vrf` on
    `raven rtr impact` limits `by_peer`. An unknown VRF name is refused with
    the known ones. `--router` also takes a CIDR or a sysName glob.
  - **output:** `vrf` on routes, watch events, explain, peers, audit peer
    rows, rtr impact `by_peer`, and webhook payloads, which also gain
    `peer_type`; `route_table.by_vrf` in `/api/v1/status` and a by-VRF
    section in `raven status`; `impact.by_vrf` in `/api/v1/rtr/impact`
    (additive within `schema/rtr-impact.v1.json`).
  - **metrics:** a `vrf` label on `raven_routes_total` and
    `raven_route_table_size`, bounded by config; a `vrf` attribute on the
    OpenTelemetry `raven.peer.routes`.
  - **warning:** `raven serve` logs a WARN, once per BMP session, when a
    session sends a VRF Loc-RIB with a non-zero RD and global-instance
    Adj-RIB-In routes but no RD-instance peer: the pattern of a router that
    reports VRF peers as global instance, as FRR 10.2.5 does, whose VRF
    Adj-RIB-In routes then count as `global`.
- RTR update impact: `raven rtr impact` and `GET /api/v1/rtr/impact` show,
  for each RTR update `raven serve` applied (an End of Data with a new
  serial, or a full sync: reconnect, Cache Reset, self-healing resync), what
  it changed and which routes it moved:
  - **records:** the VRPs announced and withdrawn and the ASPA records
    added, changed and removed at the update's cache (as provider diffs),
    with totals and `data_fingerprint_from` / `_to`;
  - **masked:** changes another cache's data covered, so that no route moved
    (a cross-cache divergence);
  - **impact:** the routes whose ROV state, ASPA state or posture changed,
    by transition and class (`coverage_lost`, `newly_invalid`,
    `coverage_gained`, `invalid_cleared`), the records that moved the most
    routes, by router and peer, and the top prefixes and origin ASNs.
  A full sync is reported against the state before it. The last
  `rtr.impact.history` updates (default 256) are kept in memory. Format:
  `schema/rtr-impact.v1.json`. Design: `design/rtr-impact.md`.
- Event `rtr_update_impact` (trigger thresholds `min_coverage_lost`,
  `min_newly_invalid`, `min_routes_changed`, `min_masked`, `full_syncs`;
  provisional defaults 10, 10, off, off, true). Notification actions only.
- Metrics `raven_rtr_updates_total`, `raven_rtr_update_records_total`,
  `raven_rtr_update_masked_records_total`,
  `raven_rtr_update_route_transitions_total`,
  `raven_rtr_update_route_classes_total` and
  `raven_rtr_update_routes_changed`, labelled `cache`.
- `update_ids` on `rtr_update_impact`, `rtr_bulk_change`, `rtr_stale` and
  `rtr_data_regressed` events (webhook and log). `raven rtr monitor`'s
  NDJSON `sync` records gain `session_id` and `update_id`, and `anomaly`,
  `stale`, `stale_resolved` and `data_regressed` records gain `update_id`
  (additive; schema_version stays 1). The same update has the same ID in
  both tools.
- `raven explain --prefix <p>` and `GET /api/v1/routes/explain` say why each
  route with a prefix has its ROV state, ASPA state and posture:
  - **ROV:** the covering VRPs, each matched or not and why, and the
    deciding VRP;
  - **ASPA:** the AS_PATH as received and as verified, the procedure and
    where it came from, every hop with the customer's providers, the
    failing hop, the ramps and the ASPA gaps;
  - **posture:** the matrix row;
  - **provenance:** the RTR cache that supplied each deciding record, with
    its serial and data age;
  - **hints:** for example a default ASPA procedure on what may be a
    provider session.

  Routes are validated again against the current data, and a stored
  annotation that differs is shown. Attribution is exact: the published VRP
  index now carries each VRP's owner mask: about 29 MiB more heap for 1.04M
  VRPs (the index grows from 108 to 137 MiB).

- `raven config check` checks a config file the way `raven serve` loads it,
  without starting the daemon: it prints every unknown key as
  `file:line:column: path: unknown key`, then the first invalid value, and
  exits 1 if `raven serve` would not start (or there is no config file),
  0 with `file: OK` otherwise. `RAVEN_*` environment variables apply, as
  for `raven serve`. See "Unknown keys and `raven config check`" in the
  configuration guide.
- `raven_events_dropped_total{reason}` counts events that matched an event
  rule with an action but were dropped before the rule ran; the one reason
  is `queue_full`. Before, a dropped event was only logged. The
  RavenEventsDropped alert (warning, no job selector) fires when it
  increases, with promtool tests and an entry in `deploy/README.md`: a
  dropped event can be a must-fire alert that never went out.
- `deploy/` holds the files for running RAVEN under systemd with alerting: `raven.service` with `GOMEMLIMIT` and `GODEBUG=disablethp=1` drop-ins, loopback-only `prometheus.service` and `alertmanager.service`, an example `prometheus.yml` and `alertmanager.yml`, and Prometheus alert rules (`raven-alerts.yml`) for RAVEN down, RTR sessions down, stalled, stale and expired, BMP sessions down or up with nothing ingested, memory near or growing towards `GOMEMLIMIT`, and dropped watch events. The rules have promtool unit tests, run by `make alerts` (skipped without promtool) and by a CI job with promtool from two pinned, checksum-verified Prometheus releases (3.16.0 and 2.53.5 LTS). The `raven_*` selectors match any scrape job; RavenDown and the memory alerts select `job="raven"`, since `up`, `process_*` and `go_gc_*` come from every Go exporter. Releases attach `deploy/` as `raven-deploy-<tag>.tar.gz`. `deploy/README.md` says what to do first for each alert.
- `raven rtr monitor --divergence-dir <dir>` writes the items a cache
  disagrees with the other caches on to a JSON file in that directory, where
  a `divergence` record names at most 20: when a divergence episode opens,
  when a cache returns to earlier data (`data_regressed`), and for every
  compared cache each time the monitor gets SIGUSR1. The items are in the
  format of the record's samples, each with `first_seen` and `settled`, one
  a line, after a metadata block; differences still inside the settle window
  are listed too. A file lists at most `--divergence-max-items` items
  (default 100,000, about 25 MB; 0 for no cap), taken from each kind in
  turn; its metadata counts all of them (`total`, `truncated`) and carries
  the cache's `data_fingerprint`. A `data_regressed` list is made only once
  the comparison holds the data of that sync. The files are written by a
  goroutine of their own, from a queue of 16, so a slow disk does not hold
  an RTR session up, and a file that cannot be written is a warning. The
  `divergence` record gains `items_file`, the file's name: additive to
  NDJSON schema version 1.
- `raven rtr monitor --divergence-keep <duration>` removes the
  `--divergence-dir` files last modified longer ago than that, at startup
  and then every tenth of the duration (at least a minute and at most an
  hour apart); off by default. At startup the monitor also removes the
  temporary files that a run stopped mid-write left there. It removes only
  regular files with its own names, so each monitor needs a directory of
  its own. With `--prometheus`,
  `raven_rtr_divergence_files_total{cache,reason,result}` counts each list
  as `written`, `failed` or `dropped`, exported at 0 from startup, and the
  RavenRTRDivergenceFilesNotWritten alert (warning) fires when one is not
  written, with promtool tests and an entry in `deploy/README.md`.
- `raven rtr dump` writes the VRPs and ASPAs that an RTR cache serves at its first complete sync as JSON, in the layout of Routinator's `json` output, sorted and without duplicates, so that two caches compare with a plain diff. The metadata has the cache, the session ID, the serial, the RTR version, the time and the `data_fingerprint` of the monitor's telemetry; below RTR version 2 the `aspas` list is left out and the metadata says that ASPAs were unavailable.
- The flowspec approval webhook gets the `router_id` and the `rib` of the route
  that triggered the rule, as webhook actions do, and `dry_run`: `false` when
  an approval injects the rule into GoBGP.
- BGP Roles (RFC 9234): RAVEN reads the role each side of a BGP session announced in its OPEN, from the BMP Peer Up, and shows it in `raven peers`, in `/api/v1/peers` (`local_role`, `remote_role`) and in the `BMP peer up` log line.
- ASPA procedure from BGP Roles, with `validation.aspa-default-procedure: auto` ([#153](https://github.com/nokia-steward/bgp-routing-security-monitor/issues/153)):
  - **Procedure:** where no `aspa-peers` entry or peer group gives a peer's `neighbor-role`, its session's BGP Roles do: `downstream` for a provider, `upstream` for a customer, peer, route server client or route server (without the neighbor-AS check), and for a session without roles. The monitored router's own role decides when it announced one, else the neighbor's, except that a neighbor is not taken for a provider on its word alone. iBGP sessions and Loc-RIB routes have no BGP Role. `raven explain` says which applied. See [`auto`](docs/user-guide/configuration.md#aspa-auto).
  - **Mismatch:** when the configured `neighbor-role` of a peer is not the one its BGP Roles give, whatever the default procedure, RAVEN logs a WARN once per session, `raven peers` has a `ROLE MISMATCH` column and `/api/v1/peers` a `role_mismatch` object. The configured role still applies.
  - **Metrics:** gauges `raven_bgp_role_sessions{router,state}` and `raven_bgp_role_mismatch{router,configured,negotiated}`.
  - **Snapshots:** routes keep their neighbor's role (`neighbor_role`), so routes restored after a restart keep the procedure it gives; the neighbor-AS check resumes once the router sends them again. The snapshot format version does not change: older snapshots still load, without roles.
- Posture `not-evaluated`: ROV was not run (the ROV state
  [`NotEvaluated`](#changed), with `validation.rov: false`) and ASPA found
  no leak. It is a config choice, so it is counted apart from `unverified`,
  which means RPKI was checked and covers nothing. A leak (ASPA `Invalid`)
  is still `path-suspect`, with ROV read as `NotFound`. `raven explain`
  shows it as matrix row 8. See
  [Security Postures](docs/user-guide/security-postures.md#not-evaluated).
- Posture `pending`: a route not validated yet. It is never stored on a
  route; a route with no posture yet is shown and counted as `pending`
  (`/api/v1/routes`, `--posture pending`, `raven status`, `raven audit`,
  `raven_routes_total`). Posture rules (`posture`, `posture_change`) refuse
  it, since no event has it: a route is validated before its event.
  `raven_route_posture_changes_total` has no `pending` series. See
  [Security Postures](docs/user-guide/security-postures.md#pending).
- One ordered list of postures, best to worst (secured, origin-only,
  path-only, unverified, not-evaluated, pending, path-suspect,
  origin-invalid), in `internal/types`: metric label values, `raven status`
  and `raven audit` order, the values posture rules accept, the audit's
  worst posture and `raven check stealthy`'s RIB states all come from it,
  and tests fail when a posture is missing from it or from
  `schema/rtr-impact.v1.json`.
- Peer groups (`peer-groups`, see
  [Peer Groups](docs/user-guide/configuration.md#peer-groups)): `rov`,
  `aspa` and `neighbor-role` per BMP peer, for the peers each group's
  `match` covers (routers, VRFs, RDs, peer addresses, peer ASNs; Loc-RIB
  routes match on the neighbor AS of their path).
  - **Resolution:** a peer is matched against every group, in order, and
    each setting comes from the first matching group that sets it, else
    from `validation.*`. A group can turn ROV off for a VRF and a later one
    set the neighbor-role of some of its peers.
  - **Precedence for the ASPA procedure**, highest first: `aspa-peers` by
    address, `aspa-peers` by ASN, the peer groups' `neighbor-role`, the BGP
    Role (with `auto`), `aspa-default-procedure`. `aspa-peers` stays fully
    supported.
  - **ROV or ASPA off by a group** gives `NotEvaluated` as
    `validation.rov: false` or `validation.aspa: false` do, so the
    posture
    [`not-evaluated`](docs/user-guide/security-postures.md#not-evaluated)
    can now come from a peer group. `aspa: true` in a group with
    `validation.aspa: false` verifies that group's routes once an RTR cache
    syncs at version 2.
  - **Visibility:** `peer_groups` on routes (`/api/v1/routes`,
    `/api/v1/watch`, `raven routes` JSON and `--format wide`), and
    `settings` in `raven explain`: the groups matched and where `rov`,
    `aspa` and `neighbor-role` each came from (a group, an `aspa-peers`
    entry, or `validation.*`).
  - **Startup:** an INFO line with the number of groups and how many set
    each setting, and a WARN for a group that can never supply a setting
    (it sets none, or an earlier group covering every peer it matches
    already sets each of its settings). `raven config check` prints the
    same warnings and still exits 0 (`file: OK, N warnings`). Invalid
    names, malformed matches, undefined VRFs and unknown roles are startup
    errors.
- Event rule conditions (see
  [Rule Conditions](docs/user-guide/active-response.md#rule-conditions)):
  - **`prefix`:** `prefixes`, a list, beside `prefix`; and `match: exact`,
    which matches the listed prefixes only, so `0.0.0.0/0` and `::/0` match
    just the default routes. `match: longer`, the default, is the earlier
    behaviour.
  - **`event`:** `events: [announce, update, withdraw, peer_down]`, for
    `new_route`, `posture_change`, `route_withdraw` and `peer_down`. An
    unknown name is a configuration error.
  - **`vrf`, `peer_group`, `router`, `peer`:** keep a rule to VRFs
    (configured names, `global`, `unnamed`), peer groups (a peer in several
    matches any of them), routers (address, CIDR or sysName glob) or BGP
    peers (address or CIDR), on route and `peer_down` events. A `vrf` or
    `peer_group` name that is not configured stops `raven serve` from
    starting, and fails `raven config check`.
  - **`compound` `operator: not`**, with exactly one sub-trigger. It matches
    the events its sub-trigger applies to and does not match: `not` around
    a route condition never matches a `peer_down` or RTR cache event.
- `peer_down` events (see
  [Peer Down Events](docs/user-guide/active-response.md#peer-down)): one
  per BMP peer instance when a BMP Peer Down, or the end of the BMP session
  that owned its routes, withdraws them all, where no per-route event is
  sent. They carry the router and its sysName, the peer, its AS, RD, VRF,
  BMP peer type and peer groups, the cause (`peer_down`, `session_end` or
  `session_superseded`)
  and the number of routes removed, Adj-RIB-Out not counted. The end of a
  session a newer one from the same router superseded gives one, with cause
  `session_superseded`, for each instance that still had routes it owned;
  an instance whose routes all moved to the new session gets none. A
  Loc-RIB instance gets one; an Adj-RIB-Out-only instance gets none. They go
  out as the withdrawal is applied, reach notification actions only, and
  the RTR bulk guard never holds them. Route conditions (`prefix`, `rib`,
  postures, `asn`, `protected_asn`) and `source` never match them.
- Trigger keys are checked per trigger type: a key only other types read
  (`vrfs` on a `prefix` trigger, `match: exact` on a `vrf` trigger) is a
  startup error, at any depth of compound triggers, naming the rule, the
  trigger type and the key. Action keys are not checked per action type.
- Webhook payloads gain `router_name` (the router's BMP sysName) and
  `peer_groups` (the peer's groups), each when known, and on `peer_down`
  events a `peer_down` object with `cause` and `routes_removed`. The `log`
  action logs the same. The [Default-route rules](docs/user-guide/active-response.md#default-route-rules)
  section shows the three rules for a default route that appears in the
  global table or disappears from a VRF.

- Private origins: peer-group settings `private-origin-as` (a public AS:
  what routes with a private origin are announced as once the border
  routers remove private ASes) and `private-origin-mode` (`nearest-public`,
  the default, or `all-private`, to match how the routers remove them),
  each resolved per setting like the other peer-group settings. A route
  whose origin AS is private (RFC 6996) is validated as: in
  `nearest-public`, the nearest AS that is not private, walking from the
  origin end, or `private-origin-as` if the whole path is private; in
  `all-private`, `private-origin-as` if the whole path is private, else its
  own origin. So `64496 65001` is checked as AS64496, not hidden as the
  operator's AS. `rov_reason` says what was done, `validated_origin` in
  `/api/v1/routes`, `/api/v1/watch` and `raven routes --format json` gives
  the AS (omitted when nothing was replaced), and `raven explain` shows
  both settings with where they came from and the AS validated as. A
  change of validated origin alone is a route change (revalidation, watch,
  events). A mode set with no `private-origin-as` in any group is a startup
  and `raven config check` WARN. See
  [Private origins](docs/user-guide/configuration.md#private-origins).

### Changed
- Each route takes about 130 bytes less (8%), and a full revalidation is about 15% faster.
- SIGUSR1 no longer ends `raven rtr monitor` (Go's default). With several
  caches and `--divergence-dir` it lists every compared cache's differences
  (see Added); otherwise, or while the lists of an earlier SIGUSR1 are
  still being written, it is answered with a log line.
- Unknown config keys are a startup error. `raven serve` (and `raven check
  global`) used to ignore them, so a typo left a setting at its default or
  silently disabled an event rule. Now they stop with every unknown key at
  once, each with its file, line and path:
  `raven.yaml:9:7: rtr.caches[0].preferance`. Keys still match ignoring
  case, and the keys under `headers` and `resource_attributes` are
  free-form. Client commands (`raven routes`, `raven status`, ...) still
  accept a config with unknown keys. A key that exists but means nothing
  for its trigger or action type is not reported yet. Environment variables
  that are not RAVEN keys are not checked.
- A route's ROV and ASPA state can now be `NotEvaluated`, the new zero
  value of both: ROV with `validation.rov: false` (`rov_reason`
  `ROV disabled`), ASPA with `validation.aspa: false` (`aspa_reason`
  `ASPA disabled`, where the state used to be `Unknown`). It appears in the
  `rov` and `aspa` fields of `/api/v1/routes`, `/api/v1/watch` and
  the line-per-event output of `raven watch`, `raven routes` (table, `wide`
  and `--format json`), webhook payloads (`rov_state`, `aspa_state`) and
  snapshots. Third-party
  consumers that parse those fields must accept the new value. With ROV
  and ASPA both on, nothing changes. A route that was never validated can
  no longer read as `Valid`: that was the zero value before, and a snapshot
  state RAVEN does not recognise now reads as `NotEvaluated` too. For
  posture, ASPA `NotEvaluated` counts as `Unknown`, and ROV `NotEvaluated`
  gives the posture `not-evaluated` (see Added), except that a route leak
  with ROV off is `path-suspect` (ROV read as `NotFound`).
  `raven_aspa_validations_total` has no `NotEvaluated` series: no
  verification ran.
- `raven status` lists postures in the canonical order (see Added):
  `origin-only` now comes before `path-only`. `raven audit` lists every
  posture in that order; it left out any posture not in its own list.
- `raven check stealthy` shows `UNCHECKED` as the RIB state of a route RPKI
  did not check (posture `not-evaluated` or `pending`, or an empty posture
  from an older daemon), which it showed as `CLEAN`: an unchecked route is
  neither clean nor suspicious. The verdict and the exit code do not change.
- The event engine matches each event against the rules before queueing it,
  and queues only events that match a rule with an action. A router's
  initial dump, every route of which is an event, could fill the
  1,000-event queue and push out the event a rule did act on, such as a
  default route appearing where it must not. Rules run as before, cooldown
  included; an event of a stale (snapshot-restored) route still fires
  nothing.
- The API server bounds slow and stalled clients
  ([#93](https://github.com/nokia-steward/bgp-routing-security-monitor/issues/93)).
  A client must send its request headers within 10s, and an idle
  keep-alive connection is closed after 2 minutes. On `/api/v1/routes` and
  `/api/v1/watch` each write must complete within 5 minutes, so a client
  that stops reading is disconnected while one that keeps reading is never
  cut off, however long the answer takes. A pager reading
  `raven routes --format json` can sit idle for those 5 minutes. Other
  endpoints must finish writing
  their answer within 1 minute of its first byte. Before, a client that
  stopped reading held its connection, and the routes it was being sent,
  for as long as it stayed connected. A watcher that is disconnected this
  way adds nothing to `raven_watch_events_dropped_total`. See "Slow and
  stalled API clients" in the deployment hardening guide.
- `raven rtr dump` counts the records received, on standard error, only
  while a session is open, and says why a session ended when the cache has
  no data yet (Error Report 2, No Data Available). Against a cache that was
  still validating it used to print `0 records received so far` every 10
  seconds, with no session open and no reason given.
- The docs give the ASPA setup for both Routinator versions: 0.16 and
  later serve ASPA by default (`--disable-aspa` or `enable-aspa = false`
  turns it off), and 0.15.x and older need `--enable-aspa` or
  `enable-aspa = true`. The examples now put `--enable-aspa` before
  `server`, where Routinator accepts it.
- The install guide shows how to pull the published multi-arch image
  (`linux/amd64`, `linux/arm64`) from
  `ghcr.io/nokia-steward/bgp-routing-security-monitor`, with building from a
  checkout as the alternative.
- The scaling guide explains how to set Go's memory limit (`GOMEMLIMIT`):
  about twice the live heap, for example `16GiB` for a full table from
  several routers with a live heap of about 7.5GB, so that transient peaks
  such as a full `/api/v1/routes` answer stay bounded without the garbage
  collector running constantly. It shows a systemd drop-in, how to check
  the running process's environment, and the Docker flag.
- Ingest of re-announced routes is about 13% faster.
- Each route takes about 370 bytes less (23%), and queries by origin AS or posture are at least 5 times faster in the table.

### Fixed
- `raven check stealthy` showed a `secured` or `path-only` route's RIB state
  as `SUSPICIOUS` (`posture=secured`): only `origin-only` and `unverified`
  were known clean. Both are `CLEAN` now.
- `raven audit` counted routes ROV did not check (ROV `NotEvaluated`:
  `validation.rov: false`, or not validated yet) as ROV-covered, and routes
  with ASPA `NotEvaluated` as ASPA-covered. Coverage, overall and per peer,
  now counts only ROV `Valid`/`Invalid` and ASPA results other than
  `Unknown`, so it agrees with the posture summary. Its recommendations to
  connect an RTR cache, add caches, or enable an RTR v2 cache now look
  only at routes ROV or ASPA checked (`NotFound`, ASPA `Unknown`), so they
  no longer fire when ROV or ASPA is switched off by config or when routes
  are pending (before the first RTR sync, say). Instead, the audit says
  that ROV or ASPA is off for N routes by config, naming what switched it
  off (`validation.rov` or each peer group, with counts), or that N routes
  are not validated yet, and a report with only pending routes no longer says the
  posture looks healthy.
- The OpenTelemetry `raven.peer.routes` metric gave every count the
  posture `unverified`. Each peer's routes are now counted by their real
  posture (`pending` if not validated yet), one series per RIB and
  posture; Adj-RIB-In pre-policy reports every posture, at 0 when it has
  none. Sum over `posture` for a peer's total.
- A BMP connection that ends before its Initiation message, such as a port
  scan, no longer leaves a `raven_bmp_session_state` series at 0 until RAVEN
  restarts.
- `raven rtr impact`'s `by_peer` merged peers across instances: it was keyed
  by router, peer address and AS, so the same CE address in two VRFs, and
  every VRF's Loc-RIB on a router (all at the zero address), were one entry.
  Each peer instance is now its own entry, with `vrf`,
  `peer_distinguisher` and `peer_type`.
- The docs describe the body, the answers and the `approval_timeout` of the flowspec approval webhook as they are.
- `raven flowspec toggle` took a dry-run rule live without asking the approval
  webhook. It now asks, and the rule stays in dry-run unless it is approved.
- A rule toggled live while it waited for its first approval stayed in GoBGP
  for good if that approval was then refused: it was no longer in the registry
  to expire. A rule that waits for an approval can no longer be toggled.
- An expired flowspec rule could stay in GoBGP for good when the same prefix
  triggered a rule again before the reaper had withdrawn it, or while it did.
- A flowspec rule could be in GoBGP while `raven flowspec list` showed it as
  dry-run, or did not show it, when the call to GoBGP was cut short: the client
  of a toggle left, or GoBGP did not answer. RAVEN now finishes the call without
  the client, waits at most 5 seconds for GoBGP, and withdraws a rule whose
  injection failed.
- A flowspec action with neither `dry_run: true` nor a `gobgp_address` crashed
  `raven serve` on its first rule. The rule is now rejected with an error in
  the log.
- `raven flowspec toggle` prints why a rule was not toggled, not only the
  HTTP status.
- A route whose AS_PATH has an AS_SET had ASPA `Unverifiable` with no
  `aspa_reason`. The reason now names the segment, for example
  `not ASPA-verified: AS_PATH segment 2 is an AS_SET {64500 64501}`.
- The README and the install guide pull the published image.
- ASPA verified the hop into the monitored router itself on Adj-RIB-In routes
  from FRR 10.2, which puts the router's own AS first in the AS_PATHs it
  reports over BMP, pre- and post-policy. That hop, which the draft never
  checks, made routes `Invalid` (path-suspect) whenever the neighbor's ASPA
  did not list the monitored router as its provider, and the neighbor-AS
  check failed on every such route. On an Adj-RIB-In route from an eBGP
  peer, RAVEN now verifies the path without a first AS that is the router's
  own (from the Peer Up's sent OPEN), as it already did for Loc-RIB. The
  route keeps its path as received. `raven aspa recommend` reads paths the
  same way: it no longer suggests the monitored router as a provider of
  every neighbor it hears from. New counter
  `raven_bmp_leading_local_as_stripped_total{router}`.
- The contributing and install guides give the Go version that `go.mod` requires, 1.25.
- `validation.rov: false` skipped ASPA as well as ROV, so route leaks went
  unseen, and routes were left with ROV `Valid` and no posture. And RTR
  revalidation ran ROV anyway, so after the first RTR update routes had ROV
  states. Now ROV is off everywhere it is derived (ingest, revalidation, the
  API's VRP trace, snapshot restore) and ASPA runs.
- The CLI reference documents `raven config check` and `raven serve --demo`.
- `lab/demo-master.sh global-setup` built `raven.global.yaml` from
  `raven.yaml` with a second `external:` section, a duplicate key
  `raven serve` cannot parse, so RAVEN did not restart. It now switches
  `external.ripestat.enabled` on in the copy when the base config already
  has the section. `setup` and `global-setup` run `raven config check` on
  the config before starting RAVEN, so a stale key fails there with its
  line number.
- The scaling guide plans memory from a measured deployment: about 2.7KB of live heap per route, not 512 bytes.
- An `/api/v1/routes` answer that fails after it has started now reaches
  the client as a read error (an unexpected EOF), and `raven routes` exits
  non-zero. The failure can be a route that cannot be encoded, a write
  error or a stalled client. Before, a route that could not be encoded
  ended the answer cleanly with a truncated JSON array, which a client
  could take for the complete list
  ([#93](https://github.com/nokia-steward/bgp-routing-security-monitor/issues/93)).
- Lists on the documentation site's changelog page, and one in the lab scenarios, are shown as lists again.
- `lab/demo-master.sh` could not start Routinator 0.16 or later. It passed
  `--enable-aspa`, which Routinator 0.16 replaced with `--disable-aspa` when
  it turned ASPA on by default, and now rejects as an unknown option. The
  script now reads `routinator --version` and passes `--enable-aspa` only
  to Routinator 0.15.x and older. If it cannot read the version, it starts
  Routinator without the flag and warns.
- RAVEN did not build for Windows: `GOOS=windows go build ./...` failed in
  `raven check stealthy`, which set a socket option through a Unix file
  descriptor
  ([#104](https://github.com/nokia-steward/bgp-routing-security-monitor/issues/104)).
  It builds now. On Windows, `raven check stealthy` without `--probe-via`
  stops with `local probing is not supported on Windows` before it queries
  the daemon. `--probe-via`, which probes from inside a Docker container,
  works on Windows. CI now builds `windows/amd64` too (build only, no
  tests), so this cannot break again unnoticed.
- `outputs.otel.resource_attributes` and `outputs.otel.headers` accept names
  with a dot. `service.name` made `raven serve` fail to start at random, and
  a header with a dot always did.

## v0.5.1 (2026-12-11)

### Security
- The RTR client now rejects a PDU whose header announces more than 1 MiB,
  before allocating its payload, and ends the session. Previously a
  configured RTR cache could make RAVEN allocate up to 4 GB from a single
  header and exhaust memory. Reported by Tuncay Hemzeyev.

## v0.5.0 (2026-11-24)

### Upgrading

What a v0.4.0 user meets on upgrade. Each item is explained in full in
the entries below.

Install and build:

- The Go module path is
  `github.com/nokia-steward/bgp-routing-security-monitor` (#63, PR #83).
  Install with
  `go install github.com/nokia-steward/bgp-routing-security-monitor/cmd/raven@latest`;
  the old `github.com/nokia/...` path does not get this release. Code that
  imports RAVEN packages must change its import paths.
- Release binaries now cover macOS as well as Linux, `amd64` and `arm64`,
  with `SHA256SUMS` to check a download against (`sha256sum`, or
  `shasum -a 256` on macOS).

Dashboards and alerts:

- `raven_routes_total` and `raven_route_table_size` gain a `rib` label, and a
  query without a `rib` matcher adds RIBs up. Add `rib="adj-rib-in-pre"` for
  the v0.4.0 values (PR #24). The OTel `raven.routes.total` gains the same
  attribute.
- `raven_rtr_vrp_count{cache}` and `raven_rtr_aspa_count{cache}` are each
  cache's own count, no longer the shared store's total, and a VRP an RTR
  cache announced twice is counted once (#66, PR #69).
- `raven_rtr_stale{cache,cache_state}` (new in this release) has two series
  per cache, `connected` and `disconnected`; 1 on one of them while the data
  is stale. Alert on `max by (cache) (raven_rtr_stale) == 1` to cover both
  (PR #71).
- `raven_bmp_peer_state` goes to 0 for every peer of a BMP session that
  ends, and the OTel `raven.rtr.session.state` goes to 0 when an RTR
  session ends (PRs #24, #65).

Route queries, API and CLI output:

- Route queries without a RIB return the default view, Adj-RIB-In
  pre-policy and Loc-RIB: `/api/v1/routes`, `/api/v1/watch`, `raven routes`
  and `raven watch`. Status totals count the default view, `raven audit`
  audits one RIB (`adj-rib-in-pre` unless `--rib`), and `raven what-if` and
  `raven aspa recommend` use Adj-RIB-In pre-policy only (PR #24).
- RIB names are `adj-rib-in-pre`, `adj-rib-in-post`, `loc-rib`,
  `adj-rib-out-pre`, `adj-rib-out-post`, with `pre-policy` and
  `post-policy` as aliases. Route snapshots are written with the new names:
  before rolling back to v0.4.0, delete `routes.snap` (PR #24).
- A type 2 route distinguisher is written `65000L:1` (PR #24).
- `rov_reason` names the deciding VRP, and says `prefix length ... exceeds
  maxLength` for a route Invalid only by length; it used to say `origin ASn
  not authorized` for every Invalid route (PR #60).
- `raven what-if --reject-invalid` and `--aspa-enforce` print a
  `RIBs covered:` line first; scripts that parse the table by line number
  need updating (PR #69).
- `raven watch` lines show the ASPA state and failing hop (PR #34).
- `raven watch` reconnects when its stream ends, instead of exiting, and
  its `watching for route events...` line is on stderr; stdout carries
  events only. Scripts that wait for watch to exit when the daemon goes
  away must add `--once` (#81, PR #88).
- `/api/v1/routes` streams its answer with chunked transfer encoding, with
  no `Content-Length`; the JSON is byte for byte the same. A client that
  sizes a buffer from `Content-Length` must read to the end instead. The
  new `limit` and `after` parameters page the answer (#89, PRs #90, #91).
- `raven routes` exits non-zero with the daemon's error when the daemon
  refuses a query or the answer breaks off. With `--format json` it used
  to print the error, or a truncated array, on stdout and exit 0 (#89,
  PR #91).
- Behind an RTR cache below version 2, ASPA is Unknown (no ASPA data) and
  postures are `unverified` or `origin-only`, not `path-only` or
  `secured`; `validation.aspa: false` is honored (PR #24).

Event rules and webhooks:

- RTR-driven posture changes reach the event engine: webhook, FlowSpec and
  log rules fire when an RTR update changes a route, not only on BMP.
  The RTR bulk guard, `events.rtr-bulk-threshold`, default 100, holds back
  per-route actions of a large update (PR #65).
- An identical BMP re-announcement no longer emits a `posture_change` event
  or a watch event (PR #65).
- A rule's cooldown is kept per route and RIB, so a router sending
  pre-policy and Loc-RIB can fire one action per RIB (PR #24).

`raven rtr monitor` NDJSON and anomalies:

- `interval_since_ns` is no longer an anomaly `trigger`, `z_scores` or `raw`
  key; the detector scores `serial_change_interval_ns`, the time between
  serial changes. Alerts on `interval_since_ns`, alone or in a correlated
  trigger, stop firing (#75, PR #85).
- `error` records with `error_origin` `client` can have `error_code` 0
  (Corrupt Data), for a Prefix or ASPA PDU RAVEN could not parse, which it
  used to skip silently (#77, PR #79). Codes 6 and 7 are client faults too
  (#66, PR #69). Each resyncs, keeping the session.
- An Error Report code 4 during version negotiation is a `version_downgrade`
  record, no longer an `error` record and a high structural anomaly (#55,
  PR #64).
- Timestamps are in UTC (`...Z`), and `sync` records carry their counts
  when 0 (PR #67).
- The detector flags only values above the baseline (PR #48), measures
  spread against a floor per statistic (#59, PR #64), and scores the sync's
  net change instead of PDU counts (PR #70). Anomaly counts and z values
  differ from v0.4.0's.
- New in this release, data staleness: `stale` records carry `cache_state`
  (`connected` or `disconnected`), and `stale_resolved` carries `resolution`
  (`data_change`, `reconnect_new_data`) (PR #71).
- A cache's stale-data gap history is rebuilt from `--log-file` at startup
  when the `--anomaly-snapshot` has none. Until 100 gaps are known, a
  learned threshold is at most the 4-hour default, in `raven serve` too
  (#80, PR #84).

RTR and process behavior:

- An End of Data Refresh Interval of 0 is clamped to 1 s, not replaced by
  3600 s: such a cache is polled every second (PR #46).
- SIGHUP shuts `raven serve` and `raven rtr monitor` down cleanly, as
  SIGINT and SIGTERM do, writing their shutdown snapshots and records; it
  used to kill them at once (#82, PR #84).

### Added
- `raven routes --limit` and `--after`, and the `limit` and `after` query parameters on `/api/v1/routes`, list the routes a page at a time, in prefix order (#89). A page with more routes after it has a `Link` header to the next page, and `raven routes` names the next `--after` on stderr. Pages follow the route key, so a route withdrawn between two requests shifts nothing.
- Data staleness and returns to earlier data, in `raven rtr monitor` and
  `raven serve`. A cache can sync on time while its data stops changing, or
  can go back to data it served earlier, for example after an anycast
  reconnect lands on a lagging node. RAVEN now watches the data (VRPs and
  ASPAs), not serials:
  - Every `sync` record carries `data_fingerprint`, an order-independent
    fingerprint of the cache's set. It is kept in O(1) per record changed,
    16 bytes per cache.
  - RAVEN learns each cache's gaps between data changes, across sessions.
    The data is stale past max(4 x median, 3 x p90, 30m) of those gaps, or
    4h until 20 gaps are known, and at most 4h until 100 (#80).
    `--stale-threshold` and `rtr.stale-threshold` override this.
  - Each stale episode gives one `stale` record and one `stale_resolved`.
    The data age is checked at every sync and every 15 seconds, so a cache
    goes stale when its threshold passes, and a cache that stops syncing
    goes stale too.
  - A sync that returns to one of the cache's last 50 sets (from the last
    7 days) gives `data_regressed`, if that set was current in all, or has
    been gone, for longer than the stale threshold. It is not counted as a
    change, and the data's age is that set's. A briefer return (churn) is a
    normal change.
  - `stale` and `data_regressed` come with structural anomalies (`data_stale`,
    `data_regressed`).
  - With several `--cache`, `stale` says whether every compared cache went
    stale together (`scope` `upstream`) or not (`local`).
  - `stale` says whether the cache was `connected` (serving frozen data) or
    `disconnected` (unreachable while its last data ages), as `cache_state`,
    also on the `rtr_stale` webhook. `stale_resolved` says how it ended, as
    `resolution` (`data_change`, `reconnect_new_data`). A disconnected cache
    that reconnects with the same data stays in the same episode.
  - New metrics `raven_rtr_data_age_seconds{cache}`, `raven_rtr_stale{cache,cache_state}`
    and `raven_rtr_data_regressions_total{cache}`.
  - In `raven serve`, the event triggers `rtr_stale` and `rtr_data_regressed`
    fire once per episode and per return. They reach notification actions
    only, never FlowSpec.
  - The learned gaps are saved in the anomaly snapshot and seeded by
    `raven rtr seed-baseline`, as additive `data_gaps`. Older snapshots load
    with no gap history, which `raven rtr monitor` then rebuilds from
    `--log-file` (#80).
  - Additive to NDJSON schema version 1: one new `sync` field and three
    record types. See the new Data Staleness reference page.

  Thanks to ASPA Explorer (University of Padova) for the records of an
  anycast-node stall on `rtr.rpki.cloudflare.com:8282` (12 to 13 November
  2026: 1,033,733 VRPs unchanged for 39 hours across 40 hourly syncs), now
  the fixture `internal/telemetry/testdata/anycast-node-stall-2026-11-12.ndjson`.

- `vrp_added`, `vrp_removed`, `aspa_added` and `aspa_removed` on every
  `raven rtr monitor` `sync` record, 0 included: the records (for ASPA,
  customer ASes) the cache came to hold, or stopped holding, in the sync,
  where `vrp_announced` and the others count the PDUs received. A full sync
  counts against the cache's data before it; an ASPA provider-set
  replacement is neither added nor removed. In Fort 1.7.0's delta 220 to 221
  that is 2276 announcements and 2263 withdrawals, but 21 VRPs added and 8
  removed. Additive to NDJSON schema version 1. Asked for by ASPA Explorer.
- `--afi ipv4|ipv6` on `raven routes` and `raven watch`, applied by the
  daemon (the `afi` parameter of `/api/v1/routes` and `/api/v1/watch`).
  The `RouteFilter` proto message already had `afi` (field 5).
- `raven what-if --rib adj-rib-in-pre|adj-rib-in-post|loc-rib|all` (and the
  `rib` parameter of the what-if API). The default stays Adj-RIB-In
  pre-policy; `all` counts a route once per RIB it is reported in.
- `raven_rtr_protocol_errors_total{cache,code}`: PDUs in error from an RTR
  cache, by RFC 8210 code (7, duplicate announcement; 6, withdrawal of an
  unknown record).
- `raven rtr monitor` watches several caches in one process: `--cache` may
  be given more than once. Each cache keeps its own session, VRP/ASPA set,
  anomaly baseline and NDJSON records (told apart by `cache`). After every
  sync the monitor compares the caches (VRPs by prefix, maxLength and AS;
  ASPAs by customer AS and provider set, among caches at RTR version 2), and
  reports a cache that persistently disagrees with the others as one
  `divergence` record per episode (missing, extra or split, per kind, with up
  to 20 samples) and a `divergence_resolved` when it agrees again; and the
  same large change at every cache at once as one `upstream_change`. A
  difference counts once it outlasts the settle window: twice the slowest
  cache's median refresh interval, at least 10 minutes, 30 minutes until
  intervals are known, or `--compare-settle`. New gauges
  `raven_rtr_divergent_items{cache,kind}` and `raven_rtr_compared{cache}`
  (1 while the cache is in the comparison). Additive to NDJSON schema version
  1: three new record types, no existing field changed. With one `--cache`
  the output is unchanged.
- `schema_version` (integer, `1`) on every record `raven rtr monitor` writes
  to its NDJSON, and a documented contract for that output: the reference
  page `docs/reference/telemetry-ndjson.md` (every record
  type, field, unit and enum, with examples) and the JSON Schema
  `schema/rtr-monitor-ndjson.v1.json`. Within a schema version changes are
  additive only, and consumers must ignore unknown fields and record types;
  removing, renaming or retyping anything needs a new version, announced
  here a release ahead. A test checks every record type the monitor writes
  against the schema, so code and contract cannot drift. Additive: no
  existing field changed.
- RTR-driven posture changes reach the event engine. A route an RTR update
  makes Invalid, NotFound or path-suspect now fires webhook, FlowSpec and log
  rules; before, only `raven watch` was told. BMP-driven and RTR-driven
  changes go through one place, which publishes each change once to watch,
  the event engine and metrics.
- `source` (`bmp` or `rtr`) on watch events, on webhook payloads (with the
  cache's `serial` for `rtr`) and in the log action, and a `source` trigger
  to match on it.
- RTR bulk guard, `events.rtr-bulk-threshold` (default 100; negative
  disables it, with a warning at startup). Each RTR update (revalidation
  pass) is counted twice against it. Changes that match a rule with an
  action: over the threshold, their per-route webhook, FlowSpec and log
  actions do not run, and each of those rules gets one `rtr_bulk_change`
  event instead; a harmless wave (NotFound to Valid after a new ROA) does not
  count, so it cannot suppress an alert in the same update. Every posture
  change in the pass: over the threshold, rules with the new
  `rtr_bulk_change` trigger get one `rtr_bulk_change` event, whether or not
  another rule matches the changes. One event per pass, at most once per
  rule; its payload carries both counts (`changes` and `matched`, each with
  transitions and up to 20 sample prefixes), the threshold, the cache and
  serial, and whether per-route actions were `suppressed`. It goes to
  notification actions (`webhook`, `log`) only, never to a FlowSpec action.
  Watch still gets every change.
- Metrics: `raven_rtr_disconnects_total{cache,reason}` in `raven serve`, with
  the reason set of `raven rtr monitor`'s `disconnect_reason`;
  `raven_watch_events_dropped_total`; `raven_route_posture_changes_total{source,from,to}`;
  `raven_events_rtr_bulk_changes_total`; `raven_events_rtr_bulk_suppressed_actions_total`.
- `bmptest`, a fake monitored router for tests (BMP Initiation, Peer Up,
  Route Monitoring with GoBGP-encoded IPv4 and IPv6 UPDATEs, withdrawals,
  Peer Down, Termination), and end-to-end tests of `raven serve` with it and
  `rtrtest`.
- Multi-arch container images (`linux/amd64`, `linux/arm64`) are published on every `v*` tag to GHCR and, when a Docker Hub namespace and token are configured, to Docker Hub. The image runs as a non-root user, and pre-release tags do not update `latest`.
- The `Docker image` workflow rebuilds any existing tag when run from the `Actions` tab with the `tag` input set. A tag published before the `Dockerfile` existed borrows it from the branch the workflow runs on, so a backfill needs no local build.
- `raven watch --rib`, and `--rib` (API `rib` parameter) on `raven routes`
  and `raven watch` takes one or more RIBs, comma-separated; without it,
  the default view (see Changed).
- BMP Loc-RIB monitoring (RFC 9069, peer type 3). Loc-RIB routes are stored
  as `loc-rib`, keyed like any route by router, peer distinguisher (VRF
  Loc-RIBs stay apart), the zero peer address, path ID and RIB. The 0x80
  flag of a Loc-RIB header is its F (filtered) flag, not V: a filtered
  Loc-RIB was read as an IPv6 peer; no other Adj-RIB flag (L, A, O) applies
  to it. The router's own AS is the Loc-RIB header's Peer AS, with or
  without a Peer Up, and after a restart from a snapshot; it is the RFC
  6811 §2 origin of an empty Loc-RIB AS_PATH and of one holding only that
  AS (a locally originated route as FRR 10.2 sends it, its own AS first),
  or the confederation identifier when known, in ROV, `origin_asn` and the
  origin index alike. A Loc-RIB instance that sends routes or withdrawals
  without a Peer Up (FRR 10.2), or after its Peer Down, is registered as a
  peer; an End-of-RIB alone does not register it. A Loc-RIB Peer Down
  clears that Loc-RIB only, and a BGP peer's Peer Down its Adj-RIBs only.
  The Peer Up's VRF/Table Name TLV is shown (`table_name` in
  `/api/v1/peers` and `/api/v1/status`); `raven peers` shows a Loc-RIB
  instance as `loc-rib`, with the RD of a VRF instance. Its registration is
  logged at INFO (`BMP Loc-RIB registered`, `peer_up` true or false). Routes and peers in the API have a `peer_type` (`global`, `rd`,
  `local`, `loc-rib`).
- ASPA verification of Loc-RIB routes, which have no neighbor address: the
  procedure comes from an `aspa-peers` `asn` entry for the neighbor AS, the
  first AS of the path, then `aspa-default-procedure` (source `config-asn`
  or `default`); `address` entries never match them, and the neighbor-AS
  check does not apply. A leading copy of the router's own AS (FRR 10.2
  puts it first in Loc-RIB paths) is removed before choosing the procedure
  and verifying. Limitation: for a best path learned over iBGP, the first
  AS is the neighbor of the border router that learned it, not of the
  monitored router, and the procedure is chosen for that AS all the same.
- `rib` event trigger (`ribs: ["loc-rib"]`), for a `compound` trigger that
  keeps a rule to some RIBs; example in `raven.yaml`.
- `raven check stealthy` and `raven check global` take a Loc-RIB route's
  expected neighbor AS from its path (after any leading copy of the
  router's own AS), and never take a Loc-RIB instance for a BGP neighbor.
- `lab/loc-rib/`: a Containerlab lab that checks Loc-RIB monitoring live
  (`lab/loc-rib/run.sh all`, needs root), including a prefix rr1 originates
  itself, Valid under a ROA for its own AS.
- `contrib/freebsd/`: an rc.d script that runs `raven rtr monitor` on
  FreeBSD, one profile per cache, each with its own `runas` user, and
  FreeBSD build notes that set the version (#51, #53). Thanks to Antonio
  Prado (University of Padova, ASPA Explorer).
- `proto/raven/v1/raven.proto`: `rib`, `peer_type` and `peer_distinguisher`
  on routes, `peer_type`, `peer_distinguisher` and `table_name` on peers,
  the default view and per-RIB counts in the route table stats, `rib` in
  the route filter and the audit; the snapshot schema matches the snapshot
  file (router, peer distinguisher, peer type, path ID, format version).
- ROV reason codes: routes in the API have `rov_reason_code` (`valid`,
  `not_found`, `invalid_length`, `invalid_origin`, `invalid_as0`,
  `invalid_as_set`), classified as Routinator does, and `rov_reason` names
  the deciding VRP. The route table stores only the one-byte code; routes
  are no larger.
- VRP trace: `rov_vrps` (`matched`, `unmatched_as`, `unmatched_length`, at
  most 16 each with a `_count` when cut) and `rov_deciding_vrp`, looked up
  in the VRP store when a route is listed or watched. `raven routes --format
  wide` has a `VRP` column with the deciding VRP.
- `communities` and `large_communities` on routes in the API, as strings.
- `raven routes --match exact|covering|longer` (API `match`, also on
  `/api/v1/watch`): the prefix and its less specifics, or its more
  specifics, from the prefix index. The default, `exact`, is unchanged.
- `raven what-if --reject-invalid` breaks rejected routes and prefixes down
  by reason code and counts those carrying BLACKHOLE (65535:666, RFC 7999);
  JSON `by_reason`, `blackhole_routes`, `blackhole_prefixes`, and
  `reason_code` and `reason_codes` per top origin.
- `proto/raven/v1`: `RouteEntry` fields 18–22 (`rov_reason_code`,
  `rov_vrps`, `rov_deciding_vrp`, `communities`, `large_communities`),
  message `ROVVRPs`, and `RouteFilter.match`, all additive.
- `raven rtr monitor --rtr-version auto|0|1|2` (#54). `auto`, the default,
  negotiates from version 2 down; `0`, `1` or `2` pins the session to that
  version: no fallback on code 4 or a dropped connection, and no re-probe.
  `serve` accepts `0` in `rtr.rtr-version`. The two differ: serve's
  `rtr.rtr-version` is the highest version to try and still falls back to
  lower ones, as before; only the monitor's `--rtr-version 0|1|2` pins.
  The configuration guide no longer calls serve's `1` and `2` "Force".
- `rtrtest.Server`, a fake RTR cache for tests that answers Reset and
  Serial Queries from a VRP and ASPA set at version 0, 1 or 2, advances
  serials with deltas, sends Serial Notify, and can be scripted to answer
  with an Error Report, close (FIN), reset (RST) or stall, recording every
  query the client sent.

### Changed
- Releases ship `raven` for Linux and macOS, `amd64` and `arm64`
  (`raven-linux-amd64`, `raven-linux-arm64`, `raven-darwin-amd64`,
  `raven-darwin-arm64`), built with `CGO_ENABLED=0`, with `SHA256SUMS`. A
  workflow builds them on each `v*` tag and publishes the GitHub Release,
  with the tag's section of this changelog as its notes, marked as a
  pre-release for a tag such as `v0.5.0-rc.1`. v0.4.0's Linux binaries were
  uploaded by hand, and it had no macOS binaries.
- `raven watch` reconnects when its stream from the daemon ends or fails
  (#81). It used to exit, with no message, when `raven serve` restarted
  or the network dropped. Now:
  - On a stream that ends or fails, and on a first connect that fails, it
    prints the reason to stderr and retries, waiting 1 s, doubling to a
    30 s cap, with jitter. A failure that repeats is printed once.
  - When the stream is back it prints one stderr line with the gap's
    length. Events sent during the gap are not replayed.
  - The same filters are sent on every reconnect.
  - A 4xx from the daemon, such as an invalid `--prefix`, is not retried:
    watch prints it and exits 1.
  - Ctrl+C, SIGTERM and SIGHUP exit 0 at once, also during a wait.
  - stdout carries only events. The `watching for route events...` line
    moved to stderr.
  - The new `--once` flag keeps the old behaviour for scripts: no retry.
    A stream that ends or fails, or a connect that fails, prints the
    reason to stderr and exits 1. Only Ctrl+C or a shutdown signal exits 0.

  **Upgrading:** a script that runs `raven watch` and waits for it to exit
  when the daemon goes away must add `--once`. A script that reads the
  banner from stdout must read it from stderr.

- The anomaly detector in `raven rtr monitor` scores the time between
  serial changes, as the new statistic `serial_change_interval_ns`, in
  place of the time between polls, `interval_since_ns` (#75). How soon the
  monitor polls again is up to the cache's End of Data refresh, and
  Routinator 0.16 lowers it to 1 or 2 seconds before each validation run:
  the polls that follow find the serial unchanged and said nothing about
  the cache's data. Now:
  - Only a `sync` that changed the serial is scored, against the previous
    one in the same session. A session's first serial change has no
    interval, so downtime is never scored.
  - Its minimum spread is 25% of the median, where the timing statistics
    have 1%. A Routinator validation run that changes nothing doubles the
    interval. On server1's Routinator, 36 days of serial changes had a
    median of 714 s and a MAD of 10 s; a 1% floor gave 73 high anomalies,
    25% gives none. A hard trip needs about 3.2 times the usual interval.
    A cache whose serial stops changing is reported by data staleness.
  - The window is seeded from `--log-file` at startup when the
    `--anomaly-snapshot` has none, as the gap history is (#80). The old
    `interval_since_ns` window is dropped from the snapshot on load.
  - `raven serve` runs no anomaly detector and is unchanged.

  The `sync` record's `interval_since_ns` field is unchanged. In `anomaly`
  records, `serial_change_interval_ns` is a new `trigger`, `z_scores` and
  `raw` key, additive to NDJSON schema version 1; `interval_since_ns` is no
  longer written there, and the schema keeps it for older files.

  **Upgrading:** alerts or queries on `trigger` `interval_since_ns`, or on
  `interval_since_ns` within a correlated `trigger` such as
  `interval_since_ns+sync_duration_ns`, stop firing. Match
  `serial_change_interval_ns` instead.

- The Go module path is now
  `github.com/nokia-steward/bgp-routing-security-monitor`, matching the
  repository's new home (#63). Releases from this one on declare the new
  path, so `go install` from the old `github.com/nokia/...` path does not
  pick them up. To upgrade, install from the new path:

  ```bash
  go install github.com/nokia-steward/bgp-routing-security-monitor/cmd/raven@latest
  ```

  Code that imports RAVEN packages must update its import paths to
  `github.com/nokia-steward/bgp-routing-security-monitor/...`.

- The anomaly detector's `vrp_announced`, `vrp_withdrawn`, `aspa_announced`
  and `aspa_withdrawn` statistics take the sync's net change (`vrp_added`,
  `vrp_removed`, `aspa_added`, `aspa_removed`) instead of the PDU counts. A
  delta that duplicates records (error code 7) is reported as a
  `protocol_error` only, no longer also as a statistical anomaly on the
  duplicated volume. On a VRP incremental sync without protocol errors the
  values are the same, so saved baselines (`--anomaly-snapshot`,
  `raven rtr seed-baseline`) stay valid. Two legitimate cases now count 0
  where they counted 1: an ASPA announcement replacing a customer's provider
  set, and a record announced and withdrawn again in one delta. Values can
  only be lower than before, and only values above the median trip.
  `seed-baseline` reads older NDJSON files, which have no net counts, by
  their PDU counts.
- `raven what-if --reject-invalid` and `--aspa-enforce` print a first
  summary line, `RIBs covered:`, and the JSON results carry `ribs`; the
  by-peer table names the `raven routes --peer ... --rib` that lists the
  same routes. Scripts that parse the table by line number need updating.
- `raven rtr monitor` NDJSON timestamps are written in UTC (`...Z`), not in
  the host's local time zone. They remain RFC 3339 with nanoseconds and an
  offset, which consumers must honor; files from older releases may carry a
  local offset.
- `raven rtr monitor` NDJSON `sync` records always carry `serial`,
  `vrp_total`, `vrp_announced`, `vrp_withdrawn`, `aspa_total`,
  `aspa_announced`, `aspa_withdrawn` and `sync_duration_ns`, 0 included;
  they used to leave them out when 0 (in older files an absent one means 0).
  `interval_since_ns` is still absent on the first sync. Additive: every
  field keeps its name and type.
- Identical BMP re-announcements no longer emit events: a re-announcement
  that changes nothing about a route (same attributes, same validation
  result) sends neither a `raven watch` event nor a `posture_change` event
  (which had the old posture equal to the new). A re-announcement that
  changes anything, its posture or only its attributes, still does both.
  Rules with a `posture` trigger no longer fire again on each identical
  re-announcement.
- RTR-driven per-route events reach the event engine when their
  revalidation pass ends, not as each route is revalidated, so the bulk
  guard can count the pass first. `raven watch` still gets each change at
  once; BMP-driven events are not delayed.
- The `raven watch` buffer is now 1024 events per client, up from 100, so
  a revalidation pass at the bulk threshold does not overflow a client that
  is reading. A client that falls behind is logged once per overflow, not
  silently.
- The OpenTelemetry gauge `raven.rtr.session.state` goes to 0 when an RTR
  session ends; it stayed 1 until the client stopped (the Prometheus
  `raven_rtr_session_state` already went to 0).
- The Loc-RIB user guide now links RFC 9069 and matches the implementation: origin AS, Loc-RIB peer and table fields, FRR 10.7.1 BMP syntax, and audit `--router` behavior.
- The documentation site now builds with Zensical instead of MkDocs. The CI docs gate stays strict, so a broken link or anchor still fails the build.
- Repository guidance for coding agents now lives in `AGENTS.md`, the shared convention read by both OpenCode and Claude Code, instead of `CLAUDE.md`.
- **Breaking for dashboards and alerts:** `raven_routes_total` gains a `rib`
  label: `adj-rib-in-pre`, `adj-rib-in-post` and `loc-rib` are counted
  apart (every rib/posture/afi series exists, at 0 when empty). It counted
  Adj-RIB-In pre-policy only, unlabelled; a query without a `rib` matcher
  now adds up RIBs, counting a route once per RIB it is reported in. Add
  `rib="adj-rib-in-pre"` to keep the old values (`lab/grafana-dashboard.json`
  does). Adj-RIB-Out stays in `raven_adj_rib_out_routes_total`.
  `raven_route_table_size` gains the same `rib` label, every series created
  at 0; it counted Adj-RIB-In pre-policy only, so a router sending only its
  Loc-RIB showed 0 routes. Use `rib="adj-rib-in-pre"` for the old value, or
  `sum(raven_route_table_size{rib=~"adj-rib-in-pre|loc-rib"})` for the
  default view, as `lab/grafana-dashboard.json`'s Total Routes panel now
  does. The OTel
  `raven.routes.total` gets the same `rib` attribute, and the OTel
  `StateReader` method `RouteCountsByPosture` becomes `RouteCounts`.
- Route queries default to the default view, Adj-RIB-In pre-policy **and**
  Loc-RIB: `/api/v1/routes`, `/api/v1/watch`, `raven routes`, `raven watch`
  and every filter with them (`prefix`, `origin-asn`, `peer`, `posture`,
  `router`). A router that sends only its Loc-RIB no longer shows an empty
  table. `rib` (one or more RIBs, comma-separated) still selects others.
  `/api/v1/watch` without `rib` used to stream every RIB, Adj-RIB-Out
  included; `raven routes` without `--rib` listed Adj-RIB-In pre-policy only.
- Status totals (`raven status`, `/api/v1/status` `total_routes` and
  `by_posture`) count the default view, named in the new `default_view`
  field and in `raven status`'s header; per-peer `route_count` counts a BGP
  peer's Adj-RIB-In pre-policy routes and a Loc-RIB instance's Loc-RIB
  routes. They counted Adj-RIB-In pre-policy routes only, so a router
  sending only its Loc-RIB showed 0 routes. `by_rib`, and each peer's
  `routes_by_rib`, still count every RIB apart.
- RIB names are the same everywhere: `adj-rib-in-pre`, `adj-rib-in-post`,
  `loc-rib`, `adj-rib-out-pre`, `adj-rib-out-post`. `pre-policy` and
  `post-policy` are accepted as aliases of the Adj-RIB-In ones in the CLI,
  the API, the audit and the `rib` event trigger. Route snapshots are
  written with these names; older ones, with `pre-policy`/`post-policy`,
  still load, and a snapshot with an unknown RIB is an error (it was loaded
  as Adj-RIB-In pre-policy). Before rolling back to an earlier release,
  delete `routes.snap`: an earlier release reads the new names wrongly,
  `adj-rib-in-post` routes as Adj-RIB-In pre-policy.
- A type 2 route distinguisher has an `L` after its AS number (`65000L:1`),
  in the API, metric labels, audit rows and event fields, so it is no
  longer written like the type 0 RD `65000:1`.
- `raven audit` (`/api/v1/audit`) audits one RIB, `adj-rib-in-pre` unless
  `--rib` (`rib`) names another, instead of adding up RIBs; the report has a
  `rib` field and one peer row per router, instance and address, with
  `router` and an always-present `peer_distinguisher`. With `--rib loc-rib`,
  `--router` matches the monitored router's address (a Loc-RIB has no peer
  address). An unknown RIB is a 400, which `raven audit` reports.
- An event rule's cooldown is kept per route (router, peer distinguisher,
  peer, prefix, path ID and RIB). It was kept per prefix and peer address,
  so an event in one RIB, on one router or in one VRF suppressed the same
  prefix's event elsewhere. A rule fires once per route and RIB: a router
  sending pre-policy and Loc-RIB can fire one action per RIB.
- Webhook payloads gain `rib` and `peer_distinguisher` (always present, ""
  for a global-instance peer); log actions log `peer`, `peer_distinguisher`
  and `rib`.
- `raven status` lists postures in a fixed order (secured, path-only,
  origin-only, unverified, path-suspect, origin-invalid), then RIBs; the
  order changed from run to run. `raven status` and `raven peers` show each
  peer's TYPE; `raven routes` shows each route's RIB.
- `raven what-if` and `raven aspa recommend` use Adj-RIB-In pre-policy routes only, not the Loc-RIB.
- `raven watch` now shows each route's ASPA state and, for an ASPA
  Invalid, the failing hop as `hop(C→P)`: AS C's ASPA does not list the
  next AS P. The protobuf `RouteEntry` gains `aspa_failing_hop` (field 14).
- The documentation site now has a light and dark theme toggle. The first visit follows the operating system preference.
- The ASCII topology and architecture diagrams are now Mermaid diagrams.
- RTR version negotiation: a cache that closes or resets the connection
  before answering the first query (as some caches do for a version they
  do not speak) gets one retry at the next lower version; if that also
  fails, the client goes back to the version it was at with its normal
  backoff. Negotiation steps (code 4 or this retry) reconnect at once
  instead of after the backoff.
- Telemetry meaning (rtr monitor NDJSON and `raven_rtr_anomaly_total`):
  Error Report code 4 before a session answered anything is negotiation,
  recorded as a new `version_downgrade` event (`proto_version`,
  `next_proto_version`, `downgrade_reason`, `error_code`), no longer an
  `error` event and a high structural anomaly (#55). Code 4 on an
  established session, at version 0, or at a pinned version is still an
  `error` and an anomaly.
- Anomaly detector: the modified z is now measured in max(MAD, floor), the
  floor per statistic: max(1% of the median, 1 s) for `interval_since_ns`
  and `sync_duration_ns`, max(1, 0.01% of VRPs held) for `vrp_*`, max(1,
  0.1% of ASPAs held) for `aspa_*` (#59). Timer-driven caches, whose MAD is
  near 0, no longer trip on ordinary jitter or churn, and a window whose
  MAD is exactly 0 is no longer skipped: it trips on a large deviation.
  Anomaly counts and z values change accordingly. `interval_since_ns` was
  later replaced by `serial_change_interval_ns`, whose floor is 25% of the
  median (#75, above).

### Fixed
- `raven routes --format json` ignored a read error on the answer: when the connection broke mid-answer, it printed a truncated array and exited with 0 (#89). It now exits with the read error.
- `raven routes` did not check the daemon's answer. When the daemon refused a query, for example a bad `--prefix`, the table format failed with `invalid character 'i' looking for beginning of value`, and `--format json` printed the daemon's error on stdout and exited with 0. `raven routes` now exits with the daemon's error, such as `400 Bad Request: invalid after "x": want the cursor of a Link header`.
- `/api/v1/routes` held its whole answer in memory three times before it sent it: the routes, the JSON and the indented JSON (#89). Asked for one posture of a 537k-route Loc-RIB on an 8 GB VM, `raven serve` went out of memory and its router sent the Loc-RIB again. The answer is now written one route at a time, in the same JSON layout.
- After an upgrade, `raven rtr monitor` learned each cache's stale threshold
  from scratch (#80). An `--anomaly-snapshot` from before `data_gaps` has no
  gap history, though `--log-file` may go back days. On ASPA Explorer's
  Cloudflare monitor, upgraded on 15 November 2026, stalls of 3h06m and
  3h56m that a replay of the whole file flags went unreported under the
  4-hour default, and the first learned gaps were mostly node stalls: the
  threshold went to 9h17m at 20 gaps and stayed above 4h up to 59. Now:
  - A cache with no gap history has it rebuilt at startup from the `sync`
    records already in `--log-file`, before the first live sync, by the
    same rules (`data_fingerprint` where present, the totals before it).
    The threshold it starts with is the one `raven rtr seed-baseline` gives
    for that file. RAVEN logs the gaps seeded per cache. `raven serve`
    keeps no gap history across restarts, and is unchanged.
  - Until 100 gaps are known, a learned threshold is at most the 4-hour
    default; above it, the default stands (`threshold_source` `default`).
    In `raven serve` too. 20 gaps can be mostly stalls; at 100, ten stalls
    no longer widen the threshold. A cache whose data normally goes longer
    than 4 hours unchanged is reported stale until then, where it was until
    20 gaps; `--stale-threshold` suits it.
- SIGHUP ended `raven rtr monitor` and `raven serve` at once, Go's default
  (#82): no `disconnected` (`shutdown`) record and no final
  `--anomaly-snapshot` write in `raven rtr monitor`, no shutdown snapshots
  in `raven serve`. A closed terminal or SSH session, or `tmux
  kill-session`, sends it. SIGHUP now shuts both down as SIGINT and
  SIGTERM do, through the same path.
- A VRP an RTR cache announced again without withdrawing it was stored and
  counted twice: in `vrp_total`, `raven_rtr_vrp_count`, `/api/v1/status`
  and the ROV trace's matched VRPs (#66). Each distinct VRP now counts once.
  Per cache, RAVEN keeps a count per VRP, announcements less withdrawals,
  never below 0, and holds it while the count is above 0: Fort 1.7.0
  announces VRPs the router holds and withdraws them in the same answer
  (NICMx/FORT-validator#204), and those VRPs stay, as the cache meant,
  rather than being lost. The repeat is code 7 (Duplicate Announcement),
  a withdrawal of a VRP or ASPA customer the cache does not hold code 6
  (Withdrawal of Unknown Record); both count in the new
  `raven_rtr_protocol_errors_total{cache,code}`, are logged, and in
  `raven rtr monitor` are an `error` record per sync and code
  (`error_origin` `client`, `error_count`) and a high structural anomaly
  with trigger `protocol_error` (additive to NDJSON schema version 1).
  After such a sync RAVEN resyncs with a Reset Query on the same session,
  at most once per 5 minutes per cache. RAVEN deviates from RFC 8210 §12,
  which makes both codes fatal (drop the session; flush, in
  draft-ietf-sidrops-8210bis): a monitor must not flush its data on a cache
  bug, and the count plus the resync keep the state the cache intended.
  Thanks to Antonio Prado (University of Padova, ASPA Explorer) for
  reporting the Fort 1.7.0 duplicate-delta pattern.
- A full RTR sync (Reset Query, Cache Reset, new session) cleared the
  cache's data at its Cache Response: the VRP count and the ASPA records
  lookups use dipped until End of Data, and a session that ended mid-sync
  left the data cleared. A full sync is now built aside and replaces the
  cache's data at its End of Data; one that does not finish leaves the
  data as it was.
- An ASPA announcement for a customer AS the cache already announced was
  merged into the provider set, so providers the cache dropped stayed, and
  an ASPA withdrawal without a provider list (as draft-ietf-sidrops-8210bis
  §5.12 requires) removed nothing. An announcement now replaces that
  cache's provider set and a withdrawal removes its whole record (§5.12),
  so after every End of Data the ASPA records equal what a full sync of
  the cache returns. An announcement and a withdrawal of the same customer
  in one delta raise no error and no resync: the record is removed. Thanks
  to Antonio Prado (University of Padova, ASPA Explorer) for reporting the
  withdrawal bug.
- With several RTR caches, `raven serve` kept one VRP and ASPA set for all:
  the same VRP from two caches counted twice, and one cache's full sync
  dropped every other cache's data until each synced in full again. The
  stores now record which caches hold each record: a VRP counts once
  however many caches hold it, it stays while any cache holds it, and a
  cache's full sync replaces only its own data (and a restored snapshot's).
  `raven_rtr_vrp_count{cache}` and `raven_rtr_aspa_count{cache}` are that
  cache's own counts; they were the shared store's total. Single-cache
  deployments see no difference.
- Routes restored from a warm-start snapshot had no ROV reason code until a
  revalidation reached them, so `rov_reason_code` was absent and
  `what-if --reject-invalid` counted them as `unknown` (#61). The code is
  now computed from the restored VRPs as the routes are restored. Without
  an RPKI snapshot the routes wait, out of the table, until the first RTR
  sync, and come in with their codes before any query or BMP update sees
  them; a stop before that sync writes them back to the snapshot.
- `raven routes --peer` for a peer whose routes are all outside the RIBs
  listed (a router's local-instance peer that sends post-policy only)
  printed nothing; it now says which RIBs hold them and the `--rib` that
  lists them.
- `rov_reason` said `origin ASn not authorized by any covering VRP` for
  every Invalid route with a known origin, including routes from the
  authorized AS that are only longer than its VRP's maxLength, by far the
  common case in a full table. Those now say `prefix length /32 exceeds
  maxLength /24 of VRP 94.177.129.0/24 AS202744` (`invalid_length`), and
  an origin mismatch names the nearest VRP. ROV state, posture and metrics
  were right and are unchanged. The `REASON` column of `raven what-if
  --reject-invalid` showed one route's reason for a whole origin; it now
  lists the origin's reason codes, and `PREFIXES` counts distinct prefixes
  instead of repeating the route count.
- `raven watch` shows routes whose posture, ROV state or ASPA state an RTR
  update changes, not only BMP-driven changes: a VRP edit that makes a route
  ROV Invalid is printed like a hijack received over BMP. A revalidation
  that changes only a route's details (another matching VRP, a reason) is
  not shown. As for BMP routes, a watcher that falls 1024 events behind
  misses events rather than holding up ingest.
- The RTR anomaly detector flags only values above a metric's baseline. It
  used to trip on |z|, so after a baseline seeded at a 15-minute cadence
  every 5-15s sync was a high-severity `interval_since_ns` anomaly (z ≈
  -42). Shorter intervals and faster syncs are no longer anomalies, and
  neither are unusually small announced or withdrawn counts; long intervals,
  slow syncs and bursts of changes trip at the same thresholds as before.
  Low values now enter the rolling windows (live and when seeding) instead
  of being held out as hard-trip anomalies.
- The pprof CPU profile handler no longer shares its ResponseWriter with
  runtime/pprof's writer goroutine (an intermittent data race under -race).
  The profile is buffered and written after it stops; a request while another
  profile is running gets 500; shutdown ends an in-flight profile and delivers
  it instead of dropping the connection.
- An out-of-range RTR End of Data interval is clamped to the nearest bound
  of its RFC 8210 §6 range (Refresh 1–86400 s, Retry 1–7200 s, Expire
  600–172800 s) instead of replaced by the default. A Refresh Interval of 0
  used to become 3600, so a cache with a static serial and no Serial Notify
  went unpolled for an hour; it now polls after 1 s. The WARN reports the
  received and clamped values (`interval=refresh value=0 clamped=1`). The
  defaults (3600/600/7200) still apply before the first End of Data and for
  RTR version 0, which sends no intervals.
- The default Loc-RIB instance (zero distinguisher) is named `global` in the peer data, as RFC 9069 §5.2.1 requires, whether or not its Peer Up carries a VRF/Table Name TLV and whether or not a Peer Up arrives at all; `/api/v1/peers`, `raven peers` and the BMP registration log showed no table name.
- ASPA is not verified without ASPA data. Until an RTR cache syncs at
  protocol version 2 (the first with ASPA), every route's ASPA is Unknown
  with reason `no ASPA data (no RTR v2 session)`; with `validation.aspa:
  false`, Unknown with reason `ASPA disabled` (the setting was ignored). A
  path of one AS used to verify as Valid with no ASPA data at all, so behind
  a version 1 cache postures were `path-only` or `secured` instead of
  `unverified` or `origin-only`. The first version 2 sync, and a fall back
  to version 1 by the last version 2 cache, revalidate the whole table.
- `raven_bmp_peer_state` goes to 0 for every peer of a BMP session that
  ends; it stayed at 1 for peers without a Peer Down before the end, until
  RAVEN restarted.
- Documentation pages now fence command output, router configuration and metric examples, so they render as code. The production architecture diagram was redrawn, and the observability note keeps its example inside the note.
- The warm-start example on the active-response page uses the real configuration keys (`persistence`, `snapshot_dir`, `stale_eviction_timeout`) instead of the removed `snapshot` block.
- CI build artifacts report the version, commit and date from `internal/buildinfo`. The linker flags named the removed `internal/cli` variables and were silently ignored.
- `disconnected` telemetry events were defined but never emitted (#56).
  Every session that connected now ends with one, with
  `disconnect_reason` (`eof`, `reset`, `error_report` with `error_code`,
  `timeout`, `shutdown`, `version_upgrade`, or `error` with `error_text`)
  and `proto_version`.
- `proto_version` was omitted from NDJSON records at version 0 (#57). It
  is now in every record the RTR client writes (`connected`, `sync`,
  `reset`, `error`, `cache_not_ready`, `disconnected`,
  `version_downgrade`), 0 included; `sync` and `reset` records carry it for
  the first time.
- The RTR client accepted IPv4 and IPv6 Prefix PDUs whose prefix length was
  above 32 or 128, or whose maxLength was below the prefix length or above
  32 or 128 (#76). It now rejects them with an error. Thanks to Sthefany
  Conceição Duquini for the fix, a first contribution to RAVEN.
- A Prefix or ASPA PDU the RTR client could not parse was logged and
  skipped, with no count, no event and no resync, so RAVEN could hold a data
  set that differed from the cache's (#77). It is now a client fault with
  RFC 8210 code 0 (Corrupt Data), handled as codes 6 and 7 are: counted in
  `raven_rtr_protocol_errors_total{code="0"}`, one `error` event per sync
  with `error_origin` `client` and `error_count`, and a Reset Query on the
  same session, at most once per 5 minutes per cache. The session is kept,
  where RFC 8210 drops it. In the NDJSON contract, `error_code` with
  `error_origin` `client` can now be 0; `schema_version` stays 1, since a new
  enum value is an additive change.

## v0.4.0 (2026-10-19)

### Security
- A Route Monitoring message whose Withdrawn Routes Length exceeded the
  UPDATE, or whose BGP Length was below 19, panicked the daemon. Any source
  able to reach the BMP port could crash RAVEN with one message.
- A single BMP message header could make RAVEN allocate up to 4 GB. BMP
  messages are now capped at 1 MiB (the session is closed) and Statistics
  Report sizing is bounded by the bytes present.
- New `bmp.allowed-routers` closes connections from any other source before
  reading a byte; the HTTP API now binds to loopback by default.
- If you run an earlier version with a BMP port reachable from untrusted
  networks, upgrade and restrict BMP sources (allowlist and host firewall).

### Changed
- **Breaking:** the HTTP API the CLI talks to now binds to `127.0.0.1:11020`
  by default instead of every interface (`:11020`). Anyone running the CLI
  (`raven status`, `raven routes`, `raven watch`, ...) against a daemon on
  another host must now set `api.listen` (for example `"0.0.0.0:11020"`)
  on that daemon, and should restrict access to it. The Prometheus metrics
  listener is unchanged.
- **Breaking for dashboards:** `raven_bmp_peer_state` gains `router_addr` and
  `peer_distinguisher` labels, so the same peer address on two routers or
  in two VRFs no longer shares one series.
- Status totals (`raven status`, `/api/v1/status` `total_routes` and
  `by_posture`) and per-peer `route_count` now count Adj-RIB-In pre-policy
  routes only, as `raven_routes_total` always did; they used to add up every
  RIB, counting a route twice when a router sent pre- and post-policy. The
  other RIBs are reported apart (`by_rib`, `routes_by_rib`).
- Route and withdrawal events carry the monitored router in `router_id`
  (they had the peer's BGP identifier, or the peer's address).
- The daemon reports the build's version (`raven status`), from the same
  build info as `raven version`; it always said "dev". Build info moved from
  `internal/cli` to `internal/buildinfo` (Makefile LDFLAGS updated).
- Malformed BGP UPDATEs in Route Monitoring are handled as RFC 7606 tells
  the monitored router to, so RAVEN's table matches the router's Adj-RIB-In:
  treat-as-withdraw (malformed AS_PATH, ORIGIN, NEXT_HOP, MED, COMMUNITIES,
  LARGE_COMMUNITY, attribute overruns and flag errors, missing mandatory
  attributes) withdraws the UPDATE's prefixes instead of storing them;
  a malformed AS4_PATH or AS4_AGGREGATOR is discarded; of a repeated
  attribute the first is kept. Session-reset errors (malformed NLRI or
  MP_REACH next hop, repeated MP_REACH/MP_UNREACH, overflowing length
  fields) withdraw every prefix that parses and mark the peer
  `malformed_input` in `/api/v1/peers` and `raven peers` until its next
  Peer Up; the BMP session stays up. Such routes used to be stored with
  partial attributes, and a truncated AS_PATH gave a false ROV origin.
- ROV takes no origin from confederation member ASes in the AS_PATH; it
  used to check a route against the last one. Per RFC 6811 §2, a route
  whose AS_PATH is empty or ends in AS_CONFED_SEQUENCE/AS_CONFED_SET has the
  monitored router's own AS as origin and is validated normally: inside a
  confederation, the confederation identifier when RAVEN can infer it (the
  single other local AS the router uses towards external peers; for an
  empty path, only once a route with confederation segments has shown the
  router is in one), since its ROAs are registered under that AS; else the
  local AS from Peer Up's Sent OPEN (the member AS in a confederation),
  which the reason says. `origin_asn` shows that AS. With no local AS known the route
  is NotFound ("origin unknown: local AS not known"). Such routes used to
  get origin 0 and NotFound, the confederation reason wrongly citing §2.
  ASPA still does not verify an empty AS_PATH (Unknown), now with a reason.
  ASPA
  does not verify routes with confederation segments (Unverifiable, with
  the reason; draft-ietf-sidrops-aspa-verification-24 §6.2); member ASes
  used to be treated as hops.

### Added
- `raven status --router` and `raven peers --router` (API `router` on
  `/api/v1/status` and `/api/v1/peers`): only that router's peers, by
  address or BMP sysName, as `routes` and `watch` match it. Status totals
  stay daemon-wide.
- `raven routes --rib` with `--prefix` or `--origin-asn` looks up that RIB in
  the prefix and origin indexes, which hold every RIB, instead of scanning
  the table.
- `raven_bmp_unsupported_nlri_total{afi,safi}` counts NLRI RAVEN does not
  decode, instead of dropping it silently.
- `raven_bmp_malformed_updates_total{action,reason}` counts malformed
  UPDATEs by RFC 7606 action and reason (all series exported at 0), with a
  WARN per peer and reason at most once a minute (router, peer, reason,
  action, and how many were suppressed).
- `raven routes --rib` (API `rib` parameter): adj-rib-in-pre (default),
  adj-rib-in-post, adj-rib-out-pre, adj-rib-out-post or loc-rib, so
  outbound routes can be listed. `/api/v1/watch` streams are filtered by RIB
  only when `rib` is given.
- `make fuzz`: native Go fuzzing of the BMP message, Peer Up/OPEN and UPDATE
  decoders (not part of `make check`).
- `bmp.allowed-routers`: IP addresses and prefixes BMP connections are
  accepted from. Other sources are closed at accept, before any byte is
  read, logged at WARN and counted in
  `raven_bmp_rejected_connections_total{reason}`. Empty or absent still
  accepts any source, with a startup WARN when the BMP listener is not on
  loopback. Invalid entries fail config validation.
- `api.listen` sets the API's bind address.
- One startup INFO line, `listeners bound`, lists every listener (BMP, API,
  metrics, pprof if enabled) with the address it actually bound.
- RTR anomaly detection: adaptive median/MAD-based detector for RTR sync
  telemetry (interval, duration, VRP/ASPA churn) with per-cache rolling
  baselines, hard-trip and correlated-trip classification.
- Restart-safe baseline persistence via `--anomaly-snapshot` on
  `raven rtr monitor` — anomaly detector windows survive process restarts.
- `raven rtr seed-baseline` command to seed a detector baseline from
  historical NDJSON telemetry, avoiding the ~25-hour warm-up window on
  every fresh deployment.
- New Prometheus metrics: `raven_rtr_anomaly_total`,
  `raven_rtr_anomaly_last_timestamp`.
- `lab/04-rtr-anomaly.sh` Containerlab demo scenario for live RTR
  anomaly detection (bulk SLURM ROA injection, serial-based confirmation).
- Opt-in pprof profiling endpoint (`debug.pprof.listen`, off by default)
  for diagnosing memory growth on long-running daemons. Served on its own
  listener and mux, never on `http.DefaultServeMux`; warns at startup if
  bound beyond loopback.

### Fixed
- ROV follows RFC 6811 §2 for a route whose AS_PATH ends in an AS_SET: its
  origin is NONE, so it is Invalid under any covering VRP and NotFound
  otherwise, each with a reason. The set's last member used to be taken as
  the origin, which a VRP could match (Valid). Its `origin_asn` is now 0.
- `RAVEN_*` environment variables override nested and hyphenated config
  keys (`RAVEN_BMP_LISTEN`, `RAVEN_API_LISTEN`, `RAVEN_LOGGING_LEVEL`,
  `RAVEN_VALIDATION_ASPA_DEFAULT_PROCEDURE`, ...): dots and dashes map to
  underscores, and keys without a default are bound too. They were ignored.
- `rtr.expire-interval` is applied: it overrides each cache's Expire
  Interval, clamped to RFC 8210's 600-172800 s, and the value in effect is
  logged at startup. It was read and never used.
- Route JSON `timestamp` (routes and watch) is the route's receive time,
  RFC 3339 UTC: the BMP per-peer header's, or RAVEN's when the router sends
  0. It was always "".
- `raven validate` rejects `--origin-asn` and `--rtr`, which it accepted and
  ignored, until one-shot RTR validation exists.
- A Route Monitoring message whose BGP Length field was below 19 panicked
  and took down the daemon. The fuzz targets missed it: they reimplemented
  that step with a guard; they now call the listener's decoder.
- Withdrawals in an UPDATE whose other fields are malformed are applied;
  the whole UPDATE used to be dropped, leaving the routes in the table.
- BMP/BGP decoding of untrusted input: a malformed UPDATE (Withdrawn Routes
  Length past the message) panicked and took down the daemon; a BMP header
  could make RAVEN allocate up to 4 GB (messages are now capped at 1 MiB and
  the session closed); a Statistics Report count sized a map.
- AS_PATH from peers on 2-octet sessions (BMP A flag) is read with 2-octet
  ASNs and merged with AS4_PATH (RFC 6793); it was read as 4-octet.
- Adj-RIB-Out (RFC 8671) routes are stored as such, no longer overwriting
  the peer's Adj-RIB-In routes. They get ROV; ASPA verification, defined for
  received routes, is not run (ASPA Unverifiable, with the reason). They
  raise no events. Counted in `raven_adj_rib_out_routes_total`.
- IPv4 unicast in MP_REACH/MP_UNREACH (including RFC 8950 IPv6 next hops) is
  decoded; it was dropped.
- RFC 9072 extended OPEN optional parameters are read in Peer Up.
- RTR anomaly detector no longer evaluates or contaminates its baseline
  with full (non-incremental) RTR syncs, which previously produced a
  false-positive high-severity anomaly on every `raven rtr monitor`
  startup.
- A router reconnecting while its old BMP session was still open could
  empty the route table: when the stale session finally closed, its
  withdraw-all removed the routes the new session had just re-announced
  (seen in production as 643k → 8k routes). Routes now record the BMP
  session that announced them, and peer-down and session-end withdraw-alls
  remove only that session's routes. A new session from a router that
  already has one open supersedes it: the old socket is closed, a WARN
  "superseding stale BMP session" is logged, and the old session's
  in-flight updates are dropped. A peer-down still also removes the peer's
  routes restored from a snapshot; a session end leaves those to stale
  eviction. Large withdraw-alls are applied in chunks between ingest
  events instead of blocking ingest.
  **Note:** "same router" means same source IP address. Routers that reach
  RAVEN through one NAT address will supersede each other's BMP sessions;
  give each router its own address.
- Re-validation after an RTR update could undo BMP ingest: it ran on the
  RTR goroutine alongside ingest, changed routes in place while the API and
  metrics were reading them, and re-inserted routes it had read earlier.
  A route withdrawn in the meantime could come back, and a route a newer
  BMP session had re-announced could be handed back to the older session
  (and removed with it when that session ended). Re-validation and stale
  eviction now run in the ingest loop, the route table's only writer, a
  chunk at a time between ingest events; RTR updates that arrive during a
  pass are coalesced into one follow-up pass. Each route is re-validated on
  a copy and swapped in with `Table.Replace` only if the table still holds
  that same route, so readers never see a half-updated route.
  `Engine.RevalidateAll` has been removed.
- The RTR client only queried a cache after a Serial Notify, so a cache that
  does not notify was never polled, and a quiet cache looked the same as a
  stuck client. It now polls at the Refresh Interval from each End of Data
  (RFC 8210 defaults when the cache sends none), fails a query unanswered
  within the Retry Interval, and logs an ERROR and sets
  `raven_rtr_data_expired{cache}` to 1 when no sync completes within the
  Expire Interval; the data is kept. `raven_rtr_last_sync_seconds` still
  records every completed sync; the new
  `raven_rtr_last_serial_change_seconds` records syncs that brought a new
  serial, and `rtr monitor` sync events carry `serial_changed`. A poll that
  finds nothing new no longer triggers a revalidation pass in `raven serve`.
  RTR connections (plain TCP and TLS) now use TCP keepalive (60s idle, 4
  probes 15s apart), so a dead cache or path is detected in about two
  minutes even between polls.
- RTR version negotiation treated every cache Error Report as a version
  problem and logged "falling back to RTR protocol version 1", but never
  actually stayed at the lower version, so a version-1-only cache could not
  be used at all. RAVEN now downgrades only on Error Report code 4
  (Unsupported Protocol Version) and keeps the negotiated version across
  reconnects. A downgraded client re-probes the configured version on a
  separate short connection every `rtr.version-reprobe-interval` (default
  1h), logging INFO; if the cache now accepts it the session reconnects at
  that version and ASPA sync resumes, otherwise a WARN says it stays
  downgraded for another interval and the running session is untouched.
  Code 2 (No Data Available, e.g. Routinator's "Running initial
  validation" at startup) is retried later at the same version, and
  `rtr monitor` reports it as a low-severity `cache_not_ready` event rather
  than a high-severity anomaly. The negotiated version is logged on every
  session and exported as `raven_rtr_protocol_version{cache}`; on a version
  0 or 1 session the ASPA store is cleared and a WARN says ASPA validation
  is unavailable.
  
- Prefix queries (`raven routes --prefix`, `/api/v1/routes?prefix=`) running
  while routes on the same prefix were withdrawn could return duplicate routes
  and miss others (data race in the prefix index).

## v0.3.3 (2026-07-02)

### Added
- RTR session telemetry: structured per-sync event capture (VRP/ASPA
  announced/withdrawn deltas, sync duration, interval between serial
  advances, sync type full vs incremental) wired into the RTR client
  at four points: session connect, EndOfData, PDUCacheReset, and
  PDUErrorReport. Events written as NDJSON and mirrored on a buffered
  channel for downstream consumers.
- `raven rtr monitor` command: standalone RTR cache observer for
  baseline data collection and diagnostics. Config-file-free (flags
  only: `--cache`, `--log-file`, `--transport`, `--prometheus`).
  Graceful shutdown with bounded 70s grace period. Optional Prometheus
  endpoint. Useful for characterising normal RTR behaviour before
  deploying full RAVEN.
- `tls-min-version` config option for RTR and BMP TLS transports.
  Accepts `1.2` or `1.3`; defaults to TLS 1.2 minimum. Addresses
  operator transport security requirements (Orange/AS3215).

### Fixed
- RTR client: 65s read deadline with benign-timeout handling prevents
  shutdown from blocking indefinitely on idle caches while avoiding
  spurious reconnects on healthy sessions.
- RTR client: proto version reset to configured starting version on
  each reconnect, preventing permanent version downgrade caused by
  transient errors during cache startup.
- Telemetry event channel drained in standalone `rtr monitor` mode
  to prevent buffer fill and drop warnings during sustained reconnect
  loops.

### Changed
- Grafana: BGP Peers panel filtered to IPv4-only peers, height
  increased to accommodate IPv6 peer additions.

## v0.3.2 (2026-06-16)

### Fixed
- Demo lab: all `docker exec` calls in `demo-master.sh` now use `sudo` (silent
  injection failures occurred when run without root)
- Demo lab: `setup()` now injects `LEAK-PREFIX` prefix-list into running FRR
  containers via `vtysh` post-deploy; Containerlab mounts `frr.conf` but FRR
  does not reload on redeploy, causing the leak scenario to fail on cold start
- Demo lab: Routinator 0.15.1 changed CLI syntax; `--config` flag must now be
  passed as a global flag before the subcommand
  (`routinator -c ~/.routinator.conf server`) not after it
- Grafana: BGP Peers panel filtered to IPv4-only peers and panel height
  increased (IPv6 peer additions doubled tile count, causing overflow)

## v0.3.1 (2026-06-08)

### Added
- IPv6 route monitoring via BMP (`MP_REACH_NLRI` / `MP_UNREACH_NLRI` parsing)
- IPv6 ROV validation
- IPv6 origin hijack scenario in demo lab (`./demo-master.sh hijack6`)
- TLS support for BMP listener and RTR client; skip TCP buffer tuning
  (`SetReadBuffer`/`SetWriteBuffer`) for TLS connections (WSL2 compatibility)

### Fixed
- Demo lab: `lacnic` scenario 4 route leak used inline `LEAK-INJECT` route-map
  with wrong prepend ASN (AS64496 → ROV:Invalid); replaced with permanent
  `ROUTE-LEAK` route-map (prepend AS1199 → ROV:Valid, ASPA:Invalid,
  posture:path-suspect as intended)
- Demo lab: `leak` and `hijack6` vtysh commands converted to heredoc syntax
  (`docker exec ... bash -c "vtysh << 'VTYSH' ... VTYSH"`) to fix silent
  failures caused by leading spaces in `-c` arguments
- Demo lab: leak scenario prefix corrected to `193.0.0.0/21` (AS3333 /
  RIPE NCC); SLURM ASPA assertion added for AS3333 with provider AS1103
  (excluding AS65000 to trigger path-suspect)

### Changed
- Demo lab internet router ASN changed from AS2121 to AS64496 to avoid
  spurious `path-suspect` at baseline caused by real-world RPKI/ASPA
  records for AS2121

## v0.3.0 (2026-05-26)

### Added
- Event Engine: configurable triggers on posture changes
  (ROV state change, new route with specific posture,
  RTR cache failure) with webhook HTTP POST and file
  log actions
- Flowspec lifecycle management: detect origin-invalid
  route → generate Flowspec rule → inject via GoBGP →
  monitor → expire after configurable TTL. Dry-run mode
  and approval webhook supported.
- `raven audit` — full security posture report for a
  router: per-peer posture breakdown, ROV/ASPA coverage,
  recommendations. Outputs table, JSON, or markdown.
- `raven check stealthy` — detect stealthy BGP hijacks
  by comparing BMP control-plane view against data-plane
  forwarding via probes
- Warm-start persistence: snapshot route table and RPKI
  caches to disk on shutdown, restore on startup
- OpenTelemetry OTLP metrics export alongside Prometheus
- RTR-over-TLS: configure `transport: tls` and optional
  CA cert under any RTR cache entry
- BMP listener TLS: optional TLS termination on the BMP
  listener with mutual TLS support
- Event Engine ASN triggers: `asn` and `protected_asn`
  trigger types (contributed by Orange/AS3215)

### Fixed
- RTR `rtr-version` config field now correctly wired
  through to the client (was previously ignored)
- TCP socket buffer tuning skipped for TLS connections
  (prevented TLS sessions from establishing on some
  platforms)

## v0.2.0 (2026-05-18)

### Added
- ASPA path verification per draft-ietf-sidrops-aspa-verification-24
- Combined security posture matrix: Secured / Origin-Only / Path-Suspect /
  Path-Only / Unverified / Origin-Invalid
- ASPA store populated via RTR v2 ASPA PDUs; re-validation on ASPA
  store updates via dirty-set propagation
- `raven aspa` — show ASPA records for an ASN
- `raven aspa recommend` — suggest ASPA objects based on observed paths
- `raven what-if` — simulate impact of reject-invalid or ASPA enforcement
- `raven watch` — stream live validation state changes
- Prometheus posture metrics reflect full ROV × ASPA matrix

## v0.1.0 (2026-04-15)

Initial public release — Phase 1 (Foundation) complete.

### BMP Ingest
- Embedded BMP receiver (RFC 7854) on configurable TCP port (default: 11019)
- Parses BGP UPDATE messages from BMP Route Monitoring PDUs
- Supports Adj-RIB-In Pre-Policy, Post-Policy, and Loc-RIB
- Per-session lifecycle management (Initiation, Peer Up/Down, Termination)

### RPKI / RTR Client
- RTR v1 (RFC 8210) and RTR v2 (draft-ietf-sidrops-8210bis) client
- VRP store for Route Origin Validation
- Multi-cache support with preference ordering and automatic failover
- Re-validation on RPKI cache updates via dirty-set propagation

### Validation Engine
- Route Origin Validation (ROV) per RFC 6811: Valid / Invalid / NotFound

### CLI
- `raven serve` — start daemon
- `raven status` — BMP peer and RTR cache health
- `raven peers` — list BMP peers
- `raven routes` — query route table with filters (prefix, origin-asn, peer, posture)
- `raven validate` — one-shot prefix validation

### Observability
- Prometheus metrics endpoint (default: 9595)
- Pre-built Grafana dashboards (Security Posture Overview, Per-Peer Deep Dive)

### Demo Lab
- Containerlab topology: internet AS64496 → upstream AS65000 → edge AS65001
- Scripted demo scenarios: origin hijack, route leak