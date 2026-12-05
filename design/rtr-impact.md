# Design: `raven rtr impact`, which routes an RTR update moved

Status: **approved** (2026-12-05): D1–D9 as proposed, with the changes in
"Decisions on review" below. Implemented on `feat/rtr-impact` (see
"Implementation"). The samples were made against the lab before the
implementation, by a throwaway prototype that runs RAVEN's own
revalidation path ("How the samples were made"); case 1's tables are
rendered by the implemented `raven rtr impact`. File references are relative
to `internal/`.

`raven rtr impact` answers, for every RTR update RAVEN applied: which cache
and serial (or reset) it was, which records it changed, which of those
changes the union of caches did not see (masked), and which routes changed
ROV state, ASPA state or posture because of it, per router and peer. It is
the first RP-health feature that ties a validator's behaviour to route
impact. The IDNIC VRP loss analysis for APRICOT (how many routes went
Valid → NotFound, at which peers) would have been one command, and the
Routinator 0.15.1 cache that served RIPE = 0 would have shown up as one
update with a large `coverage_lost` count, attributed to that cache and
session.

## Decisions on review

| # | Decision | Effect on the design |
|---|---|---|
| D1–D9 | **Approved** as proposed (see "Decisions for review" at the end), with the changes below. | |
| D5 | **The fields are `data_fingerprint_from` / `data_fingerprint_to`**, never "digest". | `records.data_fingerprint_from/_to`. They are `store.Fingerprint`, the `data_fingerprint` of RTR telemetry: an order-independent sum of 128-bit record hashes per cache, kept in O(1) per record, meant to tell sets apart inside one RAVEN. They are not the `vrp_digest` / `aspa_digest` of design/rp-health-federation.md, which are SHA-256 over a specified canonical form, reproducible by other implementations and published. Neither can be derived from the other. |
| D7 | **Defaults are provisional**: validated only on an 18-route lab, to be tuned on a full-table deployment. | Said in the trigger's doc comment, the configuration docs and this document. |
| D8 | **`top_lists_approximate: true`** on the record when any space-saving list evicted, and **"(approx.)"** in the table. | `impact.top_lists_approximate`; the table marks the three top lists. |
| R1 | **Anomaly-detector events carry the update_id(s) of the update they observed**, so they join with `rtr_update_impact` and `rtr_bulk_change`. | `raven serve`: `rtr_stale` and `rtr_data_regressed` events carry `update_ids` (webhook and log). `raven rtr monitor`: `sync` records gain `session_id` and `update_id`; `anomaly`, `stale`, `stale_resolved` and `data_regressed` records gain `update_id` (NDJSON contract, additive). The update_id is the same string in both tools. |
| Q1 | **The summary design is design/rp-health-federation.md.** | Referenced in "RP-health summary". |
| Q2 | **Per-update `masked` block only**; cross-cache comparison stays out of serve (RP-health track, #132). | |
| Q3 | **`aspa_availability` passes fire the event.** | They get records and go to the trigger like any update. |

## Corrections to the brief

These came up while surveying the code and the lab. Each changes part of the
design.

1. **Deltas are merged before the pass, and a pass can cover several
   updates.** `requestRTRUpdate` merges every delta into `pendingDelta`
   (`server/server.go`) and keeps only `{cache, serial}` per update. A pass
   that starts while another runs collects every update that arrived in
   between. Attribution per update needs each update's own delta kept until
   its pass ends, and a rule for routes that more than one update in the
   same pass could have moved (see "Attribution").
2. **Full syncs keep no record detail.** `DeltaRecorder` drops its lists on
   `MarkFull`, and `ReplaceOwner` returns counts only. "What did the reset
   remove" has to be computed inside `ReplaceOwner`'s existing walk. Keeping
   a copy of the previous set instead was measured at **+112 MiB** (map) or
   **+40 MiB** (slice) for the lab's 1.04M VRPs, so this design rejects it.
3. **ASPA provider sets are too large to report whole.** AS14789's record in
   the lab has about 280 providers. Before/after sets in the record were
   unreadable in the table and cost most of an entry's memory. Items carry a
   provider diff (`providers_added`, `providers_removed`) and the two
   counts. `raven explain` and `/api/v1/aspa/record` give the full set.
4. **`rtr_bulk_change` already exists** (`events/engine.go`, `RTRBatch`).
   It is per pass and guards per-route actions. The new event is per update
   and is a summary. It does not replace the guard (see "Event").
5. **Not every pass comes from an RTR update.** `noteASPASource` requests a
   full pass when ASPA verification turns on or off: the first sync at RTR
   version 2, or the last v2 cache falling back to v1. A snapshot restore
   followed by a cache's first full sync is another case. Records carry a
   `cause` so these passes are reported rather than lost.
6. **Metric label name.** Every `raven_rtr_*` metric labels the cache as
   `cache` (the value is the address, which `Client.CacheID()` returns
   today). The new metrics use `cache` too, so they join on the existing
   ones. The JSON field is `cache_id`, as in explain. Review decision D3.
7. **RTR carries no TAL.** "RIPE = 0" can't be named from RTR data alone.
   The record shows the effect: this cache's VRP total falls, and
   `coverage_lost` rises, attributed to the cache and session. Naming the
   TAL needs the cache's own status endpoint (Routinator `/status`
   `vrps-per-tal`). That belongs to the RP-health summary, not here.
8. **A local exception change is not identifiable in RTR.** The SLURM
   removal in case 1 arrived in the same serial as 34 ordinary upstream
   changes, and nothing in RTR tells them apart. The record lists the
   records; it can't say which came from SLURM.
9. **Lab state differs from the brief's assumptions.** The lab Routinator is
   0.16.2. It is the only cache, so masked changes can only be shown with a
   mocked second cache. Routes under 192.0.2.0/24 exist only while
   demo-master's `hijack` step runs, so case 1 was rerun with it (2026-12-04).
   For the rerun, the lab's `raven serve` was rebuilt from main (f89b455,
   with #134 and #135).

## Record

One record per RTR update that changed this cache's data or serial (End of
Data with a serial change, or any full sync). Field names reuse the
provenance names from #134 (`cache_id`, `serial`, `session_id`).

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | int | 1 |
| `update_id` | string | `<cache_id>/<session_id>/<serial_to>`. Unique, opaque. |
| `seq` | uint64 | Monotonic per `raven serve`. Restored records keep theirs, and new ones continue after the highest. |
| `cause` | string | `rtr_update`, `aspa_availability` (no serial), or `snapshot_restore` (first sync after a restore). |
| `cache_id` | string | `Client.CacheID()` |
| `session_id`, `previous_session_id` | uint16 / null | `previous_session_id` is null for the first session of the process. |
| `session_changed` | bool | The cache came back with a new session ID: a restart, or a new cache behind the same address. |
| `serial_from`, `serial_to` | uint32 / null | `serial_from` is the serial this cache's data was at before. After a reset it belongs to the old session. |
| `sync_type` | string | `incremental` or `full`, as in RTR telemetry. |
| `full_sync_reason` | string / null | `first_sync`, `reconnect` (Reset Query on a new connection), `cache_reset` (Cache Reset PDU), or `self_heal` (`healResync`). |
| `protocol_version` | int | The session's RTR version. |
| `end_of_data_at`, `revalidated_at` | time | When the update landed, and when its pass finished. |
| `anomaly_window` | string | `included`, or `excluded_full_sync`: the anomaly detector does not evaluate it (see "Full syncs"). |
| `records.data_fingerprint_from`, `records.data_fingerprint_to` | string / null | The cache's data fingerprint before and after (decision D5). Equal: the update left the data as it was, like case 2's reset. Not the SHA-256 digests of the RP-health summary. |
| `records.vrp` | object | `announced`, `withdrawn`, `total_before`, `total_after` (this cache's own set, as `vrp_total` in RTR telemetry), and `announced_items` / `withdrawn_items` up to the cap, with `items_truncated`. |
| `records.aspa` | object | `added`, `changed`, `removed`, totals, and `items` `{customer_asn, change, providers_added, providers_removed, providers_before_count, providers_after_count}` up to the cap. |
| `masked` | object | Changes at this cache that the union did not see (see "Masked changes"). |
| `impact` | object | The route side (below). |

`impact`:

| Field | Meaning |
|---|---|
| `attribution` | `exact` (the pass covered this update alone), or `shared` (see "Attribution"). |
| `shared_with` | `update_id`s of the other updates in the same pass. |
| `pass` | `mode`, `candidates`, `revalidated`, `changed`, `skipped_superseded`, `aspa_scanned`, and `took_ns`: the pass's existing counters, as the "re-validation complete" log line has them. |
| `routes_changed`, `default_view_routes_changed` | Routes whose ROV state, ASPA state or posture changed: the same test `notifyRevalidated` applies. All RIBs, and the default view only. |
| `classes` | `coverage_lost`, `newly_invalid`, `coverage_gained`, `invalid_cleared`: route counts (see "Transition classes"). |
| `transitions` | `{dimension, from, to, routes}`. `dimension` is `rov`, `aspa` or `posture`. ROV and ASPA states are snake_case (`not_found`); postures keep their existing names (`origin-only`). |
| `top_vrps` | `{vrp, change, routes}`, top N: the records that moved the most routes, from each changed route's covering VRPs before and after (`ROV.MatchedVRPs`). This is the blast radius per record. Added after case 2b showed that top prefixes tie. |
| `by_peer` | Per `(router, peer)`: `router_name`, `peer_asn`, `routes_changed`, `by_rib`, and `transitions`. Top N by routes. |
| `top_prefixes` | `{prefix, origin_asn, routes, transitions}`, top N. |
| `top_origin_asns` | `{asn, routes}`, top N. |
| `lists_truncated` | Some top-N list was cut. |
| `top_lists_approximate` | `top_vrps`, `top_prefixes` or `top_origin_asns` came from a bounded counter that evicted, so their counts may be overestimates (decision D8). |

Caps: 50 items per record list, and top 10 for peers, prefixes and origin
ASNs. Both are configurable (`rtr.impact.items`, `rtr.impact.top`).

### Transition classes

The raw transitions answer "how", and the classes answer "is this bad":

- `coverage_lost`: ROV `valid`/`invalid` → `not_found`, or ASPA
  `valid`/`invalid` → `unknown`. Data that decided the route disappeared.
  IDNIC's Valid → NotFound is this, and so is RIPE = 0. Invalid → NotFound
  counts here too: a hijack that stops being flagged is lost protection, not
  an improvement (case 1).
- `newly_invalid`: anything → `invalid`, in ROV or ASPA.
- `coverage_gained`: `not_found` → `valid`, or `unknown` → `valid`.
- `invalid_cleared`: `invalid` → `valid`.

A route counts once in each class that any of its dimensions puts it in.

### Attribution

When a pass covers one update, every change is that update's (`exact`).
When it covers several, each changed route is tested against each update,
with the predicate the dirty set used to select it. An incremental update
matches when one of its VRP prefixes covers the route's prefix, or one of its
ASPA customers is in the route's AS_PATH. A full update matches every
route. A route that one update matches is attributed exactly. One that
several match counts under each of them, and those records say
`attribution: shared` and list `shared_with`. Metrics count a shared route
once per update, so shared passes are the one place where the per-cache
transition counters can sum to more than `raven_route_posture_changes_total`.
That is documented, not hidden.

## How it hooks in (one revalidation path)

No second revalidation path. Every piece rides on what exists:

1. **`rtr.Client` / `store`**: the `DeltaRecorder` records, per withdrawn
   VRP, whether it left the union. `RemoveVRPFrom` already knows
   (`released`, plus the remaining owner mask). Per changed ASPA customer,
   it records the provider diff, which `ASPAStore.Announce` already computes
   to report `changed`/`replaced`. `ReplaceOwner` (VRP and ASPA) returns
   capped added/removed lists and masked counts from the walk it already
   does (`clearOwnerLocked`). The `Delta` gains `Update` (cache_id, session,
   serials, sync type, reason) and `Detail` (the capped lists). The dirty
   set still uses `VRPAnnounced`/`VRPWithdrawn`/`ASPACustomers`, unchanged.
2. **`server.requestRTRUpdate`** keeps the merge as it is. The
   `rtrUpdate{cache, serial}` it already appends grows into a pointer to the
   update's own `Delta` (no copy: the delta already exists).
3. **`startRevalidation`** starts an `impact.Collector` for the pass's
   updates, next to `startRTRBatch`.
4. **`notifyRevalidated`**, the one `OnChange` hook, already filters to
   state changes and calls `publishChange`. It also calls
   `collector.Add(old, updated)`. `old` is the route as the table held it:
   for a full sync, the pre-reset state, because `ReplaceOwner` swaps the
   set in at End of Data and routes keep their annotations until the pass
   reaches them.
5. **`stepRevalidation`** completion: `collector.Finish()` builds the
   records, then pushes them to the ring, updates the metrics and offers the
   event. The work is O(changed routes). Nothing runs per unchanged route.

`publishChange` is not changed. Watch, the posture metric and the event
engine see exactly what they see today.

## Masked changes

A record withdrawn by one cache but still held by another doesn't change
the union, so no route moves. Each such record is listed in `masked.items`
(`{kind, vrp | customer_asn, held_by}`), with counts
`vrp_withdrawn_still_held`, `vrp_announced_already_held` and `aspa_masked`.
`caches_compared` is the number of other caches that were synced. With one
cache it is 0, and the table says "nothing to compare" rather than "none".

Masking is normal for a while. Two caches refresh at different times, so a
withdrawal at the first cache is masked until the second catches up.
Divergence that persists is an RP-health signal, and
`telemetry/crosscache.go` already judges persistence for
`raven rtr monitor` (settle window, then minority attribution). The impact
record reports the per-update fact. The masked event threshold defaults to
off, and persistence stays with the cross-cache logic, which `raven serve`
does not run (decision Q2: that is the RP-health track, #132).

## Full syncs and resets

- **Impact is relative to the state before the reset.** This needs nothing
  new: the routes still carry their pre-reset annotations when the pass
  reaches them (hook 4). The records side gets the reset's net change from
  `ReplaceOwner` (hook 1). A restarted cache that serves partial data shows
  as `records.vrp.total_before` ≫ `total_after`, `session_changed: true`,
  and `coverage_lost` in the impact.
- **While the cache has no data**, the stores keep this cache's previous
  data (`ReplaceOwner` only swaps at End of Data, and expiry keeps the data
  too). So nothing moves, and there is no record, until the first End of
  Data of the new session. That gap is visible in the record: `end_of_data_at`
  of the reset versus the previous record of that cache. The disconnects
  are already counted by `raven_rtr_disconnects_total`.
- **The anomaly-window rule is unchanged.** `Detector.ObserveSyncEvent`
  skips full syncs because a full sync reports the whole data set, not a
  change. Impact reporting does the opposite on purpose: a reset is exactly
  when routes move most, so full syncs get records, metrics (with
  `sync_type="full"`) and events. Impact records never feed the detector.
  `anomaly_window: excluded_full_sync` says so on the record, so a reader
  comparing an impact spike with the anomaly log knows why the detector
  stayed quiet.

## Surfaces

### CLI: `raven rtr impact`

Beside `raven rtr monitor` and `raven rtr dump`. Unlike them, it reads from
`raven serve` (`--address`, as `raven routes` and `raven explain` do),
because impact needs the route table. The help text says so.

```
raven rtr impact [--cache ID] [--session N] [--serial N] [--since DUR|TIME]
                 [--min-routes N] [--limit N] [--format table|json]
```

- With no selection, it prints a list, newest first: one line per update.
- `--serial` (with `--cache` if several caches exist, and `--session`
  after a reset) or `--limit 1` prints the detail view of that update.
- `--format json` prints the API response as is.

### API: `GET /api/v1/rtr/impact`

Query: `cache`, `session`, `serial`, `since`, `min_routes`, `limit`.
Response: `{"schema_version":1, "history":{"capacity":256,"held":N,"oldest_at":...}, "updates":[record...]}`,
newest first. Update IDs contain `/` and `:`, so they are not path
segments: selection is by query only. A JSON Schema goes in
`schema/rtr-impact.v1.json`, as for `rtr-monitor-ndjson.v1.json`.

### Event: `rtr_update_impact`

Once per record, to rules with an `rtr_update_impact` trigger, when any
threshold is met:

```yaml
- name: rtr-update-impact
  trigger:
    type: rtr_update_impact
    min_coverage_lost: 10      # default 10
    min_newly_invalid: 10      # default 10
    min_routes_changed: 0      # 0 = off
    min_masked: 0              # 0 = off (masking is transient; see above)
    full_syncs: true           # default true
  actions:
    - type: webhook
      url: ...
```

The keys are snake_case, as every other trigger key (`asn_match`); the
proposal had them with dashes. **The defaults are provisional** (decision
D7): they were validated only on an 18-route lab, and are to be tuned on a
full-table deployment. A trigger with every threshold 0 is refused: it could
never fire. `aspa_availability` passes go to the trigger too (Q3).

The payload is the record without the item lists: counts, classes, the
transitions, and the top 5 prefixes and peers, so a webhook body stays
small. Only notification actions run, as for `rtr_bulk_change`. Routine
refreshes don't fire: case 3 (+233/−53 VRPs) has every count at 0. The
bulk guard is unchanged. `rtr_bulk_change` gains the `update_id`s of its
pass, and `rtr_stale` and `rtr_data_regressed` the update whose data they
observed (R1), so every RTR event joins on `update_ids`.

### Prometheus metrics

All labelled `cache` (decision D3), with values from fixed enums:

| Metric | Labels | Series per cache |
|---|---|---|
| `raven_rtr_updates_total` | `cache`, `sync_type` | 2 |
| `raven_rtr_update_records_total` | `cache`, `kind` (vrp, aspa), `op` (announced, withdrawn, added, changed, removed) | 5 |
| `raven_rtr_update_masked_records_total` | `cache`, `kind` | 3 |
| `raven_rtr_update_route_transitions_total` | `cache`, `dimension`, `from`, `to` | 62 (12 ROV, 20 ASPA, 30 posture), created on first use |
| `raven_rtr_update_route_classes_total` | `cache`, `class` | 4 |
| `raven_rtr_update_routes_changed` | histogram, `cache` | buckets 0, 1, 10, 100, 1k, 10k, 100k, 1M |

At most 76 counter series plus one histogram per cache, and 63 caches at
most (`store.MaxOwners`). Measured: 773 B per series, so about 59 KiB per
cache with every transition seen. Prefixes and ASNs never become labels.

## Retention

An in-memory ring of the last **N = 256** records (`rtr.impact.history`).
256 covers more than two days of one cache refreshing every 10 minutes, or
about half a day for four caches. That is enough to look back over an
incident window.

Memory (measured, see gap G6): real lab records are 0.5–6.5 KiB, and a
record with every list at its cap is 56.5 KiB. The bound is N × the
cap-full size: **14.1 MiB at 256**, and about 1.6 MiB in practice. Records are immutable
once pushed, and readers copy the slice under an RWMutex.

Persistence later: `impact.History` gets `Snapshot() []Record` and
`Restore([]Record)`, as `VRPStore` and `routetable.Table` have, plus
`snapshot.Writer.WriteRTRImpact` / `Reader.ReadRTRImpact` and an
`RTRImpactSnapshot` in `snapshot/v1`. Restore keeps the restored `seq`s
and continues after the highest. The first sync after a restore gets
`cause: snapshot_restore`, because the restored VRPs are Unowned and that
sync replaces them. Nothing is persisted in this change.

## RP-health summary

The summary is design/rp-health-federation.md (`raven.rp-health.summary`,
version 1). Its per-cache objects use the same provenance names (`cache_id`,
`serial`, `data_age_ns`), so a cache's entry can embed `"impact": {...}` with
exactly these keys and no renaming. Note D5: the record's
`data_fingerprint_*` and the summary's `totals.vrp_digest` / `aspa_digest`
are different things, and the summary must not take one for the other.

- `last_update`: one record, as above.
- `window`: `{since, updates, full_syncs, routes_changed, classes, transitions, masked}`,
  sums over the window with the same field names as a record.

## Lab RPKI state (real, 2026-12-04)

- Routinator **0.16.2** at `localhost:3323` (RTR v2, ASPA on), one cache.
  Five TALs. At serial 6: 1,043,333 final VRPs, 4,478 ASPAs, and seven SLURM
  prefix assertions plus two ASPA assertions (`~/raven-lab/slurm.json`).
  A validation run takes 6–8 minutes, and runs are 10 minutes apart.
- `raven serve` on the lab ran a **pre-#134 build** (`v0.5.0-39-g71280a1-dirty`)
  for cases 2 and 3, and the main build `v0.5.0-43-gf89b455` (#134, #135)
  for case 1's rerun. Both use `raven.local.yaml`. The lab holds 18 routes
  across all RIBs (8 in the default view), from routers `edge` (AS65001) and
  `upstream` (AS65000), plus two hijack routes while demo-master's `hijack`
  step runs.
- Routes in the lab are all covered by SLURM assertions, so routine upstream
  churn moves no lab route. Every real `routes_changed` that is not 0 below
  comes from the hijack routes.

## Samples

Provenance labels: **REAL** means the data and the routes are real lab
state, run through RAVEN's own revalidation path. **MOCKED** names exactly
what was mocked.

### List view: `raven rtr impact` (REAL)

Case 1's updates, newest first, as the implemented CLI lists them:

```
END OF DATA           CACHE           SESSION  SERIAL  SYNC         VRP +/-    ASPA +/~/-  MASKED  ROUTES  TOP TRANSITION
2026-12-05 15:21:51Z  localhost:3323  3933     4→5     incremental  +545/-474  +4/~9/-5    0       2       rov not_found→invalid (2)
2026-12-04 20:15:17Z  localhost:3323  3933     3→4     incremental  +20/-9     +3/~1/-0    0       2       rov invalid→not_found (2)
2026-12-04 19:57:42Z  localhost:3323  3933     2→3     incremental  +24/-8     +2/~1/-0    0       0       -
```

Serial 4→5 is large (+545/−474) because the lab host slept overnight
between the SLURM restore and Routinator's next run.

### Case 1: SLURM removes the ROA assertion for 192.0.2.0/24, then restores it (REAL)

The steps, all on the lab (2026-12-04/05):

1. `lab/demo-master.sh hijack` (19:55:30Z): the internet router (AS64496)
   originates 192.0.2.0/24. `raven serve` holds two routes for it, both
   origin-invalid: at `edge` (adj-rib-in-pre, via AS65000, ASPA Unknown)
   and at `upstream` (adj-rib-in-post, from AS64496, ASPA Valid). The ROA
   assertion says AS65000.
2. The assertion `192.0.2.0/24 AS65000 max /24` was removed from
   `~/raven-lab/slurm.json` (19:56:32Z). Routinator applied it at serial 4
   (20:15:17Z), with 28 ordinary upstream changes in the same serial
   (correction 8).
3. The file was restored byte for byte (20:15:53Z). It took effect at
   serial 5 (15:21:51Z the next day).
4. `lab/demo-master.sh hijack-clean`: the hijack routes are withdrawn, and
   the lab is back to its 18 routes.

The live `raven serve` (main build) logged the same passes: 2 candidates
and 2 changed at serial 4, and again at serial 5.

**Serial 3→4, the withdrawal.** Both routes lost their ROA coverage:
`coverage_lost 2`. The edge route went to **unverified** (ASPA Unknown) and
upstream's to **path-only** (ASPA Valid), not to origin-only. The withdrawn
VRP is the record that moved them:

```
RTR update localhost:3323/3933/4
  cache localhost:3323   session 3933   serial 3→4   incremental   RTR v2
  End of Data 2026-12-04 20:15:17Z   re-validated 2026-12-04 20:15:18Z
  anomaly window: included
  data fingerprint 20e1e5592e13888f772e3eaf6734ac65 → 718cffdc25cb7f5f5bd47c9b436062f5

  RECORDS     ADDED  CHANGED  REMOVED   TOTAL
  VRP            20        -        9   1043546 → 1043557
  ASPA            3        1        0   4486 → 4489
  VRPs withdrawn (9):
    64.113.0.0/22            max /24   AS399672
    104.234.156.0/24         max /24   AS834
    142.111.219.0/24         max /24   AS212238
    192.0.2.0/24             max /24   AS65000
    207.189.164.0/24         max /24   AS394177
    207.210.76.0/24          max /24   AS834
    2605:9cc0:d00::/40       max /48   AS14618
    2605:9cc0:d00::/40       max /48   AS16509
    2605:9cc0:d00::/40       max /48   AS21664
  VRPs announced (20):
    1.178.86.0/24                         max /24   AS8987
    1.178.86.0/24                         max /24   AS14618
    1.178.86.0/24                         max /24   AS16509
    1.178.86.0/24                         max /24   AS21664
    1.178.86.0/24                         max /24   AS214101
    3.173.147.0/24                        max /24   AS16509
    64.69.32.0/20                         max /24   AS35916
    64.113.0.0/22                         max /24   AS834
    102.165.1.0/24                        max /24   AS213541
    104.234.156.0/24                      max /24   AS273478
    185.77.224.0/22                       max /24   AS35916
    204.13.152.0/22                       max /24   AS35916
    207.189.164.0/24                      max /32   AS394177
    207.189.164.0/24                      max /32   AS398256
    207.210.76.0/24                       max /24   AS218780
    207.210.76.0/24                       max /24   AS219075
    2001:67c:64:ffff:0:1a2:42a7:e462/128  max /128  AS0
    2607:9a00::/32                        max /32   AS35916
    2607:f130::/32                        max /32   AS35916
    2607:f130:e000::/39                   max /48   AS35916
  ASPA records (4):
    AS61478       added    +AS27665 +AS264811 (0 → 2 providers)
    AS264811      added    +AS27924 +AS393434 (0 → 2 providers)
    AS393434      added    +AS174 +AS11776 (0 → 2 providers)
    AS393984      changed  +AS3356 (2 → 3 providers)

  MASKED (changed at this cache, union unchanged: another cache still holds it)
    none   (no other cache synced: nothing to compare)

  ROUTE IMPACT   attribution: exact (this update had its pass to itself)
  2 routes changed (1 in the default view); incremental pass checked 2 of 2 candidates in 655µs
    coverage_lost 2   newly_invalid 0   coverage_gained 0   invalid_cleared 0
    rov invalid→not_found              2
    posture origin-invalid→path-only   1
    posture origin-invalid→unverified  1

  RECORDS THAT MOVED THE MOST ROUTES  CHANGE     ROUTES
  192.0.2.0/24 max /24 AS65000        withdrawn  2

  ROUTER    PEER      PEER AS  ROUTES  RIBS               TRANSITIONS
  edge      10.0.0.1  AS65000  1       adj-rib-in-pre:1   rov invalid→not_found: 1; posture origin-invalid→unverified: 1
  upstream  10.0.1.1  AS64496  1       adj-rib-in-post:1  rov invalid→not_found: 1; posture origin-invalid→path-only: 1

  TOP PREFIXES  ORIGIN   ROUTES  TRANSITIONS
  192.0.2.0/24  AS64496  2       rov invalid→not_found; posture origin-invalid→unverified; posture origin-invalid→path-only

  TOP ORIGIN ASNS  AS64496 (2)
```

JSON (item lists cut to 3 here; the record holds up to 50):

```json
{
  "schema_version": 1,
  "update_id": "localhost:3323/3933/4",
  "seq": 2,
  "cause": "rtr_update",
  "cache_id": "localhost:3323",
  "session_id": 3933,
  "previous_session_id": 3933,
  "session_changed": false,
  "serial_from": 3,
  "serial_to": 4,
  "sync_type": "incremental",
  "full_sync_reason": null,
  "protocol_version": 2,
  "end_of_data_at": "2026-12-04T20:15:17.778969501Z",
  "revalidated_at": "2026-12-04T20:15:18.789586375Z",
  "anomaly_window": "included",
  "records": {
    "data_fingerprint_from": "20e1e5592e13888f772e3eaf6734ac65",
    "data_fingerprint_to": "718cffdc25cb7f5f5bd47c9b436062f5",
    "vrp": {
      "announced": 20,
      "withdrawn": 9,
      "total_before": 1043546,
      "total_after": 1043557,
      "announced_items": [
        {
          "prefix": "1.178.86.0/24",
          "asn": 8987,
          "max_length": 24
        },
        {
          "prefix": "1.178.86.0/24",
          "asn": 14618,
          "max_length": 24
        },
        {
          "prefix": "1.178.86.0/24",
          "asn": 16509,
          "max_length": 24
        }
      ],
      "withdrawn_items": [
        {
          "prefix": "64.113.0.0/22",
          "asn": 399672,
          "max_length": 24
        },
        {
          "prefix": "104.234.156.0/24",
          "asn": 834,
          "max_length": 24
        },
        {
          "prefix": "142.111.219.0/24",
          "asn": 212238,
          "max_length": 24
        }
      ],
      "items_truncated": false
    },
    "aspa": {
      "added": 3,
      "changed": 1,
      "removed": 0,
      "total_before": 4486,
      "total_after": 4489,
      "items": [
        {
          "customer_asn": 61478,
          "change": "added",
          "providers_added": [
            27665,
            264811
          ],
          "providers_removed": [],
          "providers_before_count": 0,
          "providers_after_count": 2
        },
        {
          "customer_asn": 264811,
          "change": "added",
          "providers_added": [
            27924,
            393434
          ],
          "providers_removed": [],
          "providers_before_count": 0,
          "providers_after_count": 2
        },
        {
          "customer_asn": 393434,
          "change": "added",
          "providers_added": [
            174,
            11776
          ],
          "providers_removed": [],
          "providers_before_count": 0,
          "providers_after_count": 2
        }
      ],
      "items_truncated": false
    }
  },
  "masked": {
    "caches_compared": 0,
    "vrp_withdrawn_still_held": 0,
    "vrp_announced_already_held": 0,
    "aspa_masked": 0,
    "items": [],
    "items_truncated": false
  },
  "impact": {
    "attribution": "exact",
    "shared_with": [],
    "pass": {
      "mode": "incremental",
      "candidates": 2,
      "revalidated": 2,
      "changed": 2,
      "skipped_superseded": 0,
      "aspa_scanned": 20,
      "took_ns": 655011
    },
    "routes_changed": 2,
    "default_view_routes_changed": 1,
    "classes": {
      "coverage_lost": 2,
      "newly_invalid": 0,
      "coverage_gained": 0,
      "invalid_cleared": 0
    },
    "transitions": [
      {
        "dimension": "rov",
        "from": "invalid",
        "to": "not_found",
        "routes": 2
      },
      {
        "dimension": "posture",
        "from": "origin-invalid",
        "to": "path-only",
        "routes": 1
      },
      {
        "dimension": "posture",
        "from": "origin-invalid",
        "to": "unverified",
        "routes": 1
      }
    ],
    "top_vrps": [
      {
        "vrp": {
          "prefix": "192.0.2.0/24",
          "asn": 65000,
          "max_length": 24
        },
        "change": "withdrawn",
        "routes": 2
      }
    ],
    "by_peer": [
      {
        "router": "172.20.20.2",
        "router_name": "edge",
        "peer": "10.0.0.1",
        "peer_asn": 65000,
        "routes_changed": 1,
        "by_rib": {
          "adj-rib-in-pre": 1
        },
        "transitions": [
          {
            "dimension": "rov",
            "from": "invalid",
            "to": "not_found",
            "routes": 1
          },
          {
            "dimension": "posture",
            "from": "origin-invalid",
            "to": "unverified",
            "routes": 1
          }
        ]
      },
      {
        "router": "172.20.20.5",
        "router_name": "upstream",
        "peer": "10.0.1.1",
        "peer_asn": 64496,
        "routes_changed": 1,
        "by_rib": {
          "adj-rib-in-post": 1
        },
        "transitions": [
          {
            "dimension": "rov",
            "from": "invalid",
            "to": "not_found",
            "routes": 1
          },
          {
            "dimension": "posture",
            "from": "origin-invalid",
            "to": "path-only",
            "routes": 1
          }
        ]
      }
    ],
    "top_prefixes": [
      {
        "prefix": "192.0.2.0/24",
        "origin_asn": 64496,
        "routes": 2,
        "transitions": [
          "rov:invalid->not_found",
          "posture:origin-invalid->unverified",
          "posture:origin-invalid->path-only"
        ]
      }
    ],
    "top_origin_asns": [
      {
        "asn": 64496,
        "routes": 2
      }
    ],
    "lists_truncated": false,
    "top_lists_approximate": false
  }
}
```

**Serial 4→5, the restore.** The same two routes go back:
`newly_invalid 2`.

```
RTR update localhost:3323/3933/5
  cache localhost:3323   session 3933   serial 4→5   incremental   RTR v2
  End of Data 2026-12-05 15:21:51Z   re-validated 2026-12-05 15:21:52Z
  anomaly window: included
  data fingerprint 718cffdc25cb7f5f5bd47c9b436062f5 → c3a883932127d2f825e72526b6d408de

  RECORDS     ADDED  CHANGED  REMOVED   TOTAL
  VRP           545        -      474   1043557 → 1043628
  ASPA            4        9        5   4489 → 4488
  VRPs withdrawn (474, first 50):
    1.178.86.0/24            max /24   AS8987
    1.178.86.0/24            max /24   AS14618
    1.178.86.0/24            max /24   AS16509
    1.178.86.0/24            max /24   AS21664
    1.178.86.0/24            max /24   AS214101
    2.26.94.0/24             max /24   AS401152
    2.27.169.0/24            max /24   AS152460
    23.26.10.0/24            max /24   AS33124
    23.27.29.0/24            max /24   AS6939
    23.27.151.0/24           max /24   AS33124
    23.252.66.0/23           max /23   AS199242
    31.56.224.0/24           max /24   AS147281
    31.57.52.0/24            max /24   AS834
    31.58.212.0/24           max /24   AS218261
    31.59.164.0/24           max /24   AS210464
    31.59.201.0/24           max /24   AS136809
    31.76.86.0/24            max /24   AS198661
    31.77.115.0/24           max /24   AS198661
    45.8.156.0/24            max /24   AS12722
    45.8.156.0/24            max /24   AS212667
    45.81.25.0/24            max /24   AS35758
    45.82.40.0/23            max /23   AS134450
    45.82.40.0/24            max /24   AS35758
    45.89.221.0/24           max /24   AS214949
    45.128.130.0/23          max /23   AS12722
    45.128.130.0/23          max /23   AS212667
    45.130.64.0/24           max /24   AS35758
    45.130.66.0/23           max /23   AS134450
    45.130.67.0/24           max /24   AS35758
    45.135.249.0/24          max /24   AS834
    45.179.52.0/23           max /23   AS269053
    45.179.52.0/24           max /24   AS269053
    45.179.53.0/24           max /24   AS269053
    45.202.90.0/24           max /24   AS132585
    45.202.91.0/24           max /24   AS132585
    45.202.105.0/24          max /24   AS132585
    45.227.96.0/22           max /32   AS267069
    45.231.100.0/22          max /24   AS267236
    45.232.8.0/22            max /24   AS267281
    45.232.8.0/24            max /24   AS267281
    45.232.9.0/24            max /24   AS267281
    45.232.10.0/24           max /24   AS267281
    45.232.11.0/24           max /24   AS267281
    46.174.194.0/24          max /24   AS212667
    46.233.55.0/24           max /24   AS218780
    46.233.55.0/24           max /24   AS219075
    48.102.246.0/23          max /24   AS401152
    50.117.68.0/24           max /24   AS20454
    62.105.193.0/24          max /24   AS25198
    72.14.133.0/24           max /24   AS393506
  VRPs announced (545, first 50):
    2.27.169.0/24            max /24   AS401152
    5.160.164.0/24           max /24   AS42337
    23.26.10.0/24            max /24   AS401152
    23.27.29.0/24            max /24   AS9009
    23.27.151.0/24           max /24   AS401152
    23.252.66.0/24           max /24   AS42926
    31.56.224.0/24           max /24   AS136809
    31.57.52.0/24            max /24   AS147281
    31.57.160.0/24           max /24   AS402821
    31.58.212.0/24           max /24   AS219506
    31.59.201.0/24           max /24   AS138077
    31.76.86.0/24            max /24   AS401152
    31.77.115.0/24           max /24   AS401152
    38.224.208.0/24          max /24   AS273301
    45.81.25.0/24            max /24   AS212238
    45.82.40.0/24            max /24   AS212238
    45.89.221.0/24           max /24   AS49556
    45.130.64.0/24           max /24   AS212238
    45.130.67.0/24           max /24   AS212238
    45.135.249.0/24          max /24   AS147281
    45.175.244.0/22          max /24   AS198949
    45.175.244.0/22          max /32   AS268923
    45.195.231.0/24          max /24   AS214941
    45.196.132.0/24          max /24   AS206938
    45.206.5.0/24            max /24   AS17561
    45.227.96.0/22           max /24   AS267069
    46.233.55.0/24           max /24   AS834
    48.102.246.0/23          max /24   AS206715
    62.105.193.0/24          max /24   AS834
    72.244.125.0/24          max /24   AS147281
    77.90.175.0/24           max /24   AS42821
    79.176.106.0/24          max /24   AS834
    79.182.12.0/24           max /24   AS834
    79.183.17.0/24           max /24   AS834
    80.93.201.0/24           max /24   AS834
    80.224.178.0/24          max /24   AS49581
    80.224.179.0/24          max /24   AS49581
    82.47.36.0/24            max /24   AS25198
    82.47.37.0/24            max /24   AS834
    82.110.145.0/24          max /24   AS834
    84.75.19.0/24            max /24   AS217899
    84.75.77.0/24            max /24   AS213929
    84.75.242.0/24           max /24   AS218096
    84.243.180.0/24          max /24   AS48018
    84.243.181.0/24          max /24   AS51395
    85.118.167.0/24          max /24   AS12586
    85.133.140.0/24          max /24   AS0
    85.133.153.0/24          max /24   AS39074
    85.133.237.0/24          max /24   AS213705
    85.133.239.0/24          max /24   AS0
  ASPA records (18):
    AS11983       changed  -AS13649 (7 → 6 providers)
    AS48269       changed  -AS212895 (2 → 1 providers)
    AS51019       added    +AS207841 +AS209735 +AS215823 (0 → 3 providers)
    AS59965       changed  +AS57043 -AS212895 (1 → 1 providers)
    AS61333       changed  +AS0 -AS212895 (1 → 1 providers)
    AS61574       removed  -AS47065 (1 → 0 providers)
    AS61575       removed  -AS61574 (1 → 0 providers)
    AS61576       removed  -AS61575 (1 → 0 providers)
    AS154131      removed  -AS131464 (1 → 0 providers)
    AS203704      changed  +AS11967 (7 → 8 providers)
    AS206788      added    +AS34927 +AS35661 +AS209022 +AS214329 (0 → 4 providers)
    AS215899      changed  +AS39249 (11 → 12 providers)
    AS217907      added    +AS215296 (0 → 1 providers)
    AS218995      changed  +AS51396 (16 → 17 providers)
    AS267281      removed  -AS23106 -AS28198 -AS262595 -AS262785 (4 → 0 providers)
    AS270631      changed  +AS14840 (8 → 9 providers)
    AS273143      added    +AS7195 (0 → 1 providers)
    AS402201      changed  +AS11796 (1 → 2 providers)

  MASKED (changed at this cache, union unchanged: another cache still holds it)
    none   (no other cache synced: nothing to compare)

  ROUTE IMPACT   attribution: exact (this update had its pass to itself)
  2 routes changed (1 in the default view); incremental pass checked 2 of 2 candidates in 1.383ms
    coverage_lost 0   newly_invalid 2   coverage_gained 0   invalid_cleared 0
    rov not_found→invalid              2
    posture path-only→origin-invalid   1
    posture unverified→origin-invalid  1

  RECORDS THAT MOVED THE MOST ROUTES  CHANGE     ROUTES
  192.0.2.0/24 max /24 AS65000        announced  2

  ROUTER    PEER      PEER AS  ROUTES  RIBS               TRANSITIONS
  edge      10.0.0.1  AS65000  1       adj-rib-in-pre:1   rov not_found→invalid: 1; posture unverified→origin-invalid: 1
  upstream  10.0.1.1  AS64496  1       adj-rib-in-post:1  rov not_found→invalid: 1; posture path-only→origin-invalid: 1

  TOP PREFIXES  ORIGIN   ROUTES  TRANSITIONS
  192.0.2.0/24  AS64496  2       rov not_found→invalid; posture unverified→origin-invalid; posture path-only→origin-invalid

  TOP ORIGIN ASNS  AS64496 (2)
```

**Masked: the case as it ran first (MOCKED second cache).** On 2026-12-04 a
second prototype instance ran the same kind of update (Routinator serials
7→8 and 8→9 of session 49804) with a MOCKED second cache `mock-b:3323`
holding the lab's original SLURM assertions. The withdrawal at
`localhost:3323` left the union as it was, so even a hijack route would not
have moved:

```
  MASKED (changed at this cache, union unchanged: another cache still holds it)
    192.0.2.0/24 max /24 AS65000         withdrawn here, still held by mock-b:3323
```

and at the restore, `announced here, still held by mock-b:3323`
(`vrp_announced_already_held`). Without the second cache the masked block
says `none (no other cache synced: nothing to compare)`, as above.

### Case 2: Routinator restart (new session)

Routinator (PID 98786) was stopped with SIGTERM at 19:06:59Z and started
again at 19:07:12Z, detached with `setsid`, with its log appended to
`~/raven-lab/routinator.log`. It is still running (PID 107151).

**What Routinator did.** Its cache-only initial run ("Initial quick
validation") **completed in 14 s with complete data**: 1,043,520 final VRPs
and 4,483 ASPAs, the same counts as before the restart. It served them at
serial 0 in a new session, 3933, then started a normal run that produced
serial 1 at 19:14:44Z. On 2026-12-02 the same quick run had failed ("encountered
new publication point") and fallen back to a 367 s full run with no data
served. So the lab shows both outcomes, but **neither is the partial-data
case**. That one is shown below, mocked from real data.

**What RAVEN saw** (the live pre-#134 `raven serve`, its own log; times in
local time, UTC−5):

```
14:06:38  INFO  RTR sync complete  serial=9 session=49804 vrps=1043520
14:06:59  ERROR  RTR session failed, reconnecting  read PDU: EOF
14:07:04  ERROR  RTR session failed, reconnecting  connect: dial tcp 127.0.0.1:3323: connect: connection refused
14:07:14  INFO  RTR connected
14:07:14  INFO  RTR cache not ready, reconnecting  cache has no data available yet (Running initial validation)
14:07:34  INFO  RTR connected
14:07:34  INFO  RTR session established
14:07:38  INFO  RTR sync complete  serial=0 session=3933 vrps=1043520
14:07:38  INFO  re-validation complete  mode=full candidates=18 checked=18 changed=0
```

The prototype's client saw the same sequence. During the 39 s without a
cache, the stores kept serial 9's data (1,043,520 VRPs), and
`raven_rtr_data_expired` stayed 0. No route moved, and there was no record
until the first End of Data of session 3933.

**2a. REAL: the reset record.** It is relative to the state before the
reset, and the data was identical. Today this is indistinguishable from a
reset that changed everything until you look at counts. The record makes it
"+0/−0, 0 routes" at a glance. (Proposed addition, decision D5:
`records.data_fingerprint_from` / `_to`, so "same data" is a comparison,
not an inference.)

```
RTR update localhost:3323/3933/0
  cache localhost:3323   session 49804→3933   serial 9→0   full (reconnect)   RTR v2
  End of Data 2026-12-04 19:07:38Z   re-validated 2026-12-04 19:07:39Z
  anomaly window: excluded (full sync: whole data set, not a change)

  RECORDS      ADDED  CHANGED  REMOVED   TOTAL
  VRP              0        -        0   1,043,520 → 1,043,520
  ASPA             0        0        0   4,483 → 4,483

  MASKED (changed at this cache, union unchanged: another cache still holds it)
    none   (no other cache synced: nothing to compare)

  ROUTE IMPACT   attribution: exact (this update had its pass to itself)
  ROUTES   0 routes changed (0 in the default view); full pass checked 18 of 18 candidates in 0.09 ms
    coverage_lost 0   newly_invalid 0   coverage_gained 0   invalid_cleared 0
    no route changed ROV state, ASPA state or posture
```

```json
{
  "schema_version": 1,
  "update_id": "localhost:3323/3933/0",
  "seq": 2,
  "cause": "rtr_update",
  "cache_id": "localhost:3323",
  "session_id": 3933,
  "previous_session_id": 49804,
  "session_changed": true,
  "serial_from": 9,
  "serial_to": 0,
  "sync_type": "full",
  "full_sync_reason": "reconnect",
  "protocol_version": 2,
  "end_of_data_at": "2026-12-04T19:07:38.57721966Z",
  "revalidated_at": "2026-12-04T19:07:39.964722176Z",
  "anomaly_window": "excluded_full_sync",
  "records": {
    "vrp": {
      "announced": 0,
      "withdrawn": 0,
      "total_before": 1043520,
      "total_after": 1043520,
      "announced_items": [],
      "withdrawn_items": [],
      "items_truncated": false
    },
    "aspa": {
      "added": 0,
      "changed": 0,
      "removed": 0,
      "total_before": 4483,
      "total_after": 4483,
      "items": [],
      "items_truncated": false
    }
  },
  "masked": {
    "caches_compared": 0,
    "vrp_withdrawn_still_held": 0,
    "vrp_announced_already_held": 0,
    "aspa_masked": 0,
    "items": [],
    "items_truncated": false
  },
  "impact": {
    "attribution": "exact",
    "shared_with": [],
    "pass": {
      "mode": "full",
      "candidates": 18,
      "revalidated": 18,
      "changed": 0,
      "skipped_superseded": 0,
      "aspa_scanned": 0,
      "took_ns": 92893
    },
    "routes_changed": 0,
    "default_view_routes_changed": 0,
    "classes": {
      "coverage_lost": 0,
      "newly_invalid": 0,
      "coverage_gained": 0,
      "invalid_cleared": 0
    },
    "transitions": [],
    "top_vrps": [],
    "by_peer": [],
    "top_prefixes": [],
    "top_origin_asns": [],
    "lists_truncated": false
  }
}
```

**2b. MOCKED partial-data reset: "RIPE = 0".** This is what the Routinator
0.15.1 incident would look like. The data is real: the lab's VRP and ASPA
set from Routinator's `/json`, with each record's TAL. The reset is
simulated: a new session 4242 serving everything except what only the RIPE
TAL supplied (380,473 VRPs, 2,461 ASPAs). It was replayed through the real
`ReplaceOwner` + `RebuildIndex` + full revalidation pass. The routes are
**MOCKED**: one route for every 20th real VRP (51,967 routes), originated by
the VRP's own ASN, on four mock peers (AS64500–64503, routers `pe1`/`pe2`).
VRP item lines are cut to the first 3 here:

```
RTR update localhost:3323/4242/0
  cache localhost:3323   session 3933→4242   serial 0→0   full (reconnect)   RTR v2
  End of Data 2026-12-04 19:10:43Z   re-validated 2026-12-04 19:10:44Z
  anomaly window: excluded (full sync: whole data set, not a change)

  RECORDS      ADDED  CHANGED  REMOVED   TOTAL
  VRP              0        -  380,473   1,043,520 → 663,047
  ASPA             0        0    2,461   4,483 → 2,022
  VRPs withdrawn (380,473, first 10):
    1.178.112.0/20           max /24   AS12975
    1.178.112.0/20           max /24   AS19905
    1.178.128.0/20           max /20   AS12975
    … (7 more)
  ASPA records (2,461, first 50):
    AS209460      removed  -AS41051 -AS209533 -AS212895             (3 → 0 providers)
    AS210329      removed  -AS174 -AS3257                           (2 → 0 providers)
    AS48585       removed  -AS33891 -AS58243                        (2 → 0 providers)
    … (7 more)

  MASKED (changed at this cache, union unchanged: another cache still holds it)
    none   (no other cache synced: nothing to compare)

  ROUTE IMPACT   attribution: exact (this update had its pass to itself)
  ROUTES   19,087 routes changed (19,087 in the default view); full pass checked 51,947 of 51,947 candidates in 152.50 ms
    coverage_lost 19,087   newly_invalid 0   coverage_gained 0   invalid_cleared 0
    rov valid→not_found                18,969
    aspa invalid→unknown                1,536
    posture origin-only→unverified     17,455
    posture path-suspect→unverified     1,418
    posture path-suspect→origin-only      118

  RECORDS THAT MOVED THE MOST ROUTES          CHANGE      ROUTES
  2001:16a0::/29 max /29 AS39386              withdrawn      205
  2001:1a40::/32 max /32 AS5416               withdrawn      156
  2a04:4e40::/32 max /32 AS54113              withdrawn      116
  2a04:4e42::/32 max /32 AS54113              withdrawn      116
  2a02:26f0::/29 max /29 AS20940              withdrawn      106
  2a02:26f7::/32 max /32 AS20940              withdrawn       92
  37.238.0.0/16 max /16 AS50710               withdrawn       89
  37.238.0.0/16 max /16 AS199739              withdrawn       89
  37.238.0.0/16 max /16 AS203214              withdrawn       89
  37.238.0.0/16 max /16 AS19905               withdrawn       89

  ROUTER    PEER                PEER AS    ROUTES  RIBS
  pe2       198.18.2.1          AS64502      4778  adj-rib-in-pre:4778
                                            rov valid→not_found: 4741
                                            aspa invalid→unknown: 390
                                            posture origin-only→unverified: 4364
                                            posture path-suspect→unverified: 353
                                            posture path-suspect→origin-only: 37
  pe1       198.18.1.1          AS64500      4771  adj-rib-in-pre:4771
                                            rov valid→not_found: 4752
                                            aspa invalid→unknown: 376
                                            posture origin-only→unverified: 4369
                                            posture path-suspect→unverified: 357
                                            posture path-suspect→origin-only: 19
  pe1       198.18.1.2          AS64501      4770  adj-rib-in-pre:4770
                                            rov valid→not_found: 4740
                                            aspa invalid→unknown: 366
                                            posture origin-only→unverified: 4380
                                            posture path-suspect→unverified: 336
                                            posture path-suspect→origin-only: 30
  pe2       198.18.2.2          AS64503      4768  adj-rib-in-pre:4768
                                            rov valid→not_found: 4736
                                            aspa invalid→unknown: 404
                                            posture origin-only→unverified: 4342
                                            posture path-suspect→unverified: 372
                                            posture path-suspect→origin-only: 32

  TOP PREFIXES            ORIGIN     ROUTES  TRANSITIONS
  1.179.72.0/21           AS19905         1  rov valid→not_found; posture origin-only→unverified
  100.43.64.0/19          AS13238         1  rov valid→not_found; aspa invalid→unknown; posture path-suspect→unverified
  101.58.0.0/15           AS210278        1  rov valid→not_found; posture origin-only→unverified
  103.102.132.0/22        AS21769         1  rov valid→not_found; posture origin-only→unverified
  103.104.249.0/24        AS931           1  rov valid→not_found; posture origin-only→unverified
  103.108.88.0/23         AS10753         1  rov valid→not_found; posture origin-only→unverified
  103.109.234.0/24        AS214371        1  rov valid→not_found; posture origin-only→unverified
  103.127.77.0/24         AS212165        1  rov valid→not_found; posture origin-only→unverified
  103.13.210.0/24         AS41436         1  rov valid→not_found; aspa invalid→unknown; posture path-suspect→unverified
  103.136.71.0/24         AS33491         1  rov valid→not_found; posture origin-only→unverified

  TOP ORIGIN ASNS  AS39891 (379), AS54113 (261), AS834 (236), AS212238 (205), AS5416 (201), AS25019 (197), AS12389 (176), AS16509 (175), AS19905 (158), AS50710 (148)
```

```json
{
  "schema_version": 1,
  "update_id": "localhost:3323/4242/0",
  "seq": 99,
  "cause": "rtr_update",
  "cache_id": "localhost:3323",
  "session_id": 4242,
  "previous_session_id": 3933,
  "session_changed": true,
  "serial_from": 0,
  "serial_to": 0,
  "sync_type": "full",
  "full_sync_reason": "reconnect",
  "protocol_version": 2,
  "end_of_data_at": "2026-12-04T19:10:43.830176965Z",
  "revalidated_at": "2026-12-04T19:10:44.111513137Z",
  "anomaly_window": "excluded_full_sync",
  "records": {
    "vrp": {
      "announced": 0,
      "withdrawn": 380473,
      "total_before": 1043520,
      "total_after": 663047,
      "announced_items": [],
      "withdrawn_items": [
        {
          "prefix": "1.178.112.0/20",
          "asn": 12975,
          "max_length": 24
        },
        {
          "prefix": "1.178.112.0/20",
          "asn": 19905,
          "max_length": 24
        },
        {
          "prefix": "1.178.128.0/20",
          "asn": 12975,
          "max_length": 20
        }
      ],
      "items_truncated": true
    },
    "aspa": {
      "added": 0,
      "changed": 0,
      "removed": 2461,
      "total_before": 4483,
      "total_after": 2022,
      "items": [
        {
          "customer_asn": 209460,
          "change": "removed",
          "providers_added": [],
          "providers_removed": [
            41051,
            209533,
            212895
          ],
          "providers_before_count": 3,
          "providers_after_count": 0
        },
        {
          "customer_asn": 210329,
          "change": "removed",
          "providers_added": [],
          "providers_removed": [
            174,
            3257
          ],
          "providers_before_count": 2,
          "providers_after_count": 0
        },
        {
          "customer_asn": 48585,
          "change": "removed",
          "providers_added": [],
          "providers_removed": [
            33891,
            58243
          ],
          "providers_before_count": 2,
          "providers_after_count": 0
        }
      ],
      "items_truncated": true
    }
  },
  "masked": {
    "caches_compared": 0,
    "vrp_withdrawn_still_held": 0,
    "vrp_announced_already_held": 0,
    "aspa_masked": 0,
    "items": [],
    "items_truncated": false
  },
  "impact": {
    "attribution": "exact",
    "shared_with": [],
    "pass": {
      "mode": "full",
      "candidates": 51947,
      "revalidated": 51947,
      "changed": 19087,
      "skipped_superseded": 0,
      "aspa_scanned": 0,
      "took_ns": 152503824
    },
    "routes_changed": 19087,
    "default_view_routes_changed": 19087,
    "classes": {
      "coverage_lost": 19087,
      "newly_invalid": 0,
      "coverage_gained": 0,
      "invalid_cleared": 0
    },
    "transitions": [
      {
        "dimension": "rov",
        "from": "valid",
        "to": "not_found",
        "routes": 18969
      },
      {
        "dimension": "aspa",
        "from": "invalid",
        "to": "unknown",
        "routes": 1536
      },
      {
        "dimension": "posture",
        "from": "origin-only",
        "to": "unverified",
        "routes": 17455
      },
      {
        "dimension": "posture",
        "from": "path-suspect",
        "to": "unverified",
        "routes": 1418
      },
      {
        "dimension": "posture",
        "from": "path-suspect",
        "to": "origin-only",
        "routes": 118
      }
    ],
    "top_vrps": [
      {
        "vrp": {
          "prefix": "2001:16a0::/29",
          "asn": 39386,
          "max_length": 29
        },
        "change": "withdrawn",
        "routes": 205
      },
      {
        "vrp": {
          "prefix": "2001:1a40::/32",
          "asn": 5416,
          "max_length": 32
        },
        "change": "withdrawn",
        "routes": 156
      },
      {
        "vrp": {
          "prefix": "2a04:4e40::/32",
          "asn": 54113,
          "max_length": 32
        },
        "change": "withdrawn",
        "routes": 116
      }
    ],
    "by_peer": [
      {
        "router": "198.18.0.2",
        "router_name": "pe2",
        "peer": "198.18.2.1",
        "peer_asn": 64502,
        "routes_changed": 4778,
        "by_rib": {
          "adj-rib-in-pre": 4778
        },
        "transitions": [
          {
            "dimension": "rov",
            "from": "valid",
            "to": "not_found",
            "routes": 4741
          },
          {
            "dimension": "aspa",
            "from": "invalid",
            "to": "unknown",
            "routes": 390
          },
          {
            "dimension": "posture",
            "from": "origin-only",
            "to": "unverified",
            "routes": 4364
          },
          {
            "dimension": "posture",
            "from": "path-suspect",
            "to": "unverified",
            "routes": 353
          },
          {
            "dimension": "posture",
            "from": "path-suspect",
            "to": "origin-only",
            "routes": 37
          }
        ]
      },
      {
        "router": "198.18.0.1",
        "router_name": "pe1",
        "peer": "198.18.1.1",
        "peer_asn": 64500,
        "routes_changed": 4771,
        "by_rib": {
          "adj-rib-in-pre": 4771
        },
        "transitions": [
          {
            "dimension": "rov",
            "from": "valid",
            "to": "not_found",
            "routes": 4752
          },
          {
            "dimension": "aspa",
            "from": "invalid",
            "to": "unknown",
            "routes": 376
          },
          {
            "dimension": "posture",
            "from": "origin-only",
            "to": "unverified",
            "routes": 4369
          },
          {
            "dimension": "posture",
            "from": "path-suspect",
            "to": "unverified",
            "routes": 357
          },
          {
            "dimension": "posture",
            "from": "path-suspect",
            "to": "origin-only",
            "routes": 19
          }
        ]
      },
      {
        "router": "198.18.0.1",
        "router_name": "pe1",
        "peer": "198.18.1.2",
        "peer_asn": 64501,
        "routes_changed": 4770,
        "by_rib": {
          "adj-rib-in-pre": 4770
        },
        "transitions": [
          {
            "dimension": "rov",
            "from": "valid",
            "to": "not_found",
            "routes": 4740
          },
          {
            "dimension": "aspa",
            "from": "invalid",
            "to": "unknown",
            "routes": 366
          },
          {
            "dimension": "posture",
            "from": "origin-only",
            "to": "unverified",
            "routes": 4380
          },
          {
            "dimension": "posture",
            "from": "path-suspect",
            "to": "unverified",
            "routes": 336
          },
          {
            "dimension": "posture",
            "from": "path-suspect",
            "to": "origin-only",
            "routes": 30
          }
        ]
      }
    ],
    "top_prefixes": [
      {
        "prefix": "1.179.72.0/21",
        "origin_asn": 19905,
        "routes": 1,
        "transitions": [
          "rov:valid->not_found",
          "posture:origin-only->unverified"
        ]
      },
      {
        "prefix": "100.43.64.0/19",
        "origin_asn": 13238,
        "routes": 1,
        "transitions": [
          "rov:valid->not_found",
          "aspa:invalid->unknown",
          "posture:path-suspect->unverified"
        ]
      },
      {
        "prefix": "101.58.0.0/15",
        "origin_asn": 210278,
        "routes": 1,
        "transitions": [
          "rov:valid->not_found",
          "posture:origin-only->unverified"
        ]
      }
    ],
    "top_origin_asns": [
      {
        "asn": 39891,
        "routes": 379
      },
      {
        "asn": 54113,
        "routes": 261
      },
      {
        "asn": 834,
        "routes": 236
      }
    ],
    "lists_truncated": true
  }
}
```

Notes from 2b:

- `records.vrp.total_before` → `total_after` (1,043,520 → 663,047) and
  `coverage_lost` (19,087, 37% of the routes) make the partial cache obvious
  in both the list line and the event.
- "Top prefixes" is useless here: every prefix moved one route (in
  production, one per peer). That is why the record has `top_vrps`, the
  records that moved the most routes. 2001:16a0::/29 AS39386 alone moved
  205. `top_vrps` costs nothing extra: `OnChange` already gets the old and
  new covering VRPs (`ROV.MatchedVRPs`).
- `aspa invalid→unknown` (1,536) is coverage lost too: a route leak that is
  no longer detected.

### Case 3: a normal Routinator refresh (REAL)

Serial 6→7, End of Data 18:26:19Z, 37 s before the SLURM edit, so it is pure
upstream churn: +233/−53 VRPs, 4 ASPAs added, 2 changed. It moved no lab
route; the live `raven serve` logged the same pass (0 candidates, 18 routes
ASPA-scanned, 0 changed). Real churn shows what the table must handle:
maxLength changes arrive as a withdraw plus announce (3.167.14.0/23 /23 → /24),
and so do origin moves (5.175.226.0/24 AS12586 → AS203676). ASPA AS14789
changed one provider out of about 280.

```
RTR update localhost:3323/49804/7
  cache localhost:3323   session 49804   serial 6→7   incremental   RTR v2
  End of Data 2026-12-04 18:26:19Z   re-validated 2026-12-04 18:26:20Z
  anomaly window: included

  RECORDS      ADDED  CHANGED  REMOVED   TOTAL
  VRP            233        -       53   1,043,333 → 1,043,513
  ASPA             4        2        0   4,478 → 4,482
  VRPs withdrawn (53, first 10):
    3.167.14.0/23            max /23   AS16509
    3.167.14.0/24            max /24   AS16509
    5.175.226.0/24           max /24   AS12586
    5.230.148.0/24           max /24   AS12586
    13.141.112.0/21          max /24   AS834
    13.143.206.0/24          max /24   AS401152
    45.86.12.0/24            max /24   AS60781
    45.203.182.0/24          max /24   AS207957
    45.203.183.0/24          max /24   AS207957
    48.102.246.0/23          max /24   AS206715
  VRPs announced (233, first 10):
    3.167.14.0/23            max /24   AS16509
    5.45.36.0/24             max /24   AS213541
    5.45.37.0/24             max /24   AS213541
    5.175.226.0/24           max /24   AS203676
    5.230.148.0/24           max /24   AS203676
    13.141.112.0/23          max /24   AS214677
    13.141.114.0/23          max /24   AS834
    13.141.116.0/23          max /24   AS834
    13.141.118.0/23          max /24   AS151338
    13.141.118.0/23          max /24   AS197213
  ASPA records (6):
    AS14789       changed  +AS205714                                (249 → 250 providers)
    AS28370       changed  +AS1031 +AS3356 +AS22356 +AS268624       (2 → 6 providers)
    AS136351      added    +AS7455 +AS9498 +AS55836                 (0 → 3 providers)
    AS217892      added    +AS20473                                 (0 → 1 providers)
    AS267755      added    +AS27951 +AS262186 +AS274096             (0 → 3 providers)
    AS274399      added    +AS11172 +AS270111                       (0 → 2 providers)

  MASKED (changed at this cache, union unchanged: another cache still holds it)
    none   (no other cache synced: nothing to compare)

  ROUTE IMPACT   attribution: exact (this update had its pass to itself)
  ROUTES   0 routes changed (0 in the default view); incremental pass checked 0 of 0 candidates in 0.05 ms
    coverage_lost 0   newly_invalid 0   coverage_gained 0   invalid_cleared 0
    no route changed ROV state, ASPA state or posture
```

JSON (item lists cut to 3 here; the record holds up to 50):

```json
{
  "schema_version": 1,
  "update_id": "localhost:3323/49804/7",
  "seq": 1,
  "cause": "rtr_update",
  "cache_id": "localhost:3323",
  "session_id": 49804,
  "previous_session_id": 49804,
  "session_changed": false,
  "serial_from": 6,
  "serial_to": 7,
  "sync_type": "incremental",
  "full_sync_reason": null,
  "protocol_version": 2,
  "end_of_data_at": "2026-12-04T18:26:19.403095651Z",
  "revalidated_at": "2026-12-04T18:26:20.072578304Z",
  "anomaly_window": "included",
  "records": {
    "vrp": {
      "announced": 233,
      "withdrawn": 53,
      "total_before": 1043333,
      "total_after": 1043513,
      "announced_items": [
        {
          "prefix": "3.167.14.0/23",
          "asn": 16509,
          "max_length": 24
        },
        {
          "prefix": "5.45.36.0/24",
          "asn": 213541,
          "max_length": 24
        },
        {
          "prefix": "5.45.37.0/24",
          "asn": 213541,
          "max_length": 24
        }
      ],
      "withdrawn_items": [
        {
          "prefix": "3.167.14.0/23",
          "asn": 16509,
          "max_length": 23
        },
        {
          "prefix": "3.167.14.0/24",
          "asn": 16509,
          "max_length": 24
        },
        {
          "prefix": "5.175.226.0/24",
          "asn": 12586,
          "max_length": 24
        }
      ],
      "items_truncated": true
    },
    "aspa": {
      "added": 4,
      "changed": 2,
      "removed": 0,
      "total_before": 4478,
      "total_after": 4482,
      "items": [
        {
          "customer_asn": 14789,
          "change": "changed",
          "providers_added": [
            205714
          ],
          "providers_removed": [],
          "providers_before_count": 249,
          "providers_after_count": 250
        },
        {
          "customer_asn": 28370,
          "change": "changed",
          "providers_added": [
            1031,
            3356,
            22356,
            268624
          ],
          "providers_removed": [],
          "providers_before_count": 2,
          "providers_after_count": 6
        },
        {
          "customer_asn": 136351,
          "change": "added",
          "providers_added": [
            7455,
            9498,
            55836
          ],
          "providers_removed": [],
          "providers_before_count": 0,
          "providers_after_count": 3
        }
      ],
      "items_truncated": false
    }
  },
  "masked": {
    "caches_compared": 0,
    "vrp_withdrawn_still_held": 0,
    "vrp_announced_already_held": 0,
    "aspa_masked": 0,
    "items": [],
    "items_truncated": false
  },
  "impact": {
    "attribution": "exact",
    "shared_with": [],
    "pass": {
      "mode": "incremental",
      "candidates": 0,
      "revalidated": 0,
      "changed": 0,
      "skipped_superseded": 0,
      "took_ns": 52501,
      "aspa_scanned": null
    },
    "routes_changed": 0,
    "default_view_routes_changed": 0,
    "classes": {
      "coverage_lost": 0,
      "newly_invalid": 0,
      "coverage_gained": 0,
      "invalid_cleared": 0
    },
    "transitions": [],
    "top_vrps": [],
    "by_peer": [],
    "top_prefixes": [],
    "top_origin_asns": [],
    "lists_truncated": false
  }
}
```

The first refresh after the reset (session 3933, serial 0→1, REAL):

```
RTR update localhost:3323/3933/1
  cache localhost:3323   session 3933   serial 0→1   incremental   RTR v2
  End of Data 2026-12-04 19:14:44Z   re-validated 2026-12-04 19:14:45Z
  anomaly window: included

  RECORDS      ADDED  CHANGED  REMOVED   TOTAL
  VRP              7        -        1   1,043,520 → 1,043,526
  ASPA             0        0        0   4,483 → 4,483
  VRPs withdrawn (1):
    179.254.91.0/24                       max /24   AS401152
  VRPs announced (7):
    154.90.72.0/24                        max /24   AS154260
    164.138.0.0/24                        max /24   AS212238
    179.254.91.0/24                       max /24   AS219147
    179.254.113.0/24                      max /24   AS219147
    2001:67c:64:ffff:0:1a2:4271:11a2/128  max /128  AS0
    2602:f23f:ff::/48                     max /48   AS403301
    2a14:7580:ffb0::/44                   max /44   AS20473

  MASKED (changed at this cache, union unchanged: another cache still holds it)
    none   (no other cache synced: nothing to compare)

  ROUTE IMPACT   attribution: exact (this update had its pass to itself)
  ROUTES   0 routes changed (0 in the default view); incremental pass checked 0 of 0 candidates in 0.03 ms
    coverage_lost 0   newly_invalid 0   coverage_gained 0   invalid_cleared 0
    no route changed ROV state, ASPA state or posture
```

## What the engine doesn't keep, and would need

Measured on the lab's real data (1,043,520 VRPs, 4,483 ASPAs; Go 1.26,
WSL, `runtime.MemStats` after GC; timings are medians of 5). For scale, the
VRP + ASPA stores with the published index are **267.9 MiB**.

| # | Not kept today | Needed for | Proposed | Measured cost |
|---|---|---|---|---|
| G1 | Each update's own delta once merged (`pendingDelta.Merge`) | Per-update records; attribution in shared passes | `rtrUpdate` holds a pointer to the update's `Delta`, which already exists, until its pass ends | One pointer per update. The deltas live slightly longer: case 3's is 286 VRPs × 40 B = 11 KiB |
| G2 | What a full sync removed and added (`FullDelta` has no lists; `ReplaceOwner` returns counts) | `records` on a reset; masked on a reset | `ReplaceOwnerChanges`: capped lists and masked counts from the walk `clearOwnerLocked` already does | **+0.28 s** on a 1.09 s `ReplaceOwner` when nothing changed (case 2), which a `removed == 0` short-circuit brings to 0. **+0.24 s** on 0.73 s when 380k VRPs drop (2b). Memory: the capped lists, 50 × 40 B. |
| G2′ | (rejected alternative) a copy of the previous set | same | — | **+112 MiB** as a map, **+40 MiB** as a slice |
| G3 | Whether a withdrawal left the union, and who still holds it | `masked` | `DeltaRecorder` records it from `RemoveVRPFrom` (`released` plus the remaining owner mask) | A bool and a uint64 per withdrawn VRP while the delta lives; capped in the record |
| G4 | ASPA providers before a change | ASPA items | The recorder keeps the diff that `ASPAStore.Announce` computes | Proportional to the diff: AS14789's change was 1 provider, not about 280. A full ASPA copy would be 181 KiB (not needed). |
| G5 | Per-pass aggregation of changed routes | `impact` | A collector fed by `notifyRevalidated` | Exact per-prefix counts on a reset that moves every route: up to **69 MiB** (915k prefixes, 79 B each); per-VRP: **112 MiB**. Bounded top-k (space-saving, k = 1024): **150 KiB** per prefix list, **165 KiB** per VRP list. **Use bounded top-k**; transitions and per-peer counts are small exact maps. |
| G6 | History | ring | `impact.History`, N = 256 | Real records: **0.5–6.5 KiB** each; mocked 2b with lists at the cap: **17.5 KiB**; synthetic, every list at its cap: **56.5 KiB**. 256 × 56.5 KiB = **14.1 MiB** worst case, about 1.6 MiB typical |
| G7 | Session gap | `previous_session_id`, gap after a reset | The client already knows the old session ID and its disconnect time | Two fields per cache |
| G8 | Time to compute impact | — | — | 2b's full pass over 51,947 routes, collecting 19,087 changes: **138–153 ms** in total, including the collection. Case 1: 0.06–0.3 ms. |

Prometheus: 773 B per series, measured on the real client library. The
transition counter is 62 series per cache, so 59 KiB per cache in the worst
case.

## How the samples were made

A throwaway Go program, built in a copy of the repo under WSL `/tmp` and
never added to the repo, so it can import `internal/...`:

1. Its own `rtr.Client` connected to the lab Routinator (`localhost:3323`,
   RTR v2), with its own VRP and ASPA stores, exactly as `raven serve`
   builds them.
2. A `routetable.Table` seeded with the 18 routes the live `raven serve`
   holds in every RIB, copied from `/api/v1/routes` with each router's
   local AS. Validated by a `validation.Engine` on those stores, the
   prototype agreed with the live server on all 18 routes' ROV, ASPA and
   posture (18/18). A first run without the `upstream` router's local AS
   disagreed on one route, which was fixed.
3. After each End of Data it ran **`Engine.NewDeltaRevalidation(delta)`
   with `OnChange`**, the server's own path, applying
   `notifyRevalidated`'s filter. It then wrote the record. A second table
   (with the MOCKED hijack route) and a second instance (with the MOCKED
   `mock-b` owner in the shared store) ran beside it.
4. The full-sync record lists came from diffing against a copy of the
   previous set (G2′). That is fine for a prototype; the design uses G2.
5. 2b ran offline from Routinator's `/json`, through `ReplaceOwner`,
   `RebuildIndex` and a full pass.
6. A Python renderer turned the records into the tables and JSON of cases 2
   and 3. For records made before the prototype computed `classes` and
   `top_vrps`, the renderer derived them from the record's own lists. That
   is exact for those records (at most one route each). `aspa_scanned` is
   null on them for the same reason.
7. Case 1 was rerun with the real hijack (2026-12-04/05): the prototype,
   rebuilt on main, seeded with the 20 routes `raven serve` then held
   (20/20 agreeing), recorded serials 3 to 5. Its records were served to
   the implemented `raven rtr impact`, which rendered case 1's tables and
   JSON.

The lab was left as found, except for two restarts. Routinator runs as PID
107151 (setsid, log appended to `~/raven-lab/routinator.log`, session
3933). `raven serve` runs the main build (f89b455) as PID 110939 (setsid
nohup, `raven.local.yaml`, log `/tmp/raven.log`), from a copy at
`~/raven-lab/raven-main-f89b455` so that rebuilding the repo can't replace
its binary. `slurm.json` is byte-identical to the original, and the hijack
is withdrawn. The prototype processes are stopped. Raw records, session
events and the restart timeline are in `/tmp/impactproto/` (WSL).

## Implementation

On `feat/rtr-impact`, uncommitted. `make check` passes (golangci-lint 0
issues, every test).

- `rtr/store/changes.go`: `store.Changes`; `VRPStore.ReplaceOwnerChanges`,
  `IncrementalVRPChanges` and `VRPHolders`; `ASPAStore.ReplaceOwnerChanges`,
  `ASPAOwnerRecord`, `ASPAUnion` and `ASPAHolders`. The removed-VRP check is
  folded into `clearOwnerLocked`'s walk (`clearOwnerVisit`), and skipped
  when nothing was removed (gap G2). `ASPAStore.ReplaceOwner` is split so
  the change capture holds the lock throughout.
- `rtr/store/delta.go`: `Delta.Update` (`store.Update`: cause, cache,
  sessions, serials, sync type and reason, fingerprints, totals,
  `Changes`), and `Update.ID()`, the update_id.
- `rtr/client.go`: why each full sync was asked for (`fullReason`), the
  ASPA state before an incremental sync's first change to a customer, and
  the `Update` at End of Data. `SetImpactItems`. `SessionID()`. Sync
  telemetry carries `session_id` and `update_id`.
- `impact/`: the record (`model.go`), the collector with attribution,
  classes and bounded top lists (`collector.go`, `classify.go`, `topk.go`:
  space-saving on a min-heap, O(log k)), and the history ring with
  `Snapshot`/`Restore` (`history.go`; not persisted).
- `server/impact.go` and `server.go`: `rtrUpdate` carries each update's
  delta; the collector starts with the pass, is fed by `notifyRevalidated`,
  and ends in `finishImpact` (history, metrics, log line, event).
  `noteASPASource` reports its pass as `cause: aspa_availability`. A
  cache's first sync after a snapshot restore is `cause: snapshot_restore`.
- `api/impact.go`: `GET /api/v1/rtr/impact`. `cli/rtr_impact.go`:
  `raven rtr impact`. `schema/rtr-impact.v1.json`, checked by a contract
  test.
- `events/`: `rtr_update_impact` with `RTRUpdateImpactTrigger`; `update_ids`
  on events, webhooks and log lines; `rtr_bulk_change` carries its pass's.
  `telemetry/`: `update_id` on data events and anomalies, and in the NDJSON
  contract.
- `metrics/`: the six `raven_rtr_update_*` metrics, labelled `cache`.
- `config/`: `rtr.impact.{history,items,top}` (each at least 1) and the
  trigger's keys.
- `proto/raven/v1/raven.proto`: `RTRService.RTRImpact` and messages that
  mirror `schema/rtr-impact.v1.json` (reusing `VRPEntry`); `buf lint`
  clean and `buf breaking` additive against main.

Differences from the proposal: trigger keys are snake_case; an
`aspa_availability` record's update_id is the causing sync's with
`:aspa_availability` appended, and it has `sync_type: null` and
`anomaly_window: not_applicable`; `rtr.impact.items` must be at least 1.

Tests: store (`changes_test.go`), the client over a fake cache
(`rtr/update_impact_test.go`: first sync, incremental, ASPA replacement,
Cache Reset, reconnect with a new session; masking between two clients
sharing stores, incremental and full), the impact package, events,
telemetry, API, CLI rendering, config, the schema contract, and end to end
through `raven serve` (`server/impact_e2e_test.go`).

The NDJSON drift test requires `session_id` and `update_id` on every sync
and `update_id` on statistical anomalies; `TestNDJSONUpdateIDAdditive`
validates sample records with and without the new fields.

Mutation check (each bug re-created in a throwaway copy, its tests run): 17
mutants, 17 caught.

| Mutant | Caught by |
|---|---|
| Incremental masking ignores the other holders | TestIncrementalVRPChanges, TestUpdateMaskedChanges |
| Full-sync removals never masked | TestReplaceOwnerChanges, TestUpdateMaskedChanges |
| Invalid→not_found not counted as coverage lost | TestClassify, TestCollectorHijackROAWithdrawn |
| Every update covers every route (no attribution) | TestCollectorAttribution |
| Top lists never marked approximate | TestCollectorTopListsApproximate |
| Trigger default min_coverage_lost 0 | TestImpactTrigger |
| Tick's data events not stamped with update_id | TestDataEventsCarryUpdateID |
| Revalidation changes not fed to the collector | TestE2EUpdateImpact |
| Cache Reset not recorded as the full sync's reason | TestUpdateDescribesSync |
| Statistical anomaly without update_id | TestStatisticalAnomalyCarriesUpdateID |
| ASPA availability pass not reported | TestE2EUpdateImpact |
| ASPA full-sync masking ignores the union | TestASPAReplaceOwnerChanges |
| rtr_bulk_change without update_ids | TestRTRBulkChangeCarriesUpdateIDs |
| Webhook impact lists not cut | TestWebhookPayloadCarriesImpact |
| Incremental ASPA masking ignores the union | TestUpdateMaskedChanges |
| Renderer drops "(approx.)" | TestRenderImpact |
| Sync telemetry without update_id | TestNDJSONMatchesContract |

## Decisions for review (as proposed)

| # | Decision needed | Proposal |
|---|---|---|
| D1 | Command and endpoint names | `raven rtr impact`, `GET /api/v1/rtr/impact`, event `rtr_update_impact`, metrics `raven_rtr_update_*` |
| D2 | Transition classes as the alerting vocabulary | `coverage_lost` / `newly_invalid` / `coverage_gained` / `invalid_cleared`. Invalid → NotFound counts as `coverage_lost`. |
| D3 | Metric label | `cache` (as every `raven_rtr_*`), not `cache_id`. The JSON field stays `cache_id`. |
| D4 | Retention | N = 256, about 14 MiB worst case, configurable. No persistence now. |
| D5 | Data fingerprints in the record | Add `records.data_fingerprint_from` / `_to` (`Client.DataFingerprint()`, as RTR telemetry has), so "reset with the same data" is explicit |
| D6 | `top_vrps` | Keep it, as the primary blast-radius list. `top_prefixes` stays, but ranks second. |
| D7 | Event defaults | `min-coverage-lost: 10`, `min-newly-invalid: 10`, masked off, full syncs on. `rtr_bulk_change` unchanged, and gains `update_ids`. |
| D8 | Bounded top-k | Space-saving with k = 1024 for prefixes, VRPs and origin ASNs; exact maps for transitions and peers. |
| D9 | Item lists on resets | Cap 50, as incremental updates. The counts are exact; only the lists are capped. |

Open questions:

- **Q1.** Where is the `raven.rp-health.summary` design? It isn't in this
  repo or raven-docs. The "RP-health summary" section commits to field names
  only.
- **Q2.** Should `raven serve` run the cross-cache comparison
  (`telemetry/crosscache.go`) so persistent masking gets a settle window,
  or is the per-update `masked` block enough for now?
- **Q3.** Should the update that turns ASPA verification on or off
  (`cause: aspa_availability`) fire `rtr_update_impact`? The proposal is
  yes, because it can move every route.
