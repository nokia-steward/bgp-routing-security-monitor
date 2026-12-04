# Design: `raven explain`, why a route has its ROV, ASPA and posture

Status: **approved** (2026-12-02): engine side, API, CLI and docs, with the
six decisions in "Decisions on review" below. Being implemented on
`feat/explain`.
File references are relative to `internal/`.

`raven explain` gives, for each route matching a prefix, the full reasoning
behind its annotations, in one command: the covering VRPs and which one
decided, the ASPA procedure and where it came from, every hop with the
customer's provider set, the failing hop, the posture's matrix row, and which
RTR cache supplied the data and how old it is. At IETF 126 this reasoning was
only reachable through `what-if --aspa-enforce` and manual digging (AS38016).

## Decisions on review

| # | Decision | Effect on the design |
|---|---|---|
| R1 | **kind/name split.** A check has a `kind` (`rov`, `aspa`; later `rule`) and a `name`. The kind selects the detail type and its JSON key. The name identifies the instance: equal to the kind for `rov` and `aspa`, later for example `rule:default-not-in-grt`. | A name such as `rule:default-not-in-grt` can't be a JSON key that selects a detail type. `Check` gains `Kind`, and the detail fields are keyed by kind. |
| R2 | **Owner mask in the published VRP index** (gap 7, the 8 B/VRP option). | Attribution is exact even mid-sync. The `union-pending-sync` attribution state is dropped. |
| R3 | **One `cache_id` accessor.** `cache_id` is `rtr.caches[].address` for now, but everything reads it through `rtr.Client.CacheID()`, by way of the cache registry from gap 8. | A configured name can replace the address later without touching explain, for the planned RP-health federation, where published cache IDs are slugs. No config change in this PR. |
| R4 | **Default-procedure hint.** When `aspa.procedure_source.kind` is `default`, explain adds a hint: a default procedure on a provider session is the AS38016 problem, and the lab leak's current state. | Table: a `hint` line under the procedure. JSON: a per-route `hints` array of `{code, text}`, with code `aspa_default_procedure`. Hints are generic, so later checks can add their own. |
| R5 | **Issue texts, filed separately:** (a) `/api/v1/status` reports the shared store's serial (gap 10); (b) `HopSkipped` is unused: implement best-effort AS_SET mode or remove it (gap 3); (c) `raven explain --per-cache`, for the RP-health track. | Not built here. |
| R6 | **This document stays in the branch**, updated with these decisions. | |

## Corrections to the brief

These came up while surveying the code and the lab. Each changes part of the
design.

1. **There is no ConnectRPC.** The API is plain `net/http` JSON under
   `/api/v1/*` (`api/api.go:273`). `proto/raven/v1/raven.proto` is a spec
   that nothing generates from (`buf.gen.yaml` has only `protoc-gen-go`, and
   no `.pb.go` exists). To follow the conventions that do exist, the design
   adds:
   - a REST endpoint `GET /api/v1/routes/explain`, which takes the same
     filter parameters as `/api/v1/routes`, and
   - an `ExplainRoute` RPC plus its messages in `raven.proto`, kept as the
     documented contract, in the same way `ListRoutes` and `RouteEntry`
     document `/api/v1/routes`.

   If you want ConnectRPC introduced, that is a separate decision and a
   separate PR.
2. **Per-cache attribution is possible today, without isolating the stores.**
   In `serve`, every cache does share one VRP store and one ASPA store, but
   each store records which cache holds each record (`rtr/store/vrp.go:13`,
   `Owner`):
   - the VRP store keeps an owner bitmask per VRP (`vrpEntry.owners`);
   - the ASPA store keeps each owner's own provider set per customer AS
     (`ASPAStore.owners`).

   None of this is exposed. Exposing it takes three small accessors and a
   mapping from cache to owner (see "What the engine doesn't keep"). One
   caveat: a VRP's owner bits live in the build-up set, which runs ahead of
   the published index while an incremental sync is in flight.
3. **FRR's leading local AS is fixed (#127).** FRR 10.2.5 puts the reporting
   router's own AS first in every AS_PATH it reports over BMP. For example,
   the edge's `show bgp` has `65000 1199` for the leak, while RAVEN stores
   `65001 65000 1199`.
   - `validation.VerificationPath` now gives the path ASPA verifies. On
     Adj-RIB-In from an eBGP peer it drops that first AS; on Loc-RIB it drops
     every leading copy.
   - `ASPAResult.LeadingLocalASStripped` records that it happened. The
     stored route keeps its path as received.
   - Explain shows the two paths separately, with a path note when the flag
     is set. There is no per-hop marker: the stripped hop is never verified.
4. **The samples are real.** They come from the lab running `main` after
   #127 (`v0.5.0-39-g71280a1`), with Routinator 0.16.2 serving all five TALs
   and the SLURM ASPAs. `raven serve` uses `raven.local.yaml`, as
   `demo-master.sh setup` does. The leak and the hijack were injected with
   demo-master's own `leak` and `hijack` subcommands, captured, and cleaned
   up straight away. See "Lab RPKI state".

## CLI

```
raven explain --prefix <p> [--peer <addr>] [--router <name|addr>] [--rib <rib>] [--format table|json]
```

- `--prefix` (required) is an exact match, as on `routes`.
- `--peer`, `--router` and `--rib` filter as they do on `raven routes`. The
  shared parsing in `cli/commands.go` is reused, and the default view is the
  same.
- The output has one section per matching route. A prefix seen from three
  peers on two RIBs gives up to six sections.
- If no route matches, the command exits 1 and prints the same hint
  `raven routes --peer` gives.

## API

`GET /api/v1/routes/explain?prefix=…&peer=…&router=…&rib=…`

- The handler (`api/explain.go`) reuses `parseRouteFilter` (`api/filter.go`),
  so it accepts exactly the parameters `/api/v1/routes` accepts. `prefix` is
  required, `match` must be `exact` or absent, and there are no pages: one
  prefix has few routes.
- It answers `{schema_version: 1, evaluated_at, routes: [...]}`. A prefix
  with no route gives `routes: []` and 200. It answers 400 for a missing
  prefix, a non-exact match or a bad filter, and 501 when the server has no
  validation engine to explain with.
- In `raven.proto`, `RouteService` gains
  `rpc ExplainRoute(ExplainRouteRequest) returns (ExplainRouteResponse)`.
  The request takes a `RouteFilter`.

### Evaluation semantics

Explain **re-runs** ROV and ASPA for each route against the stores as they
are now, through `validation.Engine.Trace`. That is the engine's own
`annotate` path (`annotateInto` with a trace), without changing the route or
counting it in `raven_aspa_validations_total`, so the procedure selection,
the leading-local-AS strip (`VerificationPath`) and the off/no-data handling
are the same code. ROV is classified and attributed from one published
index load (`VRPStore.FindCoveringOwners`, `rov.ValidateCovering`). Explain then compares the result
with the annotation stored on the route. If they differ, a `stored` block
shows the stored annotation and says that revalidation has not reached the
route yet. This is how `rov_vrps` already behaves (`rov.Explain`).

## Go type and JSON shape

The authoritative types are in `internal/explain/model.go`, and the samples
below are their JSON. In outline:

- `Response{schema_version, evaluated_at, routes: []Explanation}`.
  `evaluated_at` is RFC 3339 in UTC with trailing zeros trimmed, as in the
  NDJSON v1 contract.
- `Explanation{route, checks, posture, hints, stored}`:
  - `route` identifies the route as `/api/v1/routes` does; its `as_path` is
    as received.
  - `checks` are in evaluation order (rov, then aspa).
  - `posture` is the derivation: `posture`, `inputs` (the states read, by
    check kind), `substitutions`, `row` 1–7 and `rule`.
  - `hints` are generic `{code, text}`; the first code is
    `aspa_default_procedure` (R4).
  - `stored` appears only when the stored annotation differs (revalidation
    pending).
- `Check{kind, name, source, state, verdict, reason_code, reason, provenance}`
  plus exactly one detail, keyed by kind: `rov` or `aspa` (R1).
  - `verdict` normalizes `state` across kinds: pass, fail, inconclusive,
    not_evaluated.
  - The ROV `reason_code` values are the API's `rov_reason_code` values,
    plus `disabled`.
  - The ASPA codes: `hop_not_authorized`, `neighbor_as_check_failed`,
    `hop_no_aspa`, `empty_path`, `as_set`, `confederation`, `single_as_path`,
    `all_hops_authorized`, `ramps_cover_path`, `no_aspa_data`, `disabled`,
    `adj_rib_out`.
- `Provenance{attribution: "per-cache", caches, unattributed}`.
  - Each cache entry is `CacheData{cache_id, serial, last_serial_change_at,
    data_age_ns, rtr_version, supplied}`, in the field names of the planned
    RP-health summary format, with NDJSON v1 units.
  - The `last_serial_change_at` and `data_age_ns` fields are absent before a
    cache's first sync.
  - `supplied` holds: `deciding_vrp`, `aspa:AS<n>`, `absence` (no covering
    VRP), `absence:AS<n>` (no ASPA for that AS, from caches at RTR v2) and
    `no_aspa_session` (a cache below v2, when ASPA has no data; gap 12).
  - `unattributed` is evidence no cache's client put in the stores
    (snapshot restore, demo VRPs).
- `rov` detail: `origin_asn`, `origin_source`, `prefix_length`,
  `covering_vrps`, `covering_count` and `deciding_vrp`.
  - Each VRP is `{prefix, asn, max_length, match: matched | as_mismatch |
    max_length_exceeded, deciding, caches}`.
  - At most 64 VRPs are listed; `covering_count` is the full number.
- `aspa` detail: `procedure`, `procedure_source{kind, detail}`,
  `neighbor_check{applied, passed, reason}`, `as_path_received`,
  `as_path_verified`, `path_notes`, `n`, `hops`, `ramps`, `failing_hop` and
  `aspa_gaps`.
  - When `ASPAResult.LeadingLocalASStripped` is set, `path_notes` has
    "leading AS<n> stripped: router's own AS, FRR BMP encoding". The other
    notes are "prepends collapsed: …" and "origin AS<n> is this router's own
    AS: its own prefix, learned back".
  - Each hop is `{ramp: up | down, customer_asn, provider_asn, authorization,
    customer_providers (for NotAuthorized: the union), caches}`.
  - `ramps` is `{max_up_ramp, min_up_ramp, max_down_ramp, min_down_ramp
    (downstream only), test}`.

In proto terms:
- `Check` has `oneof detail { ROVCheckDetail rov = 20; ASPACheckDetail aspa = 21; }`.
- `last_serial_change_at` is a `google.protobuf.Timestamp`, which protojson
  renders as RFC 3339 `Z`, as NDJSON does.
- **`data_age_ns` is a caveat.** It is `int64`, and protojson renders int64
  as a JSON *string*, while NDJSON v1 has an integer. The REST JSON is
  hand-written Go and emits an integer, and the proto comment says so.
  If ConnectRPC ever serves this, that field needs care.

## Lab RPKI state (real, 2026-12-02, Routinator 0.16.2 at localhost:3323)

The samples below are the output of the implemented `raven explain`, run on
the lab with this branch (`v0.5.0-39-g71280a1-dirty`, on top of #127).
Routinator 0.16.2 serves all five TALs and the SLURM ASPAs. Its session was
new at the time (it had been restarted), so the cache is at serial 0, synced
at 20:30:27.5995Z, with 1,042,166 VRPs and 4,443 ASPAs.

| customer | providers | from |
|---|---|---|
| AS1199 | AS1103 | RIPE |
| AS65000 | AS64496 | SLURM |
| AS65001 | AS65000 | SLURM |
| AS64496 | none | |
| AS65099 | none | |

**The leak is path-suspect only because of the default upstream procedure.**
This still holds. In the lab's own SLURM, AS65000 is the edge's provider,
which calls for the downstream procedure. Under downstream, the verified leak
path `65000 1199` (N=2) is Valid whatever ASPA says. `10.0.0.1` has no
aspa-peers entry and falls to `aspa-default-procedure: upstream`. The
`aspa_default_procedure` hint (R4) now says so on every such route.

## Samples

All of this is the implemented command's own output, real routes and real
RPKI data. Nothing is hand-written or mocked. The leak and the hijack were
injected with `demo-master.sh leak` / `hijack`, captured, and cleaned up.

The posture matrix rows, as `types.DerivePosture` numbers them:

| row | ROV | ASPA | posture |
|---|---|---|---|
| 1 | Invalid | any | origin-invalid |
| 2 | Valid | Valid | secured |
| 3 | Valid | Unknown, Unverifiable | origin-only |
| 4 | Valid | Invalid | path-suspect |
| 5 | NotFound | Valid | path-only |
| 6 | NotFound | Invalid | path-suspect |
| 7 | NotFound | Unknown, Unverifiable | unverified |

The substitutions: ROV NotEvaluated counts as NotFound (until Phase 2 PR3),
and ASPA NotEvaluated counts as Unknown. The posture block reports them.

### Case 1: route leak, 145.102.136.0/22 from AS1199

```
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
          neighbor-AS check  not configured: only an aspa-peers entry with a neighbor-role other than rs enables it
          received    65001 65000 1199
          verified    65000 1199   N=2
          note        leading AS65001 stripped: router's own AS, FRR BMP encoding
          hops  ramp  customer  provider  result         customer's providers  
                up    AS1199    AS65000   NotAuthorized  AS1103                <- FAILING
          ramps       max_up_ramp 1 < N 2 -> Invalid
          data        localhost:3323  serial 0  RTR v2  last serial change 2026-12-02T20:30:27.599523621Z  age 25s  (aspa:AS1199)
```

```json
$ raven explain --prefix 145.102.136.0/22 --format json
{
  "schema_version": 1,
  "evaluated_at": "2026-12-02T20:30:52.935151025Z",
  "routes": [
    {
      "route": {
        "prefix": "145.102.136.0/22",
        "router": "172.20.20.2",
        "router_name": "edge",
        "peer_type": "global",
        "peer": "10.0.0.1",
        "peer_asn": 65000,
        "rib": "adj-rib-in-pre",
        "origin_asn": 1199,
        "as_path": [
          65001,
          65000,
          1199
        ],
        "next_hop": "10.0.0.1",
        "timestamp": "2026-12-02T20:30:44Z"
      },
      "checks": [
        {
          "kind": "rov",
          "name": "rov",
          "source": "rpki",
          "state": "Valid",
          "verdict": "pass",
          "reason_code": "valid",
          "reason": "matches VRP {145.102.136.0/22, AS1199, /22}",
          "provenance": {
            "attribution": "per-cache",
            "caches": [
              {
                "cache_id": "localhost:3323",
                "serial": 0,
                "last_serial_change_at": "2026-12-02T20:30:27.599523621Z",
                "data_age_ns": 25335627404,
                "rtr_version": 2,
                "supplied": [
                  "deciding_vrp"
                ]
              }
            ]
          },
          "rov": {
            "origin_asn": 1199,
            "origin_source": "as_path",
            "prefix_length": 22,
            "covering_vrps": [
              {
                "prefix": "145.102.0.0/16",
                "asn": 1103,
                "max_length": 24,
                "match": "as_mismatch",
                "caches": [
                  "localhost:3323"
                ]
              },
              {
                "prefix": "145.102.136.0/22",
                "asn": 1199,
                "max_length": 22,
                "match": "matched",
                "deciding": true,
                "caches": [
                  "localhost:3323"
                ]
              }
            ],
            "covering_count": 2,
            "deciding_vrp": {
              "prefix": "145.102.136.0/22",
              "asn": 1199,
              "max_length": 22,
              "match": "matched",
              "deciding": true,
              "caches": [
                "localhost:3323"
              ]
            }
          }
        },
        {
          "kind": "aspa",
          "name": "aspa",
          "source": "rpki",
          "state": "Invalid",
          "verdict": "fail",
          "reason_code": "hop_not_authorized",
          "reason": "hop AS1199 -> AS65000: AS65000 is not among AS1199's providers",
          "provenance": {
            "attribution": "per-cache",
            "caches": [
              {
                "cache_id": "localhost:3323",
                "serial": 0,
                "last_serial_change_at": "2026-12-02T20:30:27.599523621Z",
                "data_age_ns": 25335627404,
                "rtr_version": 2,
                "supplied": [
                  "aspa:AS1199"
                ]
              }
            ]
          },
          "aspa": {
            "procedure": "upstream",
            "procedure_source": {
              "kind": "default",
              "detail": "validation.aspa-default-procedure: upstream; no aspa-peers entry for 10.0.0.1 or AS65000"
            },
            "neighbor_check": {
              "applied": false,
              "reason": "not configured: only an aspa-peers entry with a neighbor-role other than rs enables it"
            },
            "as_path_received": [
              65001,
              65000,
              1199
            ],
            "as_path_verified": [
              65000,
              1199
            ],
            "path_notes": [
              "leading AS65001 stripped: router's own AS, FRR BMP encoding"
            ],
            "n": 2,
            "hops": [
              {
                "ramp": "up",
                "customer_asn": 1199,
                "provider_asn": 65000,
                "authorization": "NotAuthorized",
                "customer_providers": [
                  1103
                ],
                "caches": [
                  "localhost:3323"
                ]
              }
            ],
            "ramps": {
              "max_up_ramp": 1,
              "min_up_ramp": 1,
              "test": "max_up_ramp 1 < N 2 -> Invalid"
            },
            "failing_hop": {
              "ramp": "up",
              "customer_asn": 1199,
              "provider_asn": 65000,
              "authorization": "NotAuthorized",
              "customer_providers": [
                1103
              ],
              "caches": [
                "localhost:3323"
              ]
            }
          }
        }
      ],
      "posture": {
        "posture": "path-suspect",
        "inputs": {
          "aspa": "Invalid",
          "rov": "Valid"
        },
        "row": 4,
        "rule": "row 4: ROV Valid x ASPA Invalid -> path-suspect"
      },
      "hints": [
        {
          "code": "aspa_default_procedure",
          "text": "no aspa-peers entry for 10.0.0.1; if it is a provider, set neighbor-role: provider"
        }
      ]
    }
  ]
}
```

### Case 2: IPv4 hijack, 192.0.2.0/24 from AS64496

```
$ raven explain --prefix 192.0.2.0/24
192.0.2.0/24   peer 10.0.0.1 (AS65000)   router edge (172.20.20.2)   adj-rib-in-pre
  AS_PATH 65001 65000 64496   origin AS64496   next hop 10.0.0.1   received 2026-12-02T20:30:57Z
  evaluated 2026-12-02T20:31:05.839926305Z against current RPKI data; matches the stored annotation

  POSTURE  origin-invalid    row 1: ROV Invalid x any ASPA -> origin-invalid

  1 rov   Invalid   invalid_origin: origin AS64496 not authorized by any covering VRP; nearest VRP 192.0.2.0/24 AS65000 maxLength /24
          origin      AS64496, last AS of AS_PATH
          covering    1 VRP
            192.0.2.0/24   max /24   AS65000   as_mismatch   DECIDING   localhost:3323
          data        localhost:3323  serial 0  RTR v2  last serial change 2026-12-02T20:30:27.599523621Z  age 38s  (deciding_vrp)

  2 aspa  Unknown   hop_no_aspa: no ASPA for AS64496: hop AS64496 -> AS65000 cannot be verified
          procedure   upstream   from the default: validation.aspa-default-procedure: upstream; no aspa-peers entry for 10.0.0.1 or AS65000
          hint        no aspa-peers entry for 10.0.0.1; if it is a provider, set neighbor-role: provider
          neighbor-AS check  not configured: only an aspa-peers entry with a neighbor-role other than rs enables it
          received    65001 65000 64496
          verified    65000 64496   N=2
          note        leading AS65001 stripped: router's own AS, FRR BMP encoding
          hops  ramp  customer  provider  result  customer's providers  
                up    AS64496   AS65000   NoASPA                        <- ASPA gap: AS64496
          ramps       max_up_ramp 2 = N; min_up_ramp 1 < N 2 -> Unknown
          gaps        AS64496 (1 hop)
          data        localhost:3323  serial 0  RTR v2  last serial change 2026-12-02T20:30:27.599523621Z  age 38s  (absence:AS64496)
```

The `aspa` check and the hints from `--format json`; the `route`, `rov` and
`posture` parts have the shape of case 1:

```json
{
  "checks[1]": {
    "kind": "aspa",
    "name": "aspa",
    "source": "rpki",
    "state": "Unknown",
    "verdict": "inconclusive",
    "reason_code": "hop_no_aspa",
    "reason": "no ASPA for AS64496: hop AS64496 -> AS65000 cannot be verified",
    "provenance": {
      "attribution": "per-cache",
      "caches": [
        {
          "cache_id": "localhost:3323",
          "serial": 0,
          "last_serial_change_at": "2026-12-02T20:30:27.599523621Z",
          "data_age_ns": 38362483723,
          "rtr_version": 2,
          "supplied": [
            "absence:AS64496"
          ]
        }
      ]
    },
    "aspa": {
      "procedure": "upstream",
      "procedure_source": {
        "kind": "default",
        "detail": "validation.aspa-default-procedure: upstream; no aspa-peers entry for 10.0.0.1 or AS65000"
      },
      "neighbor_check": {
        "applied": false,
        "reason": "not configured: only an aspa-peers entry with a neighbor-role other than rs enables it"
      },
      "as_path_received": [
        65001,
        65000,
        64496
      ],
      "as_path_verified": [
        65000,
        64496
      ],
      "path_notes": [
        "leading AS65001 stripped: router's own AS, FRR BMP encoding"
      ],
      "n": 2,
      "hops": [
        {
          "ramp": "up",
          "customer_asn": 64496,
          "provider_asn": 65000,
          "authorization": "NoASPA"
        }
      ],
      "ramps": {
        "max_up_ramp": 2,
        "min_up_ramp": 1,
        "test": "max_up_ramp 2 = N; min_up_ramp 1 < N 2 -> Unknown"
      },
      "aspa_gaps": [
        {
          "customer_asn": 64496,
          "hops": 1
        }
      ]
    }
  },
  "hints": [
    {
      "code": "aspa_default_procedure",
      "text": "no aspa-peers entry for 10.0.0.1; if it is a provider, set neighbor-role: provider"
    }
  ]
}
```

### Case 3: secured route, 2001:db8:6501::/48 at the edge

After #127, the default view has 5 secured routes. Four are the IPv4 routes
from AS65000 with the single-AS path `65000` (N=1, Valid without lookups).
The fifth is this one, the only secured route with a verified hop:
AS65001→AS65000, authorized by the SLURM ASPA.

**It does not demonstrate ASPA well.** Its origin AS65001 is the edge itself:
the edge's own prefix comes back from AS65000 over `allowas-in`. Explain says
so in the second path note.

```
$ raven explain --prefix 2001:db8:6501::/48 --peer 2001:db8:10:2::1
2001:db8:6501::/48   peer 2001:db8:10:2::1 (AS65000)   router edge (172.20.20.2)   adj-rib-in-pre
  AS_PATH 65001 65000 65001   origin AS65001   next hop 2001:db8:10:2::1   received 2026-12-02T16:55:31Z
  evaluated 2026-12-02T20:31:10.507319406Z against current RPKI data; matches the stored annotation

  POSTURE  secured           row 2: ROV Valid x ASPA Valid -> secured

  1 rov   Valid     valid: matches VRP {2001:db8:6501::/48, AS65001, /48}
          origin      AS65001, last AS of AS_PATH
          covering    1 VRP
            2001:db8:6501::/48   max /48   AS65001   matched   DECIDING   localhost:3323
          data        localhost:3323  serial 0  RTR v2  last serial change 2026-12-02T20:30:27.599523621Z  age 43s  (deciding_vrp)

  2 aspa  Valid     all_hops_authorized: every hop authorized
          procedure   upstream   from the default: validation.aspa-default-procedure: upstream; no aspa-peers entry for 2001:db8:10:2::1 or AS65000
          hint        no aspa-peers entry for 2001:db8:10:2::1; if it is a provider, set neighbor-role: provider
          neighbor-AS check  not configured: only an aspa-peers entry with a neighbor-role other than rs enables it
          received    65001 65000 65001
          verified    65000 65001   N=2
          note        leading AS65001 stripped: router's own AS, FRR BMP encoding
          note        origin AS65001 is this router's own AS: its own prefix, learned back
          hops  ramp  customer  provider  result      customer's providers  
                up    AS65001   AS65000   Authorized                        
          ramps       max_up_ramp 2 = min_up_ramp 2 = N 2 -> Valid
          data        localhost:3323  serial 0  RTR v2  last serial change 2026-12-02T20:30:27.599523621Z  age 43s  (aspa:AS65001)
```

```json
{
  "checks[1]": {
    "kind": "aspa",
    "name": "aspa",
    "source": "rpki",
    "state": "Valid",
    "verdict": "pass",
    "reason_code": "all_hops_authorized",
    "reason": "every hop authorized",
    "provenance": {
      "attribution": "per-cache",
      "caches": [
        {
          "cache_id": "localhost:3323",
          "serial": 0,
          "last_serial_change_at": "2026-12-02T20:30:27.599523621Z",
          "data_age_ns": 43035112169,
          "rtr_version": 2,
          "supplied": [
            "aspa:AS65001"
          ]
        }
      ]
    },
    "aspa": {
      "procedure": "upstream",
      "procedure_source": {
        "kind": "default",
        "detail": "validation.aspa-default-procedure: upstream; no aspa-peers entry for 2001:db8:10:2::1 or AS65000"
      },
      "neighbor_check": {
        "applied": false,
        "reason": "not configured: only an aspa-peers entry with a neighbor-role other than rs enables it"
      },
      "as_path_received": [
        65001,
        65000,
        65001
      ],
      "as_path_verified": [
        65000,
        65001
      ],
      "path_notes": [
        "leading AS65001 stripped: router's own AS, FRR BMP encoding",
        "origin AS65001 is this router's own AS: its own prefix, learned back"
      ],
      "n": 2,
      "hops": [
        {
          "ramp": "up",
          "customer_asn": 65001,
          "provider_asn": 65000,
          "authorization": "Authorized",
          "caches": [
            "localhost:3323"
          ]
        }
      ],
      "ramps": {
        "max_up_ramp": 2,
        "min_up_ramp": 2,
        "test": "max_up_ramp 2 = min_up_ramp 2 = N 2 -> Valid"
      }
    }
  },
  "hints": [
    {
      "code": "aspa_default_procedure",
      "text": "no aspa-peers entry for 2001:db8:10:2::1; if it is a provider, set neighbor-role: provider"
    }
  ]
}
```

### Which lab paths can produce a hop-verified secured route

Rechecked after #127, with the SLURM ASPAs AS65001→[AS65000] and
AS65000→[AS64496]:

| Path, verifier | Procedure that fits | Result | Hop-verified? |
|---|---|---|---|
| **2001:db8:6501::/48 at internet (AS64496), `65000 65001` from its customer AS65000** | upstream | Valid: 65001→65000 Authorized; ROV Valid, so **secured** | **Yes, one real hop, from a real customer path.** Not visible: the internet router BMP-monitors only `ipv4 unicast post-policy`. |
| 2001:db8:6501::/48 at edge, `65000 65001` (case 3) | upstream (default) | secured | A real hop, but the origin is the edge itself, so it doesn't demonstrate ASPA |
| 2001:db8:6501::/48 at upstream, `65001` from customer AS65001 | upstream | secured | No: N=1 |
| IPv4 routes at edge, `65000` from provider | either | secured | No: N=1 |
| 2001:db8:2121::/48 at edge, `65000 64496` from provider AS65000 | downstream (correct) or upstream (default) | upstream: Unknown (AS64496 has no ASPA), origin-only. Downstream: Valid, but N=2 from a provider needs no ASPA | No |
| 2001:db8:2121::/48 at edge, `65099 65000 64496` from AS65099 | upstream | Invalid: 65000→65099 NotAuthorized. A real valley | n/a, correctly path-suspect |

To get a hop-verified demo route on screen, add
`bmp monitor ipv6 unicast pre-policy` to the internet router. That's a lab
change, and it is on the NANOG issue.

## What the engine doesn't keep, and would need

Nothing below adds a field to the stored `types.Route`: the table holds
millions of routes. Everything is computed at explain time, the way
`rov.Explain` works.

| # | Missing | Where | What to add |
|---|---|---|---|
| 1 | Which ramp a hop belongs to, and the four ramp lengths. A downstream verdict cannot be explained without them: `HopDetails` concatenates the up-ramp and down-ramp walks without marking which is which. | `validation/aspa/aspa.go:105` | `Annotator.Explain(route, sel) Trace`, which returns hops with their ramp, `max/min_up`, `max/min_down`, N and the verified path. Validation keeps its allocation-light path. |
| 2 | The verified path. `compress()` and the Loc-RIB strip (`withoutLeadingAS`) results are thrown away. | `aspa.go:215`, `engine.go:216` | Part of `Trace`. |
| 3 | A reason for AS_SET. `ValidateProcedure` returns Unverifiable with an empty `Reason` and no hops. `HopSkipped` ("best-effort mode") is defined but never used. | `aspa.go:85` | Give a reason that names the segment. Delete or implement `HopSkipped`. |
| 4 | The neighbor-AS check outcome when it passed or was not applied. Only a failure leaves a trace, in `Reason`. | `aspa.go:39` | `Trace.NeighborCheck`, built from `Selection.NeighborCheck`. |
| 5 | The detail behind a procedure source. "default" does not say whether the configured value was `upstream` or `auto`. The Loc-RIB first-AS selection looks like any `config-asn` or default selection. Nothing yet reserves `peer-group` or `bgp-role`. | `aspa/select.go`, `types/route.go:667` | Add `ASPASourcePeerGroup` and `ASPASourceBGPRole` now, unused, so metrics and explain agree on the label set. Have `Selector` keep the configured default string and record a "loc-rib first AS" note. |
| 6 | A per-cache ASPA provider set. `GetRecord` returns only the union. | `rtr/store/aspa.go:162` | `ASPAStore.OwnerProviders(customer) map[Owner][]uint32` |
| 7 | Which caches hold a VRP. | `rtr/store/vrp.go:78` | `VRPStore.Holders(v) uint64`, read under `mu`. Better: carry the owner mask in the published index. Estimated at 8 B per VRP; measured at about 29 B per VRP (+28.9 MiB at 1.04M VRPs), because each index entry also gains a slice header and most prefixes have one VRP. That makes attribution exact even mid-sync. |
| 8 | A mapping from cache to owner. `Client.owner` is private. | `rtr/client.go:251` | `Client.Owner()`. The server builds a registry from `cache_id` to client and hands it to the API. |
| 9 | `last_serial_change_at`. The client sets only the Prometheus gauge `raven_rtr_last_serial_change`, in seconds. | `rtr/client.go:1190` | `lastSerialChange atomic.Int64` (unix ns) on `Client`, set beside the gauge. |
| 10 | Access to the caches from the API. `/api/v1/status` reports the shared store's serial: the last cache to sync wins, which is wrong with two caches. | `api/api.go:512` | A `CacheDirectory` interface on `api.Server`. The same data could later fix the status serial. Not in this PR. |
| 11 | The matrix row behind a posture. `ComputePosture` returns only the result and hides the NotEvaluated substitutions. | `types/route.go:741` | `DerivePosture(rov, aspa) (Posture, inputs, substitutions)`. `ComputePosture` wraps it. |
| 12 | Why ASPA was "no data". There is one global reason string. | `engine.go:84` | Explain lists each cache's `rtr_version`, so "no RTR v2 session" names which cache is at v1. |
| 13 | ~~Nothing strips a leading copy of the router's own AS on Adj-RIB-In.~~ **Done in #127.** | `validation.VerificationPath` | Explain reads `ASPAResult.LeadingLocalASStripped` for its path note, and calls `VerificationPath` for `as_path_verified`. |
| 14 | ~~The neighbor-AS check fails on FRR Adj-RIB-In routes.~~ **Done in #127**: the check runs on the verified path. | | |

### What per-cache store isolation would add on top

Owner tracking answers *which cache holds the record that decided*.
Isolation, or an equivalent per-owner re-evaluation at explain time, would
answer *would another cache's data have decided differently*. The union hides
two cases:

- One cache's stale VRP keeps a route Valid that another cache's current
  data makes Invalid.
- One cache's old ASPA provider set authorizes a hop that the current set
  does not.

Both can be computed at explain time from the owner bits and the per-owner
provider sets, with no change to validation. I propose that as a follow-up
`--per-cache` flag, not part of this PR.

## Implementation status

All approved items are built on `feat/explain` (not committed), with tests.
Each item below was also mutation-checked: the bug was re-created in a
throwaway copy, and a test failed for each.

| Gap / decision | Where |
|---|---|
| 1 ramps, 2 verified path, 4 neighbor-AS check | `aspa.Annotator.TraceSelection` and `aspa.Trace` (the validation code itself, with a nil trace on the hot path); `validation.Engine.Trace` |
| 3 AS_SET reason | `aspa.ASSetReason`: "not ASPA-verified: AS_PATH segment N is an AS_SET {…}" is now the stored `aspa_reason` too. `HopSkipped` is left for issue R5b |
| 5 procedure source detail | `Selector.DefaultSetting`, `Selection.Role`; `ASPASourcePeerGroup` and `ASPASourceBGPRole` reserved, not selected |
| 6 per-cache ASPA sets | `ASPAStore.OwnerProviders` |
| 7 / R2 owner mask in the published index | `covEntry.ownMask`, `VRPStore.FindCoveringOwners`; measured +28.9 MiB at 1.04M VRPs (index 108.4 → 137.3 MiB). A per-index mask slab would cost +15.0 MiB (measured, not applied). The `union-pending-sync` state is gone |
| 8 / R3 cache registry and `cache_id` | `rtr.Registry`, `Client.CacheID()` (the one accessor; the address today), `Client.Owner()` |
| 9 last serial change | `Client.LastSerialChange()`, set beside `raven_rtr_last_serial_change` |
| 10 caches from the API | `explain.CacheDirectory`, filled by `raven serve`'s registry. The status serial fix is issue R5a |
| 11 matrix row | `types.DerivePosture`; `ComputePosture` wraps it |
| 12 no-data caches | provenance lists caches below RTR v2 as `no_aspa_session` |
| R1 kind/name | `Check.Kind` and `Check.Name`; detail keyed by kind |
| R4 hint | `hints[]`, code `aspa_default_procedure`; table line `hint` under the procedure |
| R5 issues | drafted separately; not filed |
| API, CLI, proto, docs | `/api/v1/routes/explain`, `raven explain`, `ExplainRoute` in `raven.proto`, and the CLI reference |

Not committed.
