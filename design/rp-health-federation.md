# RAVEN — RP Health Federation Design

Dec 1, 2026 · @Ritesh Mukherjee

## Goal and non-goals

Independent operators and researchers each publish a small, common-format summary of their relying-party (RP) and RTR cache health; anyone can pull those summaries and compare them. No central service is needed, and nothing sensitive leaves a participant unless they opt in.

The comparison should answer three questions an operator cannot answer alone:

- Is my cache serving the same VRP and ASPA data as everyone else's?
- When it isn't, is the cause my cache, my RP software, my location, or the upstream repository or trust anchor?
- How fresh is each cache, and who stopped advancing first?

Non-goals for this design:

- No Nokia-hosted service. A neutral party may host a public aggregator view later.
- No exchange of full VRP or ASPA sets by default. Digests detect divergence; full sets are opt-in, for drill-down only.
- No BMP, route or router data. This is RP health only.
- No cross-party alerting in the first version. Each aggregator alerts its own operator.
- Not a replacement for RPKI archives such as RPKIViews. Those are consumed as a reference, not rebuilt.

## Two measurement layers

RP health is measured at two layers, and location matters for only one of them. The design treats them separately so a divergence can be attributed to the right one.

| Layer | What is measured | Depends on | Source in this design |
| --- | --- | --- | --- |
| RTR | What a cache serves: set contents, serial progress, freshness, agreement with other caches | The cache and its RP software, not the observer's location | `raven rtr monitor` publishers, one per participant, each watching one or more caches |
| Repository | Whether an RP at a given location can fetch and validate each repository | Strongly on location (network path to the repository, RRDP versus rsync) | RPKIViews per-site output, consumed as reference vantages; participants' own RP export adapters later |

Examples from this year show why both are needed. The IDNIC repository failed over RRDP from the US while rsync from Tokyo still worked: a repository-layer, location-dependent event. Routinator 0.16.0 dropping the RIPE TAL for 24 minutes after RIPE NCC served its new TA certificate before notBefore was an RP-software event, visible at the RTR layer on every Routinator cache at once.

One limit shapes the schema: RTR PDUs carry no trust anchor or repository identity. A monitor that only speaks RTR can digest the whole set but cannot say which trust anchor a VRP came from. Section 5 handles this with address-space buckets derived from IANA delegations, and with optional RP export adapters for exact per-TA data.

## Architecture

Three parts, none of them a central service: publishers write static files, a registry in the RAVEN repo says where they are, and any aggregator pulls and compares them.

&#91;embedded content: federation architecture · publishers, registry, aggregator\]

Each participant hosts its own files. Anyone can run an aggregator, so there is no single owner of the comparison and no shared infrastructure to keep alive.

## Publisher

The publisher is `raven rtr monitor` with a new `--publish-dir <dir>` flag. It writes static files; any web server the participant already runs serves them. RAVEN does not open a public listener for this, which keeps the attack surface at zero.

| File | Content | Written |
| --- | --- | --- |
| `summary.json` | Latest state of every monitored cache (section 5) | Atomically (temp file + rename) on every serial change, plus a heartbeat every 5 min |
| `summary.json.sig` | Detached Ed25519 signature over `summary.json` (section 6) | With each `summary.json` |
| `history/YYYY-MM-DD.ndjson` | One summary record per write, appended; one file per UTC day | Same cadence; retention configurable, default 30 days |
| `sets/<digest>.json.gz` | Full VRP/ASPA set for one bucket, keyed by its digest | Only in `full` mode, only for the last N digests per bucket |

The heartbeat matters: a summary whose `generated_at` stops moving is itself a signal, and lets the aggregator tell a dead publisher from a quiet cache.

Privacy modes are set per publisher:

- **`summary` (default).** Caches are named by participant-chosen slugs, never addresses. Region is coarse (continent, optionally country). Counts, serials, freshness and digests only. This is the mode that makes guarded operators possible participants.
- **`detailed`.** Adds cache address and hostname. Intended for public caches (for example a public RTR service) and research setups.
- **`full`.** `detailed` plus the `sets/` files, so other aggregators can diff contents when digests disagree.

Never published in any mode: BMP or route data, router names, internal hostnames of private caches, or anything from `serve`.

## Summary schema and digests

The summary is a new document type, `raven.rp-health.summary` version 1, separate from the NDJSON event contract. The NDJSON contract stays at `schema_version` 1 (new fields there are additive). The summary reuses the contract's field names, units and timestamp format, so `raven explain` provenance, NDJSON events and summaries all say `cache_id`, `serial` and `data_age_ns` the same way.

```json
{
  "type": "raven.rp-health.summary",
  "version": 1,
  "generated_at": "2026-12-01T14:05:00Z",
  "mode": "summary",
  "vantage": {
    "id": "as38016-nyc",
    "operator": "AS38016",
    "region": "NA-US",
    "raven_version": "v0.6.0"
  },
  "caches": [{
    "cache_id": "routinator-local",
    "rp_software": "routinator",
    "rp_version": "0.16.2",
    "tals": ["afrinic", "apnic", "arin", "lacnic", "ripe"],
    "refresh_interval_ns": 600000000000,
    "rtr_version": 2,
    "session_state": "up",
    "serial": 1342,
    "last_sync_at": "2026-12-01T14:04:41Z",
    "last_serial_change_at": "2026-12-01T13:58:12Z",
    "data_age_ns": 408000000000,
    "staleness": "fresh",
    "totals":  {"vrp": 1041007, "aspa": 4395, "vrp_digest": "sha256:…", "aspa_digest": "sha256:…"},
    "buckets": [{"bucket": "apnic", "vrp": 303079, "aspa": 757, "vrp_digest": "sha256:…", "aspa_digest": "sha256:…"}],
    "anomalies_24h": {"low": 0, "high": 1}
  }]
}
```

Fields worth calling out:

- **`tals`** is what the participant configured. Without it, a missing ARIN TAL looks like a divergence.
- **`staleness`** uses the existing data-staleness states (merged in PR #71), so the aggregator does not reinterpret freshness.
- **`buckets`** split the set by address space and ASN delegation, as below. With an RP export adapter (phase F3), a parallel `tas` array carries exact per-TA digests.

### Digest definition

Digests must be reproducible by other implementations, so the canonical form is specified exactly and shipped with test vectors:

1. One line per VRP: `<prefix>/<len> <maxlen> <asn>`, prefix in canonical lowercase form, ASN as a decimal number. One line per ASPA: `<customer_asn> <p1>,<p2>,…`, providers sorted ascending, deduplicated.
2. Sort lines bytewise: IPv4 VRPs, then IPv6 VRPs, each by address bytes, then length, maxLength, ASN. ASPA lines by customer ASN.
3. Join with `\n`, including a trailing `\n`. Digest is `sha256:` + lowercase hex of SHA-256 over the UTF-8 bytes. An empty set has the digest of the empty string.

### Buckets

A bucket is the RIR that IANA delegated the address block or ASN range to: `afrinic`, `apnic`, `arin`, `lacnic`, `ripe`, plus `other` for legacy and unmatched space. RAVEN embeds the IANA delegation snapshot and refreshes it each release. Transfers between RIRs make buckets approximate, which is acceptable for localizing a divergence; exact attribution needs the per-TA adapter. A VRP is bucketed by its prefix, an ASPA by its customer ASN.

## Registry and integrity

Participants are listed in `federation/participants.yaml` in the RAVEN repo. Joining is a pull request, reviewed like code, so the list has a public history and no separate system to run.

```yaml
- id: as38016-nyc            # matches vantage.id in the summary
  url: https://example.net/raven/summary.json
  kind: monitor              # monitor | archive (RPKIViews site)
  contact: noc@example.net
  pubkey: ed25519:BASE64…    # verifies summary.json.sig
  license: CC-BY-4.0
  added: 2026-12-01
```

- **Admission.** HTTPS URL on a domain the participant controls, a working contact, and a summary that validates against the schema. A CI job fetches each new entry once and checks it.
- **Signatures.** Ed25519 detached signatures (Go standard library, no new dependency). Optional in version 1: the aggregator verifies when a key is listed and reports `unsigned` otherwise. Required from version 2.
- **Liveness.** An entry whose summary has not advanced for 30 days is marked `inactive` by a periodic CI job, not deleted. Participants leave by PR or by asking.
- **Trust model.** Published data is advisory. No single vantage can make another look broken: the aggregator reports a lone dissenter as a minority, not a verdict, and always shows which vantages agree.
- **License.** Each participant states one; CC-BY-4.0 is the suggested default so summaries can be cited in talks and papers with credit.

## Aggregator

The aggregator is a RAVEN subcommand anyone can run: `raven rtr compare --registry federation/participants.yaml`. It can run once (`--once`, for reports and talks) or continuously, exporting Prometheus metrics alongside its table and JSON output.

**Fetching.** Conditional GET (ETag / If-Modified-Since), no more often than every 5 minutes per participant, with backoff on errors. Every fetched summary is kept locally, so the aggregator builds its own history even if a publisher's retention is short.

**Alignment.** Caches refresh at different times, so brief disagreement is normal. The aggregator compares each bucket across vantages only after a settle window, reusing the rule from in-process cross-cache comparison (PR #68): twice the slowest participating cache's refresh interval. Disagreement that outlasts the window is a divergence; shorter disagreement is ignored.

**Classification.** For each divergence, the aggregator groups caches by the digest they hold and checks what the minority has in common:

| Class | Signature | Example |
| --- | --- | --- |
| `config` | Minority differs in configured TALs | A cache without the ARIN TAL. Excluded from divergence counts |
| `local` | One cache differs; caches with the same RP software and region agree with the majority | A stuck or misconfigured cache |
| `rp-software` | Minority shares RP software or version, across regions | Routinator 0.16.0 omitting a valid APNIC ROA (NLnetLabs/routinator#1167) |
| `location` | Minority shares a region, across RP software | IDNIC unreachable over RRDP from the US, fine from Tokyo |
| `upstream` | Every vantage changes the same bucket at about the same time | A TA or repository outage seen by all |
| `stale` | Minority holds an older digest the majority had earlier, and its serial has stopped | A cache that answers but no longer advances |

A divergence with too few vantages to separate classes is reported as `unclassified` with the evidence, never forced into a class.

**Drill-down.** When two disagreeing vantages both publish in `full` mode, the aggregator diffs their `sets/` files and lists the added and missing VRPs or ASPAs. Otherwise it reports the digests and the counts, and names the participant to ask.

**Metrics.** `raven_federation_vantages{state}`, `raven_federation_divergence_total{class,bucket}`, `raven_federation_fetch_errors_total{participant}`, and `raven_federation_data_age_seconds{participant,cache_id}` for a cross-party freshness panel in Grafana.

## Phasing, testing and decisions

Only F0 happens before January 18; the rest follows the Mobily v0.6.0 soak.

1. **F0 — names (now, with `raven explain`).** Provenance fields in `explain` use `cache_id`, `serial`, `last_serial_change_at` and `data_age_ns` exactly as defined here. No publisher code yet.
2. **F1 — publisher.** `rtr monitor --publish-dir`: `summary.json`, heartbeat, history, whole-set and bucket digests, `summary` and `detailed` modes, signatures. Schema and digest spec published in `docs/` with test vectors. server1 publishes first.
3. **F2 — aggregator and registry.** `raven rtr compare` with fetching, settle-window alignment, classification and metrics; `federation/participants.yaml` with the admission CI job. Antonio's ASPA Explorer becomes the second publisher (he already runs `rtr monitor`).
4. **F3 — depth.** RP export adapters (Routinator, rpki-client) for exact per-TA digests; `full` mode and drill-down diffs; RPKIViews sites ingested as `archive` vantages.
5. **F4 — openness.** Signatures required; a public aggregator view hosted by a neutral party if there is demand; the summary format and classification method offered to sidrops as an Internet-Draft.

**Testing.** Digest test vectors (empty set, IPv4 only, mixed, ASPA with duplicate providers) checked in CI and published for other implementations. Fake RTR caches from `rtrtest` drive end-to-end publisher tests. Aggregator tests use synthetic participants replaying the IDNIC, RIPE TA and Routinator #1167 patterns, and must produce `location`, `upstream`/`rp-software` and `rp-software` respectively. A `lab/check.sh` scenario runs two publishers and one aggregator and asserts on the classification.

### Decisions to confirm

- **D1.** The summary is its own document type (`raven.rp-health.summary` v1); the NDJSON contract stays at v1.
- **D2.** Pull-based federation of static files; no central collector and no listener in RAVEN.
- **D3.** Default mode is `summary`: no cache addresses, coarse region.
- **D4.** Buckets by IANA delegation in F1; exact per-TA digests only via adapters in F3.
- **D5.** Signatures optional in v1, required in v2.
- **D6.** The aggregator command is `raven rtr compare` (alternative: `raven rtr federate`).

### Open questions

- Will Antonio co-own the spec? It would make it a two-party format from day one, which helps with sidrops.
- RPKIViews: are its per-site outputs available for automated pulls, and on what terms? Ask its operators before F3.
- Would Orange (AS3215) publish in `summary` mode? It is the test of whether D3 is private enough.
- History retention default: 30 days at the publisher is a guess; aggregators keep their own.
- Region granularity: is continent plus optional country enough to classify `location` divergences, or do we need the vantage ASN?
