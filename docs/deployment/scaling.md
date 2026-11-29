# Scaling

RAVEN is designed as a single-binary, single-instance tool for most deployments.
This page covers capacity planning and multi-instance patterns for larger
environments.

## Single Instance Capacity

A single RAVEN instance on modest hardware handles:

| Scenario | Routes | RAM | CPU |
|---|---|---|---|
| Small network, 1-2 routers, partial table | ~100K routes | ~512MB | minimal |
| Medium network, 5 routers, full DFZ | ~5M routes | ~4GB | 1-2 cores |
| Large network, 10+ routers, full DFZ per router | ~120M routes | ~16GB | 4 cores |

The memory target for a full-table multi-router deployment is under 16GB RSS.
RAVEN uses a compressed prefix trie (BART) for memory-efficient route storage.

## Sizing Guidelines

**RAM:**
The dominant factor is the number of routes in the Route Table. Each route
object is approximately 512 bytes. Budget 1GB RAM per 1M routes, plus 2GB
baseline for the RPKI cache and process overhead.

**CPU:**
RAVEN is designed for high throughput on the BMP ingestion hot path. During
initial table dump (when routers first connect), CPU usage spikes briefly then
settles to near-zero for steady-state operation. Use 4 cores for large
deployments.

**Network:**
BMP is TCP — kernel flow control handles backpressure naturally. No special
network sizing needed beyond reliable connectivity between routers and the
RAVEN host.

**Disk:**
RAVEN is stateless by default — no disk I/O in steady state. If you enable
file output (NDJSON logging), size accordingly.

## Reducing Memory Usage

If you do not need full pre-policy visibility, configure your routers to send only post-policy BMP. For FRR:

```text
bmp targets raven
monitor ipv4 unicast post-policy
monitor ipv6 unicast post-policy
exit
```

Post-policy tables are significantly smaller than pre-policy since import
policies filter out many routes before installation. RAVEN stores them, but
route queries and status totals without `--rib` show the default view,
pre-policy and Loc-RIB; use `raven routes --rib adj-rib-in-post` to list
them.

A router's Loc-RIB (RFC 9069) is smaller still: one best path per prefix,
however many peers sent it, instead of one table per peer. RAVEN shows it
in the default view, and it also covers the router's own and iBGP-learned
routes. See [Loc-RIB Monitoring](../user-guide/loc-rib.md).

A route query uses memory and CPU on top of the table. `/api/v1/routes` sends each route as soon as it is encoded, but it still keeps a reference to every route that the filters match, and each page reads every one of them to find the next routes in key order ([#92](https://github.com/nokia-steward/bgp-routing-security-monitor/issues/92) tracks a walk that reads only the next page). List a large set of routes a page at a time with `raven routes --limit` and `--after` (the API's `limit` and `after`, see [raven routes](../user-guide/cli-reference.md#raven-routes)). Narrow the query when you can, for example with `--prefix` and `--match longer`. A larger `--limit` makes fewer passes over the table.

## Setting a Go Memory Limit

RAVEN is a Go program, so its peak memory depends on the Go garbage
collector as well as the route table. On a production-scale deployment (a
full table from several routers, about 2.8M routes in the default view and
1.04M VRPs) the live heap is about 7.5GB and the resident size about 9GB.
With Go's default setting (`GOGC=100`) the heap can grow to about twice the
live set before a collection, and a large query, such as a full
`/api/v1/routes` answer, pushed it to about 12GB. A streamed
`/api/v1/routes` answer to a client that stops reading holds its routes
until the 5-minute stall limit disconnects it (see
[Slow and stalled API clients](hardening.md#slow-and-stalled-api-clients)),
which adds to the peak.

`GOMEMLIMIT` bounds these peaks. It is a soft limit: below it the collector
behaves as usual, and as the heap nears it the collector works harder. Set
it to about twice the live heap, `16GiB` for the deployment above, so that
the collector stays relaxed in normal running and transient peaks stay
bounded. A limit close to the live heap makes the collector run almost
constantly and costs CPU.

Under systemd, set it in a drop-in file,
`/etc/systemd/system/raven.service.d/gomemlimit.conf`:

```ini
[Service]
Environment=GOMEMLIMIT=16GiB
```

Then reload systemd, restart RAVEN and check that the running process has
the variable:

```bash
sudo systemctl daemon-reload
sudo systemctl restart raven
sudo cat /proc/$(systemctl show --property MainPID --value raven)/environ | tr '\0' '\n' | grep GOMEMLIMIT
```

With Docker, pass it to `docker run` with `-e GOMEMLIMIT=16GiB`.

On a small host, for example an 8GB or 16GB VM, size the limit from the
live heap your deployment actually reaches, not from the figures above, and
leave room for anything else on the host, such as a validator: Routinator
uses about 2GB resident.

## Multiple Routers, Single RAVEN Instance

The recommended pattern for most networks is one RAVEN instance receiving BMP from all your routers:

```mermaid
flowchart LR
    Router1["Router 1"] -->|BMP| RAVEN["RAVEN"]
    Router2["Router 2"] -->|BMP| RAVEN
    Router3["Router 3"] -->|BMP| RAVEN
    RAVEN --> Prometheus["Prometheus"]
    Prometheus --> Grafana["Grafana"]
```

RAVEN handles concurrent BMP sessions with one goroutine per session.
There is no practical limit on the number of BMP sessions a single instance
can accept beyond the RAM budget for the combined route table.

## Filtering at the Router

For very large deployments, reduce the route table size by filtering BMP exports at the router. For FRR, send only routes from specific peers:

```text
bmp targets raven
monitor ipv4 unicast pre-policy
neighbor 192.0.2.1 bmp
neighbor 192.0.2.2 bmp
exit
```

This is useful when you want to focus RAVEN on specific peering sessions
rather than your full BGP table.

## High Availability

RAVEN is a passive observability tool — it has no role in the data plane.
A RAVEN outage does not affect routing. Design for availability based on
your monitoring SLA, not routing resilience requirements.

**Simple HA pattern: two independent instances**

```mermaid
flowchart LR
    Router1["Router 1"] -->|BMP| RAVEN1["RAVEN-1"]
    RAVEN1 --> Prometheus1["Prometheus-1"]
    Router2["Router 2"] -->|BMP| RAVEN2["RAVEN-2"]
    RAVEN2 --> Prometheus2["Prometheus-2"]
```

Run two RAVEN instances receiving from different sets of routers. Aggregate
in Prometheus using federation or a shared remote write target. This gives
you redundancy without coordination complexity.

**Full redundancy: all routers to both instances**

```mermaid
flowchart LR
    Router1["Router 1"] -->|BMP| RAVEN1["RAVEN-1"]
    Router1 -->|BMP| RAVEN2["RAVEN-2"]
    RAVEN1 --> Prometheus["Prometheus"]
    RAVEN2 --> Prometheus
```

Both instances receive the full route table independently. Prometheus
aggregates via federation. Use different job labels to distinguish instances.
Metrics will be duplicated — use `max()` or `avg()` in your PromQL queries
rather than `sum()`.

## Multiple RTR Caches

Always configure a backup RTR cache:

```yaml
rtr:
  caches:
    - address: "routinator-primary.example.com:3323"
      preference: 1
    - address: "routinator-backup.example.com:3323"
      preference: 2
```

If the primary cache goes down, RAVEN automatically fails over to the backup
and logs a warning. The `raven_rtr_session_state` metric will show 0 for the
failed cache — alert on this.

## RTR Data Freshness

RAVEN keeps validating with the last data a cache sent, even when that cache
stops syncing. Stale RPKI data validates routes against ROAs and ASPA
records that may since have changed, so alert on freshness rather than only
on the session state. Three per-cache metrics cover it:

| Metric | What it tells you |
|---|---|
| `raven_rtr_data_expired` | 1 when no sync with the cache has completed within its Expire Interval, the time the cache says its data stays usable. RAVEN takes it from the cache's End of Data PDU, or uses 7200 seconds when the cache sends none |
| `raven_rtr_last_sync_seconds` | Unix time of the last completed sync (End of Data), whether or not the data changed |
| `raven_rtr_last_serial_change_seconds` | Unix time of the last sync that changed the serial |

```yaml
- alert: RAVENRTRDataExpired
  expr: raven_rtr_data_expired == 1
  for: 5m
  labels:
    severity: critical
  annotations:
    summary: "RAVEN RTR data has expired — validation data may be outdated"

- alert: RAVENRTRNoRecentSync
  expr: time() - raven_rtr_last_sync_seconds > 1800
  for: 5m
  labels:
    severity: warning
  annotations:
    summary: "No completed RTR sync with {{ $labels.cache }} in 30 minutes"
```

`raven_rtr_data_expired` follows the cache's own Expire Interval, so it
fires late by design. The second rule catches a cache that stopped syncing
well before then; set its threshold to a few multiples of your cache's
refresh interval.

## Querying a Remote RAVEN Instance

The RAVEN CLI can query any RAVEN instance whose API it can reach. The API
binds to loopback by default, so either open an SSH tunnel to the instance
or set [`api.listen`](../user-guide/configuration.md#api-section) on it to a
management address and firewall that port (see
[Deployment Hardening](hardening.md#keep-the-api-on-loopback)). Then:

```bash
raven routes --address 192.0.2.10:11020 --posture origin-invalid
raven status --address 192.0.2.10:11020
raven what-if --address 192.0.2.10:11020 --reject-invalid
```

This is useful for operations teams who want CLI access without running a
local RAVEN instance.

## Prometheus Federation

When running multiple RAVEN instances, aggregate metrics via Prometheus
federation:

```yaml
# Central Prometheus
scrape_configs:
  - job_name: raven-federation
    honor_labels: true
    metrics_path: /federate
    params:
      match[]:
        - '{job="raven"}'
    static_configs:
      - targets:
          - "prometheus-1.example.com:9090"
          - "prometheus-2.example.com:9090"
```
