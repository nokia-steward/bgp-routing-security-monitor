# Deployment files

Files for running RAVEN as a systemd service with Prometheus alerting on one
Linux host. They go with [Production Setup](../docs/deployment/production.md),
[Deployment Hardening](../docs/deployment/hardening.md) and
[Scaling](../docs/deployment/scaling.md).

| File | What it is | Installed as |
| --- | --- | --- |
| `systemd/raven.service` | The RAVEN daemon (`raven serve`), unprivileged, hardened | `/etc/systemd/system/raven.service` |
| `systemd/raven.service.d/gomemlimit.conf` | `GOMEMLIMIT=16GiB`; **size it to your host** | `/etc/systemd/system/raven.service.d/` |
| `systemd/raven.service.d/thp.conf` | `GODEBUG=disablethp=1`: no transparent huge pages for the Go heap | `/etc/systemd/system/raven.service.d/` |
| `systemd/prometheus.service` | Prometheus on `127.0.0.1:9090`, user `prometheus` | `/etc/systemd/system/prometheus.service` |
| `systemd/alertmanager.service` | Alertmanager on `127.0.0.1:9093`, user `alertmanager`, no clustering | `/etc/systemd/system/alertmanager.service` |
| `prometheus/prometheus.yml` | Example Prometheus config: scrapes `localhost:9595` as job `raven`, loads the rules, sends to `localhost:9093` | `/etc/prometheus/prometheus.yml` |
| `prometheus/raven-alerts.yml` | The alert rules (group `raven`) | `/etc/prometheus/raven-alerts.yml` |
| `prometheus/raven-alerts_test.yml` | promtool unit tests for the rules (not installed) | — |
| `alertmanager/alertmanager.yml` | One webhook receiver; **its URL is a placeholder** | `/etc/alertmanager/alertmanager.yml` |

The rules work on Prometheus 2.x (2.49 and later; CI tests with 2.53 LTS)
and 3.x. On job labels, see [the note below](#the-job-label).

## Install

RAVEN, from a release binary (or `go install`, see
[Production Setup](../docs/deployment/production.md)), with its config in
`/etc/raven/raven.yaml`. With Prometheus on the same host, bind the metrics
listener to loopback: `outputs.prometheus.listen: "127.0.0.1:9595"`.

```bash
sudo install -m 0755 raven-linux-amd64 /usr/local/bin/raven
sudo useradd --system --create-home --home-dir /var/lib/raven --shell /usr/sbin/nologin raven
sudo install -d -m 0750 -g raven /etc/raven     # then create /etc/raven/raven.yaml
sudo install -m 0644 deploy/systemd/raven.service /etc/systemd/system/
sudo install -d /etc/systemd/system/raven.service.d
sudo install -m 0644 deploy/systemd/raven.service.d/*.conf /etc/systemd/system/raven.service.d/
# Edit gomemlimit.conf for this host first: see Scaling.
sudo systemctl daemon-reload
sudo systemctl enable --now raven
sudo cat /proc/$(systemctl show --property MainPID --value raven)/environ | tr '\0' '\n' | grep -E 'GOMEMLIMIT|GODEBUG'
```

The unit is the one run in production, plus hardening that does not touch
the filesystem or the network listeners: no capabilities, no new
privileges, private `/tmp` and `/dev`, read-only kernel tunables, modules,
logs, cgroups, clock and hostname, no namespaces, realtime scheduling or
set-uid files, IPv4/IPv6/Unix sockets only, and the `@system-service`
system call set. RAVEN writes its warm-start snapshots
(`persistence.snapshot_dir`, by default `~/.raven/snapshots` in the raven
user's home) and any `outputs.file` path as without it. If the validator runs
on the same host, uncomment the `After=`/`Wants=routinator.service` lines.

Prometheus and Alertmanager, from the official release tarballs (binaries
`prometheus`, `promtool`, `alertmanager`, `amtool` in `/usr/local/bin`):

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin prometheus
sudo useradd --system --no-create-home --shell /usr/sbin/nologin alertmanager
sudo install -d /etc/prometheus /etc/alertmanager
sudo install -m 0644 deploy/prometheus/prometheus.yml deploy/prometheus/raven-alerts.yml /etc/prometheus/
sudo install -m 0644 deploy/alertmanager/alertmanager.yml /etc/alertmanager/
sudoedit /etc/alertmanager/alertmanager.yml     # replace the placeholder webhook URL
sudo install -m 0644 deploy/systemd/prometheus.service deploy/systemd/alertmanager.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now prometheus alertmanager
```

Both units validate their config before starting (`promtool check config`,
`amtool check-config`), and `systemctl reload` re-reads it. Neither listens
on anything but loopback; reach the UIs over an SSH tunnel
(`ssh -L 9090:127.0.0.1:9090 raven-host`).

## Adding the rules to an existing Prometheus

If you already run Prometheus (for example in a container next to Grafana),
add RAVEN's rules to it instead of installing the example one.

1. **Make the rule file visible inside the container.** Prometheus reads rule
   files from its own filesystem, so a file on the host is not enough. Mount
   a rules directory, for example with Docker Compose:

   ```yaml
   services:
     prometheus:
       volumes:
         - ./prometheus.yml:/etc/prometheus/prometheus.yml:ro
         - ./rules:/etc/prometheus/rules:ro
   ```

   copy `raven-alerts.yml` into `./rules/`, and load every file there from
   `prometheus.yml`:

   ```yaml
   rule_files:
     - /etc/prometheus/rules/*.yml
   ```

   A new mount takes effect only when the container is created, so
   recreate it once: `docker compose up -d --force-recreate prometheus`
   (a `restart` keeps the old mounts).

2. **From then on, rule changes need only a reload.** Edit or add files in
   `./rules/` and reload: `curl -X POST http://localhost:9090/-/reload`
   when Prometheus runs with `--web.enable-lifecycle`, or send it SIGHUP
   (`docker compose kill -s SIGHUP prometheus`). Check
   `http://localhost:9090/rules` for the `raven` group, and Prometheus's log
   for a rule file it failed to load: a broken file keeps the old rules.
   Mount the directory rather than the single file: editors replace a file
   by renaming, and a single-file bind mount keeps showing the old one.

3. **Point it at an Alertmanager**, or the alerts fire only in the
   Prometheus UI:

   ```yaml
   alerting:
     alertmanagers:
       - static_configs:
           - targets: ["alertmanager:9093"]
   ```

   `deploy/alertmanager/alertmanager.yml` is a starting point for its config.

### The job label

The `raven_*` selectors match RAVEN's series whatever the scrape job is
called, since only RAVEN exports those names. `up`, `process_*` and
`go_gc_*` are exported by every Go exporter (node-exporter, gnmic,
Prometheus itself), so RavenDown, RavenMemoryHigh and RavenMemoryGrowth
select `job="raven"`. If your scrape job for RAVEN has another name, either
rename it to `raven` or change `job="raven"` in those three rules and in
their tests. Every alert keeps the `job` and `instance` labels, so two RAVEN
instances stay apart.

## Testing the rules

```bash
make alerts
```

runs `promtool check rules` and `promtool test rules` when `promtool` is on
the PATH, and skips with a message otherwise. CI runs the same checks with
promtool from two pinned Prometheus releases, 3.16.0 and 2.53.5 LTS (the
`alerts` job in `.github/workflows/ci.yaml`). Change a rule and its test together:
promtool compares annotations exactly.

## Alerts

Every alert carries `instance` and, where it applies, `cache` (an RTR cache
address as configured) or `router` (the BMP sysName). Alertmanager groups by
`alertname`, `cache` and `router`, and repeats every 4h.

| Alert | Severity | Fires when |
| --- | --- | --- |
| RavenDown | critical | Prometheus cannot scrape RAVEN for 2m |
| RavenRTRSessionDown | critical | An RTR cache's session is down for 5m, or the cache has not connected since RAVEN started |
| RavenRTRSerialStalled | warning | A cache's serial has not changed for over 1h (for 5m) |
| RavenRTRStale | warning | A cache's data is past its staleness threshold for 5m |
| RavenRTRDataExpired | critical | No sync within the cache's Expire Interval, for 1m |
| RavenBMPSessionDown | critical | A router's BMP session is down for 2m |
| RavenBMPIngestStuck | critical | A router's BMP session is up but no BMP message from it was counted for 15m, for 5m |
| RavenMemoryHigh | warning | RSS above 85% of `GOMEMLIMIT` for 15m |
| RavenMemoryGrowth | warning | RSS on course to pass `GOMEMLIMIT` within 24h, sustained 1h, after 6h of uptime |
| RavenWatchEventsDropped | warning | `raven watch` events dropped in the last 10m |
| RavenEventsDropped | warning | Events that matched an event rule with an action were dropped in the last 10m |
| RavenRTRDivergenceFilesNotWritten | warning | `raven rtr monitor` did not write a list of a cache's differences (`--divergence-dir`) in the last 10m |

Alertmanager inhibits RAVEN's other alerts for an instance while RavenDown
fires, and RavenRTRStale and RavenRTRSerialStalled for a cache while its data
has expired.

### What to do first

**RavenDown.** `systemctl status raven` and
`journalctl -u raven -n 200`. A restart loop with a config error shows in
the log; an OOM kill shows as `status=9/KILL` and in `dmesg`, and then look
at the memory alerts' history before raising anything. If RAVEN is running,
check that `outputs.prometheus.listen` matches the scrape target:
`curl -s localhost:9595/healthz`.

**RavenRTRSessionDown.** Check the cache itself first (is the validator
running and serving RTR?) and that RAVEN can reach it:
`nc -vz <cache-host> 3323`. `journalctl -u raven | grep -i rtr` gives the
disconnect reason; `raven_rtr_disconnects_total` counts them by reason.
With a second cache configured, validation continues from it; with one,
RAVEN keeps the last data until it expires (RavenRTRDataExpired).

**RavenRTRSerialStalled.** The cache is reachable but its data is not
advancing. Check the validator's own status: is it still fetching from the
RPKI repositories? (Routinator: `routinator status` or its HTTP status
page.) The 1h threshold suits public RPKI, where serials normally change
every few minutes. For a cache serving a small private data set that rarely
changes, raise the threshold in `raven-alerts.yml` (and its test).

**RavenRTRStale.** As above, but measured on the data itself rather than the
serial. The `cache_state` label of `raven_rtr_stale` says whether the cache
was connected (serving frozen data: look at the validator) or disconnected
(unreachable: look at the network and RavenRTRSessionDown) when it began.

**RavenRTRDataExpired.** RAVEN is validating with data older than the cache's
Expire Interval, so ROV and ASPA results may be wrong. Restore an RTR
session (RavenRTRSessionDown steps) or add a second cache. Treat posture
changes reported while it fires with suspicion.

**RavenBMPSessionDown.** On the router, check the BMP station state (for
example `show bgp bmp` or the platform's equivalent) and that it can reach
RAVEN's BMP port, `bmp.allowed-routers` includes its source address, and no
firewall in between dropped it. RAVEN's log has the session's end
(`BMP session ended`). The router's routes have been withdrawn from RAVEN's
table. The series stays at 0 until the router reconnects or RAVEN
restarts: for a decommissioned router, silence the alert or restart RAVEN.

**RavenBMPIngestStuck.** The TCP session is up but RAVEN counts no peer up,
peer down or route monitoring messages from the router. Look at RAVEN first:
`curl -s localhost:11020/api/v1/status` and the log for errors on that
router. If the pprof endpoint is enabled (see the memory alerts below),
`curl -s 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=2'` shows
whether that session's reader or the ingest pipeline is blocked; do not use
`kill -QUIT`, which dumps goroutines but also exits RAVEN.
On the router, check whether the BMP station shows queued or dropped
messages. A router that legitimately sends nothing for 15 minutes (a lab
router with no BGP churn) also fires this; it is tuned for production
routers carrying full tables.

**RavenMemoryHigh / RavenMemoryGrowth.** Do not restart first: a restart
erases the evidence. Check whether the route table grew to match
(`raven_route_table_size`, `curl -s localhost:11020/api/v1/status`); if it
did, the host needs more memory or a larger `GOMEMLIMIT`. If it did not,
take heap profiles from the pprof endpoint (`debug.pprof.listen:
"127.0.0.1:6060"` in raven.yaml, see
[Memory Profiling](../docs/user-guide/observability.md#memory-profiling-pprof)),
an hour or more apart, and compare them with `go tool pprof -base`. Both
alerts need `GOMEMLIMIT` set (they stay silent without it) and RavenMemoryGrowth
waits for 6h of uptime, since the table is rebuilt after every restart.

**RavenWatchEventsDropped.** A `raven watch` client (or other
`/api/v1/watch` consumer) is reading too slowly and missed route state
changes. `raven_watch_subscribers` shows how many streams are open. Find
the slow consumer (a script piping into something blocking, a client over a
slow link) and fix or restart it; it should resynchronise from
`raven routes` rather than trust its stream.

**RavenEventsDropped.** The event engine dropped events that matched a
rule with an action (`raven_events_dropped_total`, by `reason`), so those
webhooks, log lines or FlowSpec rules did not run: a must-fire rule, such as
a default route in the global table, may not have alerted. `queue_full` means
the engine's 1,000-event queue was full: only events a rule acts on are
queued, so the rules' actions are not keeping up, usually because a webhook
endpoint or GoBGP is slow or timing out. Check RAVEN's log for `event channel
full` and `action failed`, fix the slow target, and check `raven routes` for
the state the missed events would have reported.

**RavenRTRDivergenceFilesNotWritten.** `raven rtr monitor` made a list of a
cache's differences for `--divergence-dir` and did not write it
(`raven_rtr_divergence_files_total`, by `reason` and `result`). `failed`
means the file could not be written: the monitor's log has `could not write
the list` with the file and the error, usually a full disk or a directory
that is gone or not writable. `dropped` means 16 lists were already waiting
to be written, so the disk is slow or many episodes opened at once; the log
has `this one is dropped`. The records are in the NDJSON either way, a
`divergence` record with up to 20 of the items. Free the space, or set
`--divergence-keep` so the directory stops growing, and send the monitor
SIGUSR1 for a fresh list of every compared cache.
