# Demo Lab Overview

RAVEN ships with a complete Containerlab topology that runs the full routing
security stack on your laptop. This is the same lab used for conference demos.

## What the Lab Gives You

- Four FRR routers simulating a real network topology (including an attacker node)
- Live BGP sessions with BMP streaming to RAVEN
- Routinator serving real RPKI data including ASPA objects
- Prometheus and Grafana with pre-built dashboards
- Scripted attack scenarios — IPv4/IPv6 origin hijack, route leak (ASPA), what-if simulation

## Topology

The lab topology consists of four FRR routers and RAVEN connected via
Containerlab:

```mermaid
flowchart TD
    Internet["Internet (AS64496)"] -->|eBGP| Upstream["Upstream (AS65000)"]
    Upstream -->|eBGP| Attacker["Attacker (AS65099)"]
    Upstream -->|eBGP| Edge["Edge (AS65001)"]
    Attacker -->|eBGP| Edge
    Edge -->|"BMP (pre-policy)"| RAVEN["RAVEN"]
    Routinator["Routinator"] -->|RTR| RAVEN
    RAVEN --> Prometheus["Prometheus + Grafana"]
```

| Node | ASN | Role |
|---|---|---|
| internet | AS64496 | Originates `2001:db8:2121::/48` (IPv6 demo prefix); used as the IPv4 origin-hijack source for `192.0.2.0/24` |
| upstream | AS65000 | Transit provider, sends post-policy BMP to RAVEN |
| edge | AS65001 | Edge router, sends pre-policy BMP to RAVEN |
| attacker | AS65099 | Peered with upstream and edge; used for stealthy hijack and IPv6 origin hijack |

Route queries without `--rib` show the
[default view](../getting-started/concepts.md#which-rib-to-monitor),
pre-policy Adj-RIB-In and Loc-RIB, so upstream's post-policy routes appear
only with `raven routes --rib adj-rib-in-post` (or `--rib post-policy`).
For Loc-RIB monitoring, see the separate [Loc-RIB Lab](loc-rib.md).

AS64496 is from RFC 5398's documentation/private range — chosen so the lab
never collides with real-world RPKI records. The route-leak scenario uses
real-world RPKI data: upstream (AS65000) re-originates `145.102.136.0/22`
(owned by AS1199 / SURFnet, with a real ROA) and prepends AS1199 in the
AS_PATH. AS1199's published ASPA lists AS1103 as its only authorized
provider, so the hop AS1199→AS65000 fires ASPA:Invalid and the route
lands in `path-suspect`.

## Prerequisites

- **Containerlab** — [install guide](https://containerlab.dev/install/)
- **Docker** — running and accessible without sudo (or use sudo)
- **Routinator** — native binary or Docker (see Installing Routinator below)
- **rsync** — Routinator needs it: some RIPE NCC publication points are
  reachable only over rsync
- **RAVEN** — built from source or installed via go install
- **Prometheus** — Docker container
- **Grafana** — Docker container

## Installing Routinator

### Docker

A Docker image is available at `nlnetlabs/routinator:latest`. Save the following as `~/.routinator.conf`:

```toml
repository-dir = "/home/routinator/.rpki-cache/repository"
rtr-listen = ["0.0.0.0:3323"]
http-listen = ["0.0.0.0:8323"]
disable-rsync = false
enable-aspa = true
```

Keep `disable-rsync = false`. RIPE NCC now has publication points that are
reachable only over rsync. With rsync disabled, their objects are missing,
and lab prefixes such as AS1199's 145.102.136.0/22 come out not-found.

Routinator 0.16 and later serve ASPA by default and accept `enable-aspa =
true` as a no-change setting; Routinator 0.15.x and older need the line to
serve ASPA.

Then start the container:

```bash
docker run -d --name routinator \
  -p 3323:3323 \
  -v ~/.routinator.conf:/home/routinator/.routinator.conf:ro \
  -v ~/.rpki-cache:/home/routinator/.rpki-cache \
  nlnetlabs/routinator:latest \
  server
```

### Native Binary

```bash
# Install via cargo
cargo install routinator

# Or download a pre-built binary from
# https://github.com/NLnetLabs/routinator/releases

# Create config
mkdir -p ~/.rpki-cache/repository
cat > ~/.routinator.conf << 'CONF'
repository-dir = "/home/YOUR_USER/.rpki-cache/repository"
rtr-listen = ["127.0.0.1:3323"]
http-listen = ["127.0.0.1:8323"]
disable-rsync = false   # needs rsync installed (e.g. apt install rsync)
enable-aspa = true
CONF

# Start Routinator (first run takes ~4 minutes to sync)
routinator server &
```

!!! warning
    Routinator takes approximately 4 minutes for a cold start while it
    downloads and validates the RPKI repository. A warm cache restart takes
    about 13 seconds. **Do not kill Routinator between demos** — the warm
    cache is essential for reliable demo startup.

!!! warning "One session drives the lab at a time"
    `demo-master.sh setup`, `down` and `reset` all kill Routinator (or the
    `raven serve` that depends on it). If two terminals or two people drive the
    lab at once, the second one tears down what the first one is using. Two
    Routinator processes writing the same log and cache directory corrupt both.

### Recovering a corrupt Routinator cache

Suppose one trust anchor validates 0 objects while its RRDP endpoint answers
and its TA certificate is valid. Then the local cache is corrupt, not the
repository. Rebuild it:

```bash
pkill -x routinator
mv ~/.rpki-cache/repository ~/.rpki-cache/repository.corrupt-$(date +%Y%m%d)
mkdir -p ~/.rpki-cache/repository
routinator -c ~/.routinator.conf server --rtr 127.0.0.1:3323 --http 127.0.0.1:8323 &
```

This is a cold start, so it takes about 4 minutes. Delete the moved-aside
directory once the new cache validates.

## Quick Lab Start

From the RAVEN repository root:

```bash
bash lab/demo-master.sh setup
```

This command:

1. Deploys the Containerlab topology
2. Waits for FRR BGP sessions to converge
3. Verifies Routinator is running and synced
4. Starts RAVEN
5. Starts Prometheus and Grafana
6. Imports the Grafana dashboard
7. Runs a baseline check

The script reports each step as it goes; `✓ Routinator RTR ready` confirms
that Routinator is serving validated data. It then prints the route table
(`raven routes`) and finishes with these lines, which are fixed text in
`demo-master.sh`:

```text
✓ Setup complete.

  Grafana:    http://localhost:3000/d/raven-security-posture  (admin / raven123)
  Prometheus: http://localhost:9090
  RAVEN API:  http://localhost:11020
  Metrics:    http://localhost:9595/metrics

  Expected postures (baseline — 5 routes, path-suspect = 0):
    origin-only    → 100.64.0.0/24, 198.51.100.0/24, 203.0.113.0/24, 10.10.0.0/24
    unverified     → 10.99.99.0/24
    path-suspect   → (none at baseline)
```

To see RAVEN's own view of the RPKI data, check the `RPKI:` line of
`raven status`, or the `raven_rtr_vrp_count` and `raven_rtr_aspa_count`
metrics.

## Demo Commands Reference

```bash
bash lab/demo-master.sh setup         # Start everything
bash lab/demo-master.sh down          # Stop everything cleanly
bash lab/demo-master.sh baseline      # Show clean route table
bash lab/demo-master.sh hijack        # Inject IPv4 origin hijack
bash lab/demo-master.sh hijack-clean  # Withdraw the IPv4 hijack
bash lab/demo-master.sh hijack6       # Inject IPv6 origin hijack
bash lab/demo-master.sh unhijack6     # Withdraw the IPv6 hijack
bash lab/demo-master.sh leak          # Inject route leak (ASPA)
bash lab/demo-master.sh leak-clean    # Withdraw the route leak
bash lab/demo-master.sh whatif        # Run what-if simulator
bash lab/demo-master.sh recommend     # Run ASPA recommender
```

## Scenario Regression Check

`lab/check.sh` runs the demo scenarios through `demo-master.sh`'s own
subcommands and checks exactly what RAVEN reports for each one. Run it
before a demo, or after changing the lab, `demo-master.sh` or RAVEN's
validation. It catches problems like a cleanup step that removes state a
later scenario needs. One such bug once made the route leak show as
AS65000 origin-invalid instead of AS1199 path-suspect.

**Prerequisites**

- The lab is already deployed and `raven serve` is running, for example after
  `bash lab/demo-master.sh setup`. check.sh never deploys, tears down or
  restarts anything. It exits with status 2 and a message if the lab
  containers or `raven serve` are not up.
- Routinator is serving ASPA data (setup's default), so the leak can be
  detected.
- No scenario is live. Each scenario first checks that its prefix is at
  baseline and skips itself if it isn't.
- `python3`, `curl`, `docker` and `sudo` access to Docker (the same access
  `demo-master.sh` needs), and a built `raven` binary (`make build`).

**Running it**

```bash
bash lab/check.sh                    # every scenario
bash lab/check.sh --only leak        # one scenario
bash lab/check.sh --timeout 90       # per-assertion poll timeout (default 60s)
bash lab/check.sh --list             # scenario names
```

For each scenario, check.sh does the following:

1. Injects the scenario.
2. Polls `raven routes --prefix <p> --format json` until the expected state
   appears or the timeout passes.
3. Cleans the scenario up.
4. Polls until the prefix is back to baseline.

It prints one `PASS`/`FAIL` line per check, showing what it expected and
what RAVEN actually reported, then a summary. It exits 0 only if every check
passed. The output of each `demo-master.sh` subcommand is kept in a
temporary log directory, which check.sh names on its first line. If you
interrupt check.sh while a scenario is live, it runs that scenario's
cleanup subcommand before exiting.

| Scenario | Inject / clean | Expected while live |
|---|---|---|
| `hijack` | `hijack` / `hijack-clean` | 192.0.2.0/24: only origin AS64496, all origin-invalid; `what-if --reject-invalid` lists AS64496. Gone after clean. |
| `leak` | `leak` / `leak-clean` | 145.102.136.0/22: only origin AS1199, all path-suspect, failing hop AS1199→AS65000 (AS1199's only ASPA provider is AS1103); `what-if --aspa-enforce` lists that hop. Gone after clean. |
| `hijack6` | `hijack6` / `unhijack6` | 2001:db8:2121::/48: AS65099 routes are origin-invalid. After clean, there are no AS65099 routes and the prefix matches its pre-injection state (AS64496, which legitimately originates it). |
| `leak-order` | hijack cycle, then leak twice | The leak still reports AS1199 path-suspect after `hijack-clean` and after its own `leak-clean`. |

Before each scenario, check.sh confirms that the RPKI data the scenario
depends on is present. This keeps an environment gap from looking like a RAVEN
regression:

| Scenario | Needs |
|---|---|
| `hijack` | A VRP for 192.0.2.0/24 with AS65000, so AS64496 is invalid |
| `leak` | 145.102.136.0/22 valid for AS1199, and RAVEN holding an ASPA for AS1199 that lists AS1103 |
| `hijack6` | 2001:db8:2121::/48 valid for AS64496, so AS65099 is invalid |

The ASPA record is read from RAVEN itself (`raven aspa --asn 1199`). VRPs are
checked with Routinator's validity API, the cache RAVEN syncs from
(`ROUTINATOR_HTTP`, default `http://127.0.0.1:8323`). RAVEN can now answer
the same question itself (`raven validate --prefix <p> --origin-asn <asn>`),
but check.sh still asks Routinator. Each missing input prints an `ENV` line,
and check.sh skips that scenario's checks.

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | Every check passed. |
| 1 | A RAVEN check failed. This wins over 3 when both happen. |
| 2 | Bad usage, or the lab containers or `raven serve` are not up. |
| 3 | No check failed, but at least one scenario was skipped for missing RPKI data (`ENV` lines). This is an environment problem, such as a trust anchor Routinator could not fetch. |

`CHECK_TIMEOUT`, `POLL_INTERVAL`, `RAVEN_ADDR`, `RAVEN_BIN` and
`ROUTINATOR_HTTP` override the defaults. `demo-master.sh` itself always
queries `localhost:11020`.

## Grafana Dashboard

Open [http://localhost:3000](http://localhost:3000) in your browser.

- Username: `admin`
- Password: `raven123`

The Security Posture Overview dashboard updates in real time as you run
the attack scenarios.

## Stopping the Lab

```bash
bash lab/demo-master.sh down
```

This stops RAVEN, Prometheus, Grafana, and destroys the Containerlab topology
cleanly. Always use this rather than killing processes manually.
