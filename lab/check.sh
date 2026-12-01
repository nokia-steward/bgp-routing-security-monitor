#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# lab/check.sh — scenario regression check for the Containerlab demo lab.
#
# Drives demo-master.sh's own inject/clean subcommands against an already
# deployed lab and a running 'raven serve', and asserts exactly what RAVEN
# reports for each scenario. It never deploys, destroys or restarts anything,
# and it does not modify demo-master.sh or the scenario scripts.
#
# Usage:
#   ./lab/check.sh                      # run every scenario
#   ./lab/check.sh --only leak          # run one scenario
#   ./lab/check.sh --timeout 90         # per-assertion poll timeout (s)
#   ./lab/check.sh --list               # list scenarios
#
# Environment:
#   CHECK_TIMEOUT   per-assertion poll timeout in seconds (default 60)
#   POLL_INTERVAL   seconds between polls (default 2)
#   RAVEN_ADDR      raven API address (default localhost:11020; demo-master.sh
#                   itself always uses localhost:11020)
#   RAVEN_BIN       raven binary (default: ../raven, ../bin/raven, then PATH)
#   ROUTINATOR_HTTP Routinator HTTP API for VRP preconditions
#                   (default http://127.0.0.1:8323)
#
# Exit status:
#   0  every check passed
#   1  a RAVEN check failed (takes precedence over 3)
#   2  bad usage, or the lab / raven serve is not up
#   3  no check failed, but a scenario was skipped because the RPKI data it
#      depends on is missing (printed as ENV lines) — an environment problem
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$LAB_DIR/.." && pwd)"
DEMO="demo-master.sh"

CHECK_TIMEOUT="${CHECK_TIMEOUT:-60}"
POLL_INTERVAL="${POLL_INTERVAL:-2}"
RAVEN_ADDR="${RAVEN_ADDR:-localhost:11020}"
RAVEN_BIN="${RAVEN_BIN:-}"
ROUTINATOR_HTTP="${ROUTINATOR_HTTP:-http://127.0.0.1:8323}"

SCENARIOS="hijack leak hijack6 leak-order"

LAB_CONTAINERS="clab-raven-demo-internet clab-raven-demo-upstream clab-raven-demo-edge clab-raven-demo-attacker"

PASS_COUNT=0
FAIL_COUNT=0
FAILED_CHECKS=""
ENV_COUNT=0
ENV_CHECKS=""
PENDING_CLEAN=""   # demo-master subcommand that undoes a live injection
LOG_DIR=""

usage() {
  cat <<EOF
Usage: $0 [--only <scenario>] [--timeout <seconds>] [--list] [-h|--help]

Scenarios (run in this order by default):
  hijack      IPv4 origin hijack   192.0.2.0/24        AS64496  origin-invalid
  leak        route leak (ASPA)    145.102.136.0/22    AS1199   path-suspect
  hijack6     IPv6 origin hijack   2001:db8:2121::/48  AS65099  origin-invalid
  leak-order  hijack-clean then leak, and leak-clean then leak again:
              the leak must still be AS1199 path-suspect each time

Requires an already-deployed lab and a running raven serve
(./demo-master.sh setup). check.sh never deploys or tears down the lab.
EOF
}

die() { echo "check.sh: $*" >&2; exit 2; }

# ── argument parsing ─────────────────────────────────────────────────────────
ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --only)
      [ $# -ge 2 ] || die "--only needs a scenario (one of: $SCENARIOS)"
      ONLY="$2"; shift 2 ;;
    --only=*) ONLY="${1#--only=}"; shift ;;
    --timeout)
      [ $# -ge 2 ] || die "--timeout needs a number of seconds"
      CHECK_TIMEOUT="$2"; shift 2 ;;
    --timeout=*) CHECK_TIMEOUT="${1#--timeout=}"; shift ;;
    --list) for s in $SCENARIOS; do echo "$s"; done; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument '$1'" ;;
  esac
done

case "$CHECK_TIMEOUT" in ''|*[!0-9]*) die "timeout must be a whole number of seconds, got '$CHECK_TIMEOUT'" ;; esac
case "$POLL_INTERVAL" in ''|*[!0-9]*|0) die "POLL_INTERVAL must be a positive whole number, got '$POLL_INTERVAL'" ;; esac

if [ -n "$ONLY" ]; then
  case " $SCENARIOS " in
    *" $ONLY "*) ;;
    *) die "unknown scenario '$ONLY' (one of: $SCENARIOS)" ;;
  esac
fi

# ── JSON evaluation (python3, as demo-master.sh already requires) ────────────
# Reads raven's --format json output on stdin and prints "OK|<actual>" or
# "NO|<actual>". Modes:
#   expect <origin> <posture> <exclusive:yes|no> <hop:C>P|->
#       at least one route with that origin; every such route has that posture
#       (and that ASPA failing hop unless "-"); with exclusive=yes, no route for
#       the prefix has any other origin.
#   absent <origin|any>   no route with that origin (any: no route at all)
#   signature             always OK; actual is the prefix's origin/posture set
#   whatif-origin <asn>   reject-invalid result lists that origin
#   whatif-hop <c> <p>    aspa-enforce result lists that failing hop
#   rpki-state            OK with the state from a Routinator validity reply
#   aspa-providers <p>    raven aspa --format json lists provider <p>
PY_EVAL=$(cat <<'PY'
import json, sys

mode, args = sys.argv[1], sys.argv[2:]
raw = sys.stdin.read().strip()
try:
    data = json.loads(raw) if raw else None
except ValueError:
    print("NO|unparseable raven output: %r" % raw[:120])
    sys.exit(0)

def hop_of(r):
    h = r.get("aspa_failing_hop")
    if not h:
        return "-"
    return "%s>%s" % (h.get("customer_asn"), h.get("provider_asn"))

def summarize(routes):
    if not routes:
        return "no routes"
    counts = {}
    for r in routes:
        key = "AS%s %s" % (r.get("origin_asn"), r.get("posture"))
        h = hop_of(r)
        if h != "-":
            key += " (failing hop AS%s)" % h.replace(">", "->AS")
        counts[key] = counts.get(key, 0) + 1
    return "%d route(s): %s" % (len(routes), ", ".join(
        "%s x%d" % (k, v) for k, v in sorted(counts.items())))

def out(ok, actual):
    print("%s|%s" % ("OK" if ok else "NO", actual))

if mode == "rpki-state":
    # Routinator /api/v1/validity reply: the "state" inside a "validity" object.
    def find(o):
        if isinstance(o, dict):
            v = o.get("validity")
            if isinstance(v, dict) and isinstance(v.get("state"), str):
                return v["state"]
            for x in o.values():
                r = find(x)
                if r:
                    return r
        elif isinstance(o, list):
            for x in o:
                r = find(x)
                if r:
                    return r
        return None
    state = find(data)
    out(state is not None, state or "no validity state in Routinator reply")
    sys.exit(0)

if mode == "aspa-providers":
    want = int(args[0])
    provs = (data.get("providers") or []) if isinstance(data, dict) else []
    out(want in provs, "providers " + (", ".join("AS%s" % p for p in provs) or "none"))
    sys.exit(0)

if mode.startswith("whatif-"):
    if not isinstance(data, dict):
        out(False, "what-if returned no result")
    elif mode == "whatif-origin":
        want = int(args[0])
        origins = [o.get("origin_asn") for o in data.get("top_origins") or []]
        out(want in origins, "rejected_routes=%s, top origins: %s" % (
            data.get("rejected_routes"),
            ", ".join("AS%s" % o for o in origins) or "none"))
    elif mode == "whatif-hop":
        want = (int(args[0]), int(args[1]))
        hops = [(h.get("customer_asn"), h.get("provider_asn"))
                for h in data.get("top_failing_hops") or []]
        out(want in hops, "rejected_routes=%s, failing hops: %s" % (
            data.get("rejected_routes"),
            ", ".join("AS%s->AS%s" % h for h in hops) or "none"))
    sys.exit(0)

routes = data if isinstance(data, list) else []

if mode == "expect":
    origin, posture, exclusive, hop = int(args[0]), args[1], args[2] == "yes", args[3]
    mine = [r for r in routes if r.get("origin_asn") == origin]
    others = [r for r in routes if r.get("origin_asn") != origin]
    ok = (bool(mine)
          and all(r.get("posture") == posture for r in mine)
          and (hop == "-" or all(hop_of(r) == hop for r in mine))
          and not (exclusive and others))
    out(ok, summarize(routes))
elif mode == "absent":
    if args[0] == "any":
        out(not routes, summarize(routes))
    else:
        origin = int(args[0])
        out(not any(r.get("origin_asn") == origin for r in routes), summarize(routes))
elif mode == "signature":
    sig = sorted({"AS%s %s" % (r.get("origin_asn"), r.get("posture")) for r in routes})
    out(True, ", ".join(sig) if sig else "no routes")
else:
    out(False, "internal error: unknown mode %s" % mode)
PY
)

# ── helpers ──────────────────────────────────────────────────────────────────
raven_cli() { "$RAVEN_BIN" --address "$RAVEN_ADDR" "$@"; }

# record PASS|FAIL <scenario> <check> <expected> <actual>
record() {
  local status=$1 scenario=$2 check=$3 expected=$4 actual=$5
  printf '%-4s  %-10s  %-34s  expected: %s | actual: %s\n' \
    "$status" "$scenario" "$check" "$expected" "$actual"
  if [ "$status" = PASS ]; then
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILED_CHECKS="${FAILED_CHECKS}  ${scenario}: ${check}"$'\n'
  fi
}

# evaluate <source> <target> <mode> [mode args...] — one query, prints OK|/NO|
#   source routes: target is the prefix (exact match, default RIB view)
#   source whatif: target is the what-if flag (--reject-invalid / --aspa-enforce)
evaluate() {
  local source=$1 target=$2 json errfile="$LOG_DIR/query.err"
  shift 2
  case "$source" in
    routes) json=$(raven_cli routes --prefix "$target" --format json 2>"$errfile") || {
              echo "NO|raven routes failed: $(tr '\n' ' ' <"$errfile" | cut -c1-160)"; return 0; } ;;
    whatif) json=$(raven_cli what-if "$target" --format json 2>"$errfile") || {
              echo "NO|raven what-if failed: $(tr '\n' ' ' <"$errfile" | cut -c1-160)"; return 0; } ;;
    *) echo "NO|internal error: unknown source $source"; return 0 ;;
  esac
  printf '%s' "$json" | python3 -I -c "$PY_EVAL" "$@"
}

# poll <timeout> <scenario> <check> <expected-text> <evaluate args...>
# Re-evaluates until OK or the timeout passes, then records one line.
poll() {
  local timeout=$1 scenario=$2 check=$3 expected=$4 start=$SECONDS result
  shift 4
  while :; do
    result=$(evaluate "$@")
    if [ "${result%%|*}" = OK ]; then
      record PASS "$scenario" "$check" "$expected" "${result#*|} ($((SECONDS - start))s)"
      return 0
    fi
    if [ $((SECONDS - start)) -ge "$timeout" ]; then
      record FAIL "$scenario" "$check" "$expected" "${result#*|} (after ${timeout}s)"
      return 1
    fi
    sleep "$POLL_INTERVAL"
  done
}

# demo <scenario> <subcommand> — run one demo-master.sh subcommand, unchanged.
demo() {
  local scenario=$1 sub=$2 rc=0 log
  log="$LOG_DIR/$(printf '%02d' $((PASS_COUNT + FAIL_COUNT)))-${scenario}-${sub}.log"
  (cd "$LAB_DIR" && bash "./$DEMO" "$sub") </dev/null >"$log" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then
    record PASS "$scenario" "$DEMO $sub" "exit 0" "exit 0"
  else
    record FAIL "$scenario" "$DEMO $sub" "exit 0" "exit $rc (log: $log)"
  fi
  return 0
}

# ── RPKI preconditions ───────────────────────────────────────────────────────
# A scenario whose RPKI inputs are missing would fail for reasons that are not
# RAVEN's (e.g. a trust anchor Routinator could not fetch makes AS1199
# not-found, and RAVEN then correctly reports the leak as unverified). Those
# print ENV lines, skip the scenario, and make the run exit 3.
#
# ASPA records are read from RAVEN itself (raven aspa). RAVEN has no VRP lookup
# endpoint (raven validate only reads routes already in its table), so VRPs are
# checked with Routinator's validity API, the cache RAVEN syncs from.

env_missing() {
  printf '%-4s  %-10s  %s\n' ENV "$1" "$2"
  ENV_COUNT=$((ENV_COUNT + 1))
  ENV_CHECKS="${ENV_CHECKS}  $1: $2"$'\n'
}

# need_vrp <scenario> <asn> <prefix> <state> — Routinator says <state>.
need_vrp() {
  local scenario=$1 asn=$2 prefix=$3 want=$4 body result
  body=$(curl -fsS --max-time 5 "$ROUTINATOR_HTTP/api/v1/validity/$asn/$prefix" 2>/dev/null) || {
    env_missing "$scenario" "Routinator API not answering at $ROUTINATOR_HTTP (to check AS$asn $prefix)"
    return 1
  }
  result=$(printf '%s' "$body" | python3 -I -c "$PY_EVAL" rpki-state)
  if [ "$result" = "OK|$want" ]; then
    return 0
  fi
  env_missing "$scenario" "RPKI: AS$asn $prefix is ${result#*|} in Routinator, needs $want"
  return 1
}

# need_aspa <scenario> <customer> <provider> — RAVEN holds that ASPA provider.
need_aspa() {
  local scenario=$1 customer=$2 provider=$3 json result
  json=$(raven_cli aspa --asn "$customer" --format json 2>/dev/null) || {
    env_missing "$scenario" "raven aspa --asn $customer failed"
    return 1
  }
  result=$(printf '%s' "$json" | python3 -I -c "$PY_EVAL" aspa-providers "$provider")
  if [ "${result%%|*}" = OK ]; then
    return 0
  fi
  env_missing "$scenario" "ASPA: RAVEN has AS$customer ${result#*|}, needs AS$provider"
  return 1
}

# rpki_ready <scenario-label> <hijack|leak|hijack6> — every missing input is
# reported, not just the first.
rpki_ready() {
  local s=$1 ok=0
  case "$2" in
    hijack)
      need_vrp "$s" 65000 192.0.2.0/24 valid   || ok=1
      need_vrp "$s" 64496 192.0.2.0/24 invalid || ok=1 ;;
    leak)
      need_vrp "$s" 1199 145.102.136.0/22 valid || ok=1
      need_aspa "$s" 1199 1103                  || ok=1 ;;
    hijack6)
      need_vrp "$s" 64496 2001:db8:2121::/48 valid   || ok=1
      need_vrp "$s" 65099 2001:db8:2121::/48 invalid || ok=1 ;;
  esac
  return "$ok"
}

# inject/clean track PENDING_CLEAN so an interrupt never leaves a scenario live.
inject() { PENDING_CLEAN=$3; demo "$1" "$2"; }
clean()  { demo "$1" "$2"; PENDING_CLEAN=""; }

# Invoked via trap (EXIT below), which shellcheck cannot see.
# shellcheck disable=SC2317
on_exit() {
  local rc=$?
  if [ -n "$PENDING_CLEAN" ]; then
    echo "check.sh: interrupted with a scenario live — running $DEMO $PENDING_CLEAN" >&2
    (cd "$LAB_DIR" && bash "./$DEMO" "$PENDING_CLEAN") </dev/null >/dev/null 2>&1 || \
      echo "check.sh: $DEMO $PENDING_CLEAN failed — clean the lab by hand" >&2
    PENDING_CLEAN=""
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

# ── scenarios ────────────────────────────────────────────────────────────────
# Each scenario: precondition (one immediate read), inject, poll for the exact
# expected state, clean, poll for the baseline. A failed precondition skips the
# scenario rather than injecting on top of a dirty lab.

scenario_hijack() {
  local s=${1:-hijack} p=192.0.2.0/24
  rpki_ready "$s" hijack || return 0
  poll 0 "$s" "precondition $p" "no route" routes "$p" absent any || return 0
  inject "$s" hijack hijack-clean
  poll "$CHECK_TIMEOUT" "$s" "inject $p" "AS64496 origin-invalid, no other origin" \
    routes "$p" expect 64496 origin-invalid yes - || true
  poll "$CHECK_TIMEOUT" "$s" "what-if --reject-invalid" "AS64496 among rejected origins" \
    whatif --reject-invalid whatif-origin 64496 || true
  clean "$s" hijack-clean
  poll "$CHECK_TIMEOUT" "$s" "clean $p" "no route" routes "$p" absent any || true
}

scenario_leak() {
  local s=${1:-leak} p=145.102.136.0/22
  rpki_ready "$s" leak || return 0
  poll 0 "$s" "precondition $p" "no route" routes "$p" absent any || return 0
  inject "$s" leak leak-clean
  poll "$CHECK_TIMEOUT" "$s" "inject $p" "AS1199 path-suspect, failing hop AS1199->AS65000, no other origin" \
    routes "$p" expect 1199 path-suspect yes '1199>65000' || true
  poll "$CHECK_TIMEOUT" "$s" "what-if --aspa-enforce" "failing hop AS1199->AS65000" \
    whatif --aspa-enforce whatif-hop 1199 65000 || true
  clean "$s" leak-clean
  poll "$CHECK_TIMEOUT" "$s" "clean $p" "no route" routes "$p" absent any || true
}

scenario_hijack6() {
  local s=hijack6 p=2001:db8:2121::/48 baseline result
  rpki_ready "$s" hijack6 || return 0
  poll 0 "$s" "precondition $p" "no AS65099 route" routes "$p" absent 65099 || return 0
  # AS64496 legitimately originates this prefix at baseline; remember what
  # RAVEN shows for it so the clean step can compare against it.
  result=$(evaluate routes "$p" signature)
  baseline=${result#*|}
  inject "$s" hijack6 unhijack6
  poll "$CHECK_TIMEOUT" "$s" "inject $p" "AS65099 origin-invalid" \
    routes "$p" expect 65099 origin-invalid no - || true
  clean "$s" unhijack6
  if poll "$CHECK_TIMEOUT" "$s" "clean $p" "no AS65099 route" routes "$p" absent 65099; then
    result=$(evaluate routes "$p" signature)
    if [ "${result#*|}" = "$baseline" ]; then
      record PASS "$s" "baseline $p" "$baseline" "${result#*|}"
    else
      record FAIL "$s" "baseline $p" "$baseline" "${result#*|}"
    fi
  fi
}

# The class of bug this file exists for: a cleanup step removing state a later
# scenario depends on (reset once deleted LEAK-PREFIX, so the leak came out as
# AS65000 origin-invalid). Run the leak after hijack-clean, then again after
# its own leak-clean.
scenario_leak_order() {
  scenario_hijack leak-order
  scenario_leak leak-order
  scenario_leak leak-order
}

run_scenario() {
  case "$1" in
    hijack)     scenario_hijack ;;
    leak)       scenario_leak ;;
    hijack6)    scenario_hijack6 ;;
    leak-order) scenario_leak_order ;;
  esac
}

# ── preflight: fail fast if the lab or raven serve is not up ─────────────────
command -v python3 >/dev/null 2>&1 || die "python3 is required."
command -v docker  >/dev/null 2>&1 || die "docker is required."
command -v curl    >/dev/null 2>&1 || die "curl is required."

if [ -z "$RAVEN_BIN" ]; then
  if [ -x "$REPO_DIR/raven" ]; then RAVEN_BIN="$REPO_DIR/raven"
  elif [ -x "$REPO_DIR/bin/raven" ]; then RAVEN_BIN="$REPO_DIR/bin/raven"
  elif command -v raven >/dev/null 2>&1; then RAVEN_BIN="raven"
  else die "raven binary not found (run 'make build' in $REPO_DIR, or set RAVEN_BIN)."
  fi
fi

running=$(sudo docker ps --format '{{.Names}}' 2>/dev/null) || \
  die "cannot list Docker containers (sudo docker ps failed)."
missing=""
for c in $LAB_CONTAINERS; do
  printf '%s\n' "$running" | grep -qx "$c" || missing="$missing $c"
done
[ -z "$missing" ] || die "lab is not deployed — not running:$missing. Deploy it with: (cd lab && ./demo-master.sh setup)"

"$RAVEN_BIN" --address "$RAVEN_ADDR" status >/dev/null 2>&1 || \
  die "raven serve is not answering at $RAVEN_ADDR. Start it with: (cd lab && ./demo-master.sh setup)"

route_count=$("$RAVEN_BIN" --address "$RAVEN_ADDR" routes --format json 2>/dev/null \
  | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(len(d or []))' 2>/dev/null) || route_count=0
[ "$route_count" -gt 0 ] || die "raven serve at $RAVEN_ADDR has no routes — are the BMP sessions up? (raven peers)"

if [ "$RAVEN_ADDR" != "localhost:11020" ]; then
  echo "check.sh: note: $DEMO always queries localhost:11020; RAVEN_ADDR=$RAVEN_ADDR only affects check.sh's own queries." >&2
fi

LOG_DIR=$(mktemp -d "${TMPDIR:-/tmp}/raven-check.XXXXXX")

echo "RAVEN lab check — raven at $RAVEN_ADDR ($route_count routes), timeout ${CHECK_TIMEOUT}s, logs in $LOG_DIR"
echo ""

for s in $SCENARIOS; do
  if [ -z "$ONLY" ] || [ "$ONLY" = "$s" ]; then
    run_scenario "$s"
  fi
done

echo ""
echo "Summary: $PASS_COUNT passed, $FAIL_COUNT failed ($((PASS_COUNT + FAIL_COUNT)) checks), $ENV_COUNT RPKI precondition(s) missing"
if [ "$FAIL_COUNT" -gt 0 ]; then
  echo "Failed:"
  printf '%s' "$FAILED_CHECKS"
fi
if [ "$ENV_COUNT" -gt 0 ]; then
  echo "Skipped for missing RPKI data (environment, not RAVEN):"
  printf '%s' "$ENV_CHECKS"
fi
[ "$FAIL_COUNT" -eq 0 ] || exit 1
[ "$ENV_COUNT" -eq 0 ] || exit 3
exit 0
