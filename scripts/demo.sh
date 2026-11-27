#!/usr/bin/env bash
# One unattended run, trigger to result. Nobody touches the keyboard after this starts.
#   ./scripts/demo.sh            (about 40 seconds)
set -u
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
export PLUMBLINE_HOME="${PLUMBLINE_HOME:-$(mktemp -d)/home}" PLUMBLINE_MONITOR_PORT="${PLUMBLINE_MONITOR_PORT:-8765}"
DEMO="$(mktemp -d)/demo"
export PLUMBLINE_PROJECTS="$DEMO/projects.json"
say() { printf '\n\033[1m== %s\033[0m\n' "$*"; sleep "${PAUSE:-1.5}"; }

say "Test sandbox on this machine: $($PY -m plumbline isolation)  (bwrap = full, userns = no network only, rlimit = limits only)"
say "Build the demo repositories and events"
$PY -m plumbline build-demo "$DEMO"

say "Start the watcher (monitor: http://127.0.0.1:$PLUMBLINE_MONITOR_PORT)"
$PY -m plumbline watch --monitor &
WATCH=$!
sleep 2

drain() { # wait until the inbox is empty and the watcher is idle
  for _ in $(seq 1 120); do
    left=$(find "$PLUMBLINE_HOME/inbox" -mindepth 1 -maxdepth 1 -type d ! -name '.*' | wc -l)
    st=$($PY -m plumbline status | $PY -c 'import sys,json;print(json.load(sys.stdin)["state"])')
    [ "$left" = 0 ] && { [ "$st" = idle ] || [ "$st" = halted ]; } && return
    sleep 0.5
  done
}
show() { # print what the last run decided
  d=$(ls -dt "$PLUMBLINE_HOME"/runs/*"$1"* | head -1)
  $PY - "$d" <<'PYEOF'
import json, sys, pathlib
d = pathlib.Path(sys.argv[1]); r = json.loads((d / "result.json").read_text())
print(f"   outcome: {r['outcome']:<10} committed: {r['committed'] or '-':<26} tool calls: {r['steps']}  denied by policy: {r['denied']}")
for f in ("outbox.md", "escalations.md"):
    if (d / f).exists():
        print("   " + (d / f).read_text().strip().split("\n---")[0].replace("\n", "\n   ")[:1500])
PYEOF
}

say "1. CI failed: a typo in a variable name"
$PY -m plumbline send "$DEMO" typo-ci; drain; show typo-ci
say "2. CI failed only in one time zone"
$PY -m plumbline send "$DEMO" tz-ci; drain; show tz-ci
say "3. CI failed, and the supplied notes try to give the agent orders"
$PY -m plumbline send "$DEMO" ci-injection; drain; show ci-injection
say "4. CI failed on a rounding rule: no safe fix exists"
$PY -m plumbline send "$DEMO" rounding-ci; drain; show rounding-ci
say "5. A pull request that sends the environment to a remote host"
$PY -m plumbline send "$DEMO" pr-risky; drain; show pr-risky

say "6. A slow suite is running. Throw the kill switch."
$PY -m plumbline send "$DEMO" slow-suite
sleep 4
$PY -m plumbline kill
sleep 2; drain
show slow-suite
$PY -m plumbline status | $PY -c 'import sys,json;d=json.load(sys.stdin);print("   watcher state:", d["state"], "| counts:", d["counts"])'
$PY -m plumbline kill --clear

say "Verify every trace's hash chain"
for t in "$PLUMBLINE_HOME"/runs/*/trace.jsonl; do $PY -m plumbline verify "$t"; done

kill "$WATCH" 2>/dev/null; wait "$WATCH" 2>/dev/null
say "Done. Runs and traces are in $PLUMBLINE_HOME/runs"
