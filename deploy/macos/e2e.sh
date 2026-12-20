#!/bin/bash
# Real-kernel test of the macOS eslogger source, on a Mac, as root:
#
#   sudo env PATH="$PATH" deploy/macos/e2e.sh   (keeps Homebrew's go on PATH)
#
# Builds the sensor and launcher, runs `aiaiowe-sensor kernel -source
# eslogger` against real Endpoint Security events, and checks that a
# stand-in agent under the launcher reading a credential file, and an agent
# started without the launcher, are both reported. Nothing is installed;
# everything lives in a temporary directory.
#
# Exit 77 means eslogger may not run here (no Full Disk Access for the
# process that started this script): give your terminal Full Disk Access,
# or treat the run as skipped in CI.
set -uo pipefail

[ "$(id -u)" -eq 0 ] || { echo "e2e.sh: run as root (sudo)" >&2; exit 1; }
[ -x /usr/bin/eslogger ] || { echo "e2e.sh: needs macOS 13+ (/usr/bin/eslogger)" >&2; exit 1; }
repo=$(cd "$(dirname "$0")/../.." && pwd -P)
tmp=$(cd "$(mktemp -d)" && pwd -P)
fails=0
pass() { echo "PASS $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

# 0. Can eslogger run at all?
/usr/bin/eslogger exec >/dev/null 2>"$tmp/probe.err" &
probe=$!
sleep 2
if kill -0 "$probe" 2>/dev/null; then
  kill "$probe"; wait "$probe" 2>/dev/null
else
  echo "e2e.sh: eslogger could not start:" >&2; cat "$tmp/probe.err" >&2
  exit 77
fi

# 1. Build.
GOTOOLCHAIN=${GOTOOLCHAIN:-auto} go -C "$repo" build -o "$tmp/aiaiowe-sensor" ./cmd/aiaiowe-sensor || exit 1
GOTOOLCHAIN=${GOTOOLCHAIN:-auto} go -C "$repo" build -o "$tmp/aiaiowe-run" ./cmd/aiaiowe-run || exit 1

# 2. A sensor config, a fake home with a fake key, a stand-in "claude".
"$tmp/aiaiowe-sensor" init -dir "$tmp/s" >/dev/null || exit 1
mkdir -p "$tmp/home/.ssh" "$tmp/bin"
echo "not a real key" > "$tmp/home/.ssh/id_ed25519"
# The stand-in agent is a tiny Go program named claude (it matches the agent
# pattern by path, .../bin/claude). A copy of an Apple binary will not do:
# macOS kills copied platform binaries on start (SIGKILL, code signing).
mkdir -p "$tmp/standin"
cat >"$tmp/standin/main.go" <<'GO'
package main

import (
	"os"
	"os/exec"
)

// claude -c CMD runs CMD in a child shell, as Claude Code runs tools.
func main() {
	if len(os.Args) > 2 && os.Args[1] == "-c" {
		c := exec.Command("/bin/sh", "-c", os.Args[2])
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		if c.Run() != nil {
			os.Exit(1)
		}
	}
}
GO
(cd "$tmp/standin" && GOTOOLCHAIN=${GOTOOLCHAIN:-auto} go build -o "$tmp/bin/claude" main.go) || exit 1

# 3. The reconciler, live, against eslogger. A second eslogger records the
# raw exec and open events, only so a failure can show what eslogger sent
# about the test's own files (printed without environments, then deleted:
# the raw record holds every process's environment).
/usr/bin/eslogger exec open >"$tmp/raw.json" 2>/dev/null &
raw=$!
"$tmp/aiaiowe-sensor" kernel -source eslogger -config "$tmp/s/sensor.json" -launcher "$tmp/aiaiowe-run" 2>"$tmp/kernel.log" &
rec=$!
sleep 4
grep -q "kernel reconciler running" "$tmp/kernel.log" && pass "reconciler started" || bad "reconciler did not start"

# 4. Under the launcher: the stand-in agent's child reads the key.
PATH="$tmp/bin:$PATH" HOME="$tmp/home" "$tmp/aiaiowe-run" claude -c "/bin/cat '$tmp/home/.ssh/id_ed25519' >/dev/null"
# Without the launcher: an unguarded agent.
"$tmp/bin/claude" -c true
sleep 3
# SIGTERM, not SIGINT: background jobs of a script ignore SIGINT.
kill "$rec" "$raw"
( sleep 10; kill -9 "$rec" "$raw" 2>/dev/null ) &
wait "$rec" 2>/dev/null
wait "$raw" 2>/dev/null
grep "eslogger totals" "$tmp/kernel.log" | sed 's/^/  /'

ev="$tmp/s/kernel-evidence.jsonl"
grep '"rule"' "$ev" 2>/dev/null | sed 's/.*"body":/  /'
grep -q '"rule":"aiw.kernel.secret_access".*id_ed25519' "$ev" 2>/dev/null && pass "credential read under the launcher reported" || bad "no secret_access finding"
grep -q '"rule":"aiw.kernel.unguarded_agent"' "$ev" 2>/dev/null && pass "agent without the launcher reported" || bad "no unguarded_agent finding"
grep -q "eslogger stopped\|eslogger did not start" "$tmp/kernel.log" && bad "eslogger stopped during the run" || pass "eslogger ran throughout"
grep -q 'SECRET\|not a real key' "$ev" "$tmp/s/kernel-egress.jsonl" 2>/dev/null && bad "content reached the evidence or egress files" || pass "no file content or environment in evidence or egress"

if [ "$fails" -ne 0 ]; then
  echo "eslogger's own record of the test's events (environments removed):"
  python3 -I - "$tmp/raw.json" "$tmp" <<'PY' || true
import json, sys
raw, tmp = sys.argv[1], sys.argv[2]
n = 0
with open(raw, errors="replace") as f:
    for line in f:
        if tmp not in line.replace("\\/", "/"):
            continue
        try:
            m = json.loads(line)
        except ValueError:
            print("  (unparsable line)", line[:200]); continue
        for ev in m.get("event", {}).values():
            if isinstance(ev, dict):
                ev.pop("env", None)
        print(" ", json.dumps(m)[:2500]); n += 1
        if n >= 8:
            break
print("  lines in raw record:", sum(1 for _ in open(raw, errors="replace")))
PY
fi
rm -f "$tmp/raw.json"
echo "Temporary files: $tmp"
[ "$fails" -eq 0 ] && echo "e2e: all passed" || { echo "e2e: $fails failed"; cat "$tmp/kernel.log"; exit 1; }
