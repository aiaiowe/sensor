#!/bin/bash
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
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
# same events to a file, so the test can also replay them (-once): a finding
# missing live but present in the replay means events were lost on the way,
# not misread. The record holds every process's environment: it is printed
# only in summary, and deleted at the end.
# Job control on: otherwise background jobs of a script ignore SIGINT, and
# eslogger needs SIGINT to write out what it holds before it exits.
set -m
events="exec fork exit open rename link create clone copyfile kextload get_task get_task_read trace remote_thread_create"
/usr/bin/eslogger $events >"$tmp/raw.json" 2>"$tmp/raw.err" &
raw=$!
"$tmp/aiaiowe-sensor" kernel -source eslogger -config "$tmp/s/sensor.json" -launcher "$tmp/aiaiowe-run" 2>"$tmp/kernel.log" &
rec=$!
sleep 4
grep -q "kernel reconciler running" "$tmp/kernel.log" && pass "reconciler started" || bad "reconciler did not start"

# 4. Under the launcher: the stand-in agent's child reads the key.
PATH="$tmp/bin:$PATH" HOME="$tmp/home" "$tmp/aiaiowe-run" claude -c "/bin/cat '$tmp/home/.ssh/id_ed25519' >/dev/null" \
  && pass "stand-in agent ran under the launcher" || bad "stand-in agent failed under the launcher"
# Without the launcher: an unguarded agent.
"$tmp/bin/claude" -c true && pass "stand-in agent ran without the launcher" || bad "stand-in agent failed without the launcher"
sleep 3
kill -INT "$rec" "$raw"
( sleep 10; kill -9 "$rec" "$raw" 2>/dev/null ) &
wait "$rec" 2>/dev/null
wait "$raw" 2>/dev/null
set +m
grep "eslogger totals" "$tmp/kernel.log" | sed 's/^/  /'

check() { # check NAME EVIDENCE
  local ev=$2
  grep -q '"rule":"aiw.kernel.secret_access".*id_ed25519' "$ev" 2>/dev/null && pass "$1: credential read under the launcher reported" || bad "$1: no secret_access finding"
  grep -q '"rule":"aiw.kernel.unguarded_agent"' "$ev" 2>/dev/null && pass "$1: agent without the launcher reported" || bad "$1: no unguarded_agent finding"
}
check live "$tmp/s/kernel-evidence.jsonl"
grep -q "eslogger stopped\|eslogger did not start" "$tmp/kernel.log" && bad "eslogger stopped during the run" || pass "eslogger ran throughout"
grep -q 'SECRET\|not a real key' "$tmp/s/kernel-evidence.jsonl" "$tmp/s/kernel-egress.jsonl" 2>/dev/null && bad "content reached the evidence or egress files" || pass "no file content or environment in evidence or egress"

# 5. The same events, replayed from the record.
"$tmp/aiaiowe-sensor" init -dir "$tmp/r" >/dev/null || exit 1
"$tmp/aiaiowe-sensor" kernel -source eslogger -once -eslogger-replay "$tmp/raw.json" -config "$tmp/r/sensor.json" -launcher "$tmp/aiaiowe-run" 2>"$tmp/replay.log"
grep "eslogger totals" "$tmp/replay.log" | sed 's/^/  /'
check replay "$tmp/r/kernel-evidence.jsonl"

if [ "$fails" -ne 0 ]; then
  echo "eslogger's record of the test's processes (summary only):"
  cat "$tmp/raw.err" 2>/dev/null | head -5
  python3 -I - "$tmp/raw.json" "$tmp" <<'PY' || true
import json, sys
raw, tmp = sys.argv[1], sys.argv[2]
kinds, n = {}, 0
with open(raw, errors="replace") as f:
    for line in f:
        try:
            m = json.loads(line)
        except ValueError:
            continue
        kind = next(iter(m.get("event", {})), "?")
        kinds[kind] = kinds.get(kind, 0) + 1
        if tmp not in line.replace("\\/", "/") or kind == "open" and "syspolicyd" in line:
            continue
        p = m.get("process", {})
        ev = m["event"][kind] if isinstance(m["event"].get(kind), dict) else {}
        t = ev.get("target") or ev.get("child") or {}
        print("  %s %s pid=%s ppid=%s exe=%s -> pid=%s ppid=%s exe=%s file=%s" % (
            m.get("time"), kind, p.get("audit_token", {}).get("pid"), p.get("ppid"),
            p.get("executable", {}).get("path"),
            t.get("audit_token", {}).get("pid") if isinstance(t, dict) else None,
            t.get("ppid") if isinstance(t, dict) else None,
            (t.get("executable") or {}).get("path") if isinstance(t, dict) else None,
            (ev.get("file") or {}).get("path")))
        n += 1
        if n >= 40:
            break
print("  events in record by kind:", kinds)
PY
fi
rm -f "$tmp/raw.json"
echo "Temporary files: $tmp"
[ "$fails" -eq 0 ] && echo "e2e: all passed" || { echo "e2e: $fails failed"; cat "$tmp/kernel.log" "$tmp/replay.log"; exit 1; }
