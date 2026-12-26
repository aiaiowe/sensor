#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
# Every test under the race detector. The rules package takes most of the
# time and runs on one core, so CI gives parts of its tests to several
# machines. Within a part they run one after another: many have a time limit,
# and side by side they ran into it. Nothing is skipped: the count at the end
# must match the list.
# usage: scripts/race.sh              everything
#        scripts/race.sh others       every package but rules
#        scripts/race.sh rules K N    part K of N of the rules tests
set -eu
cd "$(dirname "$0")/.."
export CGO_ENABLED=1
part=${1:-all} k=${2:-1} n=${3:-1}
case "$part" in all | others | rules) ;; *) grep 'scripts/race.sh ' scripts/race.sh | grep '^#' >&2; exit 2 ;; esac
if [ "$k" -lt 1 ] || [ "$k" -gt "$n" ]; then echo "part $k of $n?" >&2; exit 2; fi
rc=0

if [ "$part" != rules ]; then
	rules=$(go list ./internal/rules)
	# shellcheck disable=SC2046 # one argument per package
	go test -race -count=1 $(go list ./... | grep -vxF "$rules") || rc=1
fi
[ "$part" != others ] || exit "$rc"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
go test -race -c -o "$tmp/rules.test" ./internal/rules
cd internal/rules
"$tmp/rules.test" -test.list . | grep -v '^Benchmark' > "$tmp/all"
awk -v k="$k" -v n="$n" 'NR % n == k % n' "$tmp/all" > "$tmp/list"
names=$(paste -s -d '|' "$tmp/list")
"$tmp/rules.test" -test.count=1 -test.v -test.run "^($names)\$" > "$tmp/out" 2>&1 || { cat "$tmp/out"; rc=1; }
ran=$(grep -cE '^--- (PASS|SKIP): ' "$tmp/out" || true)
want=$(wc -l < "$tmp/list")
echo "rules, part $k of $n: $ran of $((want)) tests ran under the race detector ($(wc -l < "$tmp/all") in all parts)"
[ "$rc" = 0 ] && [ "$ran" -eq "$want" ] && [ "$want" -gt 0 ]
