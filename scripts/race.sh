#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
# Every test under the race detector. The rules package takes most of the
# time and runs on one core, so its tests are handed out to half of the
# processors, a few at a time: many of them have a time limit, and with a test
# on every hyperthread they ran into it. Nothing is skipped: the count at the
# end must match the list.
set -eu
cd "$(dirname "$0")/.."
export CGO_ENABLED=1
rc=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rules=$(go list ./internal/rules)

go test -race -c -o "$tmp/rules.test" ./internal/rules
# shellcheck disable=SC2046 # one argument per package
go test -race -count=1 $(go list ./... | grep -vxF "$rules") || rc=1

cd internal/rules
"$tmp/rules.test" -test.list . | grep -v '^Benchmark' > "$tmp/list"
mkdir "$tmp/out"
cat > "$tmp/batch" <<'EOF'
out=$1 bin=$2; shift 2
names=$(IFS='|'; echo "$*")
"$bin" -test.count=1 -test.v -test.run "^($names)\$" > "$out/$1" 2>&1 || { cat "$out/$1"; exit 1; }
EOF
xargs -n 4 -P "$((($(getconf _NPROCESSORS_ONLN) + 1) / 2))" sh "$tmp/batch" "$tmp/out" "$tmp/rules.test" < "$tmp/list" || rc=1
ran=$(cat "$tmp"/out/* | grep -cE '^--- (PASS|SKIP): ' || true)
want=$(wc -l < "$tmp/list")
echo "rules: $ran of $((want)) tests ran under the race detector"
[ "$rc" = 0 ] && [ "$ran" -eq "$want" ]
