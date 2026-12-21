#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# Maintainer step: point the Homebrew tap at a published release.
#
#   release/bump-tap.sh vX.Y.Z [KEY]
#
# sign-release.sh runs this last; run it by hand only to repeat that step.
# It writes the formula from the release's root-signed SHA256SUMS, checks the
# tap's signed history, commits with KEY (PIN and touch) and pushes to main.
set -eu
tag=${1:?usage: bump-tap.sh vX.Y.Z [KEY]}
key=${2:-$(git config user.signingkey)}
[ -f "$key" ] || { echo "bump-tap.sh: no key handle at $key" >&2; exit 1; }
top=$(git rev-parse --show-toplevel)
genesis=$(cat "$top/release/tap-genesis")
tap_url=$(git -C "$top" remote get-url origin | sed 's#/sensor\(\.git\)\{0,1\}$#/homebrew-tap#')

work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
trap 'exit 130' INT TERM

gh release download "$tag" --repo aiaiowe/sensor --dir "$work" --pattern SHA256SUMS --pattern SHA256SUMS.sig
# The generator of that release, not of today's main: the tap's CI does the same.
mkdir "$work/gen"
for f in formula.sh release_signers; do git -C "$top" show "$tag:release/$f" > "$work/gen/$f"; done
sh "$work/gen/formula.sh" "$work" > "$work/formula.rb"
grep -q "releases/download/$tag/" "$work/formula.rb" || { echo "bump-tap.sh: SHA256SUMS is not for $tag" >&2; exit 1; }

git clone --quiet "$tap_url" "$work/tap"
(cd "$top" && go run ./cmd/trustcheck -repo "$work/tap" -genesis "$genesis")
cd "$work/tap"
mkdir -p Formula
cp "$work/formula.rb" Formula/aiaiowe-sensor.rb
git add Formula/aiaiowe-sensor.rb
if git diff --cached --quiet; then echo "the tap already has $tag"; exit 0; fi
git --no-pager diff --cached --stat
git config user.name "$(git -C "$top" config user.name)"
git config user.email "$(git -C "$top" config user.email)"
echo "Signing the tap commit (PIN and touch)"
git -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c user.signingkey="$key" commit --quiet -S -m "aiaiowe-sensor ${tag#v}"
(cd "$top" && go run ./cmd/trustcheck -repo "$work/tap" -genesis "$genesis")
git push --quiet origin HEAD:main
echo "the tap now has $tag"
