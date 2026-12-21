#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# Maintainer step: rebuild a draft release locally, check it matches CI byte
# for byte, sign SHA256SUMS with a hardware root key, and publish.
#
#   release/sign-release.sh vX.Y.Z [KEY]
#
# Run from a clone of aiaiowe/sensor on the maintainer's machine, after the
# release workflow has made the draft for the signed tag vX.Y.Z. KEY is the
# root key's private key handle file (default ~/.ssh/aiaiowe_root_1). The
# YubiKey asks for PIN and touch once, for the ssh-keygen -Y sign step.
# Needs: gh (signed in), git, ssh-keygen, the Go version on go.mod's go line.
set -eu

tag=${1:?usage: sign-release.sh vX.Y.Z [KEY]}
key=${2:-$HOME/.ssh/aiaiowe_root_1}
repo=aiaiowe/sensor
case "$tag" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "bad tag $tag" >&2; exit 2 ;; esac
[ -f "$key" ] || { echo "no key handle at $key" >&2; exit 1; }
top=$(git rev-parse --show-toplevel)
signers="$top/release/release_signers"

work=$(mktemp -d)
trap 'git -C "$top" worktree remove --force "$work/src" 2>/dev/null || true; rm -rf "$work"' EXIT INT TERM

echo "1/5 download the draft release"
gh release download "$tag" --repo "$repo" --dir "$work/ci"
[ ! -e "$work/ci/SHA256SUMS.sig" ] || { echo "release already has SHA256SUMS.sig" >&2; exit 1; }
(cd "$work/ci" && shasum -a 256 -c SHA256SUMS)

echo "2/5 check the tag is root-signed and rebuild it locally"
git -C "$top" fetch --quiet origin "+refs/tags/$tag:refs/tags/$tag"
git -C "$top" -c gpg.ssh.allowedSignersFile="$top/trust/allowed_signers" verify-tag "$tag"
git -C "$top" worktree add --quiet --detach "$work/src" "$tag"
(cd "$work/src" && GOCACHE="$work/gocache" make -s dist VERSION="${tag#v}")

echo "3/5 compare with CI"
cmp "$work/src/dist/SHA256SUMS" "$work/ci/SHA256SUMS" || { echo "local build differs from CI: do not sign" >&2; exit 1; }
echo "reproducible: local build matches CI"

echo "4/5 sign SHA256SUMS (PIN and touch)"
ssh-keygen -Y sign -f "$key" -n aiaiowe-release "$work/ci/SHA256SUMS"
who=$(ssh-keygen -Y find-principals -f "$signers" -s "$work/ci/SHA256SUMS.sig")
ssh-keygen -Y verify -f "$signers" -I "$who" -n aiaiowe-release -s "$work/ci/SHA256SUMS.sig" < "$work/ci/SHA256SUMS"

echo "5/5 upload the signature and publish"
gh release upload "$tag" --repo "$repo" "$work/ci/SHA256SUMS.sig"
gh release edit "$tag" --repo "$repo" --draft=false --latest
echo "published $tag, signed by $who"
