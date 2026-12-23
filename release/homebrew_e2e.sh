#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# End-to-end test of the Homebrew route on a throwaway Mac (CI): a SHA-256
# tap, brew install, brew upgrade, and that brew alone never changes the
# running sensor.
#
#   AIAIOWE_E2E=throwaway sh release/homebrew_e2e.sh
set -eu
[ "${AIAIOWE_E2E:-}" = throwaway ] || { echo "homebrew_e2e.sh: set AIAIOWE_E2E=throwaway on a machine you can lose" >&2; exit 2; }
[ "$(uname -s)" = Darwin ] || { echo "homebrew_e2e.sh: macOS only" >&2; exit 2; }
top=$(cd "$(dirname "$0")/.." && pwd)
w=$(mktemp -d)
arch=$(go env GOARCH) other=amd64
[ "$arch" = arm64 ] || other=arm64
export HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
live() {
  got=$(curl -fsSi http://127.0.0.1:47811/v0/healthz | tr -d '\r' | sed -n 's/^X-Aiaiowe-Version: //p')
  [ "$got" = "$1" ] || fail "version '$got' answering, want $1"
}

ssh-keygen -q -t ed25519 -N '' -f "$w/key"
echo "test-root namespaces=\"aiaiowe-release\" $(cut -d' ' -f1,2 "$w/key.pub")" > "$w/signers"
release() {
  d=$w/dl/v$1; mkdir -p "$d"
  for c in sensor run; do
    (cd "$top" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-X main.version=$1" -o "$d/aiaiowe-${c}_$1_darwin_$arch" "./cmd/aiaiowe-$c")
    echo "not built" > "$d/aiaiowe-${c}_$1_darwin_$other"
  done
  { sed "/<<'SIGNERS'\$/q" "$top/release/install.sh"; cat "$w/signers"; sed -n '/^SIGNERS$/,$p' "$top/release/install.sh"; } > "$d/install.sh"
  cp "$top/release/uninstall.sh" "$d/"
  (cd "$d" && shasum -a 256 aiaiowe-* install.sh uninstall.sh > SHA256SUMS)
  ssh-keygen -q -Y sign -f "$w/key" -n aiaiowe-release "$d/SHA256SUMS"
  sh "$top/release/formula.sh" "$d" "file://$w/dl" "$w/signers" > "$w/tap/Formula/aiaiowe-sensor.rb"
  git -C "$w/tap" add -A
  git -C "$w/tap" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -qm "aiaiowe-sensor $1"
}
git init -q --object-format=sha256 -b main "$w/tap"; mkdir "$w/tap/Formula"

release 9.0.1
brew tap aiaiowe/tap "file://$w/tap"
[ "$(git -C "$(brew --repository aiaiowe/tap)" rev-parse --show-object-format)" = sha256 ] || fail "tap clone is not SHA-256"
if brew install aiaiowe-sensor; then echo "note: this Homebrew takes the short name"; fi
brew uninstall --force aiaiowe-sensor 2>/dev/null || true
caveats() { brew info aiaiowe/tap/aiaiowe-sensor | grep -qF "$1" || fail "brew does not say: $1"; }
brew install aiaiowe/tap/aiaiowe-sensor
caveats "It is downloaded, not switched on."
brew style aiaiowe/tap
brew audit --formula --strict aiaiowe/tap/aiaiowe-sensor
brew test aiaiowe/tap/aiaiowe-sensor
[ ! -e /usr/local/bin/aiaiowe-sensor ] || fail "brew install activated the sensor by itself"
aiaiowe-install
live 9.0.1
caveats "9.0.1 is already running. Nothing to do."
note=$(brew --prefix)/etc/aiaiowe-sensor/THE-SENSOR-IS-STILL-RUNNING.txt
[ -f "$note" ] || fail "no note for brew uninstall"
aiaiowe-install | grep -F "Nothing was changed." || fail "the same version is not left alone"
ok "brew install, then aiaiowe-install"

release 9.0.2
brew update
brew upgrade aiaiowe/tap/aiaiowe-sensor
live 9.0.1
caveats "9.0.1 is still running. To see what changes, and switch to 9.0.2:"
ok "brew upgrade leaves the running sensor alone"
aiaiowe-install
live 9.0.2
aiaiowe-install -rollback
live 9.0.1
ok "aiaiowe-install switches to 9.0.2, -rollback switches back"

brew cleanup aiaiowe-sensor # else 9.0.1 may still be there after the upgrade
brew uninstall aiaiowe-sensor 2>&1 | tee "$w/out"
grep -qF "$note" "$w/out" || fail "brew uninstall does not show the note"
/usr/local/bin/aiaiowe-sensor check | grep -F "Homebrew's copy is gone" || fail "check does not notice"
live 9.0.1
ok "brew uninstall leaves the running sensor (and Claude Code) working"
sh /usr/local/libexec/aiaiowe/uninstall.sh -purge
[ ! -e "$note" ] || fail "uninstall left the note"
brew uninstall --force aiaiowe-sensor 2>/dev/null || true
brew untap aiaiowe/tap
echo "all passed"
