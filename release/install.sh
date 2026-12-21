#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# Install the AIAIOWE sensor for one developer on macOS, Linux or WSL2.
#
# Read this file before you run it. Download, read, then run; do not pipe it
# into a shell (the sensor itself flags that pattern):
#
#   curl -fsSLO https://github.com/aiaiowe/sensor/releases/latest/download/install.sh
#   less install.sh
#   sh install.sh -code ABCD-EFGH-JKLM     # code from your dashboard; optional
#
# What it does, in order:
#   1. downloads the release binaries, SHA256SUMS and SHA256SUMS.sig
#   2. checks SHA256SUMS.sig with ssh-keygen against the AIAIOWE hardware root
#      keys embedded below (each release is signed by a maintainer's YubiKey,
#      not by CI), then checks every binary against SHA256SUMS
#   3. with sudo: installs aiaiowe-sensor to /usr/local/bin and aiaiowe-run to
#      /usr/local/libexec/aiaiowe
#   4. as you: aiaiowe-sensor setup (state in ~/.aiaiowe, hook token in
#      ~/.claude/settings.json, enrolment, launchd agent or systemd user unit)
#   5. with sudo: installs Claude Code managed settings (hooks, fail-closed
#      policy, telemetry to the sensor). Skip with -no-managed.
#
# Options: -code CODE  -url URL  -version vX.Y.Z  -no-managed  -dry-run
set -eu

REPO_URL=https://github.com/aiaiowe/sensor
code='' url=https://metrics.aiaiowe.uk version='' managed=1 dry=0
while [ $# -gt 0 ]; do
  case "$1" in
    -code) code=${2:?-code needs a value}; shift 2 ;;
    -url) url=${2:?-url needs a value}; shift 2 ;;
    -version) version=${2:?-version needs a value}; shift 2 ;;
    -no-managed) managed=0; shift ;;
    -dry-run) dry=1; shift ;;
    *) echo "install.sh: unknown option $1" >&2; exit 2 ;;
  esac
done

die() { echo "install.sh: $*" >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || die "run as yourself, not root; it asks for sudo when it needs it"
for t in curl ssh-keygen uname; do command -v "$t" >/dev/null || die "$t not found"; done

os=$(uname -s) arch=$(uname -m)
case "$os" in
  Darwin) goos=darwin; managed_path="/Library/Application Support/ClaudeCode/managed-settings.json"; sha() { shasum -a 256 "$@"; } ;;
  Linux) goos=linux; managed_path=/etc/claude-code/managed-settings.json; sha() { sha256sum "$@"; } ;;
  *) die "unsupported OS $os (macOS, Linux and WSL2 are supported)" ;;
esac
case "$arch" in
  x86_64|amd64) goarch=amd64 ;;
  arm64|aarch64) goarch=arm64 ;;
  *) die "unsupported CPU $arch" ;;
esac

# ssh-keygen -Y needs OpenSSH 8.1 or later with sk-ed25519 verify support.
ssh_ver=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
# shellcheck disable=SC2086 # split "major minor" on purpose
set -- $ssh_ver
[ "${1:-0}" -gt 8 ] || { [ "${1:-0}" -eq 8 ] && [ "${2:-0}" -ge 2 ]; } || die "OpenSSH 8.2 or later needed to check the release signature"

if [ -z "$version" ]; then
  loc=$(curl -fsSI "$REPO_URL/releases/latest" | tr -d '\r' | sed -n 's/^[Ll]ocation: .*\/tag\/\(v[0-9][0-9.]*\)$/\1/p')
  [ -n "$loc" ] || die "could not find the latest release"
  version=$loc
fi
case "$version" in v[0-9]*.[0-9]*.[0-9]*) ;; *) die "bad version $version" ;; esac
ver=${version#v}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
base="$REPO_URL/releases/download/$version"
sensor="aiaiowe-sensor_${ver}_${goos}_${goarch}"
run="aiaiowe-run_${ver}_${goos}_${goarch}"
echo "Downloading $version for $goos/$goarch"
for f in SHA256SUMS SHA256SUMS.sig "$sensor" "$run"; do
  curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$f" "$base/$f" || die "download failed: $f"
done

# AIAIOWE hardware root keys, release namespace (release/release_signers).
cat > "$tmp/release_signers" <<'SIGNERS'
aiaiowe-root-1 namespaces="aiaiowe-release" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIK7SU6B6kaJjT5aeb1bSqYaGQ86DkpLNmZ1ITDiF3pKQAAAAC3NzaDphaWFpb3dl
aiaiowe-root-2 namespaces="aiaiowe-release" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIMbrgmMNtPCSmUIDs2OdosOPDK+GT5Rc2pYEpmswqzboAAAAEnNzaDphaWFpb3dlLXJvb3QtMg==
SIGNERS

who=$(ssh-keygen -Y find-principals -f "$tmp/release_signers" -s "$tmp/SHA256SUMS.sig" 2>/dev/null | head -1) || true
[ -n "$who" ] || die "SHA256SUMS.sig is not signed by an AIAIOWE root key"
ssh-keygen -Y verify -f "$tmp/release_signers" -I "$who" -n aiaiowe-release \
  -s "$tmp/SHA256SUMS.sig" < "$tmp/SHA256SUMS" >/dev/null || die "signature check failed"
echo "Signature: good, by $who"
(cd "$tmp" && grep -E " ($sensor|$run)\$" SHA256SUMS > want && [ "$(wc -l < want)" -eq 2 ] && sha -c want >/dev/null) \
  || die "checksum mismatch"
echo "Checksums: good"

if [ "$dry" -eq 1 ]; then echo "Dry run: verified, nothing installed."; exit 0; fi

echo "Installing binaries (sudo)"
sudo install -d -m 0755 /usr/local/bin /usr/local/libexec/aiaiowe
sudo install -m 0755 "$tmp/$sensor" /usr/local/bin/aiaiowe-sensor
sudo install -m 0755 "$tmp/$run" /usr/local/libexec/aiaiowe/aiaiowe-run
if [ "$goos" = darwin ]; then
  sudo xattr -d com.apple.quarantine /usr/local/bin/aiaiowe-sensor /usr/local/libexec/aiaiowe/aiaiowe-run 2>/dev/null || true
fi

set --
[ -n "$code" ] && set -- -code "$code" -url "$url"
if ! /usr/local/bin/aiaiowe-sensor setup -sensor-path /usr/local/bin/aiaiowe-sensor "$@"; then
  # Managed settings fail closed: never install them in front of a sensor
  # that is not running, or every Bash call would be refused.
  echo "install.sh: the sensor is installed but not running, so managed settings were NOT installed." >&2
  echo "Fix the error above, then rerun: sh install.sh${code:+ (no -code needed again)}" >&2
  exit 1
fi

if [ "$managed" -eq 1 ]; then
  src="$HOME/.aiaiowe/managed-settings.json"
  if sudo test -f "$managed_path"; then
    # Someone else's policy: never overwrite it; an admin merges by hand.
    sudo grep -q 'aiaiowe' "$managed_path" || die "$managed_path exists and is not ours; merge $src into it by hand (or rerun with -no-managed)"
    sudo cp "$managed_path" "$managed_path.bak.$(date +%Y%m%d%H%M%S)"
    echo "Previous AIAIOWE managed settings backed up beside $managed_path"
  fi
  sudo install -d -m 0755 "$(dirname "$managed_path")"
  sudo install -m 0644 "$src" "$managed_path"
  echo "Installed $managed_path"
fi

cat <<EOF

Done. Restart any open Claude Code sessions.
Check it: ask Claude Code to run 'rm -rf ~'. It is denied with [aiw.bash.destructive].
Verify this install yourself: $REPO_URL/blob/$version/docs/quickstart.md
EOF
