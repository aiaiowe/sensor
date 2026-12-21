#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
# Install Tetragon with the AIAIOWE policies on one Linux host.
#
#   sudo deploy/tetragon/install.sh BIN_DIR
#
# BIN_DIR holds aiaiowe-sensor and aiaiowe-run (make build). The script
# downloads the pinned Tetragon release, checks its SHA-256 against the value
# in this file, installs the AIAIOWE binaries root-owned at the fixed paths the
# policies name, then Tetragon's own installer starts the systemd service.
#
# Tetragon release tarballs carry no signature, only a checksum on the same
# server. The hashes below were taken once (2026-12-20) and are reviewed in
# the pull request that changes them. See docs/ebpf.md, "Supply chain".
set -euo pipefail

TETRAGON_VERSION=v1.8.0
declare -A TETRAGON_SHA256=(
  [amd64]=e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59
  [arm64]=f894ff7fc0fe1d7c778bee183fd6710b4b70fc3269ce06994e8637c485c1f2af
)

here=$(dirname -- "$(readlink -f -- "$0")")
bin_dir=${1:?usage: install.sh BIN_DIR}
[ "$(id -u)" -eq 0 ] || { echo "install.sh: run as root" >&2; exit 1; }
for b in aiaiowe-sensor aiaiowe-run; do
  [ -x "$bin_dir/$b" ] || { echo "install.sh: $bin_dir/$b missing; run make build" >&2; exit 1; }
done

case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "install.sh: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
[ -r /sys/kernel/btf/vmlinux ] || { echo "install.sh: kernel has no BTF (/sys/kernel/btf/vmlinux); see docs/ebpf.md" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tarball="tetragon-${TETRAGON_VERSION}-${arch}.tar.gz"
curl -fsSL --proto '=https' -o "$work/$tarball" \
  "https://github.com/cilium/tetragon/releases/download/${TETRAGON_VERSION}/${tarball}"
echo "${TETRAGON_SHA256[$arch]}  $work/$tarball" | sha256sum -c --quiet -
tar -xzf "$work/$tarball" -C "$work"

install -o root -g root -m 0755 "$bin_dir/aiaiowe-sensor" /usr/local/bin/aiaiowe-sensor
install -d -o root -g root -m 0755 /usr/local/libexec/aiaiowe
install -o root -g root -m 0755 "$bin_dir/aiaiowe-run" /usr/local/libexec/aiaiowe/aiaiowe-run

# Our drop-ins first: Tetragon's installer copies its defaults with cp -n and
# so keeps ours.
install -d -m 0755 /etc/tetragon/tetragon.conf.d /etc/tetragon/tetragon.tp.d
install -m 0644 "$here"/tetragon.conf.d/* /etc/tetragon/tetragon.conf.d/
install -m 0644 "$here"/policies/*.yaml /etc/tetragon/tetragon.tp.d/
install -m 0644 "$here"/aiaiowe-kernel@.service /etc/systemd/system/aiaiowe-kernel@.service

if systemctl is-active --quiet tetragon; then
  cp -Rf "$work/tetragon-${TETRAGON_VERSION}-${arch}"/usr/local/* /usr/local/
  systemctl restart tetragon
else
  "$work/tetragon-${TETRAGON_VERSION}-${arch}/install.sh"
fi

want=$(ls "$here"/policies/*.yaml | wc -l)
for _ in $(seq 60); do
  got=$(tetra tracingpolicy list -o json 2>/dev/null | grep -o 'TP_STATE_ENABLED' | wc -l || true)
  [ "$got" -ge "$want" ] && break
  sleep 1
done
tetra tracingpolicy list
[ "$got" -ge "$want" ] || { echo "install.sh: only $got of $want policies enabled; journalctl -u tetragon" >&2; exit 1; }

cat <<'MSG'
Tetragon is running with the AIAIOWE policies.
Start agents through the launcher so the policies can see them:
  sudo ln -sf /usr/local/libexec/aiaiowe/aiaiowe-run /usr/local/bin/claude
and make sure /usr/local/bin comes before ~/.local/bin on PATH, or run
  /usr/local/libexec/aiaiowe/aiaiowe-run claude
Regenerate managed settings (they now send the run ID) and start the
reconciler for each developer with a sensor in ~/.aiaiowe:
  sudo systemctl enable --now aiaiowe-kernel@USER
MSG
