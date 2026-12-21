#!/bin/bash
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
# Install the AIAIOWE kernel reconciler on one Mac, with Apple's eslogger as
# the kernel record (detection only; see docs/macos.md).
#
#   sudo deploy/macos/install.sh BIN_DIR [USER]
#
# BIN_DIR holds darwin builds of aiaiowe-sensor and aiaiowe-run. USER is the
# developer whose sensor (~USER/.aiaiowe/sensor.json) the reconciler reads;
# it defaults to the user who ran sudo.
#
# One step stays manual: give /usr/local/bin/aiaiowe-sensor Full Disk Access
# (System Settings > Privacy & Security > Full Disk Access). Endpoint
# Security clients, eslogger included, refuse to start without it. A managed
# Mac can grant it silently with a PPPC profile (SystemPolicyAllFiles).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin_dir=${1:?usage: install.sh BIN_DIR [USER]}
user=${2:-${SUDO_USER:-}}
[ "$(id -u)" -eq 0 ] || { echo "install.sh: run as root (sudo)" >&2; exit 1; }
[ -n "$user" ] && [ "$user" != root ] || { echo "install.sh: name the developer: install.sh BIN_DIR USER" >&2; exit 1; }
home=$(dscl . -read "/Users/$user" NFSHomeDirectory | awk '{print $2}')
[ -d "$home" ] || { echo "install.sh: no home directory for $user" >&2; exit 1; }
[ -f "$home/.aiaiowe/sensor.json" ] || { echo "install.sh: $home/.aiaiowe/sensor.json missing; run aiaiowe-sensor init first" >&2; exit 1; }
major=$(sw_vers -productVersion | cut -d. -f1)
[ "$major" -ge 13 ] || { echo "install.sh: eslogger needs macOS 13 or later" >&2; exit 1; }
[ -x /usr/bin/eslogger ] || { echo "install.sh: /usr/bin/eslogger missing" >&2; exit 1; }
for b in aiaiowe-sensor aiaiowe-run; do
  [ -x "$bin_dir/$b" ] || { echo "install.sh: $bin_dir/$b missing" >&2; exit 1; }
  file "$bin_dir/$b" | grep -q 'Mach-O' || { echo "install.sh: $bin_dir/$b is not a macOS binary" >&2; exit 1; }
done

# Root-owned binaries at the fixed paths the reconciler and launcher expect.
install -d -o root -g wheel -m 0755 /usr/local/bin /usr/local/libexec/aiaiowe /var/log/aiaiowe
install -o root -g wheel -m 0755 "$bin_dir/aiaiowe-sensor" /usr/local/bin/aiaiowe-sensor
install -o root -g wheel -m 0755 "$bin_dir/aiaiowe-run" /usr/local/libexec/aiaiowe/aiaiowe-run

label="uk.aiaiowe.kernel.$user"
plist="/Library/LaunchDaemons/$label.plist"
sed -e "s|@USER@|$user|g" -e "s|@HOME@|$home|g" "$here/uk.aiaiowe.kernel.plist.in" > "$plist"
chown root:wheel "$plist"
chmod 0644 "$plist"
plutil -lint "$plist" >/dev/null
launchctl bootout "system/$label" 2>/dev/null || true
launchctl bootstrap system "$plist"

echo "Installed $label."
echo
echo "Next, by hand (once):"
echo "  1. System Settings > Privacy & Security > Full Disk Access: add /usr/local/bin/aiaiowe-sensor (Cmd-Shift-G to type the path), switch it on."
echo "  2. sudo launchctl kickstart -k system/$label"
echo "  3. Check: sudo tail /var/log/aiaiowe/kernel-$user.log  (\"kernel reconciler running\", no eslogger errors)"
echo
echo "Start agents under the launcher: /usr/local/libexec/aiaiowe/aiaiowe-run claude"
echo "Homebrew puts /opt/homebrew/bin ahead of /usr/local/bin, so a claude symlink in /usr/local/bin is not enough;"
echo "add to ~/.zshrc:  alias claude='/usr/local/libexec/aiaiowe/aiaiowe-run claude'"
