#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# Remove the AIAIOWE sensor installed by install.sh. Keeps ~/.aiaiowe (your
# evidence log and keys) unless you pass -purge.
set -eu
purge=0
[ "${1:-}" = -purge ] && purge=1
[ "$(id -u)" -ne 0 ] || { echo "uninstall.sh: run as yourself, not root" >&2; exit 1; }

case "$(uname -s)" in
  Darwin) os=darwin; managed="/Library/Application Support/ClaudeCode/managed-settings.json" ;;
  Linux) os=linux; managed=/etc/claude-code/managed-settings.json ;;
  *) echo "uninstall.sh: unsupported OS" >&2; exit 1 ;;
esac

# Hooks first: managed settings that point at a stopped sensor block Bash.
if sudo test -f "$managed" && sudo grep -qi aiaiowe "$managed"; then
  sudo rm -f "${managed:?}"
  echo "removed $managed"
fi
if [ -x /usr/local/bin/aiaiowe-sensor ] && [ -f "$HOME/.aiaiowe/sensor.json" ]; then
  /usr/local/bin/aiaiowe-sensor user-settings -config "$HOME/.aiaiowe/sensor.json" -remove || true
fi
if [ "$os" = darwin ]; then
  launchctl bootout "gui/$(id -u)/uk.aiaiowe.sensor" 2>/dev/null || true
  rm -f "$HOME/Library/LaunchAgents/uk.aiaiowe.sensor.plist"
else
  systemctl --user disable --now aiaiowe-sensor.service 2>/dev/null || true
  rm -f "$HOME/.config/systemd/user/aiaiowe-sensor.service"
  systemctl --user daemon-reload 2>/dev/null || true
fi
sudo rm -f "${managed:?}.aiaiowe-off"
sudo rm -f /usr/local/bin/aiaiowe-sensor /usr/local/bin/aiaiowe-policy-helper \
  /usr/local/libexec/aiaiowe/aiaiowe-run /usr/local/libexec/aiaiowe/no-managed
sudo rm -rf /usr/local/libexec/aiaiowe/previous /usr/local/libexec/aiaiowe/staged /usr/local/libexec/aiaiowe/undo
sudo rmdir /usr/local/libexec/aiaiowe 2>/dev/null || true
if [ "$purge" -eq 1 ]; then
  rm -rf "$HOME/.aiaiowe"
  echo "removed ~/.aiaiowe"
else
  echo "kept ~/.aiaiowe (evidence log and keys); rerun with -purge to delete it"
fi
echo "AIAIOWE sensor removed. Restart open Claude Code sessions."
