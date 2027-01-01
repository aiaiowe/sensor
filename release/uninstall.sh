#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# Remove the AIAIOWE sensor installed by install.sh, which leaves a copy of this
# file in /usr/local/libexec/aiaiowe. Keeps ~/.aiaiowe (your
# settings, evidence log, marks and keys) and the record of changes unless you pass -purge.
# It shows what it will remove and asks first; -yes skips the question.
set -eu
{ # sh reads all of this script before it runs any of it: a line that it can't read changes nothing
purge=0 yes=0
for a in "$@"; do
  case "$a" in
    -purge) purge=1 ;;
    -yes) yes=1 ;;
    *) echo "uninstall.sh: unknown option $a" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -ne 0 ] || { echo "uninstall.sh: run as yourself, not root" >&2; exit 1; }

case "$(uname -s)" in
  Darwin) os=darwin; managed="/Library/Application Support/ClaudeCode/managed-settings.json" ;;
  Linux) os=linux; managed=/etc/claude-code/managed-settings.json ;;
  *) echo "uninstall.sh: unsupported OS" >&2; exit 1 ;;
esac
record=/var/log/aiaiowe-changes.log
lib=/usr/local/libexec/aiaiowe
# The note that lets "brew uninstall" show that the sensor still runs.
brew=$(cat "$lib/brew" 2>/dev/null) || brew=''
case "$brew" in /*) ;; *) brew='' ;; esac
brew_note=$brew/etc/aiaiowe-sensor/THE-SENSOR-IS-STILL-RUNNING.txt
if [ "$os" = darwin ]; then service=$HOME/Library/LaunchAgents/uk.aiaiowe.sensor.plist
else service=$HOME/.config/systemd/user/aiaiowe-sensor.service; fi

cat <<EOF
This will remove the AIAIOWE sensor. What goes, and why:

  '$managed'
     First, so that Claude Code does not wait for a sensor that is gone. Kept
     if it does not mention AIAIOWE. Your own hooks and status line work again.
  the token in ~/.claude/settings.json; your other settings are kept
  $service
     the background service, which is stopped
  /usr/local/bin/aiaiowe-sensor, /usr/local/bin/aiaiowe-policy-helper
  /usr/local/libexec/aiaiowe/
EOF
if [ -n "$brew" ]; then echo "  $brew_note"; fi
if [ "$purge" -eq 1 ]; then cat <<EOF
  ~/.aiaiowe/ and $record
     -purge: your settings, evidence log, marks, keys and the record of changes, for good

EOF
else cat <<EOF

Kept: ~/.aiaiowe (your settings, evidence log, marks and keys) and $record,
where this is written down. -purge deletes them too.

EOF
fi
echo "After this, nothing checks what Claude Code runs."
if [ "$yes" -eq 0 ] && [ -t 0 ] && [ -t 1 ]; then
  printf 'Go ahead? [y/N] '
  read -r answer || answer=n
  case "$answer" in [Yy]|[Yy][Ee][Ss]) ;; *) echo "Nothing was removed."; exit 1 ;; esac
fi

# Hooks first: managed settings that point at a stopped sensor block Bash.
if sudo test -f "$managed" && sudo grep -qi aiaiowe "$managed"; then
  sudo rm -f "${managed:?}"
  echo "removed '$managed'"
fi
if [ -x /usr/local/bin/aiaiowe-sensor ] && [ -f "$HOME/.aiaiowe/sensor.json" ]; then
  /usr/local/bin/aiaiowe-sensor user-settings -config "$HOME/.aiaiowe/sensor.json" -remove || true
fi
if [ "$os" = darwin ]; then
  launchctl bootout "gui/$(id -u)/uk.aiaiowe.sensor" 2>/dev/null || true
  rm -f "$service"
else
  systemctl --user disable --now aiaiowe-sensor.service 2>/dev/null || true
  rm -f "$service"
  systemctl --user daemon-reload 2>/dev/null || true
fi
if [ -n "$brew" ] && [ -f "$brew_note" ]; then
  rm -f "$brew_note"
  rmdir "$(dirname "$brew_note")" 2>/dev/null || true
fi
sudo rm -f "${managed:?}.aiaiowe-off"
sudo rm -f /usr/local/bin/aiaiowe-sensor /usr/local/bin/aiaiowe-policy-helper \
  /usr/local/libexec/aiaiowe/aiaiowe-run /usr/local/libexec/aiaiowe/no-managed /usr/local/libexec/aiaiowe/no-feed /usr/local/libexec/aiaiowe/no-count /usr/local/libexec/aiaiowe/no-project-chat \
  /usr/local/libexec/aiaiowe/version /usr/local/libexec/aiaiowe/brew /usr/local/libexec/aiaiowe/uninstall.sh
sudo rm -rf /usr/local/libexec/aiaiowe/previous /usr/local/libexec/aiaiowe/staged /usr/local/libexec/aiaiowe/undo
sudo rmdir /usr/local/libexec/aiaiowe 2>/dev/null || true
if [ "$purge" -eq 1 ]; then
  rm -rf "$HOME/.aiaiowe"
  sudo rm -f /var/log/aiaiowe-changes.log
  echo "removed ~/.aiaiowe and $record"
else
  printf '%s  %s: removed the sensor\n  kept       ~/.aiaiowe: settings, evidence log, marks and keys\n\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$(id -un)" | sudo tee -a "$record" >/dev/null
  echo "kept ~/.aiaiowe (settings, evidence log, marks and keys); rerun with -purge to delete it"
fi
echo "AIAIOWE sensor removed. Restart open Claude Code sessions."
if [ -n "$brew" ] && [ -e "$brew/bin/aiaiowe-install" ]; then echo "Homebrew still has its copy, which does nothing by itself. To remove it: brew uninstall aiaiowe-sensor"; fi
}
