#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# Install, upgrade or roll back the AIAIOWE sensor for one developer on macOS,
# Linux or WSL2. The same script does all three (docs/upgrade.md).
#
# Read this file before you run it. Download, read, then run; do not pipe it
# into a shell (the sensor itself flags that pattern):
#
#   curl -fsSLO https://github.com/aiaiowe/sensor/releases/latest/download/install.sh
#   less install.sh
#   sh install.sh -code ABCD-EFGH-JKLM     # code from your dashboard; optional
#
# Homebrew runs this same file as "aiaiowe-install", with -from pointing at
# the files brew downloaded.
#
# Nothing is changed before it has shown you what will change, where, why and
# how to undo it, and you have agreed. Every change is then written down in
# /var/log/aiaiowe-changes.log.
#
# What it does, in order:
#   1. downloads the release binaries, SHA256SUMS and SHA256SUMS.sig, or takes
#      them from -from DIR
#   2. checks SHA256SUMS.sig with ssh-keygen against the AIAIOWE hardware root
#      keys embedded below (each release is signed by a maintainer's YubiKey,
#      not by CI), then checks every binary against SHA256SUMS
#   3. compares: if this version runs and every file is as it should be, it says
#      so and stops. Otherwise it shows the list of changes and asks; "w" shows
#      every file with the reason
#   4. with sudo: copies them to a root-owned staging directory, checks them
#      again there, and test-runs the new sensor on your existing config
#   5. with sudo: swaps them into /usr/local/bin and /usr/local/libexec/aiaiowe,
#      keeping the version they replace
#   6. as you: aiaiowe-sensor setup (state in ~/.aiaiowe, hook token in
#      ~/.claude/settings.json, enrolment, launchd agent or systemd user unit),
#      then waits until the new version answers
#   7. with sudo: installs or refreshes Claude Code managed settings (hooks,
#      fail-closed policy, telemetry to the sensor)
# If 6 fails, the old version goes back and is started again. If no version
# will run, managed settings that this installer wrote are switched off, so
# Claude Code is never left refusing every command for want of a sensor.
#
# Options:
#   -code CODE         enrolment code      -url URL   metrics server
#   -version vX.Y.Z    a given release     -from DIR  use files already here
#   -rollback          go back to the version before the last upgrade
#   -allow-downgrade   install a release older than the installed one
#   -policy-helper     deliver settings through the policy helper (docs/policy.md)
#   -no-managed        leave managed settings alone, now and on later upgrades
#   -managed           undo an earlier -no-managed
#   -no-feed           do not download the list of known-bad hosts and packages
#   -feed              undo an earlier -no-feed
#   -no-count          do not count this install once a week, now or later
#   -count             undo an earlier -no-count
#   -project-chat      let threads of a Claude project send you messages, which
#                      go to your project at claude.ai
#   -no-project-chat   do not, and do not ask about it again
#   -repair            put every file back, even if nothing looks wrong
#   -replace-managed   replace AIAIOWE managed settings that were edited by hand
#   -yes               do not ask before making the changes
#   -dry-run           verify, show what would change, install nothing
set -eu
{ # sh reads all of this script before it runs any of it: a line that it can't read changes nothing

REPO_URL=https://github.com/aiaiowe/sensor
code='' url=https://metrics.aiaiowe.uk version='' from='' managed='' dry=0
rollback=0 downgrade=0 want_helper=0 asked_helper=0 replace=0 yes=0 feed='' count='' chat='' repair=0
while [ $# -gt 0 ]; do
  case "$1" in
    -code) code=${2:?-code needs a value}; shift 2 ;;
    -url) url=${2:?-url needs a value}; shift 2 ;;
    -version) version=${2:?-version needs a value}; shift 2 ;;
    -from) from=${2:?-from needs a directory}; shift 2 ;;
    -rollback) rollback=1; shift ;;
    -allow-downgrade) downgrade=1; shift ;;
    -policy-helper) want_helper=1 asked_helper=1; shift ;;
    -no-managed) managed=0; shift ;;
    -managed) managed=1; shift ;;
    -no-feed) feed=off; shift ;;
    -feed) feed=on; shift ;;
    -no-count) count=off; shift ;;
    -count) count=on; shift ;;
    -project-chat) chat=on; shift ;;
    -no-project-chat) chat=off; shift ;;
    -repair) repair=1; shift ;;
    -replace-managed) replace=1; shift ;;
    -yes) yes=1; shift ;;
    -dry-run) dry=1; shift ;;
    *) echo "install.sh: unknown option $1" >&2; exit 2 ;;
  esac
done

die() { echo "install.sh: $*" >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || die "run as yourself, not root; it asks for sudo when it needs it"
[ -z "$from" ] || [ -z "$version" ] || die "-from and -version cannot be used together"
[ "$rollback" -eq 0 ] || [ "$dry" -eq 0 ] || die "-rollback and -dry-run cannot be used together"
[ "$rollback" -eq 0 ] || [ -z "$chat" ] || die "-rollback cannot change project chat; run this again without it"
[ "$rollback" -eq 0 ] || [ "$count" != on ] || die "-rollback cannot turn the weekly count on; run this again without it"
for t in ssh-keygen uname; do command -v "$t" >/dev/null || die "$t not found"; done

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

bin=/usr/local/bin/aiaiowe-sensor
helper=/usr/local/bin/aiaiowe-policy-helper
lib=/usr/local/libexec/aiaiowe
run=$lib/aiaiowe-run
stage=$lib/staged     # root-owned; what is about to be installed
undo=$lib/undo        # root-owned; what this run replaces
prev=$lib/previous    # root-owned; what -rollback goes back to
cfg=$HOME/.aiaiowe/sensor.json
off="$managed_path.aiaiowe-off"
user_settings=$HOME/.claude/settings.json
record=/var/log/aiaiowe-changes.log   # root-owned: an agent cannot rewrite it

# Homebrew's aiaiowe-install says which Homebrew it belongs to. The commands
# this script tells you to use depend on that.
brew=${AIAIOWE_BREW_PREFIX:-}
case "$brew" in /*) [ -d "$brew" ] || brew='' ;; *) brew='' ;; esac
if [ -n "$brew" ]; then me=aiaiowe-install unme=aiaiowe-uninstall
else me="sh install.sh" unme="sh $lib/uninstall.sh"; fi
# "brew uninstall" cannot run code of ours, but it lists what is left in here.
note_in=etc/aiaiowe-sensor/THE-SENSOR-IS-STILL-RUNNING.txt
brew_note=$brew/$note_in
# Installed with Homebrew before, and Homebrew's copy has since been removed?
old_brew=$(cat "$lib/brew" 2>/dev/null) || old_brew=''
case "$old_brew" in /*) ;; *) old_brew='' ;; esac
left_brew=0
if [ -z "$brew" ] && [ -n "$old_brew" ] && [ ! -e "$old_brew/bin/aiaiowe-install" ]; then left_brew=1; fi
case "$goos" in
  darwin) service=$HOME/Library/LaunchAgents/uk.aiaiowe.sensor.plist
    restart_cmd="launchctl kickstart -k gui/$(id -u)/uk.aiaiowe.sensor" ;;
  *) service=$HOME/.config/systemd/user/aiaiowe-sensor.service
    restart_cmd="systemctl --user restart aiaiowe-sensor" ;;
esac

# shown PATH: the path so that it can be pasted into a shell.
shown() {
  case "$1" in
    *[!A-Za-z0-9/._~-]*) printf "'%s'" "$(printf %s "$1" | sed "s/'/'\\\\''/g")" ;;
    *) printf %s "$1" ;;
  esac
}

# older A B: is version A lower than version B?
older() {
  [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n | head -1)" = "$1" ]
}

tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

old_ver=''
if [ -x "$bin" ]; then old_ver=$("$bin" version 2>/dev/null) || old_ver=unknown; fi

if [ "$rollback" -eq 1 ]; then
  [ -x "$prev/aiaiowe-sensor" ] || die "no earlier version to go back to in $prev"
  ver=$("$prev/aiaiowe-sensor" version) || die "the earlier version does not run"
  headline="AIAIOWE sensor $ver, the version kept by the last upgrade."
else
  # ssh-keygen -Y needs OpenSSH 8.1 or later with sk-ed25519 verify support.
  ssh_ver=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
  # shellcheck disable=SC2086 # split "major minor" on purpose
  set -- $ssh_ver
  [ "${1:-0}" -gt 8 ] || { [ "${1:-0}" -eq 8 ] && [ "${2:-0}" -ge 2 ]; } || die "OpenSSH 8.2 or later needed to check the release signature"

  if [ -n "$from" ]; then
    [ -f "$from/SHA256SUMS" ] || die "no SHA256SUMS in $from"
    ver=$(sed -n "s/^[0-9a-f]*  aiaiowe-sensor_\([0-9][0-9.]*\)_${goos}_${goarch}\$/\1/p" "$from/SHA256SUMS")
    version=v$ver
  else
    command -v curl >/dev/null || die "curl not found"
    if [ -z "$version" ]; then
      version=$(curl -fsSI "$REPO_URL/releases/latest" | tr -d '\r' | sed -n 's/^[Ll]ocation: .*\/tag\/\(v[0-9][0-9.]*\)$/\1/p')
      [ -n "$version" ] || die "could not find the latest release"
    fi
    ver=${version#v}
  fi
  case "$version" in *[!v0-9.]*) die "bad version $version" ;; v[0-9]*.[0-9]*.[0-9]*) ;; *) die "bad version $version" ;; esac

  sensor_file="aiaiowe-sensor_${ver}_${goos}_${goarch}"
  run_file="aiaiowe-run_${ver}_${goos}_${goarch}"
  if [ -n "$from" ]; then
    for f in SHA256SUMS SHA256SUMS.sig "$sensor_file" "$run_file" uninstall.sh; do
      cp "$from/$f" "$tmp/$f" || die "missing in $from: $f"
    done
  else
    echo "Downloading $version for $goos/$goarch"
    for f in SHA256SUMS SHA256SUMS.sig "$sensor_file" "$run_file" uninstall.sh; do
      curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$f" "$REPO_URL/releases/download/$version/$f" || die "download failed: $f"
    done
  fi

  # AIAIOWE hardware root keys, release namespace (release/release_signers).
cat > "$tmp/release_signers" <<'SIGNERS'
aiaiowe-root-1 namespaces="aiaiowe-release" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIK7SU6B6kaJjT5aeb1bSqYaGQ86DkpLNmZ1ITDiF3pKQAAAAC3NzaDphaWFpb3dl
aiaiowe-root-2 namespaces="aiaiowe-release" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIMbrgmMNtPCSmUIDs2OdosOPDK+GT5Rc2pYEpmswqzboAAAAEnNzaDphaWFpb3dlLXJvb3QtMg==
SIGNERS
  # verify_dir DIR: root signature on DIR/SHA256SUMS, then both binaries and the
  # uninstaller. The file names carry the version, so the signature covers that.
  verify_dir() {
    who=$(ssh-keygen -Y find-principals -f "$1/release_signers" -s "$1/SHA256SUMS.sig" 2>/dev/null | head -1) || true
    [ -n "$who" ] || die "SHA256SUMS.sig is not signed by an AIAIOWE root key"
    ssh-keygen -Y verify -f "$1/release_signers" -I "$who" -n aiaiowe-release \
      -s "$1/SHA256SUMS.sig" < "$1/SHA256SUMS" >/dev/null || die "signature check failed"
    sums=$(grep -E "^[0-9a-f]{64}  ($sensor_file|$run_file|uninstall\.sh)\$" "$1/SHA256SUMS") || die "SHA256SUMS does not list $version for $goos/$goarch"
    [ "$(printf '%s\n' "$sums" | wc -l)" -eq 3 ] || die "SHA256SUMS does not list $version for $goos/$goarch once"
    (cd "$1" && printf '%s\n' "$sums" | sha -c - >/dev/null) || die "checksum mismatch"
  }
  verify_dir "$tmp"
  headline="AIAIOWE sensor $ver. Signature good ($who), checksums good."
  # A signed but old release is still signed: do not let a stale mirror or tap
  # quietly bring back a fixed bug.
  if [ -n "$old_ver" ] && [ "$old_ver" != unknown ] && older "$ver" "$old_ver" && [ "$downgrade" -eq 0 ] && [ "$dry" -eq 0 ]; then
    die "$old_ver is installed and $ver is older; use -rollback, or -allow-downgrade if you mean it"
  fi
fi

had_helper=0
if [ -e "$helper" ]; then had_helper=1; want_helper=1; fi

# Who wrote the managed settings now in place? Ours are exactly what the
# installed sensor generates; anything else is an admin's and stays.
state=none current=''
if [ -e "$managed_path" ]; then
  if [ -r "$managed_path" ]; then
    current=$(cat "$managed_path")
  elif [ "$dry" -eq 0 ]; then
    echo "Reading $(shown "$managed_path") (sudo)"
    current=$(sudo cat "$managed_path")
  fi
  if [ -n "$old_ver" ] && [ "$current" = "$("$bin" managed-settings -config "$cfg" 2>/dev/null)" ]; then
    state=plain
  elif [ -n "$old_ver" ] && [ "$current" = "$("$bin" managed-settings -config "$cfg" -policy-helper "$helper" 2>/dev/null)" ]; then
    state=helper
  # The same, from before you set or took away outside_text_off.
  elif [ -n "$old_ver" ] && [ "$current" = "$("$bin" managed-settings -config "$cfg" -other-outside 2>/dev/null)" ]; then
    state=plain
  elif [ -n "$old_ver" ] && [ "$current" = "$("$bin" managed-settings -config "$cfg" -policy-helper "$helper" -other-outside 2>/dev/null)" ]; then
    state=helper
  elif printf '%s\n' "$current" | grep -qi aiaiowe; then
    state=edited
  else
    state=foreign
  fi
fi
no_managed=0
case "$managed" in 0) no_managed=1 ;; 1) ;; *) if [ -e "$lib/no-managed" ]; then no_managed=1; fi ;; esac

if [ -z "$feed" ]; then if [ -e "$lib/no-feed" ]; then feed=off; else feed=on; fi; fi
# feed_url: where the sensor downloads its threat feed from, if anywhere.
feed_url() { [ ! -f "$cfg" ] || sed -n '/"intel": *{/,/}/s/.*"url": *"\([^"]*\)".*/\1/p' "$cfg"; }
live_url() { [ ! -f "$cfg" ] || sed -n '/"intel": *{/,/}/s/.*"live_url": *"\([^"]*\)".*/\1/p' "$cfg"; }
was_feed=$(feed_url) was_live=$(live_url)

# The weekly count (docs/count.md). count_state PROGRAM: on, off, or none if
# that version does not count.
count_state() {
  count_is=$("$1" setup -count-state 2>/dev/null) || count_is=''
  case "$count_is" in on|off) echo "$count_is" ;; *) echo none ;; esac
}
if [ "$rollback" -eq 1 ]; then then_count=$(count_state "$prev/aiaiowe-sensor") was_count=$(count_state "$bin")
else
  chmod 0755 "$tmp/$sensor_file"
  then_count=$(count_state "$tmp/$sensor_file") was_count=none
  if [ -n "$old_ver" ]; then was_count=$(count_state "$bin"); fi
fi
if [ "$was_count" = on ] && [ -e "$lib/no-count" ]; then was_count=off; fi
# It is turned on only after a person saw the list and said yes, or with
# -count. With -yes, nobody there, -no-feed or an earlier -no-count it stays off.
# Settings kept from before a removal, or from before a version without the
# count, do not turn it on again by themselves.
count_new=0 count_later=0 count_kept=0
if [ "$then_count" = none ]; then
  if [ "$count" = on ]; then
    if [ -f "$cfg" ] && ! "$tmp/$sensor_file" managed-settings -config "$cfg" >/dev/null 2>&1; then die "sensor $ver cannot read $cfg; nothing changed"; fi
    die "$ver has no weekly count; nothing changed. Run this again without -count"
  fi
elif [ -z "$count" ]; then
  if [ -e "$lib/no-count" ]; then count=off count_kept=1
  elif [ "$was_count" != on ] && [ "$rollback" -eq 0 ] && [ "$old_ver" != "$ver" ] && [ "$feed" = on ] && [ "$yes" -eq 0 ]; then
    if [ -t 0 ] && [ -t 1 ]; then count=on; elif [ "$dry" -eq 1 ]; then count_later=1; fi
  fi
fi
# count_set: what setup is told. "again" also starts the first 24 hours anew.
count_set=$count
if [ "$count" = on ] && [ "$was_count" != on ]; then count_set=again count_new=1; fi
if [ -z "$count" ] && [ "$then_count" = on ] && [ "$was_count" != on ]; then count_set=off; fi
if [ "$count_kept" -eq 1 ]; then count_set=''; fi # the file stops it; the settings can stay
if [ "$then_count:$was_count" = none:on ]; then count_plan="stops, because $ver has no such count"
elif [ "$then_count" = none ]; then count_plan="none: $ver has no such count"
elif [ "$count" = off ] && [ -e "$lib/no-count" ]; then count_plan='off, as now'
elif [ "$count" = off ]; then count_plan='off, because you chose -no-count'
elif [ "$count_new" -eq 1 ]; then count_plan='NEW: once a week'
elif [ "$count_later" -eq 1 ]; then count_plan='off here. In a terminal, a yes to this list turns it on:'
elif [ "$was_count" = on ]; then count_plan='on, as now'
else count_plan='off'; fi
# count_words: what it is, for the short lists.
count_words() {
  cat <<EOF
count this install once a week, at metrics.aiaiowe.uk: version, system,
     processor and rough age, no name or ID, and nothing in the first 24 hours.
     Our server sees your internet address and does not write it down.
     To turn it off later: sudo touch $lib/no-count
EOF
  if [ "$count_new" -eq 1 ]; then echo "     To go on without it: answer n, then run this again with -no-count"; fi
  if [ "$count_new" -eq 1 ] && [ -e "$lib/no-count" ]; then echo "     -count removes $(shown "$lib/no-count"), which stopped the count for"; echo "     everybody here: others who had it on are counted again"; fi
}

# Threads of a Claude project write to you through a tool server that is added
# when Claude starts. chat_state PROGRAM: how it is allowed now: app (only the
# one added at the start), name (any server of that name), no, or none if that version
# cannot tell them apart.
chat_state() {
  chat_is=$("$1" setup -project-chat-state 2>/dev/null) || chat_is=''
  case "$chat_is" in app|name|no) echo "$chat_is" ;; *) echo none ;; esac
}
ask_chat=0 chat_plan=''
if [ "$rollback" -eq 1 ]; then
  was_chat=$(chat_state "$bin")
  if [ "$was_chat" = none ] && [ "$(chat_state "$prev/aiaiowe-sensor")" = app ]; then
    was_chat=refused chat_plan='allowed again, as your settings say'
  fi
  if [ "$was_chat" = app ] && [ "$(chat_state "$prev/aiaiowe-sensor")" = none ]; then
    chat_plan="refused, because $ver cannot tell the server added when Claude
     started from another. A later upgrade allows it again"
  fi
else
  chmod 0755 "$tmp/$sensor_file"
  was_chat=$(chat_state "$tmp/$sensor_file")
  # An older version refuses what the settings allow, because it cannot check it.
  if [ "$was_chat" = app ] && [ -n "$old_ver" ] && [ "$(chat_state "$bin")" = none ]; then was_chat=refused; fi
  case "$was_chat:$chat" in
    none:) ;;
    none:*)
      if [ -f "$cfg" ] && ! "$tmp/$sensor_file" managed-settings -config "$cfg" >/dev/null 2>&1; then die "sensor $ver cannot read $cfg; nothing changed"; fi
      die "$ver does not have the question about project chat" ;;
    refused:|refused:on) chat_plan='allowed again, as your settings say' ;;
    app:|app:on) chat_plan='allowed, as now' ;;
    name:) chat_plan="allowed, as now, for any tool server called hearthbot. To allow
     only the one added when Claude starts: $me -project-chat" ;;
    name:on) chat_plan='only the server added when Claude starts; others of that name are now refused' ;;
    *:on) chat_plan='NEW: allowed, because you chose -project-chat' ;;
    *:off) chat_plan='not allowed, because you chose -no-project-chat' ;;
    *) if [ -e "$lib/no-project-chat" ]; then chat_plan="not allowed, as now. To allow it: $me -project-chat"
       elif [ -t 0 ] && [ -t 1 ] && [ "$yes" -eq 0 ]; then ask_chat=1 chat_plan='you are asked about it before anything changes'
       else chat_plan="not allowed. To allow it: $me -project-chat"; fi ;;
  esac
fi

# ---- say what will change, and why, before changing it ----

new_or() { if [ -e "$1" ]; then printf %s "$2"; else printf 'new file'; fi; }
if [ "$rollback" -eq 1 ]; then doing="go back from ${old_ver:-nothing} to $ver" did="went back from ${old_ver:-nothing} to $ver"
elif [ -z "$old_ver" ]; then doing="install $ver" did="installed $ver"
elif [ "$old_ver" = "$ver" ]; then doing="install $ver again" did="installed $ver again"
else doing="change the sensor from $old_ver to $ver" did="changed the sensor from $old_ver to $ver"; fi

if [ "$no_managed" -eq 1 ]; then managed_plan='left alone, because you chose -no-managed'
elif [ "$state" = foreign ]; then managed_plan='left alone: it was not written by AIAIOWE, so you merge it by hand'
elif [ "$state" = edited ] && [ "$replace" -eq 0 ]; then managed_plan='left alone: it was edited by hand'
else managed_plan=$(new_or "$managed_path" 'updated only if this version needs it; the old file is kept beside it'); fi

# Would the managed settings change? Ask the new version, as you.
managed_as=$state
if [ "$state" = none ] || [ "$state" = edited ]; then managed_as=plain; fi
if [ "$asked_helper" -eq 1 ] || { [ "$state" = none ] && [ "$want_helper" -eq 1 ]; }; then managed_as=helper; fi
managed_change=yes
if [ "$no_managed" -eq 1 ] || [ "$state" = foreign ] || { [ "$state" = edited ] && [ "$replace" -eq 0 ]; }; then managed_change=no
elif [ -f "$cfg" ]; then
  if [ "$rollback" -eq 1 ]; then new_bin=$prev/aiaiowe-sensor; else new_bin=$tmp/$sensor_file; chmod 0755 "$new_bin"; fi
  if [ "$managed_as" = helper ]; then new=$("$new_bin" managed-settings -config "$cfg" -policy-helper "$helper" 2>/dev/null) || new=''
  else new=$("$new_bin" managed-settings -config "$cfg" 2>/dev/null) || new=''; fi
  if [ -z "$new" ]; then managed_change=maybe
  elif [ "$new" = "$current" ]; then managed_change=no; managed_plan='no change'
  elif [ -n "$current" ]; then managed_plan='updated; the old file is kept beside it'; fi
fi
# Claude Code settings from before the sensor fixed some shell variables.
new_pins=0
if [ "$managed_change" != no ] && [ "$rollback" -eq 0 ] && [ -n "$current" ]; then
  case "$current" in *CLAUDE_CODE_SHELL_PREFIX*) ;; *) new_pins=1 ;; esac
fi
# Does Claude Code hand finished replies to the sensor, before and after?
# Settings name the hook. A policy helper gives settings too, also behind a
# file that is left alone.
reads() { case "$1" in */v0/hook/stop*) return 0 ;; *) return 1 ;; esac; }
names_helper() { case "$1" in *'"policyHelper"'*) return 0 ;; *) return 1 ;; esac; }
if [ "$rollback" -eq 1 ]; then next_bin=$prev/aiaiowe-sensor; else next_bin=$tmp/$sensor_file; chmod 0755 "$next_bin"; fi
now_reads=0 then_reads=0
if reads "$current" || { names_helper "$current" && [ "$had_helper" -eq 1 ] && reads "$("$helper" 2>/dev/null)"; }; then now_reads=1; fi
if [ "$managed_change" = no ]; then after=$current; else after=${new:-}; fi
if reads "$after" || { names_helper "$after" && [ "$want_helper" -eq 1 ] && reads "$("$next_bin" policy-helper 2>/dev/null)"; }; then then_reads=1
elif [ "$managed_change" != no ] && [ -z "$after" ] && [ "$rollback" -eq 0 ]; then then_reads=1; fi # no settings to ask about yet
# hears: whether Claude Code reports what became of a question about a file.
hears=0 now_hears=0
hears_files() { case "$1" in *'"Edit|MultiEdit|Write|NotebookEdit"'*) return 0 ;; *) return 1 ;; esac; }
if hears_files "$current" || { names_helper "$current" && [ "$had_helper" -eq 1 ] && hears_files "$("$helper" 2>/dev/null)"; }; then now_hears=1; fi
if hears_files "$after" || { names_helper "$after" && [ "$want_helper" -eq 1 ] && hears_files "$("$next_bin" policy-helper 2>/dev/null)"; }; then hears=1
elif [ "$managed_change" != no ] && [ -z "$after" ] && [ "$rollback" -eq 0 ]; then hears=1; fi
# brings: whether Claude Code hands over all of what tools bring back, answers
# of MCP servers too.
brings=0 now_brings=0
brings_all() { case "$1" in *'|WebSearch|AskUserQuestion|ReadMcpResourceTool"'*) return 0 ;; *) return 1 ;; esac; }
if brings_all "$current" || { names_helper "$current" && [ "$had_helper" -eq 1 ] && brings_all "$("$helper" 2>/dev/null)"; }; then now_brings=1; fi
if brings_all "$after" || { names_helper "$after" && [ "$want_helper" -eq 1 ] && brings_all "$("$next_bin" policy-helper 2>/dev/null)"; }; then brings=1
elif [ "$managed_change" != no ] && [ -z "$after" ] && [ "$rollback" -eq 0 ]; then brings=1; fi
# Does each check start the sensor's program (hook-send), or does Claude Code
# call the sensor itself, before and after?
sends() { case "$1" in *hook-send*) echo program ;; */v0/hook/*) echo itself ;; esac; }
can_send() { case "$("$1" hook-send 2>&1 </dev/null)" in *'hook-send ['*) return 0 ;; *) return 1 ;; esac; }
now_given='' then_given=''
if names_helper "$current" && [ "$had_helper" -eq 1 ]; then now_given=$("$helper" 2>/dev/null) || now_given=''; fi
if names_helper "$after" && [ "$want_helper" -eq 1 ]; then then_given=$("$next_bin" policy-helper 2>/dev/null) || then_given=''; fi
now_sends=$(sends "$current$now_given") then_sends=$(sends "$after$then_given")
if [ "$managed_change" != no ] && [ -z "$after" ]; then # no settings to ask about yet
  if can_send "$next_bin"; then then_sends=program; else then_sends=itself; fi
fi
# A version does not start if sensor.json names a rule that it does not know.
if [ -n "$old_ver" ] && [ -f "$cfg" ]; then
  strange=$(grep -o '"aiw\.[a-z_.]*"' "$cfg" | tr -d '"' | sort -u | while read -r id; do
    LC_ALL=C grep -aqF "$id" "$next_bin" || printf '     %s\n' "$id"
  done)
  [ -z "$strange" ] || die "$ver would not start, because $(shown "$cfg")
names rules that it does not know, under \"overrides\":
$strange
Nothing was changed. Take these lines out of the file and run this again. A later
upgrade then starts with the usual answer for these rules."
fi
# A version that lacks hook-send ends it with status 2, which Claude Code takes
# as "refuse", also for prompts and file reads. So it must never run under
# settings that name it.
# With settings that name it, a version without it also needs a sensor.json to
# make settings of its own from.
if [ "$now_sends" = program ] && ! can_send "$next_bin"; then
  if [ ! -e "$cfg" ]; then
    die "$(shown "$cfg") is missing, so there would be no
settings for Claude Code that $ver can serve. Nothing was changed. Either:
  -  put your own copy of that file back, if you have one, and run this again
  -  or install $old_ver again. That makes a new file, with a new token, new
     keys and a new tenant ID. Your own settings in the old file and the
     connection to your dashboard are lost"
  elif ! "$next_bin" managed-settings -config "$cfg" >/dev/null 2>&1; then
    die "$ver cannot read $(shown "$cfg"), so there would be no
settings for Claude Code that it can serve. Nothing was changed. Stay on $old_ver."
  fi
fi
if [ "$then_sends" = program ] && ! can_send "$next_bin"; then
  why='they were edited by hand' how='-replace-managed added'
  if [ "$no_managed" -eq 1 ]; then
    why='you chose -no-managed'
    if [ "$state" = edited ]; then how='-managed and -replace-managed added'; else how='-managed added'; fi
  fi
  if [ "$state" = edited ]; then how="$how. That takes your own changes out of
     them; a copy with your changes is kept"
  else how="$how. A copy of the old file is kept"; fi
  if [ -n "$old_ver" ]; then stay="or stay on $old_ver"; else stay='or install a newer version'; fi
  die "$ver does not work with Claude Code's settings in
  $(shown "$managed_path")
They start \"aiaiowe-sensor hook-send\" for each check. $ver does not have that, so Claude
Code would refuse every command, prompt and file read. The installer leaves these settings
alone, because $why. So nothing was changed. To go on, either:
  -  run this again with $how
  -  $stay"
fi
new_replies=0
if [ -n "$old_ver" ] && [ "$then_reads" -eq 1 ] && [ "$now_reads" -eq 0 ]; then new_replies=1; fi
# A version that knows the hook also checks messages of project threads.
checks_posts() { [ ! -f "$cfg" ] || reads "$("$1" managed-settings -config "$cfg" 2>/dev/null)"; }
posts=0 new_posts=0
if checks_posts "$next_bin"; then
  posts=1
  if [ -n "$old_ver" ] && ! checks_posts "$bin"; then new_posts=1; fi
fi
# checks_state PROGRAM: what the settings make of its newer checks, on words
# that look like our notices, packed scripts, mails and links for other apps,
# base images, commands that leave Claude Code's own sandbox, commands that
# change something live, code that goes to a new owner, keys in a push, and
# packages that only text from outside named. Nothing if that version has none
# of them, and fewer words if it lacks the last ones.
checks_state() { "$1" setup -checks-state 2>/dev/null || :; }
poses=0 old_poses=0 how_poses='' how_packed='' how_links=''
images=0 old_images=0 how_images=''
boxes=0 old_boxes=0 how_box='' how_loose=''
lives=0 old_lives=0 how_live=''
owners=0 old_owners=0 how_owner=''
pushes=0 old_pushes=0 how_push=''
outsides=0 old_outsides=0 how_outside=''
checks_are=$(checks_state "$next_bin")
if [ -n "$checks_are" ]; then
  # shellcheck disable=SC2086 # split into its words
  set -- $checks_are
  poses=1 how_poses=$1 how_packed=$2 how_links=$3 how_images=${4:-} how_box=${5:-} how_loose=${6:-} how_live=${7:-} how_owner=${8:-} how_push=${9:-} how_outside=${10:-}
  if [ -n "$how_images" ]; then images=1; fi
  if [ -n "$how_box" ]; then boxes=1; fi
  if [ -n "$how_live" ]; then lives=1; fi
  if [ -n "$how_owner" ]; then owners=1; fi
  if [ -n "$how_push" ]; then pushes=1; fi
  if [ -n "$how_outside" ]; then outsides=1; fi
fi
if [ -n "$old_ver" ]; then case "$(checks_state "$bin")" in
  '') ;;
  *' '*' '*' '*' '*' '*' '*' '*' '*' '*) old_poses=1 old_images=1 old_boxes=1 old_lives=1 old_owners=1 old_pushes=1 old_outsides=1 ;;
  *' '*' '*' '*' '*' '*' '*' '*) old_poses=1 old_images=1 old_boxes=1 old_lives=1 old_owners=1 ;;
  *' '*' '*' '*' '*' '*' '*) old_poses=1 old_images=1 old_boxes=1 old_lives=1 ;;
  *' '*' '*' '*' '*) old_poses=1 old_images=1 old_boxes=1 ;;
  *' '*' '*' '*) old_poses=1 old_images=1 ;;
  *) old_poses=1 ;;
esac; fi
switch() { cat <<EOF
add "$1": true at the top level of
     ~/.aiaiowe/sensor.json (not inside "rules"), then run this. Commands are
     refused for a second or two:
     $restart_cmd
EOF
}
replies_off=$(switch reply_check_off)
poses_off=$(switch posing_check_off)
# mark WHAT-THE-OLD-VERSION-DOES: "NEW: " in front of a check that it lacks.
mark() { if [ -n "$old_ver" ] && [ "$1" -eq 0 ]; then printf 'NEW: '; fi; }
# later OLD NEXT: the old version does not know the settings and commands below.
later() {
  if [ -n "$old_ver" ] && [ "$1" -eq 0 ]; then
    echo "$2The next step works AFTER THIS UPGRADE, NOT BEFORE: $old_ver does not"
    echo "$2know it yet."
  fi
}
docs=https://github.com/aiaiowe/sensor/blob/main/docs
# before_16 VERSION: it is older than 0.16.
before_16() { case "${1#v}" in 0.[0-9].*|0.1[0-5].*|unknown) return 0 ;; esac; return 1; }
# before_17 VERSION: the same for 0.17.
before_17() { before_16 "$1" || case "${1#v}" in 0.16.*) return 0 ;; *) return 1 ;; esac; }
# before_18_1 VERSION: the same for 0.18.1.
before_18_1() { before_17 "$1" || case "${1#v}" in 0.17.*|0.18.0) return 0 ;; *) return 1 ;; esac; }
# before_19 VERSION: the same for 0.19.
before_19() { before_17 "$1" || case "${1#v}" in 0.17.* | 0.18.*) return 0 ;; *) return 1 ;; esac; }
# before_20 VERSION: the same for 0.20.
before_20() { before_19 "$1" || case "${1#v}" in 0.19.*) return 0 ;; *) return 1 ;; esac; }
# before_21 VERSION: the same for 0.21.
before_21() { before_20 "$1" || case "${1#v}" in 0.20.*) return 0 ;; *) return 1 ;; esac; }
# before_22 VERSION: the same for 0.22.
before_22() { before_21 "$1" || case "${1#v}" in 0.21.*) return 0 ;; *) return 1 ;; esac; }
# before_23 VERSION: the same for 0.23.
before_23() { before_22 "$1" || case "${1#v}" in 0.22.*) return 0 ;; *) return 1 ;; esac; }
# checks FIRST NEXT: the checks that need no file or setting of their own, as a
# list. FIRST starts an item, NEXT its other lines.
checks() {
  if [ "$poses" -eq 1 ]; then older_checks "$1" "$2"; fi
  if [ "$images" -eq 1 ]; then image_checks "$1" "$2"; fi
  if [ "$boxes" -eq 1 ]; then box_checks "$1" "$2"; fi
  if [ "$lives" -eq 1 ]; then live_checks "$1" "$2"; fi
  if [ "$owners" -eq 1 ]; then owner_checks "$1" "$2"; fi
  if [ "$pushes" -eq 1 ]; then push_checks "$1" "$2"; fi
  if [ "$outsides" -eq 1 ]; then outside_checks "$1" "$2"; fi
  if ! before_17 "$ver"; then tip_checks "$1" "$2"; fi
  if ! before_18_1 "$ver"; then folder_checks "$1" "$2"; fi
  if ! before_19 "$ver"; then weaker_checks "$1" "$2"; package_checks "$1" "$2"; fi
  if ! before_20 "$ver"; then config_checks "$1" "$2"; fi
  if ! before_21 "$ver"; then server_checks "$1" "$2"; fi
  if ! before_22 "$ver"; then git_checks "$1" "$2"; fi
  if ! before_23 "$ver"; then start_checks "$1" "$2"; fi
}
# start_checks FIRST NEXT: what came with 0.23.
start_checks() {
  if [ -n "$old_ver" ] && ! before_23 "$old_ver"; then set -- "$1" "$2" 1; else set -- "$1" "$2" 0; fi
  echo "$1$(mark "$3")a command that env -C, sudo -D or systemd-run starts in another folder"
  echo "$2is judged in that folder too, for deletes, git clean and protected"
  echo "$2files. So env -C ~ git clean -fdx is refused, as it is after cd ~"
  echo "$1$(mark "$3")a command behind short options in one word, such as sudo -nu NAME or"
  echo "$2timeout -vk 5, is checked like the command alone. So"
  echo "$2sudo -nu app kubectl apply now asks. Where nobody can answer, as with"
  echo "$2claude -p, it is refused. Both have no switch of their own:"
  echo "$2$docs/detection.md"
  echo "$1$(mark "$3")no question about a push because of the git plugin of Oh My Zsh"
  echo "$1$(mark "$3")if you send findings to a SIEM with include_local_context, a host is"
  echo "$2named only if it has the form of a name or an IP address"
}
# git_checks FIRST NEXT: what came with 0.22.
git_checks() {
  if [ -n "$old_ver" ] && ! before_22 "$old_ver"; then set -- "$1" "$2" 1; else set -- "$1" "$2" 0; fi
  echo "$1$(mark "$3")git clean of your home folder or of a folder of the system is"
  echo "$2refused in more of its forms. In a project it passes"
  echo "$1$(mark "$3")no question about git settings that start no other program, such as"
  echo "$2git -c core.editor=true or -c core.pager=cat, in front of an everyday"
  echo "$2git command. Both have no switch of their own: $docs/detection.md"
  echo "$1$(mark "$3")a question shows an address that a command works out, such as"
  echo "$2\$(hostname -I), as it is written"
}
# config_checks FIRST NEXT: what came with 0.20.
config_checks() {
  if [ -n "$old_ver" ] && ! before_20 "$old_ver"; then set -- "$1" "$2" 1; else set -- "$1" "$2" 0; fi
  more=''
  if [ -n "$old_ver" ] && [ "$3" -eq 0 ]; then more='more '; fi
  echo "$1$(mark "$3")the agent can read ~/.ssh/config with ${more}commands that only print,"
  echo "$2such as awk or nl. Many loops are still refused. That file names your"
  echo "$2servers, user names and keys. It does not hold the keys. A command that"
  echo "$2itself sends it away, or uses it to open a key, is refused in the common"
  echo "$2forms$([ -z "$more" ] || echo ', also some that went through before'). A copy of it is not followed."
  echo "$2More: $docs/detection.md"
  echo "$1$(mark "$3")the log on this computer notes when an agent repeats itself or"
  echo "$2spends more than \$10 since your last message, if it keeps usage numbers."
  echo "$2Nobody is told or asked, and it stays on this computer. You can see in it"
  echo "$2whether an alarm would be right. The count of repeats has no switch of"
  echo "$2its own. More: $docs/usage.md#loops"
}
# server_checks FIRST NEXT: what came with 0.21.
server_checks() {
  if [ -n "$old_ver" ] && ! before_21 "$old_ver"; then set -- "$1" "$2" 1; else set -- "$1" "$2" 0; fi
  echo "$1$(mark "$3")a tool server (MCP) that a project defines in .mcp.json is refused,"
  echo "$2even if you approved a server of the same name. If your settings only"
  echo "$2record calls to servers that you did not approve, it is recorded."
  echo "$2To approve it, add project:NAME to mcp_approved, under rules in"
  echo "$2~/.aiaiowe/sensor.json. If you use such a server, do that before you"
  echo "$2upgrade: v0.20.0 already accepts it. Then restart the sensor. Commands"
  echo "$2are refused for a second or two:"
  echo "$2$restart_cmd"
  echo "$2If your organisation's policy decides about tool servers, that list does"
  echo "$2not count"
  echo "$1$(mark "$3")the sensor reads commands that the agent sends to a tool server, in"
  echo "$2the fields command, cmd and script, and asks about what it would refuse"
  echo "$2or ask about in the shell. It asks each time: a yes counts for one call."
  echo "$2It refuses a key in the command, what the list of known-bad addresses"
  echo "$2names, and what your settings or your organisation refuse. It can also ask"
  echo "$2about SQL or other text that looks like a command or is very long. Where"
  echo "$2nobody can answer, a question is a refusal. This has no switch of its"
  echo "$2own: a rule that you turn off is off for the shell too"
  if [ "$how_outside" = off ]; then
    echo "$2The log can also note what goes from one tool server to another. That is"
    echo "$2off, because of outside_text_off in your settings"
  else
    echo "$1$(mark "$3")the log on this machine notes when the agent sends a tool server a"
    echo "$2mail address, phone number or web host that you didn't type, or text of"
    echo "$2another server, and where it came from. For that the sensor keeps"
    echo "$2fingerprints of addresses and of some runs of words in memory, also of"
    echo "$2what you type. It asks nothing about it and sends nothing of it. To count"
    echo "$2the notes: aiaiowe-sensor servers"
    if [ "$how_outside" = policy ]; then
      echo "$2Your organisation's policy is in force, so your own settings can't turn"
      echo "$2the notes off"
    else
      echo "$2To stop them, and the check of packages that only text from outside"
      echo "$2names, set \"outside_text_off\": true under rules in"
      echo "$2~/.aiaiowe/sensor.json and restart the sensor"
    fi
    if [ "$brings" -eq 0 ]; then
      echo "$2For now it can't tell what came from another server, because Claude"
      echo "$2Code's settings, which are left alone, do not hand over their answers"
    fi
  fi
  echo "$2More: $docs/mcp-servers.md"
}
# folder_checks FIRST NEXT: what came with 0.18.1.
folder_checks() {
  if [ -n "$old_ver" ] && ! before_18_1 "$old_ver"; then set -- "$1" "$2" 1; else set -- "$1" "$2" 0; fi
  echo "$1$(mark "$3")a command that copies, packs or reads a whole folder of keys or"
  echo "$2logins, such as cp -r ~/.kube ~/.kube.bak, tar cz ~/.ssh or"
  echo "$2grep -r x ~/.aws, is refused, also Claude's own search if it shows the"
  echo "$2lines. In a script it asks, and where nobody can answer, as with"
  echo "$2claude -p, that is a refusal. Listing such a folder is fine. Make a"
  echo "$2backup of one yourself: $docs/detection.md"
  if [ -n "$old_ver" ] && [ "$3" -eq 0 ] && ! before_17 "$old_ver"; then
    echo "$1NEW: the rules follow a variable that is set behind then, else, do or {,"
    echo "$2so they can refuse or ask about commands that went through before"
  fi
}
# weaker_checks FIRST NEXT: what came with 0.19.
weaker_checks() {
  if [ -n "$old_ver" ] && ! before_19 "$old_ver"; then set -- "$1" "$2" 1; else set -- "$1" "$2" 0; fi
  echo "$1$(mark "$3")the sensor asks you before a command stops or removes a program"
  echo "$2that protects this computer, turns its firewall off or takes rules out"
  echo "$2of it, turns off a security check of the system, makes it trust another"
  echo "$2certificate, or changes, empties or turns off the record of typed"
  echo "$2commands. It also asks before a command deletes, moves or empties a"
  echo "$2file of the system, or its logs, lets others reach this computer from"
  echo "$2outside (ngrok, ssh -R, starting an SSH server), changes the proxy or"
  echo "$2DNS server of the whole computer, or shows a window that asks for a"
  echo "$2password. It asks each time, unless your settings or your"
  echo "$2organisation's policy say otherwise. Inside script files it does not"
  echo "$2look for these."
  more=''
  if [ -n "$old_ver" ] && [ "$3" -eq 0 ]; then more='more '; fi
  echo "$1$(mark "$3")code in Python, Node, Ruby or Perl that runs what arrives over a"
  if [ "$how_packed" = off ]; then echo "$2connection is refused if it stands in the command. The sensor asks about or"
  else echo "$2connection is refused, also in a script. The sensor also asks about or"; fi
  echo "$2refuses code that opens credential files, ${more}files that hold"
  echo "$2credentials, ${more}places from which something starts by itself, ${more}ways"
  echo "$2to give admin rights, and running a file that was just decoded"
  echo "$2Where nobody can answer, as with claude -p, a question is a refusal."
  echo "$2How to change a rule: $docs/detection.md"
}
# package_checks FIRST NEXT: what came with 0.19.
package_checks() {
  known=0
  if [ -n "$old_ver" ] && ! before_19 "$old_ver"; then known=1; fi
  if [ "$feed_off" -eq 1 ]; then
    echo "$1$(mark "$known")the sensor can compare the packages in files such as package.json,"
    echo "$2requirements.txt and lockfiles with the list of known-bad ones. That list"
    echo "$2is off. Only one that was downloaded earlier, or an organisation's own"
    echo "$2list, is still used. If one is, the sensor also asks about hosts that"
    if [ "$how_packed" = off ]; then echo "$2you have not approved. Where nobody can answer, a question is a refusal."
    else
      echo "$2you have not approved, and an earlier download is compared before an"
      echo "$2install too. Where nobody can answer, a question is a refusal."
    fi
    echo "$2See $docs/packages.md"
    return
  fi
  echo "$1$(mark "$known")the sensor compares packages that the agent adds to a file such as"
  echo "$2package.json, requirements.txt or a lockfile with the list of known-bad"
  echo "$2ones, and with your organisation's list if there is one. It asks you"
  echo "$2about a bad one, or refuses it if a list says so. It also asks if such a"
  echo "$2file fetches packages from a host that you have not approved, or can't"
  echo "$2be read in full. Your own settings for these rules count here too. Your"
  echo "$2organisation can also have it ask about, or refuse, every package that it"
  echo "$2does not list"
  if [ "$how_packed" = off ]; then
    echo "$2Before an install it does not look at such files, because of scripts_off"
    echo "$2in your settings. Where nobody can answer, a question is a refusal. To"
    echo "$2change this: $docs/packages.md"
    return
  fi
  echo "$1$(mark "$known")before an install, such as npm ci, uv run, or a build or test with go or cargo,"
  echo "$2the sensor reads the project's lockfile and package list. It asks if a"
  echo "$2known-bad package is in them, or refuses if the list says so, each time"
  echo "$2until the package is gone. AIAIOWE receives nothing of these files"
  if [ "$os" = Darwin ]; then
    echo "$2It does not read them in Desktop, Documents, Downloads, iCloud and on"
    echo "$2other disks, so an install there is not checked in this way"
  fi
  echo "$2Where nobody can answer, each of these questions is a refusal. To change"
  echo "$2this: $docs/packages.md"
}
# tip_checks FIRST NEXT: what came with 0.17.
tip_checks() {
  if [ -n "$old_ver" ] && ! before_17 "$old_ver"; then set -- "$1" "$2" 1; else set -- "$1" "$2" 0; fi
  echo "$1$(mark "$3")once in a session, a command that lends your ssh keys to a server"
  echo "$2(ssh -A) gets a tip next to it. It stops nothing, and has no switch of"
  echo "$2its own: $docs/explanations.md"
  if [ -n "$old_ver" ] && [ "$3" -eq 0 ]; then
    echo "$1NEW: more ways to write a command are read, also in scripts, so the"
    echo "$2sensor's rules can ask about or refuse commands that went through"
    echo "$2before. Where nobody can answer, as with claude -p, a question is a"
    echo "$2refusal."
    echo "$2How to change a rule: $docs/detection.md"
    echo "$1NEW: a question about a deploy script shows what the script is given"
  fi
}
# owner_checks FIRST NEXT: about code that goes to an owner not seen before.
owner_checks() {
  if [ "$how_owner" = off ]; then
    echo "$1$(mark "$old_owners")the sensor can ask before code goes to a new owner on github.com or"
    echo "$2another host. That is off, because your settings turn off the list of"
    echo "$2hosts that you approved. An organisation's policy can still refuse it."
    echo "$2More: $docs/git-owners.md"
    return
  fi
  echo "$1$(mark "$old_owners")the sensor $(does "$how_owner") a git push or gh repo create that sends"
  echo "$2code to an owner that you have not approved, such as github.com/acme,"
  if [ "$how_packed" = off ]; then echo "$2but not from a script, as your settings turn that off. The same for a git"
    echo "$2remote set-url or git config that makes your later pushes go there, and"
    echo "$2for gh making a repository public."
  else echo "$2also from a script. The same for a git remote set-url or git config that"
    echo "$2makes your later pushes go there, and for gh making a repository public."; fi
  echo "$2Everybody's repositories are on github.com, so the host alone does not"
  echo "$2say where your code goes."
  case "$how_owner" in
    deny)
      echo "$2That is what your settings say for this rule. Only owners that they"
      echo "$2list under egress_allow pass, not those that you approved yourself."
      echo "$2gh making a repository public is refused for every owner." ;;
    record) echo "$2That is what your settings say for this rule." ;;
    policy)
      echo "$2Your organisation's policy can change that: refuse it, only record it,"
      echo "$2or allow owners. Where nobody can answer, as with claude -p, a question"
      echo "$2is a refusal. If it asks, that is once for each owner, and every time"
      echo "$2if gh makes a repository public or it can't tell the owner. It can't"
      echo "$2see if a repository that you push to is public."
      later "$old_owners" "$2"
      echo "$2If it asks, approve an owner ahead:"
      echo "$2aiaiowe-sensor hosts trust github.com/OWNER"
      echo "$2That is kept in ~/.aiaiowe/known_hosts.json. To take it back:"
      echo "$2aiaiowe-sensor hosts forget github.com/OWNER" ;;
    *)
      echo "$2It asks once for each owner, so expect it at your next push. It asks"
      echo "$2every time if gh makes a repository public or it can't tell the owner."
      echo "$2It can't see if a repository that you push to is public."
      echo "$2IF AN AGENT DOES THIS WITH NOBODY THERE, as with claude -p, these"
      echo "$2commands are refused."
      later "$old_owners" "$2"
      echo "$2Approve your own owner ahead: aiaiowe-sensor hosts trust github.com/OWNER"
      echo "$2A Yes is kept in ~/.aiaiowe/known_hosts.json, until 90 days after its"
      echo "$2last use, unless your settings say otherwise. To take it back:"
      echo "$2aiaiowe-sensor hosts forget github.com/OWNER"
      if [ -n "$old_ver" ] && [ "$old_owners" -eq 0 ]; then
        echo "$2If you turn this rule off in sensor.json, $old_ver does not start again"
        echo "$2until that line is gone."
      fi ;;
  esac
  case "$how_owner" in deny) then="is refused" ;; record) then="is recorded" ;; *) then=asks ;; esac
  if [ "$how_packed" = off ]; then
    echo "$2With scripts_off it reads no settings of git. A push to the name of a"
    echo "$2remote, such as origin, is then not checked, and git remote add"
    echo "$2$then. gh repo create NAME $then every time: write OWNER/NAME."
  elif [ "$os" = Darwin ]; then
    echo "$2In Desktop, Documents, Downloads, iCloud and on other disks it reads no"
    echo "$2settings of git. There a push to the name of a remote, such as origin,"
    echo "$2is not checked, and git remote add $then instead."
  fi
  case "$how_owner" in
    record) ;;
    deny) echo "$2The refusal names the owner and the address. The agent sees that too." ;;
    *) echo "$2The question names the owner and the address. The agent sees that too." ;;
  esac
  if [ "$how_packed" != off ]; then
    echo "$2To see where a push goes, the sensor reads git's settings, its list of"
    echo "$2branches and its log of checkouts, and for a loop over folders it lists"
    echo "$2them. If gh makes the repository, or gets a copy of it, the sensor also"
    echo "$2reads your account name in"
    echo "$2~/.config/gh/hosts.yml. That file can hold gh's token as well, which the"
    echo "$2sensor does not keep."
  fi
  echo "$2If this sensor is connected to a dashboard, that gets the name of the"
  echo "$2rule, not the owner or the address."
  if [ "$how_owner" = policy ]; then echo "$2More: $docs/git-owners.md"
  else echo "$2How to turn it off: $docs/git-owners.md"; fi
}
# push_checks FIRST NEXT: about keys and passwords in what a git push sends.
push_checks() {
  if [ "$how_push" = off ]; then
    echo "$1$(mark "$old_pushes")the sensor can look for keys and passwords in what a git push sends."
    echo "$2That is off, because of scripts_off in your settings."
    echo "$2More: $docs/push-secrets.md"
    return
  fi
  case "$how_push" in
    record) then='only records' ;;
    ask) then='asks you about' ;;
    *) then=refuses ;;
  esac
  echo "$1$(mark "$old_pushes")the sensor $then a git push whose commits hold a private"
  echo "$2key or a token of a known form, also from a script, and also if a later"
  echo "$2commit deletes it again. It does not know every kind: a password in code"
  echo "$2passes."
  case "$how_push" in
    deny|record|ask) echo "$2That is what your settings say for this rule." ;;
  esac
  case "$how_push" in
    deny) echo "$2It also refuses if it is not sure, or could not read all commits." ;;
    record) ;;
    *)
      echo "$2It asks if it is not sure, as with a test key or a password in .env, and"
      echo "$2if it could not read all commits, as with a long history to a new remote."
      echo "$2Such a push can wait up to 1.5 seconds."
      echo "$2IF AN AGENT PUSHES WITH NOBODY THERE, as with claude -p, a question is a"
      echo "$2refusal." ;;
  esac
  if [ "$how_push" = policy ]; then echo "$2Your organisation's policy can change that."; fi
  echo "$2For this it reads the project's git files: the commits that the remote does"
  echo "$2not have yet and, if the same command commits, the changed and new files,"
  echo "$2its message, and git's lists of files to ignore and of attributes, also"
  echo "$2your own and the system's."
  if [ "$os" = Darwin ]; then
    echo "$2In Desktop, Documents, Downloads, iCloud and on other disks it does not,"
    echo "$2and a push from there is not checked."
  fi
  echo "$2A find is named by its kind, file, line and commit. The key itself is not"
  echo "$2shown, kept or sent."
  if [ "$how_push" != record ]; then echo "$2The agent sees the find too, and so does the company that runs its model."; fi
  echo "$2If this sensor is connected to a dashboard, that gets the name of the rule."
  case "$how_push" in
    policy) ;;
    *)
      if [ "$how_push" = on ] || [ "$how_push" = deny ]; then echo "$2For a test key that it refuses: push it yourself in your own terminal."; fi
      if [ -n "$old_ver" ] && [ "$old_pushes" -eq 0 ]; then
        echo "$2If you turn this rule off in sensor.json, $old_ver does not start again"
        echo "$2until that line is gone."
      fi ;;
  esac
  if [ "$how_push" = policy ]; then echo "$2More: $docs/push-secrets.md"
  else echo "$2How to turn it off: $docs/push-secrets.md"; fi
}
# outside_checks FIRST NEXT: about names that only text from outside gave.
outside_checks() {
  if [ "$how_outside" = off ]; then
    echo "$1$(mark "$old_outsides")the sensor can ask before a command uses a package or repository that"
    echo "$2the agent has only met in text from outside. That is off, as your"
    echo "$2settings say (\"outside_text_off\")."
    echo "$2More: $docs/command-origin.md"
    return
  fi
  echo "$1$(mark "$old_outsides")the sensor $(does "$how_outside") a command that uses a package or"
  echo "$2a repository, such as npx NAME or git clone, if the agent has only met"
  echo "$2that name in text from outside and you have not typed it in this session."
  echo "$2Somebody can plant such a command in an issue or on a page."
  echo "$2After very much text from outside, that means every name new to the"
  echo "$2session."
  case "$how_outside" in
    deny|record) echo "$2That is what your settings say for this rule." ;;
    policy)
      echo "$2Your organisation's policy can change that: refuse it, or only record"
      echo "$2it. Where nobody can answer, as with claude -p, a question is a refusal." ;;
    *)
      echo "$2A Yes usually counts until that session ends."
      echo "$2IF AN AGENT DOES THIS WITH NOBODY THERE, as with claude -p, the command"
      echo "$2is refused."
      if [ -n "$old_ver" ] && [ "$old_outsides" -eq 0 ]; then
        echo "$2If you change this rule in sensor.json, $old_ver does not start again"
        echo "$2until that line is gone."
      fi ;;
  esac
  outside_reads "$2" "$2"
  if [ "$how_outside" = policy ]; then echo "$2More: $docs/command-origin.md"
  else echo "$2How to turn it off: $docs/command-origin.md"; fi
}
# brings_news FIRST NEXT: that Claude Code hands over more than before.
brings_news() {
  echo "$1NEW: Claude Code also hands over what MCP servers and web searches bring"
  echo "$2back, so that the sensor can ask about a package or repository that the"
  echo "$2agent has only met there"
}
# brings_less FIRST NEXT: that Claude Code hands over less than before.
brings_less() {
  echo "$1Claude Code no longer hands over what MCP servers and web searches bring"
  echo "$2back, because outside_text_off is set in your settings. It still does for"
  echo "$2browser tools and tools that run commands. To go back, take that line out"
  echo "$2and run the installer again"
}
# outside_reads FIRST NEXT: what Claude Code hands over for it.
outside_reads() {
  if [ "$brings" -eq 0 ]; then
    if [ -z "$then_sends" ]; then
      echo "$1Claude Code's settings, which are left alone, do not call the sensor. Until"
      echo "$2they do, it sees none of this. To change that, merge"
    else
      echo "$1Claude Code's settings, which are left alone, do not hand over what MCP"
      echo "$2servers and web searches bring back, so for now the sensor sees only web"
      echo "$2pages and the output of commands. To change that, merge"
    fi
    if [ "$no_managed" -eq 1 ]; then echo "$2~/.aiaiowe/managed-settings.json into them, or use -managed"
    elif [ "$state" = edited ]; then echo "$2~/.aiaiowe/managed-settings.json into them, or use -replace-managed"
    else echo "$2~/.aiaiowe/managed-settings.json into them"; fi
    echo "$2FOR THIS THE SENSOR READS what web pages and commands such as gh and"
    echo "$2curl bring back, and what you type or answer."
  else
    echo "$1FOR THIS THE SENSOR READS what web pages, web searches, MCP servers and"
    echo "$2commands such as gh and curl bring back, and what you type or answer."
  fi
  echo "$2If Claude Code saved a long answer to a file, it reads that file. It"
  if before_21 "$ver"; then echo "$2keeps no text: only fingerprints of the names, with where they came from, in"
  else
    echo "$2keeps no text: only fingerprints of names, of addresses and of some runs"
    echo "$2of words, with where they came from, in"
  fi
  echo "$2memory, until about a day after the last command or until it restarts."
  if [ -n "$old_ver" ]; then
    echo "$2A restart, as in this upgrade, makes it forget what you typed before too,"
    echo "$2so in an open session it can ask about a name that you gave."
  fi
  echo "$2The log on this machine holds each name it stops at, and where it came from."
  if [ "$brings" -eq 1 ]; then
    echo "$2Each answer of an MCP server and each web search takes a moment longer,"
    echo "$2about 30 ms, and more after a very long answer."
  fi
  echo "$2If this sensor is connected to a dashboard, that gets the name of the"
  echo "$2rule, not the text, the package or the address."
}
# live_checks FIRST NEXT: about commands that change something that is running.
live_checks() {
  echo "$1$(mark "$old_lives")the sensor $(does "$how_live") a command that changes something"
  echo "$2that is running, such as terraform apply, kubectl apply, gh pr merge,"
  echo "$2ansible-playbook or an aws command that does more than read. It can't"
  echo "$2tell what is production, so this covers test accounts too."
  if [ "$how_packed" != off ]; then echo "$2It also looks into scripts and package.json entries that a command runs."; fi
  case "$how_live" in
    deny|record) echo "$2That is what your settings say for this rule." ;;
    *)
      echo "$2IF AN AGENT DEPLOYS WITH NOBODY THERE, as with claude -p or in a GitHub"
      echo "$2Action, these commands are refused."
      if [ "$how_live" = policy ]; then echo "$2Your organisation's policy can change that."
      else
        later "$old_lives" "$2"
        echo "$2To let it go on, set \"aiw.bash.live_change\": \"record\" under \"overrides\""
        echo "$2in \"rules\" in ~/.aiaiowe/sensor.json, then restart the sensor:"
        echo "$2$restart_cmd"
        if [ -n "$old_ver" ] && [ "$old_lives" -eq 0 ]; then echo "$2With that line in the file, $old_ver does not start again."; fi
      fi
      later "$old_lives" "$2"
      echo "$2To stop the question for a test account or cluster, name it yourself:"
      echo "$2aiaiowe-sensor targets trust profile:NAME. That is kept in"
      echo "$2~/.aiaiowe/known_targets.json, on this machine"
      echo "$2The question can name your current cluster or AWS profile, and the agent"
      echo "$2sees that too." ;;
  esac
  echo "$2To see what such a command would reach, the sensor reads the names and"
  echo "$2addresses in the file that kubectl uses."
  if [ "$then_sends" = program ]; then
    echo "$2Its program passes KUBECONFIG, HELM_KUBECONTEXT and AWS_PROFILE to it, on"
    echo "$2this machine only."
  else echo "$2Claude Code's settings do not tell it which file that is, so clusters on"
    echo "$2this machine count as well."; fi
  if [ -n "$old_ver" ] && [ "$old_lives" -eq 0 ]; then
    echo "$2Also: terraform plan -destroy no longer asks, as it changes nothing. npx"
    echo "$2cdk destroy now asks, as cdk destroy does, and so do helm un and helm del,"
    echo "$2which are short for helm uninstall."
  fi
  echo "$2If this sensor is connected to a dashboard, that gets the name of the rule,"
  echo "$2not the command or what it would reach."
  if [ "$how_live" = policy ]; then echo "$2More: $docs/live-changes.md"
  else echo "$2How to turn it off: $docs/live-changes.md"; fi
  echo "$1$(mark "$old_lives")when the sensor blocks a command, the agent tells you in two to four"
  echo "$2sentences what could have happened."
}
# box_checks FIRST NEXT: about Claude Code's own sandbox.
box_checks() {
  echo "$1$(mark "$old_boxes")if you use Claude Code's own sandbox, the sensor $(does "$how_box")"
  echo "$2each command that wants to run outside it, also if it cannot tell whether"
  echo "$2the sandbox is on, as for a project in Documents on a Mac."
  case "$how_box" in
    deny|record) echo "$2That is what your settings say for this rule." ;;
    *) if [ "$how_box" = policy ]; then echo "$2Your organisation's policy can change that."; fi
       echo "$2In that question our reason stands where the agent's description of the"
       echo "$2command would. The command itself stays as it is." ;;
  esac
  case "$how_loose" in
    off|record) echo "$2It does not ask about projects that loosen it, as your settings say." ;;
    *) echo "$2It asks once about each project whose settings loosen it. Until you say"
       echo "$2yes, every command and web fetch in that project asks."
       later "$old_boxes" "$2"
       echo "$2To say yes ahead:"
       echo "$2aiaiowe-sensor project check DIR, then aiaiowe-sensor project trust DIR" ;;
  esac
  echo "$2A host that a command asks the sandbox to open counts like a host in the"
  echo "$2command itself: a new one is a question, also with the sandbox off, unless"
  echo "$2you changed that rule. In auto mode it asks each time. To accept a host"
  echo "$2for good: aiaiowe-sensor hosts trust HOST"
  echo "$2Where nobody can answer, as with claude -p, what it asks about is refused."
  echo "$2\"aiaiowe-sensor check\" shows whether the sandbox is on. The sensor does"
  echo "$2not turn it on or off."
  echo "$2If this sensor is connected to a dashboard, that also gets whether the"
  echo "$2sandbox was on for a command, whether the command asked to leave it, and"
  echo "$2what kind of setting loosens it, yours or the project's, also with the"
  echo "$2questions turned off."
  if [ "$how_box" = policy ]; then echo "$2More: $docs/sandbox.md"
  else echo "$2How to turn them off: $docs/sandbox.md"; fi
}
# image_news FIRST NEXT: the same in short, for a person who upgrades.
image_news() {
  if [ "$feed_off" -eq 1 ]; then
    echo "$1NEW: checks of Dockerfiles and of Linux packages. They need the list of"
    echo "$2known-bad hosts and packages, which is off. A list that was downloaded"
    echo "$2earlier is still used"
  else
    if [ "$how_images" = off ]; then echo "$1NEW: the sensor compares Dockerfiles that the agent writes with the list"
      echo "$2of known-bad packages. The check of old base images is off, as you set it"
    else echo "$1NEW: the sensor reads the Dockerfiles that the agent writes. A base image"
      echo "$2without security fixes goes back to the agent once, then you decide"
    fi
    echo "$1NEW: it checks the packages in a Dockerfile, and Linux packages that a"
    echo "$2command installs, for known backdoors, and the addresses in a Dockerfile."
    echo "$2You are asked about a bad one, or it is refused if the list says so"
  fi
  echo "$1NEW: it $(does "$how_packed") JavaScript that an obfuscator has"
  echo "$2scrambled, before a command runs it"
  echo "$1NEW: it asks before the agent writes a file that starts a command when a"
  echo "$2project is opened, or the hooks or settings of another coding agent. It"
  echo "$2also asks if it cannot see what goes into such a file, as with a download"
  echo "$2or a link. If your settings change this rule, that counts"
  echo "$1NEW: a file that curl, wget or a similar tool saves counts as written by"
  echo "$2the agent, for every rule about files. If a path leads through a link,"
  echo "$2the file behind the link counts"
  echo "$1Where nobody can answer, as with claude -p, each of these questions is a"
  echo "$2refusal. Only an old base image passes then"
  if [ "$hears" -eq 1 ]; then
    echo "$1NEW: the log on this machine shows which questions you said yes to. For"
    echo "$2that, Claude Code tells the sensor about every change that the agent makes"
    echo "$2to a file, with the text of the whole file before the change"
  else
    echo "$1NEW: the log on this machine shows which questions about a command you"
    echo "$2said yes to, if Claude Code reports them"
  fi
  if [ "$yes" -eq 0 ]; then echo "$1For the details of these, and how to change them, choose w below"
  else
    echo "$1The details, and how to change them: $docs/dockerfiles.md"
    echo "$2for Dockerfiles, packages and the log, $docs/detection.md for the rest"
  fi
}
# image_checks FIRST NEXT: what a release adds, with the reasons.
image_checks() {
  if [ "$feed_off" -eq 1 ]; then
    echo "$1$(mark "$old_images")the sensor can check Dockerfiles that the agent writes, and Linux"
    echo "$2packages that a command installs. For that it needs the list of"
    echo "$2known-bad hosts and packages, which is off. Only a list that was"
    echo "$2downloaded earlier is still used. See $docs/dockerfiles.md"
  else feed_checks "$1" "$2"; fi
  echo "$1$(mark "$old_images")the sensor $(does "$how_packed") JavaScript that an obfuscator has"
  echo "$2scrambled, before a command runs it. Nobody can tell by reading it what"
  echo "$2it does."
  about_rule "$how_packed" "$2" 'Scrambled code'
  echo "$1$(mark "$old_images")the sensor asks you before the agent writes a file that starts a command"
  echo "$2when a project is opened in an editor, or that sets the hooks, MCP servers"
  echo "$2or settings of another coding agent, such as Cursor or Codex. It also asks"
  echo "$2if it cannot see what goes into such a file, as with a download or a link."
  echo "$2It counts a file that curl, wget or a similar tool downloads as written,"
  echo "$2and the file behind a link as the one that is written, for every rule"
  echo "$2about files."
  echo "$2If your settings change these rules, they count here too. To change it,"
  echo "$2see \"Files that start something when a project is opened\" in"
  echo "$2$docs/detection.md"
  answer_log "$1" "$2" "$old_images"
}
# feed_checks FIRST NEXT: those of them that compare with the list.
feed_checks() {
  echo "$1$(mark "$old_images")the sensor reads a Dockerfile that the agent writes. If a base image"
  echo "$2gets no more security fixes, the file goes back to the agent once. If it"
  echo "$2still wants that image, you see its reason and decide. Where nobody can"
  echo "$2answer, it passes then."
  case "$how_images" in
    off) echo "$2That is off, as your settings say." ;;
    policy) echo "$2Your organisation's policy keeps that on." ;;
    *) echo "$2To turn it off, see $docs/dockerfiles.md" ;;
  esac
  echo "$1$(mark "$old_images")the sensor compares packages and addresses in such a file, and Linux"
  echo "$2packages that a command installs, with the list of known-bad ones. It"
  echo "$2asks you about a bad one, or refuses it if the list says so. For Linux"
  echo "$2packages it only asks. Where nobody can answer, such a file or command"
  echo "$2is refused. It also finds a package behind another command, such as"
  echo "$2timeout, and asks if a file is too long to read in full. If only the"
  echo "$2package list is out of date, the command goes back to the agent, to fetch"
  echo "$2the list first. If it tries again without that, you are asked, and where"
  echo "$2nobody can answer it is refused. To change this:"
  echo "$2$docs/dockerfiles.md"
}
# answer_log FIRST NEXT OLD: what the log says about your answers. OLD is 1 if
# that is not new.
answer_log() {
  if [ "$hears" -eq 1 ]; then
    echo "$1$(mark "$3")the log on this machine shows which of the sensor's questions about a"
    echo "$2command, a file or a web page you said yes to. For that, Claude Code also"
    echo "$2tells the sensor when it asks you about a file, and reports every change"
    echo "$2that the agent makes to a file, with the text of the whole file before"
    echo "$2the change. From this report the sensor keeps only your yes. The log"
    echo "$2already holds what the agent writes, as it holds every tool call."
  else
    echo "$1$(mark "$3")the log on this machine shows which of the sensor's questions about a"
    echo "$2command you said yes to, if Claude Code reports them. Your Claude Code"
    echo "$2settings do not report a yes about a file, so it is not logged, and you"
    echo "$2can be asked about the same base image again. To change that, merge"
    echo "$2~/.aiaiowe/managed-settings.json into them."
  fi
  echo "$2The log is ~/.aiaiowe/evidence.jsonl. It stays on this machine and lets"
  echo "$2you see later what you allowed. This part has no switch of its own."
}
older_checks() {
  if [ "$how_poses" = off ]; then
    echo "$1$(mark "$old_poses")the sensor can refuse words by the agent that look like a notice from"
    echo "$2AIAIOWE. That is off for questions, plans and commands, as your settings say"
  else
    echo "$1$(mark "$old_poses")if the agent's words look like a notice from AIAIOWE, the sensor"
    echo "$2refuses the question, plan or command, and asks the agent to use its own"
    echo "$2words, so that you can tell who is asking."
    if [ "$then_reads" -eq 1 ]; then echo "$2A reply like that goes back once."; fi
    echo "$2To turn it off for questions, plans and commands:"
    echo "$2$poses_off"
  fi
  echo "$1$(mark "$old_poses")the sensor $(does "$how_packed") a command that runs a script which is"
  echo "$2mostly encoded text or one long list, and can run text as code or start a"
  echo "$2program. Such a script does not show what it does."
  about_rule "$how_packed" "$2" 'Packed scripts'
  echo "$1$(mark "$old_poses")the sensor $(does "$how_links") common commands that send a mail or"
  echo "$2message as you, or open a link that starts another app: for mail, chat,"
  echo "$2calls or automation, an app installer or a code editor."
  about_rule "$how_links" "$2" 'Mails, messages and links'
}
# does STATE: in words.
does() {
  case "$1" in
    deny) echo 'refuses' ;;
    record) echo 'only records' ;;
    off) echo 'can ask you about' ;;
    *) echo 'asks you about' ;;
  esac
}
# like_ours NEXT: what else stops a message of a project thread.
like_ours() {
  if [ "$poses" -eq 1 ]; then echo "$1A message that looks like a notice from AIAIOWE is stopped once too."; fi
}
# about_rule STATE NEXT PART: why it does that, and which part of the guide
# says how to change it.
about_rule() {
  case "$1" in
    deny|record) echo "$2That is what your settings say for this rule." ;;
    off) echo "$2That is off, as your settings say." ;;
    policy) echo "$2Your organisation's policy can change that." ;;
    *) echo "$2It asks each time." ;;
  esac
  echo "$2To change it, see \"$3\" in"
  echo "$2$docs/detection.md"
}
# gone_checks FIRST NEXT: what a version we go back to cannot do.
gone_checks() {
  if [ "$poses" -eq 0 ] && [ "$old_poses" -eq 1 ]; then
    echo "$1$ver cannot refuse words that look like a notice from AIAIOWE,"
    echo "$2or ask about scripts that are mostly encoded text, or before a command"
    echo "$2sends a mail or opens a link for another app"
  fi
  if [ "$images" -eq 0 ] && [ "$old_images" -eq 1 ]; then
    echo "$1$ver does not read Dockerfiles or compare Linux packages with the"
    echo "$2list, and its log does not show which questions you said yes to,"
    echo "$2except for new hosts and project settings"
    echo "$1$ver does not ask about scrambled JavaScript, or about files that"
    echo "$2start a command when a project is opened, and settings of other coding"
    echo "$2agents. It does not count a file that curl or wget downloads as written,"
    echo "$2judge the file behind a link, or find a package behind another command,"
    echo "$2such as timeout"
  fi
  if [ "$boxes" -eq 0 ] && [ "$old_boxes" -eq 1 ]; then
    echo "$1$ver does not ask when a command leaves Claude Code's own sandbox, or"
    echo "$2when a project's settings loosen it. It does not check the hosts that a"
    echo "$2command asks that sandbox to open"
  fi
  if [ "$lives" -eq 0 ] && [ "$old_lives" -eq 1 ]; then
    echo "$1$ver does not ask before a command changes something that is running,"
    echo "$2such as terraform apply. It still asks about terraform destroy"
  elif [ -n "$old_ver" ] && ! before_17 "$old_ver" && before_17 "$ver"; then
    echo "$1$ver gives no tip on ssh -A, and reads fewer ways to write a"
    echo "$2command"
  fi
  if [ -n "$old_ver" ] && ! before_18_1 "$old_ver" && before_18_1 "$ver"; then
    echo "$1$ver does not refuse a command that copies or reads a whole folder"
    echo "$2of keys or logins, such as tar cz ~/.ssh"
  fi
  if [ -n "$old_ver" ] && ! before_19 "$old_ver" && before_19 "$ver"; then
    echo "$1$ver does not refuse code that runs what arrives over a connection, or"
    echo "$2a file that was just decoded. It asks about fewer ways to weaken this"
    echo "$2computer's protection, to start something by itself, to give admin"
    echo "$2rights, and to read credentials. It does not ask before a command"
    echo "$2deletes a file of the system or its logs, lets others in from outside,"
    echo "$2changes the proxy or DNS server, or shows a window that asks for a"
    echo "$2password"
  fi
  if [ -n "$old_ver" ] && ! before_19 "$old_ver" && before_19 "$ver"; then
    echo "$1$ver does not check packages in files such as package.json or a lockfile"
  fi
  if [ -n "$old_ver" ] && ! before_20 "$old_ver" && before_20 "$ver"; then
    echo "$1$ver refuses fewer commands that could use ~/.ssh/config to open a key,"
    echo "$2and refuses some that only read it. It does not note when an agent"
    echo "$2repeats itself"
  fi
  if [ -n "$old_ver" ] && ! before_21 "$old_ver" && before_21 "$ver"; then
    echo "$1$ver lets a tool server (MCP) that a project defines pass if you"
    echo "$2approved another one of that name. It does not read commands that the"
    echo "$2agent sends to a tool server, or note what goes from one to another"
  fi
  if [ -n "$old_ver" ] && ! before_22 "$old_ver" && before_22 "$ver"; then
    echo "$1$ver refuses git clean of your home folder in fewer forms, and asks"
    echo "$2about harmless git settings such as core.editor=true"
  fi
  if [ -n "$old_ver" ] && ! before_23 "$old_ver" && before_23 "$ver"; then
    echo "$1$ver does not look at the folder that env -C, sudo -D or systemd-run"
    echo "$2names for a command, does not check a command behind short options in"
    echo "$2one word, such as sudo -nu NAME, and can ask about a push because of"
    echo "$2the git plugin of Oh My Zsh"
  fi
  if [ "$owners" -eq 0 ] && [ "$old_owners" -eq 1 ]; then
    echo "$1$ver does not ask before code goes to a new owner, as with git push. It"
    echo "$2forgets the owners that you approved when it next saves its list of hosts"
    echo "$1IF YOUR ORGANISATION'S POLICY NAMES OWNERS under egress_allow, such as"
    echo "$2github.com/acme, $ver refuses that whole policy when it starts. It then"
    echo "$2runs on this machine's own settings alone. Ask your organisation first"
  fi
  if [ "$pushes" -eq 0 ] && [ "$old_pushes" -eq 1 ]; then
    echo "$1$ver does not look for keys and passwords in what a git push sends"
    echo "$1IF YOUR ORGANISATION'S POLICY SETS aiw.secret.in_push, $ver refuses that"
    echo "$2whole policy when it starts. It then runs on this machine's own settings"
    echo "$2alone. Ask your organisation first"
  fi
  if [ "$outsides" -eq 0 ] && [ "$old_outsides" -eq 1 ]; then
    echo "$1$ver does not ask before a command uses a package or repository that"
    echo "$2only text from outside has named"
    echo "$1IF YOUR ORGANISATION'S POLICY SETS aiw.bash.command_origin, $ver refuses"
    echo "$2that whole policy when it starts. It then runs on this machine's own"
    echo "$2settings alone. Ask your organisation first"
  fi
}
# about_vars FIRST NEXT: variables that could stop or bend that program.
full=0
about_vars() {
  echo "$1$(if [ -n "$old_ver" ]; then printf 'NEW: '; fi)a project can no longer set GOMAXPROCS, GOMEMLIMIT or GODEBUG for"
  echo "$2Claude Code and what it starts, because some values stop the checks."
  echo "$2The value you use now is kept, unless it could stop the checks. To"
  echo "$2change it later: pinned_env in ~/.aiaiowe/sensor.json, then run this again"
  if [ "$goos" = darwin ]; then
    echo "$2Five macOS variables that load a library into a program (DYLD_...) are"
    echo "$2empty there. If you need one, set it in the script that needs it:"
    echo "$2$docs/project-settings.md"
  fi
}
# about_sends FIRST NEXT: how Claude Code reaches the sensor, if that changes or
# if its own sandbox can cut it off.
about_sends() {
  case "$now_sends:$then_sends" in
    itself:program)
      echo "$1NEW: Claude Code starts the sensor's program for each check, where it"
      echo "$2used to call the sensor itself. The checks then also work with Claude"
      echo "$2Code's own sandbox on. Until now it cut them off: every command was"
      echo "$2refused, and file reads and edits, prompts and replies were not checked"
      echo "$2Each check takes about 15 ms. Other users of this machine can see that"
      echo "$2one ran, but not what it was about"
      echo "$2Open Claude Code sessions keep the old way until you restart them"
      if [ "$full" -eq 0 ]; then about_vars "$1" "$2"; fi ;;
    :program)
      if [ "$full" -eq 1 ]; then echo "$1Claude Code starts the sensor's program for each check"; fi ;;
    program:itself)
      echo "$1that version's checks do not work with Claude Code's own sandbox on:"
      echo "$2every command is refused, and file reads and edits, prompts and replies"
      echo "$2are not checked"
      echo "$2Restart open Claude Code sessions afterwards. Until then they refuse every"
      echo "$2command, prompt and file read, because $ver cannot answer them" ;;
    itself:itself)
      if ! can_send "$next_bin"; then return 0; fi
      echo "$1Claude Code's settings, which are left alone, call the sensor in the old"
      echo "$2way. With Claude Code's own sandbox on, every command is refused, and file"
      echo "$2reads and edits, prompts and replies are not checked. To put it right,"
      if [ "$no_managed" -eq 1 ]; then echo "$2merge ~/.aiaiowe/managed-settings.json into them, or use -managed"
      else echo "$2merge ~/.aiaiowe/managed-settings.json into them, or use -replace-managed"; fi ;;
  esac
}
managed_new=no
if [ "$state" = none ] && [ "$no_managed" -eq 0 ]; then managed_new=yes; fi

feed_from=${was_feed:-https://feed.aiaiowe.uk/community/}
if [ -n "$was_live" ]; then feed_from="the live feed,
     $was_live
     or, if that fails, from $feed_from"; fi
feed_off=0
if [ "$feed" = off ]; then feed_off=1 feed_plan='off, because you chose -no-feed'
elif [ "$rollback" -eq 1 ] && [ -z "$was_feed" ]; then feed_off=1 feed_plan='as now: off'
elif [ -n "$was_feed" ]; then feed_plan="as now: every 15 minutes from $feed_from"
else feed_plan="NEW: every 15 minutes from $feed_from"; fi

if [ -n "$old_ver" ] && [ "$old_ver" != "$ver" ]; then undo_with="To undo it:     $me -rollback"
elif [ -n "$old_ver" ]; then undo_with="To remove it:   $unme"
else undo_with="To undo it:     $unme"; fi

# Only a machine that has the sensor feels the restart.
restart_costs='for a second or two, Claude Code refuses commands'
question='Go ahead?'
if [ -n "$old_ver" ]; then question='Go ahead, and restart the sensor now?'; fi

# every_count: the weekly count, for the whole list.
every_count() {
  cat <<EOF

6. Weekly count of installs
     $count_plan
EOF
  if [ "$then_count" = none ]; then return 0; fi
  if [ "$count" = off ] || [ "$count_plan" = off ]; then
    echo "   Nothing is sent. To let us count this install: $me -count"
    if [ "$count" = off ]; then echo "   $(shown "$lib/no-count") keeps it off, also after"; echo "   an upgrade, for everybody on this machine"; fi
    return 0
  fi
  cat <<EOF
     One request to https://metrics.aiaiowe.uk/v1/count, never in the first 24
     hours. It holds the sensor's version, macOS or Linux, the kind of
     processor, and in four steps how long ago you installed it. No name, no
     ID. If the server does not take it, it is sent again, at most twice.
   Why: so that we know how many people use the sensor, and which versions.
   As with any request, our server sees your address on the internet. It keeps
   it in memory for up to an hour and does not write it down. With it, we could
   link the request to a dashboard account. We do not, but you have to trust us
   on that: $docs/count.md
   To see what it sends: aiaiowe-sensor count
   Each request is written down in $(shown "$HOME/.aiaiowe/count.log")
   To leave it out now: $me -no-count
   To turn it off later, at once: sudo touch $(shown "$lib/no-count")
EOF
  if [ "$count_new" -eq 1 ] && [ -e "$lib/no-count" ]; then echo "     That file is there now. -count removes it."; echo "     It is for everybody on this machine: others who had the count on are"; echo "     counted again."; fi
}

# every_file: the whole list, with the reasons.
every_file() {
  cat <<EOF

This will $doing. What changes, and why:

1. The sensor program (needs your password)
     $(shown "$bin")
       $(new_or "$bin" 'replaced')
     $(shown "$lib")/
       its launcher, its uninstaller, and the version it replaces
EOF
  if [ "$want_helper" -eq 1 ]; then cat <<EOF
     $(shown "$helper")
       $(new_or "$helper" 'replaced'): gives Claude Code its settings (-policy-helper)
EOF
  fi
  if [ -n "$brew" ]; then cat <<EOF
     $(shown "$brew_note")
       a note, so that "brew uninstall" shows you that the sensor still runs
EOF
  fi
  cat <<EOF
   Why: root owns the program, so a coding agent that runs as you cannot
   change it.

2. A background service that runs as you
     $(shown "$service")
       $(new_or "$service" 'rewritten'), and the sensor is restarted
   Why: the sensor has to be running to check what Claude Code does.

3. The sensor's own folder: its settings, keys and log of checks
     $(shown "$HOME/.aiaiowe")/
       $(if [ -e "$cfg" ]; then echo 'your settings, keys and log are kept'; else echo 'new folder'; fi)
EOF
  if [ -n "$code" ]; then cat <<EOF
       -code connects it to $url, which then gets
       usage figures, never your prompts or code (docs/schema.md)
EOF
  fi
  cat <<EOF
   Why: it runs from here.

4. Download: a list of known-bad hosts and packages
     $feed_plan
EOF
  if [ "$feed_off" -eq 1 ]; then cat <<EOF
   The sensor still checks each command with its built-in rules.
   To turn the download on: $me -feed
EOF
  else cat <<EOF
   Why: the sensor warns you, or blocks, when a command uses one of them.
   The list is signed, and compared on this machine. The download says nothing
   about you or your work; as with any download, the server sees your address
   on the internet.
   To turn it off, now or later: $me -no-feed
EOF
  fi
  cat <<EOF

5. Connection: a check of Anthropic's own addresses
     every 15 minutes, unless your settings turn it off
   Why: to see that they are genuine and that nobody sits in between.
   It sends no prompt, code or key.
   To turn it off: "disabled": true under "endpoint" in
     $(shown "$cfg")
EOF
  every_count
  cat <<EOF

7. One line in your own Claude Code settings: a token
     $(shown "$user_settings")
       $(new_or "$user_settings" 'your other settings are kept')
   Why: the sensor answers only a Claude Code that sends this token.

8. Claude Code's managed settings (needs your password)
     $(shown "$managed_path")
       $managed_plan
   Why: this file sends each tool call, what tools bring back and each
   prompt to the sensor, and usage figures too.$(if [ "$managed_change" != no ]; then printf '\n   Restart open Claude Code sessions afterwards: they read it when they start.'; fi)
EOF
  if [ "$then_reads" -eq 1 ]; then cat <<EOF
   Replies: Claude Code also sends each finished reply. The sensor looks for
   commands and links that you could not read, such as a line of %20 and %0A.
   It sends such a reply back to the agent once, to be written out, and warns
   you if the next one is no better. Replies stay on this machine. The log
   keeps why a reply was sent back, not its text.
   To turn it off: $replies_off
EOF
  elif [ "$now_reads" -eq 1 ]; then echo "   Replies: Claude Code no longer sends finished replies to the sensor."
  else about_merge
  fi
  if [ "$poses" -eq 1 ]; then echo "   The sensor also checks:"; checks '   - ' '     '; fi
  gone_checks '   Checks: ' '     '
  cat <<EOF
   With it in place, Claude Code:
     - refuses shell, web and MCP calls if the sensor is not running
     - ignores hooks and a status line from your own settings, projects and
       plugins, so that nothing can stand in for the checks. /goal needs such
       hooks, so it stops working too
     - takes CLAUDE_CODE_SHELL_PREFIX, CLAUDE_CODE_SHELL and BASH_ENV from this
       file, so that a project cannot put its own program under every command.
       A full path you use now is kept, in ~/.aiaiowe/sensor.json
EOF
  if [ "$then_sends" = program ]; then cat <<EOF
     - takes GOMAXPROCS, GOMEMLIMIT and GODEBUG from it too, because some values
       stop the checks. The value you use now is kept in the same way, unless it
       could stop them. To change it later: pinned_env in that file, then run
       this again. Go programs that Claude Code starts see these values as well
EOF
  fi
  echo '   Claude Code reads this file only from this place, so we cannot move it.'
  if [ "$then_sends" = program ] && [ "$goos" = darwin ]; then cat <<EOF
   Claude Code also gets five macOS variables that load a library into a program
   (DYLD_...) as empty, so that a project cannot put one into the checks. The
   programs it starts see them empty too. If you need one, set it in the script
   that needs it: $docs/project-settings.md
EOF
  fi
  full=1
  about_sends '   ' '   '
  if [ "$outsides" -eq 1 ] && [ "$old_outsides" -eq 1 ] && [ "$brings" -eq 1 ] && [ "$now_brings" -eq 0 ]; then brings_news '   ' '   '
  elif [ "$how_outside" = off ] && [ "$brings" -eq 0 ] && [ "$now_brings" -eq 1 ]; then brings_less '   ' '   '; fi
  full=0
  if [ -n "$chat_plan" ]; then cat <<EOF

9. Project chat: lets threads of a Claude project send you messages
     $chat_plan
   Why: such a thread writes to you through a tool server called hearthbot,
   and the sensor refuses tool servers that it does not know.
   If you allow it, what such a thread writes goes to your project at
   claude.ai. All tools of the server that was added when Claude started are
   let through, as dynamic:hearthbot, but not a server of that name that a
   project's own files bring along.
EOF
    if [ "$posts" -eq 1 ]; then cat <<EOF
   A message from such a thread that you could not read is stopped once, so
   that it is explained. The log keeps these messages in full, as it keeps
   every tool call.
EOF
      like_ours '   '
    fi
    cat <<EOF
   A yes is kept under "mcp_approved" in $(shown "$cfg"),
   a no in $(shown "$lib/no-project-chat")
   To change it later: $me -project-chat, or -no-project-chat
EOF
  fi
  cat <<EOF

While the sensor restarts, $restart_costs.
EOF
}

# what_you_notice: said before Claude Code is connected for the first time.
what_you_notice() {
  cat <<EOF

What you will notice in Claude Code:
EOF
  if [ "$then_reads" -eq 1 ]; then cat <<EOF
  -  if a reply asks you to paste or click something you could not read, the
     sensor sends it back once, so that the agent explains it. It reads replies
     on this machine only, and its log keeps the reason, not the text.
     To turn it off: $replies_off
EOF
  fi
  checks '  -  ' '     '
  cat <<EOF
  -  your own hooks, plugin hooks and status line stop working, and so does /goal
  -  if the sensor is not running, shell, web and MCP calls are refused
EOF
  if [ "$then_sends" = program ]; then
    echo "  -  each check starts the sensor's program, which takes about 15 ms"
    about_vars '  -  ' '     '
  fi
}

# ask_about_chat: the only question whose usual answer is no, because a yes
# lets something through. It says what to press, and leaves the rest to [w]hy.
ask_about_chat() {
  cat <<EOF

One question: do you use Claude projects on this computer?
A Claude project is a chat at claude.ai where Claude splits the work into
threads. A folder with your code is not one.

  No, or never heard of it:  press Enter. The sensor checks the same either way.
  Yes:                       press y. Threads that run on this computer can then
                             send you messages. With a no, they can't.

You are not asked again. To change it later:
  $me -project-chat
  $me -no-project-chat

EOF
  while :; do
    printf 'Do you use Claude projects here? [y]es, [N]o, or [w]hy: '
    read -r answer || answer=n
    case "$answer" in
      [Yy]|[Yy][Ee][Ss]) chat=on; break ;;
      ''|[Nn]|[Nn][Oo]) chat=off; break ;;
      [Ww]|[Ww][Hh][Yy]|'?') why_chat ;;
      *) echo 'Press y, n or w. Enter alone means no.' ;;
    esac
  done
  echo
}

# why_chat: how it works, for a person who asks.
why_chat() {
  cat <<EOF

Why you are asked: a thread writes to you through a tool called hearthbot, and
the sensor refuses tools that it does not know. Without a yes, a thread on this
computer can't even tell you that it is stuck.

What a yes allows: all tools of the hearthbot server that was added when Claude
started, but not of one with that name in a project's own files. What a thread
writes goes to your project at claude.ai.

EOF
  if [ "$posts" -eq 1 ]; then cat <<EOF
The sensor's log on this computer keeps these messages in full. One that you
could not read is stopped once, so that it is explained.
EOF
  like_ours ''
  echo
  fi
}

# short_first: the list for a machine without the sensor.
short_first() {
  cat <<EOF
It checks each command Claude Code wants to run, the scripts those commands run,
and the Claude Code settings that a project brings along. It stops the dangerous
ones and asks you about the doubtful ones.

This will:
  1  put the sensor in /usr/local, owned by root, so an agent cannot change it
  2  keep it running in the background, as you
  3  $(if [ -e "$cfg" ]; then echo 'use the settings, keys and log you already have in ~/.aiaiowe'; else echo 'keep its settings, keys and log in ~/.aiaiowe'; fi)
EOF
  if [ "$feed" = off ]; then echo "  4  download no list of known-bad hosts, because you chose -no-feed"
  else cat <<EOF
  4  download a signed list of known-bad hosts every 15 minutes
     (our server sees your internet address, nothing about your work)
EOF
  fi
  if [ "$no_managed" -eq 1 ]; then echo "  5  put its token in ~/.claude/settings.json; you connect Claude Code (-no-managed)"
  elif [ "$managed_change" = no ] && [ "$state" != plain ] && [ "$state" != helper ]; then cat <<EOF
  5  put its token in ~/.claude/settings.json. It leaves this file alone, because
     somebody else wrote or edited it, so you connect Claude Code by hand:
     $(shown "$managed_path")
EOF
  else cat <<EOF
  5  connect Claude Code to it, in ~/.claude/settings.json and
     $(shown "$managed_path")
     Restart open Claude Code sessions afterwards
EOF
  fi
  if [ -n "$code" ]; then cat <<EOF
  6  send usage figures to your dashboard at $url,
     never your prompts or code
EOF
  fi
  item=6
  [ -z "$code" ] || item=7
  if [ "$count_new" -eq 1 ] || [ "$count_plan" = 'on, as now' ]; then
    printf '  %s  ' "$item"; count_words
    item=$((item + 1))
  elif [ "$count" = off ]; then
    echo "  $item  not count this install, because you chose -no-count. That holds for"
    echo "     everybody on this machine, also after an upgrade"
    item=$((item + 1))
  fi
  if [ -n "$chat_plan" ]; then echo "  $item  project chat: $chat_plan"; about_posts; fi
  about_merge
  if [ "$then_sends" = itself ]; then about_sends '  -  ' '     '; fi
  if [ "$managed_new" = yes ]; then what_you_notice; else checks '  -  ' '     '; fi
}

# about_merge: for a person who connects Claude Code by hand.
about_merge() {
  if [ "$managed_change" = no ] && [ "$then_reads" -eq 0 ] && [ "$posts" -eq 1 ]; then case "$no_managed:$state" in
    1:*|*:edited|*:foreign) cat <<EOF
  -  if you connect Claude Code by hand: ~/.aiaiowe/managed-settings.json also
     sends the agent's finished replies to the sensor. One that asks you to
     paste or click something you could not read goes back once, so that the
     agent explains it. Replies stay on this machine, and the log keeps the
     reason, not the text.
     To turn it off: $replies_off
EOF
  esac; fi
}

# about_posts: for a person who allows project chat with an option.
about_posts() {
  if [ "$posts" -eq 0 ] || [ "$chat" != on ]; then return 0; fi
  cat <<EOF
     A message from such a thread that you could not read is stopped once, so
     that it is explained. The log keeps these messages in full
EOF
  like_ours '     '
}

# about_replies: what changes about replies and messages of project threads.
about_replies() {
  if [ "$new_replies" -eq 1 ] && [ "$managed_new" = yes ]; then : # what_you_notice says it
  elif [ "$new_replies" -eq 1 ]; then cat <<EOF
  -  NEW: the sensor also reads the agent's finished replies. If one asks you to
     paste or click something you could not read, it goes back once, so that the
     agent explains it. Replies stay on this machine, and the log keeps the
     reason, not the text.
     To turn it off: $replies_off
EOF
  elif [ "$now_reads" -eq 1 ] && [ "$then_reads" -eq 0 ]; then
    if [ "$rollback" -eq 1 ]; then cat <<EOF
  -  finished replies are no longer checked, because $ver cannot do that.
     A later upgrade brings the check back
EOF
    else echo "  -  finished replies are no longer checked, as your settings say"; fi
  fi
  if [ "$new_posts" -eq 0 ]; then return 0; fi
  case "$was_chat:$chat" in
    *:off|no:|none:*) ;;
    *) cat <<EOF
  -  NEW: a message from a thread of a Claude project that you could not read is
     stopped once, so that it is explained. The log keeps these messages in
     full, as it keeps every tool call.
     To turn it off: $(if [ "$new_replies" -eq 1 ] && [ "$managed_new" = no ]; then echo 'as above'; else echo "$replies_off"; fi)
EOF
    like_ours '     '
  esac
}

# about_checks: which of the checks above are new, or go away.
about_checks() {
  if [ -z "$old_ver" ]; then return 0; fi
  if before_16 "$old_ver" && ! before_16 "$ver"; then cat <<'EOF'
  -  NEW: more commands are refused: mkswap, mke2fs and sfdisk on a disk, cp,
     mv, install or > onto one, more forms of a fork bomb and a reverse shell,
     and code that writes to ~/.aiaiowe
  -  NEW: aiaiowe-sensor watch shows live what your Claude sessions do, and
     aiaiowe-sensor check lists what was blocked and what was let through
EOF
  fi
  if before_17 "$old_ver" && ! before_17 "$ver" && [ "$managed_new" = no ]; then tip_checks '  -  ' '     '; fi
  if before_18_1 "$old_ver" && ! before_18_1 "$ver" && [ "$managed_new" = no ]; then folder_checks '  -  ' '     '; fi
  if before_19 "$old_ver" && ! before_19 "$ver" && [ "$managed_new" = no ]; then weaker_checks '  -  ' '     '; fi
  if before_20 "$old_ver" && ! before_20 "$ver" && [ "$managed_new" = no ]; then config_checks '  -  ' '     '; fi
  # Else what_you_notice says it.
  if [ "$managed_new" = no ]; then
    if [ "$poses" -eq 1 ] && [ "$old_poses" -eq 0 ]; then older_checks '  -  ' '     '; fi
    if [ "$images" -eq 1 ] && [ "$old_images" -eq 0 ]; then image_news '  -  ' '     '
    elif [ "$images" -eq 1 ] && [ "$hears" -eq 1 ] && [ "$now_hears" -eq 0 ]; then answer_log '  -  ' '     ' 0; fi
    if [ "$boxes" -eq 1 ] && [ "$old_boxes" -eq 0 ]; then box_checks '  -  ' '     '; fi
    if [ "$lives" -eq 1 ] && [ "$old_lives" -eq 0 ]; then live_checks '  -  ' '     '; fi
    if [ "$owners" -eq 1 ] && [ "$old_owners" -eq 0 ]; then owner_checks '  -  ' '     '; fi
    if [ "$pushes" -eq 1 ] && [ "$old_pushes" -eq 0 ]; then push_checks '  -  ' '     '; fi
    if before_19 "$old_ver" && ! before_19 "$ver"; then package_checks '  -  ' '     '; fi
    if before_21 "$old_ver" && ! before_21 "$ver"; then server_checks '  -  ' '     '; fi
    if before_22 "$old_ver" && ! before_22 "$ver"; then git_checks '  -  ' '     '; fi
    if before_23 "$old_ver" && ! before_23 "$ver"; then start_checks '  -  ' '     '; fi
    if [ "$outsides" -eq 1 ] && [ "$old_outsides" -eq 0 ]; then outside_checks '  -  ' '     '
    elif [ "$outsides" -eq 1 ] && [ "$brings" -eq 1 ] && [ "$now_brings" -eq 0 ]; then
      brings_news '  -  ' '     '
      outside_reads '     ' '     '
    elif [ "$how_outside" = off ] && [ "$brings" -eq 0 ] && [ "$now_brings" -eq 1 ]; then brings_less '  -  ' '     '
    fi
  fi
  gone_checks '  -  ' '     '
}

# short_change: the list for a move from one version to another.
short_change() {
  cat <<EOF

This will $doing:
  -  the program is replaced; $old_ver is kept
  -  the sensor restarts: $restart_costs
EOF
  if [ "$managed_new" = yes ]; then echo "  -  Claude Code is connected to it, in $(shown "$managed_path")"
  else case "$managed_change:$state" in
    no:edited) echo "  -  Claude Code's settings: left alone, because you edited them" ;;
    no:foreign) echo "  -  Claude Code's settings: left alone, because AIAIOWE did not write them" ;;
    no:*) if [ "$no_managed" -eq 1 ]; then echo "  -  Claude Code's settings: left alone (-no-managed)"; else echo "  -  Claude Code's settings: no change"; fi ;;
    maybe:*) echo "  -  Claude Code's settings: updated if this version needs it; the old file is kept."
       echo "     If they change, restart open Claude Code sessions afterwards" ;;
    *) echo "  -  Claude Code's settings: updated, and the old file is kept:"
       echo "     $(shown "$managed_path")"
       echo "     Restart open Claude Code sessions afterwards" ;;
  esac; fi
  if [ "$new_pins" -eq 1 ]; then cat <<EOF
  -  NEW: a project's own settings can no longer choose the shell for every
     command, and the sensor asks you once about others that choose what runs
     or where your conversation goes. A shell setting of your own is kept
EOF
  fi
  about_sends '  -  ' '     '
  about_replies
  about_checks
  if [ "$feed" = off ]; then echo "  -  downloads: none, because you chose -no-feed"
  elif [ -n "$was_live" ]; then echo "  -  downloads: as now, the live feed, with the community feed as fallback"
  elif [ -n "$was_feed" ]; then echo "  -  downloads: as now, the list of known-bad hosts"
  elif [ "$rollback" -eq 1 ]; then echo "  -  downloads: none, as now"
  else cat <<EOF
  -  NEW: it downloads a signed list of known-bad hosts every 15 minutes
     (our server sees your internet address, nothing about your work)
EOF
  fi
  if [ "$count_new" -eq 1 ]; then printf '  -  NEW: '; count_words
  elif [ "$then_count:$was_count" != none:none ]; then echo "  -  weekly count of installs: $count_plan"; fi
  if [ "$want_helper" -eq 1 ] && [ "$had_helper" -eq 0 ]; then echo "  -  NEW: $(shown "$helper") gives Claude Code its settings"; fi
  if [ -n "$code" ]; then echo "  -  -code: usage figures go to $url, never your prompts or code"; fi
  if [ -n "$chat_plan" ]; then echo "  -  project chat: $chat_plan"; fi
  about_merge
  if [ "$managed_new" = yes ]; then what_you_notice; fi
}

# short_repair: the same version again, with what is wrong, if anything.
short_repair() {
  echo
  if [ -s "$tmp/diffs" ]; then
    echo "$ver is installed already. This will put these right:"
    sed 's/^/  -  /' "$tmp/diffs"
  else
    echo "$ver is installed already, and nothing looks wrong. This will put every file back."
  fi
  if [ "$count_new" -eq 1 ]; then printf '  -  NEW: '; count_words; fi
  echo "The sensor restarts: $restart_costs."
  if [ "$managed_change" != no ]; then echo "Restart open Claude Code sessions afterwards."; fi
  about_sends '  -  ' '     '
  about_replies
  about_checks
  if [ -n "$chat_plan" ]; then echo "Project chat: $chat_plan"; about_posts; fi
  about_merge
  if [ "$managed_new" = yes ]; then what_you_notice; fi
}

footer() {
  cat <<EOF

$undo_with
Written down in $(shown "$record")

EOF
}

# same FILE FILE: both there, with the same bytes.
same() { [ -f "$1" ] && [ -f "$2" ] && cmp -s "$1" "$2"; }
# diffs: what is not as it should be when this version is already installed.
diffs() {
  same "$tmp/$sensor_file" "$bin" || echo "the program is not the released one: $(shown "$bin")"
  same "$tmp/$run_file" "$run" || echo "the launcher is missing or different: $(shown "$run")"
  same "$tmp/uninstall.sh" "$lib/uninstall.sh" || echo "the uninstaller is missing or different: $(shown "$lib/uninstall.sh")"
  if [ "$(cat "$lib/version" 2>/dev/null)" != "$ver" ] || [ "$left_brew" -eq 1 ] || { [ -n "$brew" ] && [ "$old_brew" != "$brew" ]; }; then echo "its notes on version and origin, in $(shown "$lib")/"; fi
  if [ -n "$brew" ] && [ ! -f "$brew_note" ]; then echo "the note for \"brew uninstall\" is missing: $(shown "$brew_note")"; fi
  if [ "$want_helper" -eq 1 ] && ! same "$tmp/$sensor_file" "$helper"; then echo "the policy helper is missing or different: $(shown "$helper")"; fi
  if [ "$managed_change" != no ]; then echo "Claude Code's managed settings are missing or different: $(shown "$managed_path")"; fi
  if [ "$asked_helper" -eq 1 ] && [ "$state" = edited ] && [ "$replace" -eq 0 ]; then echo "the policy helper was asked for, but the managed settings were edited by hand"; fi
  case "$managed" in
    0) [ -e "$lib/no-managed" ] || echo "remember -no-managed" ;;
    1) [ ! -e "$lib/no-managed" ] || echo "forget -no-managed" ;;
  esac
  if [ "$feed" = off ] && [ ! -e "$lib/no-feed" ]; then echo "remember -no-feed"; fi
  if [ "$feed" = on ] && [ -e "$lib/no-feed" ]; then echo "forget -no-feed"; fi
  if [ "$count" = off ] && [ ! -e "$lib/no-count" ]; then echo "remember -no-count"; fi
  if [ "$count" = on ] && [ -e "$lib/no-count" ]; then echo "forget -no-count"; fi
  if [ "$chat" = off ] && [ ! -e "$lib/no-project-chat" ]; then echo "remember -no-project-chat"; fi
  if ! AIAIOWE_FEED=$feed AIAIOWE_COUNT=$count_set AIAIOWE_PROJECT_CHAT=$chat "$tmp/$sensor_file" setup -check -sensor-path "$bin" -code "$code" -url "$url" 2>/dev/null; then
    echo "the sensor's own check of its setup did not run"
  fi
}

# checked: the sensor's test of itself. Only the test is shown, unless there
# is something to do. Status 2 means a version from before the check command.
covered=1
run_check() {
  # The output is captured, so say when it will reach a terminal and may be coloured.
  colour=0
  [ ! -t 1 ] || colour=1
  if CLICOLOR_FORCE=$colour "$bin" check -recent 0 -config "$cfg" > "$tmp/check" 2>&1; then
    echo
    sed -n "$1" "$tmp/check"
    echo
    # The label may carry a colour code.
    if grep -q 'Claude Code is not covered' "$tmp/check"; then covered=0; grep 'Claude Code is not covered' "$tmp/check"; fi
  elif [ $? -ne 2 ]; then
    covered=0
    printf '\n%s\n\n' "$(cat "$tmp/check")"
    echo "WARNING: the sensor did not pass its own check. See $REPO_URL/blob/v$ver/docs/upgrade.md" >&2
  fi
}

echo "$headline"
again=0
if [ "$rollback" -eq 0 ] && [ "$old_ver" = "$ver" ]; then
  again=1
  diffs > "$tmp/diffs"
  if [ ! -s "$tmp/diffs" ] && [ "$repair" -eq 0 ]; then
    echo
    echo "$ver is already running and every file is as it should be. Nothing was changed."
    if [ -n "$code" ]; then echo "It is already connected to a dashboard, so -code was not used."; fi
    case "$no_managed:$state" in
      1:*) echo "Claude Code's managed settings are left alone (-no-managed)." ;;
      0:edited) echo "Claude Code's managed settings were edited by hand, so they are left alone. To replace them: $me -replace-managed" ;;
      0:foreign) echo "Claude Code's managed settings are not ours, so they are left alone: $(shown "$managed_path")" ;;
    esac
    about_sends '' ''
    if [ "$dry" -eq 0 ]; then run_check '/CANARY TEST PASSED/p'; fi
    echo "To put every file back anyway: $me -repair"
    exit 0
  fi
fi

if [ "$dry" -eq 1 ]; then every_file; footer; echo "Dry run: verified, nothing installed."; exit 0; fi
if [ ! -t 0 ] || [ ! -t 1 ]; then every_file; footer
else
  if [ "$again" -eq 1 ]; then short_repair; elif [ -z "$old_ver" ]; then short_first; else short_change; fi
  footer
  while [ "$yes" -eq 0 ]; do
    printf '%s [Y]es, [n]o, or [w]hy (every file, with the reason): ' "$question"
    read -r answer || answer=n
    case "$answer" in
      ''|[Yy]|[Yy][Ee][Ss]) break ;;
      [Ww]|[Ww][Hh][Yy]) every_file; footer ;;
      *) echo "Nothing was changed."; exit 1 ;;
    esac
  done
  if [ "$ask_chat" -eq 1 ]; then ask_about_chat; fi
fi

# ---- the record ----

# sum FILE: its checksum, to tell a file that changed from one that did not.
sum() { if [ ! -e "$1" ]; then echo none; elif [ -r "$1" ]; then cksum < "$1"; else sudo cat "$1" | cksum; fi; }
was_bin=$(sum "$bin") was_run=$(sum "$run") was_helper=$(sum "$helper") was_service=$(sum "$service")
was_undo=$(sum "$lib/uninstall.sh") was_note=none
if [ -n "$brew" ]; then was_note=$(sum "$brew_note"); fi
was_cfg=$(sum "$cfg") was_user=$(sum "$user_settings") was_managed=$(sum "$managed_path")
# given: the settings that the policy helper gives, if there is one.
given() { if [ -e "$helper" ]; then "$helper" 2>/dev/null | cksum; else echo none; fi; }
was_given=$(given)
note() { printf '%s\n' "$*" >> "$tmp/notes"; }
: > "$tmp/notes"

# entry BEFORE PATH WHY: one file in the record.
entry() {
  now=$(sum "$2")
  if [ "$now" = none ] && [ "$1" = none ]; then return 0
  elif [ "$1" = none ]; then what=added
  elif [ "$now" = none ]; then what=removed
  elif [ "$now" = "$1" ]; then printf '  no change  %s\n' "$(shown "$2")"; return 0
  else what=changed; fi
  printf '  %-10s %s\n             %s\n' "$what" "$(shown "$2")" "$3"
}
# note_feed: also after a failed upgrade, because the address stays set.
note_feed() {
  now_feed=$(feed_url)
  if [ "$now_feed" = "$was_feed" ]; then return 0; fi
  if [ -n "$now_feed" ]; then note "the sensor now downloads the threat feed from $now_feed; to stop it: $me -no-feed"
  else note "the sensor no longer downloads the threat feed; to start it again: $me -feed"; fi
}

# note_count: only what changed.
note_count() {
  now_count=$(count_state "$bin")
  case "$was_count:$now_count" in
    on:on) ;;
    *:on) note "this install is now counted once a week at metrics.aiaiowe.uk (version, system, processor, rough age, no name or ID); to see what it sends: aiaiowe-sensor count; to stop it: sudo touch $lib/no-count" ;;
    on:none) note "this install is no longer counted once a week: $ver has no such count" ;;
    on:*) note "this install is no longer counted once a week; to turn it on again: $me -count" ;;
  esac
}

note_chat() {
  now_chat=$(chat_state "$bin")
  case "$was_chat:$now_chat" in
    no:no) if [ "$chat" = off ]; then note "you said no to messages from threads of a Claude project; to allow them: $me -project-chat"; fi ;;
    app:app|name:name|none:*|refused:none) ;;
    *:none) note "threads of a Claude project can no longer send you messages: $ver cannot tell the server added when Claude started from another" ;;
    refused:app) note "threads of a Claude project may send you messages again (dynamic:hearthbot), as your settings say; to stop it: $me -no-project-chat" ;;
    name:app) note "threads of a Claude project may still send you messages, but only through dynamic:hearthbot; other tool servers called hearthbot are now refused" ;;
    *:app) note "threads of a Claude project may now send you messages (dynamic:hearthbot); to stop it: $me -no-project-chat" ;;
    *:no) note "threads of a Claude project may no longer send you messages; to allow it: $me -project-chat" ;;
  esac
}

# write_record HEADLINE: what this run did, for the person who owns the machine.
write_record() {
  sends='tool calls and prompts'
  if [ -r "$managed_path" ] && reads "$(cat "$managed_path")"; then sends='tool calls, prompts and finished replies'; fi
  if [ -r "$managed_path" ] && brings_all "$(cat "$managed_path")"; then sends="$sends, and what tools bring back,"; fi
  {
    printf '%s  %s: %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$(id -un)" "$1"
    entry "$was_bin" "$bin" "the sensor: checks what Claude Code wants to run"
    entry "$was_run" "$run" "launcher that marks which agent started a command"
    entry "$was_undo" "$lib/uninstall.sh" "removes all of this, also without Homebrew"
    if [ -n "$brew" ]; then entry "$was_note" "$brew_note" "lets \"brew uninstall\" show you that the sensor still runs"; fi
    entry "$was_helper" "$helper" "gives Claude Code its managed settings"
    entry "$was_service" "$service" "starts the sensor when you log in and keeps it running"
    entry "$was_cfg" "$cfg" "the sensor's settings; its keys and log are in the same folder"
    entry "$was_user" "$user_settings" "holds the token that lets Claude Code talk to the sensor"
    entry "$was_managed" "$managed_path" "sends Claude Code's $sends to the sensor, and allows no other hooks"
    sed 's/^/  note       /' "$tmp/notes"
  } > "$tmp/record"
  grep -qE '^  (added|changed|removed) ' "$tmp/record" || echo "  note       every file was already as it should be" >> "$tmp/record"
  echo >> "$tmp/record"
  if [ ! -e "$record" ]; then
    printf '%s\n%s\n\n' "What the AIAIOWE installer changed on this machine, and why. Newest last." \
      "Remove it all: sh $lib/uninstall.sh, or aiaiowe-uninstall with Homebrew." | sudo tee "$record" >/dev/null
  fi
  # shellcheck disable=SC2024 # the file read here is yours
  sudo tee -a "$record" < "$tmp/record" >/dev/null && sudo chmod 0644 "$record"
}

# step WHAT DETAIL: one line of progress.
step() { printf '  %-11s %s\n' "$1" "$2"; }

if ! sudo -n true 2>/dev/null; then echo "Your password is needed, because root owns the program and Claude Code's managed settings."; fi
sudo rm -rf "${lib:?}/staged" "${lib:?}/undo"
sudo install -d -m 0755 /usr/local/bin "$lib" "$stage"
if [ "$rollback" -eq 1 ]; then
  sudo install -m 0755 "$prev/aiaiowe-sensor" "$prev/aiaiowe-run" "$stage/"
else
  # Check again on copies that only root can change, so that nothing running
  # as you can swap a file between the check and the install.
  for f in SHA256SUMS SHA256SUMS.sig release_signers "$sensor_file" "$run_file" uninstall.sh; do
    sudo install -m 0644 "$tmp/$f" "$stage/$f"
  done
  verify_dir "$stage"
  sudo install -m 0755 "$stage/$sensor_file" "$stage/aiaiowe-sensor"
  sudo install -m 0755 "$stage/$run_file" "$stage/aiaiowe-run"
fi
if [ "$goos" = darwin ]; then
  sudo xattr -d com.apple.quarantine "$stage/aiaiowe-sensor" "$stage/aiaiowe-run" 2>/dev/null || true
fi

# Test-run it. Nothing live has changed yet, so a failure here costs nothing.
got=$("$stage/aiaiowe-sensor" version) || die "the new sensor does not run on this machine; nothing changed"
[ "$got" = "$ver" ] || die "the new sensor says it is $got, not $ver; nothing changed"
if [ -f "$cfg" ]; then
  "$stage/aiaiowe-sensor" managed-settings -config "$cfg" -sensor-path "$stage/aiaiowe-sensor" >/dev/null || die "sensor $ver cannot read $cfg; nothing changed"
fi
if [ "$want_helper" -eq 1 ]; then
  # Claude Code refuses to start if its policy helper fails.
  sudo install -m 0755 "$stage/aiaiowe-sensor" "$stage/aiaiowe-policy-helper"
  out=$("$stage/aiaiowe-policy-helper" 2>/dev/null) || out=''
  case "$out" in
    '{"managedSettings":{'*'}}') ;;
    *) die "sensor $ver does not work as the policy helper; nothing changed" ;;
  esac
fi

step tested "the new version starts$([ ! -f "$cfg" ] || echo ' and reads your settings')"

# put SRC DST: replace DST in one step. A new file, not a rewrite: the running
# sensor keeps its own copy, and macOS kills a program whose file is rewritten.
put() { sudo install -m 0755 "$1" "$2.new" && sudo mv -f "$2.new" "$2"; }

start_sensor() {
  # A rollback leaves the feed as it is, unless it is to be off.
  AIAIOWE_FEED=$feed
  if [ "$rollback" -eq 1 ] && [ "$feed" = on ]; then AIAIOWE_FEED=''; fi
  AIAIOWE_COUNT=$count_set
  AIAIOWE_PROJECT_CHAT=$chat
  export AIAIOWE_FEED AIAIOWE_COUNT AIAIOWE_PROJECT_CHAT
  # What setup prints is for debugging: show it only if it fails.
  set -- setup -sensor-path "$bin"
  if [ -n "$code" ]; then set -- "$@" -code "$code" -url "$url"; fi
  "$bin" "$@" > "$tmp/setup" 2>&1 || { cat "$tmp/setup" >&2; return 1; }
  sed -n 's/^kept your \(.*\) for Claude Code; .*/\1/p' "$tmp/setup" > "$tmp/pins"
  while read -r pin; do
    step kept "your $pin"
    note "kept your $pin for Claude Code; to change it: pinned_env in $(shown "$cfg"), then run this again"
  done < "$tmp/pins"
  sed -n 's/^did not keep your \(.*\)/\1/p' "$tmp/setup" > "$tmp/dropped"
  while read -r pin; do
    step dropped "your $pin"
    note "did not keep your $pin; to set one: pinned_env in $(shown "$cfg"), then run this again"
  done < "$tmp/dropped"
  if [ -n "$code" ]; then
    if grep -q '^already enrolled' "$tmp/setup"; then step dashboard "already connected, so -code was not used"
    else step dashboard "connected to $url"; fi
  fi
}

# recover runs on any exit between the swap and a healthy new sensor,
# including Ctrl-C.
recover() {
  trap '' INT TERM
  set +e
  echo "install.sh: sensor $ver did not start." >&2
  note_feed
  # A failed upgrade starts no count, and a no stays a no.
  if [ "$count" = on ] && [ "$was_count" != on ]; then
    AIAIOWE_COUNT=off "$tmp/$sensor_file" setup -count-only >/dev/null 2>&1 || note "the weekly count could not be turned off again; to do it: $me -no-count"
  elif [ "$count" = off ] && [ ! -e "$lib/no-count" ]; then
    sudo touch "$lib/no-count"
    note "the weekly count stays off, because you chose -no-count; to turn it on: $me -count"
  fi
  unset AIAIOWE_COUNT
  # Nothing about project chat stays from an upgrade that failed.
  if [ -n "$old_ver" ] && [ -n "$chat" ]; then
    case "$was_chat" in name) undo_chat=name ;; app|refused) undo_chat=on ;; *) undo_chat=off ;; esac
    AIAIOWE_PROJECT_CHAT=$undo_chat "$tmp/$sensor_file" setup -project-chat-only >/dev/null 2>&1 || note "project chat could not be set back; see mcp_approved in $(shown "$cfg")"
  fi
  unset AIAIOWE_PROJECT_CHAT
  if [ -n "$old_ver" ]; then
    echo "Putting $old_ver back" >&2
    put "$undo/aiaiowe-sensor" "$bin"
    [ -e "$undo/aiaiowe-run" ] && put "$undo/aiaiowe-run" "$run"
    if [ "$had_helper" -eq 1 ]; then put "$undo/aiaiowe-policy-helper" "$helper"; else sudo rm -f /usr/local/bin/aiaiowe-policy-helper; fi
    if [ "$early" -eq 1 ] && [ -e "$backup" ]; then
      sudo cp "$backup" "$managed_path.new" && sudo chmod 0644 "$managed_path.new" && sudo mv -f "$managed_path.new" "$managed_path" && note "Claude Code's settings were put back"
    fi
    for _ in 1 2; do
      if "$bin" setup -sensor-path "$bin" >&2; then
        echo "install.sh: the upgrade failed; $old_ver is back and running. The log is ~/.aiaiowe/sensor.log" >&2
        write_record "tried to $doing; it did not start, so $old_ver was put back"
        return
      fi
      sleep 2
    done
  fi
  case "$state" in
    plain|helper)
      sudo mv -f "$managed_path" "$off"
      note "NO SENSOR WAS RUNNING, so Claude Code's settings were moved to $(shown "$off")"
      echo "install.sh: NO SENSOR IS RUNNING. Claude Code now runs WITHOUT AIAIOWE checks:" >&2
      echo "its managed settings were moved to $(shown "$off")" >&2
      echo "so that it does not refuse every command. Fix the error above, then run this again." >&2 ;;
    edited)
      echo "install.sh: NO SENSOR IS RUNNING, and $(shown "$managed_path") was edited by hand, so it was left alone." >&2
      echo "Claude Code will refuse Bash, web and MCP calls until the sensor runs or an admin removes the hooks." >&2 ;;
    *)
      echo "install.sh: no sensor is running; managed settings were NOT installed." >&2
      echo "Fix the error above, then run this again${code:+ (no -code needed if it says you are enrolled)}." >&2 ;;
  esac
  write_record "tried to $doing; no version would start"
}
# keep_managed: a copy of Claude Code's settings beside them.
keep_managed() {
  backup=$managed_path.bak.$(date +%Y%m%d%H%M%S)
  sudo cp "$managed_path" "$backup"
  note "the old Claude Code settings are kept in $(shown "$backup")"
}
# write_managed TEXT: replaces them in one step.
write_managed() {
  sudo install -d -m 0755 "$(dirname "$managed_path")"
  printf '%s\n' "$1" | sudo tee "$managed_path.new" >/dev/null
  sudo chmod 0644 "$managed_path.new"
  sudo mv -f "$managed_path.new" "$managed_path"
}
early=0 backup=''
swapped=0
on_exit() {
  rc=$?
  if [ "$swapped" -eq 1 ]; then recover; fi
  rm -rf "${tmp:?}"
  exit "$rc"
}
trap on_exit EXIT

sudo install -d -m 0755 "$undo"
if [ -n "$old_ver" ]; then
  sudo install -m 0755 "$bin" "$undo/aiaiowe-sensor"
  if [ -e "$run" ]; then sudo install -m 0755 "$run" "$undo/aiaiowe-run"; fi
  if [ "$had_helper" -eq 1 ]; then sudo install -m 0755 "$helper" "$undo/aiaiowe-policy-helper"; fi
fi
swapped=1
# Settings that need hook-send go before the program that has it. The other way
# round, the program goes first (below).
if [ "$want_helper" -eq 1 ]; then put "$stage/aiaiowe-policy-helper" "$helper"; fi
if [ "$now_sends:$then_sends" = program:itself ] && [ "$managed_change" = yes ]; then
  keep_managed
  early=1
  write_managed "$new"
fi
put "$stage/aiaiowe-sensor" "$bin"
put "$stage/aiaiowe-run" "$run"
step installed "$(shown "$bin")"
start_sensor
swapped=0
about='words that look like a notice from AIAIOWE, scripts that are mostly encoded text, and commands that send a mail or open a link for another app'
if [ "$poses" -eq 1 ] && [ "$old_poses" -eq 0 ]; then note "new checks: $about. Why, and how to turn them off: $docs/detection.md"
elif [ "$poses" -eq 0 ] && [ "$old_poses" -eq 1 ]; then note "$ver does not check for $about"; fi
about='base images without security fixes in Dockerfiles that the agent writes, and known-bad packages in them and among Linux packages'
more='JavaScript that an obfuscator has scrambled, files that start a command when a project is opened, and hooks and settings of other coding agents'
if [ "$images" -eq 1 ] && [ "$old_images" -eq 0 ]; then
  note "new checks: $about$([ "$feed_off" -eq 0 ] || echo ' (only with a list of known-bad hosts and packages, which is off)'). Why, and how to turn the first off: $docs/dockerfiles.md"
  note "new checks: $more. Why, and how to change them: $docs/detection.md"
  note "the log on this machine now shows which of the sensor's questions about a command you said yes to"
elif [ "$images" -eq 0 ] && [ "$old_images" -eq 1 ]; then 
  note "$ver does not check for $about, and logs a yes only for new hosts and project settings"
  note "$ver does not check for $more"
fi
if [ "$images" -eq 1 ] && [ "$hears" -eq 1 ] && [ "$now_hears" -eq 0 ]; then
  note "Claude Code now also reports to the sensor when it asks you about a file, and every change that the agent makes to a file, with the text of the whole file before the change, so that your yes is in the log on this machine"
fi
note_vars() {
  note "Claude Code gets GOMAXPROCS, GOMEMLIMIT and GODEBUG from its managed settings, so a project cannot set them; yours are under pinned_env in $(shown "$cfg")"
  if [ "$goos" = darwin ]; then note "Claude Code gets the macOS variables that load a library into a program (DYLD_...) as empty"; fi
}
if [ "$boxes" -eq 1 ] && [ "$old_boxes" -eq 0 ]; then note "new check: commands that leave Claude Code's own sandbox, projects whose settings loosen it, and hosts that a command asks it to open. Where nobody can answer, each of these questions is a refusal. In the question about such a command, the sensor's reason stands where the agent's description would. Why, what a dashboard gets, and how to turn the questions off: $docs/sandbox.md"
elif [ "$boxes" -eq 0 ] && [ "$old_boxes" -eq 1 ]; then note "$ver does not check for commands that leave Claude Code's own sandbox, projects whose settings loosen it, or hosts that a command asks it to open"; fi
if [ "$lives" -eq 1 ] && [ "$old_lives" -eq 0 ]; then note "new check: commands that change something that is running, such as terraform apply. Where nobody can answer, they are refused, unless your settings only record them. The sensor reads the names and addresses in the file that kubectl uses. Why, how to name test accounts, and how to turn it off: $docs/live-changes.md"
elif [ "$lives" -eq 0 ] && [ "$old_lives" -eq 1 ]; then note "$ver does not check for commands that change something that is running"; fi
if [ -n "$old_ver" ] && before_17 "$old_ver" && ! before_17 "$ver"; then note "new: a tip next to a command that lends your ssh keys to a server; it stops nothing: $docs/explanations.md. More ways to write a command are read, also in scripts, so the rules can ask about or refuse commands that went through before; where nobody can answer, a question is a refusal: $docs/detection.md"
elif [ -n "$old_ver" ] && ! before_17 "$old_ver" && before_17 "$ver"; then note "$ver gives no tip on ssh -A, and reads fewer ways to write a command"; fi
if [ -n "$old_ver" ] && before_18_1 "$old_ver" && ! before_18_1 "$ver"; then note "new: a command that copies, packs or reads a whole folder of keys or logins, such as tar cz ~/.ssh, is refused; in a script it asks, and where nobody can answer, that is a refusal. The rules also follow a variable that is set behind then, else, do or {, so they can refuse or ask about commands that went through before: $docs/detection.md"
elif [ -n "$old_ver" ] && ! before_18_1 "$old_ver" && before_18_1 "$ver"; then note "$ver does not refuse a command that copies or reads a whole folder of keys or logins"; fi
if ! before_19 "$ver" && { [ -z "$old_ver" ] || before_19 "$old_ver"; }; then note "new: the sensor asks before a command stops or removes a program that protects this computer, turns its firewall off or takes rules out of it, turns off a security check of the system, makes it trust another certificate, or changes, empties or turns off the record of typed commands. It asks before a command deletes, moves or empties a file of the system, or its logs, lets others reach this computer from outside, changes the proxy or DNS server of the whole computer, or shows a window that asks for a password. It does not look for these inside script files. Code in Python, Node, Ruby or Perl that runs what arrives over a connection is refused$([ "$how_packed" != off ] || echo ', but not in script files, because of scripts_off in your settings'). It also asks about or refuses code that opens credential files, more files that hold credentials, more places from which something starts by itself, more ways to give admin rights, and running a file that was just decoded. Where nobody can answer, a question is a refusal: $docs/detection.md"
elif [ -n "$old_ver" ] && ! before_19 "$old_ver" && before_19 "$ver"; then note "$ver does not refuse code that runs what arrives over a connection, or a file that was just decoded, and asks about fewer ways to weaken this computer's protection, to start something by itself, to give admin rights, and to read credentials. It does not ask before a command deletes a file of the system or its logs, lets others in from outside, changes the proxy or DNS server, or shows a window that asks for a password"; fi
if [ "$owners" -eq 1 ] && [ "$old_owners" -eq 0 ] && [ "$how_owner" = off ]; then note "new check: code that goes to a new owner. It is off, because your settings turn off the list of approved hosts: $docs/git-owners.md"
elif [ "$owners" -eq 1 ] && [ "$old_owners" -eq 0 ]; then
  case "$how_owner" in
    deny) then="Your settings refuse it: only owners under egress_allow pass, not those that you approve." ;;
    record) then="Your settings only record it." ;;
    policy) then="Your organisation's policy decides if it asks, refuses or only records." ;;
    *) then="Where nobody can answer, the command is refused, unless you approved the owner ahead. gh making a repository public, or a place that can't be named, is then refused each time." ;;
  esac
  if [ "$how_packed" = off ]; then
    reads="With scripts_off it reads no settings of git, so a push to the name of a remote is not checked."
  else
    reads="The sensor reads git's settings, its list of branches and log of checkouts, the names of folders that a loop goes through, and the account name in the file of gh."
    if [ "$os" = Darwin ]; then reads="$reads In Desktop, Documents, Downloads, iCloud and on other disks it reads none of git's settings, so a push to the name of a remote is not checked there."; fi
  fi
  note "new check: code that goes to an owner that you have not approved, as with git push or gh repo create, a git remote set-url or git config that makes later pushes go there, and gh making a repository public. $then $reads Why, and how to turn it off: $docs/git-owners.md"
elif [ "$owners" -eq 0 ] && [ "$old_owners" -eq 1 ]; then note "$ver does not check which owner code goes to, and forgets the owners that you approved when it next saves its list of hosts. If the policy of an organisation names owners under egress_allow, $ver refuses that whole policy and runs on this machine's own settings"; fi
if [ "$pushes" -eq 1 ] && [ "$old_pushes" -eq 0 ] && [ "$how_push" = off ]; then note "new check: keys and passwords in what a git push sends. It is off, because of scripts_off in your settings: $docs/push-secrets.md"
elif [ "$pushes" -eq 1 ] && [ "$old_pushes" -eq 0 ]; then
  case "$how_push" in
    deny) then="Your settings refuse it, also if the sensor is not sure or could not read all commits." ;;
    ask) then="Your settings ask about it. Where nobody can answer, that is a refusal." ;;
    record) then="Your settings only record it." ;;
    policy) then="It refuses, or asks if it is not sure or could not read all commits, unless your organisation's policy says otherwise. Where nobody can answer, a question is a refusal." ;;
    *) then="It refuses, or asks if it is not sure or could not read all commits. Where nobody can answer, a question is a refusal." ;;
  esac
  reads="The sensor reads the project's git files and, if the same command commits, the changed and new files, its message, and git's lists of files to ignore and of attributes, also your own and the system's."
  if [ "$os" = Darwin ]; then reads="$reads It does not in Desktop, Documents, Downloads, iCloud and on other disks, so a push from there is not checked."; fi
  note "new check: private keys and tokens of a known form in the commits that a git push sends. $then $reads Why, and how to turn it off: $docs/push-secrets.md"
elif [ "$pushes" -eq 0 ] && [ "$old_pushes" -eq 1 ]; then note "$ver does not look for keys and passwords in what a git push sends. If the policy of an organisation sets aiw.secret.in_push, $ver refuses that whole policy and runs on this machine's own settings"; fi
if ! before_19 "$ver" && { [ -z "$old_ver" ] || before_19 "$old_ver"; }; then
  before="Before an install, uv run, or a build or test with go or cargo, the sensor reads the project's lockfile and package list, and asks or refuses if a known-bad package is in them."
  if [ "$how_packed" = off ]; then before="Before an install the sensor does not look at them, because of scripts_off in your settings."
  elif [ "$os" = Darwin ]; then before="$before It does not in Desktop, Documents, Downloads, iCloud and on other disks."; fi
  note "new check: known-bad packages that the agent adds to files such as package.json or a lockfile, and hosts that such a file fetches packages from. $before Where nobody can answer, a question is a refusal$([ "$feed_off" -eq 0 ] || echo ' (only with a list of known-bad packages, which is off, or an organisation policy)'). Why, and how to change it: $docs/packages.md"
elif [ -n "$old_ver" ] && ! before_19 "$old_ver" && before_19 "$ver"; then note "$ver does not check packages in files such as package.json or a lockfile"; fi
if ! before_20 "$ver" && { [ -z "$old_ver" ] || before_20 "$old_ver"; }; then note "new: the agent can read ~/.ssh/config with more commands that only print. A command that itself sends that file away, or uses it to open a key, is refused in the common forms. A copy of it is not followed: $docs/detection.md. The log on this computer notes when an agent repeats itself or spends more than \$10 since the last message. Nobody is told or asked, and it stays on this computer. The count of repeats has no switch of its own: $docs/usage.md#loops"
elif [ -n "$old_ver" ] && ! before_20 "$old_ver" && before_20 "$ver"; then note "$ver refuses fewer commands that could use ~/.ssh/config to open a key, refuses some that only read it, and does not note when an agent repeats itself"; fi
# Not a case inside "$(...)": macOS's sh (bash 3.2) can't read that.
case "$how_outside" in
  off) stop_notes='' ;;
  policy) stop_notes=" An organisation's policy is in force, so this machine's settings can't turn it off." ;;
  *) stop_notes=' "outside_text_off": true under rules in ~/.aiaiowe/sensor.json stops it.' ;;
esac
if ! before_21 "$ver" && { [ -z "$old_ver" ] || before_21 "$old_ver"; }; then note "new: a tool server (MCP) that a project defines in .mcp.json is refused even if a server of the same name is approved, unless the settings only record that rule; project:NAME in mcp_approved approves it. The sensor also asks about commands that the agent sends to a tool server, in the fields command, cmd and script, if it would ask about or refuse them in the shell; a yes counts for one call, and where nobody can answer, a question is a refusal.$([ "$how_outside" = off ] || echo ' The log on this machine notes when the agent sends a tool server an address that you did not type, or text of another server, and where it came from. For that the sensor keeps fingerprints of addresses and of some runs of words in memory, also of what you type. Nothing of it is asked or sent.')$stop_notes How it works, and what to restart after a change: $docs/mcp-servers.md"
elif [ -n "$old_ver" ] && ! before_21 "$old_ver" && before_21 "$ver"; then note "$ver lets a tool server (MCP) that a project defines pass if another one of that name is approved, does not read commands that the agent sends to a tool server, and does not note what goes from one to another"; fi
if ! before_22 "$ver" && { [ -z "$old_ver" ] || before_22 "$old_ver"; }; then note "new: git clean of the home folder or of a folder of the system is refused in more of its forms, and git settings that start no other program, such as -c core.editor=true, draw no question in front of an everyday git command; a question shows an address that a command works out as it is written: $docs/detection.md"
elif [ -n "$old_ver" ] && ! before_22 "$old_ver" && before_22 "$ver"; then note "$ver refuses git clean of the home folder in fewer forms, and asks about harmless git settings such as core.editor=true"; fi
if ! before_23 "$ver" && { [ -z "$old_ver" ] || before_23 "$old_ver"; }; then note "new: a command that env -C, sudo -D or systemd-run starts in another folder is judged in that folder too, for deletes, git clean and protected files; a command behind short options in one word, such as sudo -nu NAME or timeout -vk 5, is checked like the command alone, and where nobody can answer, a question is a refusal; no question about a push because of the git plugin of Oh My Zsh; the SIEM export names a host only if it has the form of a name or an IP address: $docs/detection.md"
elif [ -n "$old_ver" ] && ! before_23 "$old_ver" && before_23 "$ver"; then note "$ver does not look at the folder that env -C, sudo -D or systemd-run names for a command, does not check a command behind short options in one word, such as sudo -nu NAME, and can ask about a push because of the git plugin of Oh My Zsh"; fi
if [ "$outsides" -eq 1 ] && [ "$old_outsides" -eq 0 ] && [ "$how_outside" = off ]; then note "new check: packages and repositories that only text from outside has named. It is off, as your settings say (outside_text_off): $docs/command-origin.md"
elif [ "$outsides" -eq 1 ] && [ "$old_outsides" -eq 0 ]; then
  case "$how_outside" in
    deny) then="Your settings refuse it." ;;
    record) then="Your settings only record it." ;;
    policy) then="Your organisation's policy decides if it asks, refuses or only records." ;;
    *) then="Where nobody can answer, the command is refused." ;;
  esac
  if [ "$brings" -eq 1 ]; then reads='what web pages, web searches, MCP servers and commands such as gh and curl bring back'
  else reads="what web pages and commands such as gh and curl bring back. What MCP servers and web searches bring back is missing, because Claude Code's settings were left alone and do not hand it over"; fi
  note "new check: a command that uses a package or a repository whose name the agent has only met in text from outside. $then For this the sensor reads $reads. It keeps fingerprints of the names in memory, and no text. Why, and how to turn it off: $docs/command-origin.md"
elif [ "$outsides" -eq 0 ] && [ "$old_outsides" -eq 1 ]; then note "$ver does not check for packages and repositories that only text from outside has named. If the policy of an organisation sets aiw.bash.command_origin, $ver refuses that whole policy and runs on this machine's own settings"
elif [ "$outsides" -eq 1 ] && [ "$brings" -eq 1 ] && [ "$now_brings" -eq 0 ]; then
  note "Claude Code now also hands what MCP servers and web searches bring back to the sensor, which keeps fingerprints of the package and repository names in memory, and no text: $docs/command-origin.md"
elif [ "$how_outside" = off ] && [ "$brings" -eq 0 ] && [ "$now_brings" -eq 1 ]; then
  note "Claude Code no longer hands what MCP servers and web searches bring back to the sensor, except from browser tools and tools that run commands, because outside_text_off is set: $docs/command-origin.md"
fi
gap='every command is refused, and file reads and edits, prompts and replies are not checked'
case "$now_sends:$then_sends" in
  itself:program)
    note "Claude Code now starts $bin hook-send for each check; it used to call the sensor itself, and with its own sandbox on that failed: $gap"
    note_vars ;;
  :program)
    note "Claude Code starts $bin hook-send for each check"
    note_vars ;;
  program:itself)
    note "$ver does not work with Claude Code's own sandbox on: $gap"
    note "Claude Code sessions that were open refuse every command, prompt and file read until they are restarted" ;;
  itself:itself) if can_send "$bin"; then note "Claude Code's settings still call the sensor in the old way. With its own sandbox on, $gap"; fi ;;
esac
if [ -n "$old_ver" ]; then step restarted "the sensor now runs $ver"; else step running "$ver"; fi

# Healthy. Keep the replaced version for -rollback; a reinstall of the same
# version keeps the one already saved.
if [ -n "$old_ver" ] && [ "$old_ver" != "$ver" ] && [ -e "$undo/aiaiowe-run" ]; then
  sudo rm -rf "${lib:?}/previous"
  sudo mv "$undo" "$prev"
fi
# The uninstaller stays here, so that removal works without Homebrew or this file.
if [ "$rollback" -eq 0 ]; then sudo install -m 0644 "$stage/uninstall.sh" "$lib/uninstall.sh"; fi
echo "$ver" | sudo tee "$lib/version" >/dev/null
if [ -n "$brew" ]; then
  echo "$brew" | sudo tee "$lib/brew" >/dev/null
  if ! { mkdir -p "$(dirname "$brew_note")" && cat > "$brew_note" <<EOF
The AIAIOWE sensor is still running, and Claude Code is still connected to it.
"brew uninstall" removes only Homebrew's copy.

To remove the sensor too:  sh $lib/uninstall.sh
To keep it and its upgrades:  brew install aiaiowe/tap/aiaiowe-sensor

You may delete this note. It changes nothing.
EOF
  } 2>/dev/null; then note "could not write the note for brew uninstall: $(shown "$brew_note")"; fi
elif [ "$left_brew" -eq 1 ]; then
  sudo rm -f "${lib:?}/brew"
  rm -f "${old_brew:?}/$note_in" 2>/dev/null || true
  note "Homebrew's copy is gone, so its note was removed: $(shown "$old_brew/$note_in")"
fi
sudo rm -rf "${lib:?}/staged" "${lib:?}/undo"

# The optional kernel layer runs the same binary as root.
if [ "$goos" = darwin ]; then
  for p in /Library/LaunchDaemons/uk.aiaiowe.kernel.*.plist; do
    [ -e "$p" ] || continue
    note "restarted the kernel layer: $p"
    sudo launchctl kickstart -k "system/$(basename "$p" .plist)" || echo "Could not restart the kernel layer; see docs/macos.md" >&2
    echo "Kernel layer restarted. If /var/log/aiaiowe shows eslogger errors, give $bin Full Disk Access again."
  done
elif [ -e /etc/systemd/system/aiaiowe-kernel@.service ]; then
  note "restarted the kernel layer if it was running"
  sudo systemctl try-restart 'aiaiowe-kernel@*.service' || echo "Could not restart the kernel layer; see docs/ebpf.md" >&2
fi

# Before the settings of Claude Code: on a first install that finds settings of
# somebody else, this script ends there, and the answers must be kept by then.
if [ "$feed" = off ]; then sudo touch "$lib/no-feed"; else sudo rm -f "${lib:?}/no-feed"; fi
note_feed
case "$count" in
  on) sudo rm -f "${lib:?}/no-count" ;;
  off) if [ ! -e "$lib/no-count" ]; then note "$lib/no-count keeps the weekly count off for everybody on this machine, because you chose -no-count; to undo it: $me -count"; fi
    sudo touch "$lib/no-count" ;;
esac
note_count
case "$chat" in
  on) sudo rm -f "${lib:?}/no-project-chat" ;;
  off) sudo touch "$lib/no-project-chat" ;;
esac
note_chat

case "$managed" in
  0) sudo touch "$lib/no-managed" ;;
  1) sudo rm -f "${lib:?}/no-managed" ;;
  *) if [ -e "$lib/no-managed" ]; then managed=0; else managed=1; fi ;;
esac
if [ "$managed" -eq 1 ]; then
  if [ "$state" = none ] && [ "$want_helper" -eq 1 ]; then state=helper; fi
  if [ "$state" = edited ] && [ "$replace" -eq 1 ]; then
    state=plain
    case "$current" in *'"policyHelper"'*) state=helper ;; esac
  fi
  # A helper left by an earlier run does not mean these settings name it.
  if [ "$asked_helper" -eq 1 ] && [ "$state" = plain ]; then state=helper; fi
  case "$state" in
    foreign)
      msg="$(shown "$managed_path") is not ours; merge ~/.aiaiowe/managed-settings.json into it by hand (or use -no-managed)"
      note "Claude Code's settings were left alone: not written by AIAIOWE"
      [ -n "$old_ver" ] || { write_record "$did, but Claude Code is NOT connected yet"; die "$msg"; }
      echo "Note: $msg" ;;
    edited)
      echo "Note: $(shown "$managed_path") was edited by hand, so it was left alone."
      note "Claude Code's settings were left alone: edited by hand"
      echo "To replace it with the generated one (a backup is kept), add -replace-managed"
      if [ "$asked_helper" -eq 1 ]; then
        case "$current" in *'"policyHelper"'*) ;; *)
          echo "WARNING: the policy helper is installed but NOT in use, because this file does not name it." >&2 ;;
        esac
      fi ;;
    *)
      if [ "$state" = helper ]; then
        new=$("$bin" managed-settings -config "$cfg" -policy-helper "$helper")
      else
        new=$("$bin" managed-settings -config "$cfg")
      fi
      if [ "$new" = "$current" ]; then
        step connected "Claude Code"
      else
        if [ -n "$current" ] && [ "$early" -eq 0 ]; then keep_managed; fi
        write_managed "$new"
        step connected "Claude Code, in $(shown "$managed_path")"
        if [ -n "$current" ]; then step kept "the old file, as $(shown "$backup")"; fi
      fi
      sudo rm -f "${managed_path:?}.aiaiowe-off" ;;
  esac
fi

case "$was_chat:$now_chat" in
  app:none) step chat "project threads can no longer send you messages: $ver cannot check that server" ;;
  refused:none) ;;
  refused:app) step chat "project threads may send you messages again, as your settings say" ;;
  name:app) step chat "project threads may send you messages; other servers of that name no longer pass" ;;
  no:no) if [ -n "$chat" ] || [ ! -e "$lib/no-project-chat" ]; then step chat "project threads cannot send you messages; to allow it: $me -project-chat"; fi ;;
  app:app|name:name|none:*) ;;
  *:app) step chat "project threads may send you messages" ;;
  *:no) step chat "project threads can no longer send you messages" ;;
esac
if [ "$managed" -eq 0 ]; then note "Claude Code's settings were left alone: -no-managed"; fi
if [ -n "$old_ver" ] && [ "$old_ver" != "$ver" ]; then note "to undo this: $me -rollback"; fi
write_record "$did"

run_check '/CANARY TEST/,/CANARY TEST PASSED/p'
# A session asks the sensor about each call, so it needs no restart of its own
# after an upgrade. It reads the token and the telemetry settings only when it
# starts, so it does if one of these files changed.
if [ "$covered" -eq 0 ]; then echo "Claude Code is NOT covered yet: see above."
elif [ -n "$old_ver" ] && [ "$was_user" = "$(sum "$user_settings")" ] && [ "$was_managed" = "$(sum "$managed_path")" ] && [ "$was_given" = "$(given)" ]; then
  echo "You are covered. Open Claude Code sessions can stay open: their settings did not change."
else echo "Restart any open Claude Code sessions. Then you are covered."; fi
}
