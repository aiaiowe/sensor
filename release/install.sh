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
# What it does, in order:
#   1. downloads the release binaries, SHA256SUMS and SHA256SUMS.sig, or takes
#      them from -from DIR
#   2. checks SHA256SUMS.sig with ssh-keygen against the AIAIOWE hardware root
#      keys embedded below (each release is signed by a maintainer's YubiKey,
#      not by CI), then checks every binary against SHA256SUMS
#   3. with sudo: copies them to a root-owned staging directory, checks them
#      again there, and test-runs the new sensor on your existing config
#   4. with sudo: swaps them into /usr/local/bin and /usr/local/libexec/aiaiowe,
#      keeping the version they replace
#   5. as you: aiaiowe-sensor setup (state in ~/.aiaiowe, hook token in
#      ~/.claude/settings.json, enrolment, launchd agent or systemd user unit),
#      then waits until the new version answers
#   6. with sudo: installs or refreshes Claude Code managed settings (hooks,
#      fail-closed policy, telemetry to the sensor)
# If 5 fails, the old version goes back and is started again. If no version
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
#   -replace-managed   replace AIAIOWE managed settings that were edited by hand
#   -dry-run           verify only, install nothing
set -eu

REPO_URL=https://github.com/aiaiowe/sensor
code='' url=https://metrics.aiaiowe.uk version='' from='' managed='' dry=0
rollback=0 downgrade=0 want_helper=0 asked_helper=0 replace=0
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
    -replace-managed) replace=1; shift ;;
    -dry-run) dry=1; shift ;;
    *) echo "install.sh: unknown option $1" >&2; exit 2 ;;
  esac
done

die() { echo "install.sh: $*" >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || die "run as yourself, not root; it asks for sudo when it needs it"
[ -z "$from" ] || [ -z "$version" ] || die "-from and -version cannot be used together"
[ "$rollback" -eq 0 ] || [ "$dry" -eq 0 ] || die "-rollback and -dry-run cannot be used together"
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
  echo "Rolling back ${old_ver:-nothing} to $ver"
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
    echo "Using $version for $goos/$goarch from $from"
    for f in SHA256SUMS SHA256SUMS.sig "$sensor_file" "$run_file"; do
      cp "$from/$f" "$tmp/$f" || die "missing in $from: $f"
    done
  else
    echo "Downloading $version for $goos/$goarch"
    for f in SHA256SUMS SHA256SUMS.sig "$sensor_file" "$run_file"; do
      curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$f" "$REPO_URL/releases/download/$version/$f" || die "download failed: $f"
    done
  fi

  # AIAIOWE hardware root keys, release namespace (release/release_signers).
cat > "$tmp/release_signers" <<'SIGNERS'
aiaiowe-root-1 namespaces="aiaiowe-release" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIK7SU6B6kaJjT5aeb1bSqYaGQ86DkpLNmZ1ITDiF3pKQAAAAC3NzaDphaWFpb3dl
aiaiowe-root-2 namespaces="aiaiowe-release" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIMbrgmMNtPCSmUIDs2OdosOPDK+GT5Rc2pYEpmswqzboAAAAEnNzaDphaWFpb3dlLXJvb3QtMg==
SIGNERS
  # verify_dir DIR: root signature on DIR/SHA256SUMS, then both binaries. The
  # file names carry the version, so the signature covers that too.
  verify_dir() {
    who=$(ssh-keygen -Y find-principals -f "$1/release_signers" -s "$1/SHA256SUMS.sig" 2>/dev/null | head -1) || true
    [ -n "$who" ] || die "SHA256SUMS.sig is not signed by an AIAIOWE root key"
    ssh-keygen -Y verify -f "$1/release_signers" -I "$who" -n aiaiowe-release \
      -s "$1/SHA256SUMS.sig" < "$1/SHA256SUMS" >/dev/null || die "signature check failed"
    sums=$(grep -E "^[0-9a-f]{64}  ($sensor_file|$run_file)\$" "$1/SHA256SUMS") || die "SHA256SUMS does not list $version for $goos/$goarch"
    [ "$(printf '%s\n' "$sums" | wc -l)" -eq 2 ] || die "SHA256SUMS does not list $version for $goos/$goarch once"
    (cd "$1" && printf '%s\n' "$sums" | sha -c - >/dev/null) || die "checksum mismatch"
  }
  verify_dir "$tmp"
  echo "Signature: good, by $who"
  echo "Checksums: good"
  if [ "$dry" -eq 1 ]; then echo "Dry run: verified, nothing installed."; exit 0; fi

  # A signed but old release is still signed: do not let a stale mirror or tap
  # quietly bring back a fixed bug.
  if [ -n "$old_ver" ] && [ "$old_ver" != unknown ] && older "$ver" "$old_ver" && [ "$downgrade" -eq 0 ]; then
    die "$old_ver is installed and $ver is older; use -rollback, or -allow-downgrade if you mean it"
  fi
fi

echo "Checking the new version before installing it (sudo)"
sudo rm -rf "${lib:?}/staged" "${lib:?}/undo"
sudo install -d -m 0755 /usr/local/bin "$lib" "$stage"
if [ "$rollback" -eq 1 ]; then
  sudo install -m 0755 "$prev/aiaiowe-sensor" "$prev/aiaiowe-run" "$stage/"
else
  # Check again on copies that only root can change, so that nothing running
  # as you can swap a file between the check and the install.
  for f in SHA256SUMS SHA256SUMS.sig release_signers "$sensor_file" "$run_file"; do
    sudo install -m 0644 "$tmp/$f" "$stage/$f"
  done
  verify_dir "$stage"
  sudo install -m 0755 "$stage/$sensor_file" "$stage/aiaiowe-sensor"
  sudo install -m 0755 "$stage/$run_file" "$stage/aiaiowe-run"
fi
if [ "$goos" = darwin ]; then
  sudo xattr -d com.apple.quarantine "$stage/aiaiowe-sensor" "$stage/aiaiowe-run" 2>/dev/null || true
fi

had_helper=0
if [ -e "$helper" ]; then had_helper=1; want_helper=1; fi

# Test-run it. Nothing live has changed yet, so a failure here costs nothing.
got=$("$stage/aiaiowe-sensor" version) || die "the new sensor does not run on this machine; nothing changed"
[ "$got" = "$ver" ] || die "the new sensor says it is $got, not $ver; nothing changed"
if [ -f "$cfg" ]; then
  "$stage/aiaiowe-sensor" managed-settings -config "$cfg" >/dev/null || die "sensor $ver cannot read $cfg; nothing changed"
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

# Who wrote the managed settings now in place? Ours are exactly what the
# installed sensor generates; anything else is an admin's and stays.
state=none current=''
if sudo test -f "$managed_path"; then
  current=$(sudo cat "$managed_path")
  if [ -n "$old_ver" ] && [ "$current" = "$("$bin" managed-settings -config "$cfg" 2>/dev/null)" ]; then
    state=plain
  elif [ -n "$old_ver" ] && [ "$current" = "$("$bin" managed-settings -config "$cfg" -policy-helper "$helper" 2>/dev/null)" ]; then
    state=helper
  elif printf '%s\n' "$current" | grep -qi aiaiowe; then
    state=edited
  else
    state=foreign
  fi
fi

# put SRC DST: replace DST in one step. A new file, not a rewrite: the running
# sensor keeps its own copy, and macOS kills a program whose file is rewritten.
put() { sudo install -m 0755 "$1" "$2.new" && sudo mv -f "$2.new" "$2"; }

start_sensor() {
  if [ -n "$code" ]; then
    "$bin" setup -sensor-path "$bin" -code "$code" -url "$url"
  else
    "$bin" setup -sensor-path "$bin"
  fi
}

# recover runs on any exit between the swap and a healthy new sensor,
# including Ctrl-C.
recover() {
  trap '' INT TERM
  set +e
  echo "install.sh: sensor $ver did not start." >&2
  if [ -n "$old_ver" ]; then
    echo "Putting $old_ver back" >&2
    put "$undo/aiaiowe-sensor" "$bin"
    [ -e "$undo/aiaiowe-run" ] && put "$undo/aiaiowe-run" "$run"
    if [ "$had_helper" -eq 1 ]; then put "$undo/aiaiowe-policy-helper" "$helper"; else sudo rm -f /usr/local/bin/aiaiowe-policy-helper; fi
    for _ in 1 2; do
      if "$bin" setup -sensor-path "$bin" >&2; then
        echo "install.sh: the upgrade failed; $old_ver is back and running. The log is ~/.aiaiowe/sensor.log" >&2
        return
      fi
      sleep 2
    done
  fi
  case "$state" in
    plain|helper)
      sudo mv -f "$managed_path" "$off"
      echo "install.sh: NO SENSOR IS RUNNING. Claude Code now runs WITHOUT AIAIOWE checks:" >&2
      echo "its managed settings were moved to $off" >&2
      echo "so that it does not refuse every command. Fix the error above, then run this again." >&2 ;;
    edited)
      echo "install.sh: NO SENSOR IS RUNNING, and $managed_path was edited by hand, so it was left alone." >&2
      echo "Claude Code will refuse Bash, web and MCP calls until the sensor runs or an admin removes the hooks." >&2 ;;
    *)
      echo "install.sh: no sensor is running; managed settings were NOT installed." >&2
      echo "Fix the error above, then run this again${code:+ (no -code needed if it says you are enrolled)}." >&2 ;;
  esac
}
swapped=0
on_exit() {
  rc=$?
  if [ "$swapped" -eq 1 ]; then recover; fi
  rm -rf "${tmp:?}"
  exit "$rc"
}
trap on_exit EXIT

echo "Installing $ver${old_ver:+ over $old_ver}"
sudo install -d -m 0755 "$undo"
if [ -n "$old_ver" ]; then
  sudo install -m 0755 "$bin" "$undo/aiaiowe-sensor"
  if [ -e "$run" ]; then sudo install -m 0755 "$run" "$undo/aiaiowe-run"; fi
  if [ "$had_helper" -eq 1 ]; then sudo install -m 0755 "$helper" "$undo/aiaiowe-policy-helper"; fi
fi
swapped=1
put "$stage/aiaiowe-sensor" "$bin"
put "$stage/aiaiowe-run" "$run"
if [ "$want_helper" -eq 1 ]; then put "$stage/aiaiowe-policy-helper" "$helper"; fi
start_sensor
swapped=0

# Healthy. Keep the replaced version for -rollback; a reinstall of the same
# version keeps the one already saved.
if [ -n "$old_ver" ] && [ "$old_ver" != "$ver" ] && [ -e "$undo/aiaiowe-run" ]; then
  sudo rm -rf "${lib:?}/previous"
  sudo mv "$undo" "$prev"
fi
sudo rm -rf "${lib:?}/staged" "${lib:?}/undo"

# The optional kernel layer runs the same binary as root.
if [ "$goos" = darwin ]; then
  for p in /Library/LaunchDaemons/uk.aiaiowe.kernel.*.plist; do
    [ -e "$p" ] || continue
    sudo launchctl kickstart -k "system/$(basename "$p" .plist)" || echo "Could not restart the kernel layer; see docs/macos.md" >&2
    echo "Kernel layer restarted. If /var/log/aiaiowe shows eslogger errors, give $bin Full Disk Access again."
  done
elif [ -e /etc/systemd/system/aiaiowe-kernel@.service ]; then
  sudo systemctl try-restart 'aiaiowe-kernel@*.service' || echo "Could not restart the kernel layer; see docs/ebpf.md" >&2
fi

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
      msg="$managed_path is not ours; merge ~/.aiaiowe/managed-settings.json into it by hand (or use -no-managed)"
      [ -n "$old_ver" ] || die "$msg"
      echo "Note: $msg" ;;
    edited)
      echo "Note: $managed_path was edited by hand, so it was left alone."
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
        echo "Managed settings already up to date"
      else
        sudo install -d -m 0755 "$(dirname "$managed_path")"
        if [ -n "$current" ]; then
          sudo cp "$managed_path" "$managed_path.bak.$(date +%Y%m%d%H%M%S)"
          echo "Previous AIAIOWE managed settings backed up beside $managed_path"
        fi
        printf '%s\n' "$new" | sudo tee "$managed_path.new" >/dev/null
        sudo chmod 0644 "$managed_path.new"
        sudo mv -f "$managed_path.new" "$managed_path"
        echo "Installed $managed_path"
      fi
      sudo rm -f "${managed_path:?}.aiaiowe-off" ;;
  esac
fi

cat <<EOF

Done: aiaiowe-sensor $ver is running. Restart any open Claude Code sessions.
EOF

# Exit status 2 means a version from before the check command existed.
# The output is captured, so say when it will reach a terminal and may be coloured.
colour=0
[ ! -t 1 ] || colour=1
if checked=$(CLICOLOR_FORCE=$colour "$bin" check -recent 0 -config "$cfg" 2>&1); then
  printf '\n%s\n\n' "$checked"
elif [ $? -ne 2 ]; then
  printf '\n%s\n\n' "$checked"
  echo "WARNING: the sensor did not pass its own check. See $REPO_URL/blob/v$ver/docs/upgrade.md" >&2
fi
if [ -z "$old_ver" ]; then
  cat <<EOF
See it inside Claude Code: ask it to run 'echo rm -rf ~' (it only prints text, so it is
safe if the sensor is not working). It is denied with [aiw.bash.destructive].
Verify this install yourself: $REPO_URL/blob/v$ver/docs/quickstart.md
EOF
elif [ "$old_ver" != "$ver" ]; then
  echo "To go back to $old_ver, run this again with -rollback."
fi
