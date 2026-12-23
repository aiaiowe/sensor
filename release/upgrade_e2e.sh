#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# End-to-end test of install.sh: install, upgrade, failed upgrade, rollback.
# It changes /usr/local, managed settings and ~/.aiaiowe, so it runs only on
# a machine that is thrown away (CI), as a user with passwordless sudo:
#
#   AIAIOWE_E2E=throwaway sh release/upgrade_e2e.sh
#
# On macOS the sensor runs under the real launchd. On Linux a stub systemctl
# runs it, because CI containers have no user session.
set -eu
[ "${AIAIOWE_E2E:-}" = throwaway ] || { echo "upgrade_e2e.sh: set AIAIOWE_E2E=throwaway on a machine you can lose" >&2; exit 2; }
if [ -e /usr/local/bin/aiaiowe-sensor ] || [ -e "$HOME/.aiaiowe" ]; then echo "upgrade_e2e.sh: a sensor is already installed here" >&2; exit 2; fi
top=$(cd "$(dirname "$0")/.." && pwd)
w=$(mktemp -d)
goos=$(go env GOOS) goarch=$(go env GOARCH)
bin=/usr/local/bin/aiaiowe-sensor
case "$goos" in
  darwin) managed="/Library/Application Support/ClaudeCode/managed-settings.json"; sha() { shasum -a 256 "$@"; } ;;
  *) managed=/etc/claude-code/managed-settings.json; sha() { sha256sum "$@"; } ;;
esac
record=/var/log/aiaiowe-changes.log
shown() { case "$1" in *' '*) printf "'%s'" "$1" ;; *) printf %s "$1" ;; esac; }
recorded() { grep -qF -- "$1" "$record" || fail "not in $record: $1"; }
fail() { echo "FAIL: $*" >&2; tail -20 "$w/out" "$HOME/.aiaiowe/sensor.log" >&2 2>/dev/null || true; exit 1; }
ok() { echo "ok - $*"; }

if [ "$goos" = linux ]; then
  mkdir "$w/stub"
  cat > "$w/stub/systemctl" <<STUB
#!/bin/sh
unit=\$HOME/.config/systemd/user/aiaiowe-sensor.service
stop() { [ -f "$w/pid" ] && kill "\$(cat "$w/pid")" 2>/dev/null && sleep 1; rm -f "$w/pid"; }
case "\$2" in
  restart) stop; setsid \$(sed -n 's/^ExecStart=//p' "\$unit") >>"$w/sensor.log" 2>&1 </dev/null & echo \$! >"$w/pid" ;;
  disable) stop ;;
esac
exit 0
STUB
  chmod +x "$w/stub/systemctl"
  PATH="$w/stub:$PATH"; export PATH
fi

# A test copy of the installer that trusts a throwaway key instead of the
# hardware root keys. The real script has no switch for this, on purpose.
ssh-keygen -q -t ed25519 -N '' -f "$w/key"
ssh-keygen -q -t ed25519 -N '' -f "$w/otherkey"
{
  sed "/<<'SIGNERS'\$/q" "$top/release/install.sh"
  echo "test-root namespaces=\"aiaiowe-release\" $(cut -d' ' -f1,2 "$w/key.pub")"
  sed -n '/^SIGNERS$/,$p' "$top/release/install.sh"
} > "$w/install.sh"

release() { # release VERSION [KEY]: a signed release directory
  d=$w/$1; mkdir -p "$d"
  s="aiaiowe-sensor_$1_${goos}_${goarch}" r="aiaiowe-run_$1_${goos}_${goarch}"
  if [ ! -e "$d/$s" ]; then
    (cd "$top" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-X main.version=$1" -o "$d/$s" ./cmd/aiaiowe-sensor)
  fi
  (cd "$top" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-X main.version=$1" -o "$d/$r" ./cmd/aiaiowe-run)
  (cd "$d" && sha "$s" "$r" > SHA256SUMS)
  rm -f "$d/SHA256SUMS.sig"
  ssh-keygen -q -Y sign -f "${2:-$w/key}" -n aiaiowe-release "$d/SHA256SUMS" 2>/dev/null
}
inst() { sh "$w/install.sh" "$@" >"$w/out" 2>&1; }
answers() { # answers VERSION: the live sensor is VERSION, on disk and on the port
  [ "$("$bin" version)" = "$1" ] || fail "installed $("$bin" version), want $1"
  got=$(curl -fsSi http://127.0.0.1:47811/v0/healthz | tr -d '\r' | sed -n 's/^X-Aiaiowe-Version: //p') || fail "no sensor answering, want $1"
  # v0.2.0 did not report its version.
  [ "$got" = "$1" ] || { [ -z "$got" ] && [ "$1" = 0.2.0 ]; } || fail "version '$got' answering, want $1"
}

release 9.0.1; release 9.0.2
sh "$top/release/install.sh" -version v0.2.0 >"$w/out" 2>&1 || fail "install v0.2.0"
answers 0.2.0; [ -f "$managed" ] || fail "no managed settings"
ok "fresh install of the public, root-signed v0.2.0"

if sh "$top/release/install.sh" -from "$w/9.0.1" >"$w/out" 2>&1; then fail "real installer took a test signature"; fi
grep -q "not signed by an AIAIOWE root key" "$w/out" || fail "wrong refusal"
release 9.0.9 "$w/otherkey"
if inst -from "$w/9.0.9"; then fail "unknown key accepted"; fi
release 9.0.8; echo x >> "$w/9.0.8/aiaiowe-sensor_9.0.8_${goos}_${goarch}"
if inst -from "$w/9.0.8"; then fail "tampered binary accepted"; fi
grep -q "checksum mismatch" "$w/out" || fail "wrong refusal"
answers 0.2.0
ok "refuses a wrong key and a changed binary; nothing touched"

# A dry run shows the list of changes and makes none.
recorded "installed 0.2.0"; recorded "added      $bin"
cp "$record" "$w/record"
inst -dry-run -from "$w/9.0.1" || fail "dry run"
for want in "This will change the sensor from 0.2.0 to 9.0.1" "$bin" "$(shown "$managed")" "Dry run: verified, nothing installed."; do
  grep -qF -- "$want" "$w/out" || fail "dry run did not print: $want"
done
answers 0.2.0; cmp -s "$record" "$w/record" || fail "a dry run wrote to the record"
ok "-dry-run says what would change, and changes nothing"

# Configs made by early versions have no intel section; the upgrade adds it.
sed '/"intel": *{/,/}/d' "$HOME/.aiaiowe/sensor.json" > "$w/old.json"
if grep -q '"intel"' "$w/old.json"; then fail "the test config still has an intel section"; fi
cat "$w/old.json" > "$HOME/.aiaiowe/sensor.json"
"$bin" endpoints -config "$HOME/.aiaiowe/sensor.json" >"$w/out" 2>&1 || fail "the test config does not load"
inst -from "$w/9.0.1" || fail "upgrade to 9.0.1"
answers 9.0.1; [ -f "$managed" ] || fail "managed settings gone"
[ "$(/usr/local/libexec/aiaiowe/previous/aiaiowe-sensor version)" = 0.2.0 ] || fail "previous version not kept"
for want in "RUNNING  aiaiowe-sensor 9.0.1" "CANARY TEST  " "BLOCKED  echo rm -rf ~" "CANARY TEST PASSED" "WIRED "; do
  grep -qF "$want" "$w/out" || fail "installer did not print: $want"
done
recorded "changed the sensor from 0.2.0 to 9.0.1"
recorded "changed    $bin"
recorded "$(shown "$managed")"
feed='"url": "https://feed.aiaiowe.uk/community/"'
grep -qF "$feed" "$HOME/.aiaiowe/sensor.json" || fail "the community feed is not on"
grep -qF "\"dir\": \"$HOME/.aiaiowe/intel\"" "$HOME/.aiaiowe/sensor.json" || fail "no folder for the feed"
grep -qF "NEW: every 15 minutes from https://feed.aiaiowe.uk/community/" "$w/out" || fail "the installer did not announce the download"
recorded "now downloads the threat feed from https://feed.aiaiowe.uk/community/"
case "$(ls -ln "$record")" in -rw-r--r--*" 0 "*) ;; *) fail "the record is not root's alone to write" ;; esac
ok "upgrade 0.2.0 to 9.0.1; the installer shows a block and writes down what it changed"

inst -from "$w/9.0.2" -policy-helper || fail "upgrade with helper"
answers 9.0.2; grep -q policyHelper "$managed" || fail "no policyHelper"
if grep -qF "NEW: every" "$w/out"; then fail "an old download called new"; fi
inst -from "$w/9.0.2" -no-feed || fail "-no-feed"
inst -from "$w/9.0.2" || fail "install after -no-feed"
if grep -qF "$feed" "$HOME/.aiaiowe/sensor.json"; then fail "-no-feed did not last"; fi
recorded "no longer downloads the threat feed"
inst -from "$w/9.0.2" -feed || fail "-feed"
grep -qF "$feed" "$HOME/.aiaiowe/sensor.json" || fail "-feed did not turn it on"
grep -q "^WIRED " "$w/out" || fail "check does not see the hook behind the policy helper"
/usr/local/bin/aiaiowe-policy-helper | grep -q managedSettings || fail "helper"
if inst -from "$w/9.0.1"; then fail "downgrade accepted"; fi
answers 9.0.2
ok "upgrade to 9.0.2 with the policy helper; silent downgrade refused"

inst -rollback || fail "rollback"
answers 9.0.1; cmp -s "$bin" /usr/local/bin/aiaiowe-policy-helper || fail "helper not rolled back"
recorded "went back from 9.0.2 to 9.0.1"
inst -rollback || fail "roll forward"
answers 9.0.2
ok "rollback to 9.0.1, helper too, and forward again"

# A release that passes every check but will not serve.
mkdir -p "$w/9.0.3"
cat > "$w/9.0.3/aiaiowe-sensor_9.0.3_${goos}_${goarch}" <<BROKEN
#!/bin/sh
case "\$(basename "\$0")" in aiaiowe-policy-helper) exec "$w/9.0.2/aiaiowe-sensor_9.0.2_${goos}_${goarch}" policy-helper ;; esac
case "\$1" in
  version) echo 9.0.3 ;;
  serve) echo broken on purpose >&2; exit 1 ;;
  *) exec "$w/9.0.2/aiaiowe-sensor_9.0.2_${goos}_${goarch}" "\$@" ;;
esac
BROKEN
release 9.0.3
if inst -from "$w/9.0.3"; then fail "broken release reported success"; fi
answers 9.0.2; [ -f "$managed" ] || fail "managed settings gone"
[ "$(/usr/local/libexec/aiaiowe/previous/aiaiowe-sensor version)" = 9.0.1 ] || fail "previous version lost"
recorded "tried to change the sensor from 9.0.2 to 9.0.3; it did not start, so 9.0.2 was put back"
ok "a release that does not start is undone; 9.0.2 running again"

# Nothing can start: something else holds the port.
if [ "$goos" = darwin ]; then
  launchctl bootout "gui/$(id -u)/uk.aiaiowe.sensor"
else
  systemctl --user disable
fi
sleep 1
python3 -c 'import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1",47811)); s.listen(); time.sleep(300)' &
hog=$!
if inst -from "$w/9.0.2"; then kill "$hog"; fail "success with no sensor"; fi
kill "$hog"
if [ -e "$managed" ] || [ ! -e "$managed.aiaiowe-off" ]; then fail "Claude Code left fail-closed with no sensor"; fi
grep -q "NO SENSOR IS RUNNING" "$w/out" || fail "no warning"
recorded "NO SENSOR WAS RUNNING"
ok "no version starts: fail-closed settings are switched off, loudly"
sleep 1
inst -from "$w/9.0.2" || fail "repair"
answers 9.0.2; [ ! -e "$managed.aiaiowe-off" ] || fail "leftover off file"
inst -from "$w/9.0.2" || fail "install the same version again"
recorded "every file was already as it should be"
grep -q policyHelper "$managed" || fail "managed settings not restored"
ok "rerun repairs it"

sudo sed -i.orig 's/"allowManagedHooksOnly": true/"allowManagedHooksOnly": true, "cleanupPeriodDays": 30/' "$managed"
before=$(cat "$managed")
inst -rollback || fail "rollback with edited settings"
answers 9.0.1; [ "$(cat "$managed")" = "$before" ] || fail "hand-edited settings changed"
ok "hand-edited managed settings are left alone"

# Edited settings without a helper: the first run installs the helper but must
# leave the file, so the second finds a helper that the settings do not name.
"$bin" managed-settings -config "$HOME/.aiaiowe/sensor.json" |
  sed 's/"allowManagedHooksOnly": true/"allowManagedHooksOnly": true, "cleanupPeriodDays": 30/' > "$w/edited"
sudo cp "$w/edited" "$managed"
inst -from "$w/9.0.2" -policy-helper || fail "helper with edited settings"
cmp -s "$w/edited" "$managed" || fail "hand-edited settings changed"
grep -q "helper is installed but NOT in use" "$w/out" || fail "no warning that the helper is unused"
inst -from "$w/9.0.2" -policy-helper -replace-managed || fail "replace edited settings"
grep -q policyHelper "$managed" || fail "-policy-helper -replace-managed dropped the helper"
if grep -q cleanupPeriodDays "$managed"; then fail "edited settings not replaced"; fi
answers 9.0.2
ok "-policy-helper -replace-managed wires the helper in, even if it was already installed"

sh "$top/release/uninstall.sh" >"$w/out" 2>&1 || fail uninstall
recorded "removed the sensor"
[ -e "$HOME/.aiaiowe/evidence.jsonl" ] || fail "uninstall without -purge deleted the evidence log"
sh "$top/release/uninstall.sh" -purge >"$w/out" 2>&1 || fail "uninstall -purge"
for f in "$bin" /usr/local/bin/aiaiowe-policy-helper /usr/local/libexec/aiaiowe "$managed" "$HOME/.aiaiowe" "$record"; do
  [ ! -e "$f" ] || fail "uninstall left $f"
done
ok "uninstall leaves nothing behind"
echo "all passed"
