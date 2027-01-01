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
  cp "$top/release/uninstall.sh" "$d/"
  (cd "$d" && sha "$s" "$r" uninstall.sh > SHA256SUMS)
  rm -f "$d/SHA256SUMS.sig"
  ssh-keygen -q -Y sign -f "${2:-$w/key}" -n aiaiowe-release "$d/SHA256SUMS" 2>/dev/null
}
inst() { sh "$w/install.sh" "$@" >"$w/out" 2>&1; }
# As Homebrew's aiaiowe-install. Not "VAR=x inst": macOS sh keeps VAR set after that.
inst_brew() { env AIAIOWE_BREW_PREFIX="$b" sh "$w/install.sh" "$@" >"$w/out" 2>&1; }
printed() { for want in "$@"; do grep -qF -- "$want" "$w/out" || fail "did not print: $want"; done; }
# typed ANSWERS ARGS...: the installer in a terminal, with ANSWERS typed at it.
typed() {
  keys=$1; shift
  python3 -c 'import os, pty, sys
keys = iter(sys.argv[1]); seen = b""
pid, fd = pty.fork()
if pid == 0: os.execvp("sh", ["sh"] + sys.argv[2:])
while True:
    try: b = os.read(fd, 4096)
    except OSError: break
    if not b: break
    sys.stdout.buffer.write(b); seen += b
    if seen.endswith((b"with the reason): ", b"[N]o, or [w]hy: ")):
        seen = b""; os.write(fd, next(keys, "n").encode() + b"\n")
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))' "$keys" "$w/install.sh" "$@" >"$w/out" 2>&1
}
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
if typed wn -from "$w/9.0.1"; then fail "went ahead after no"; fi
printed "from 0.2.0 to 9.0.1:" "the program is replaced; 0.2.0 is kept" "NEW: it downloads" "the sensor restarts: for a second or two, Claude Code refuses commands" "Go ahead, and restart the sensor now?" "1. The sensor program" "Nothing was changed."
printed "NEW: count this install once a week" "6. Weekly count of installs" "-no-count"
if grep -qF "Do you use Claude projects here?" "$w/out"; then fail "asked about project chat after a no"; fi
answers 0.2.0; cmp -s "$record" "$w/record" || fail "a no wrote to the record"
ok "in a terminal: a short list, every file after w, and no means no"
inst -from "$w/9.0.1" || fail "upgrade to 9.0.1"
answers 9.0.1; [ -f "$managed" ] || fail "managed settings gone"
[ "$(/usr/local/libexec/aiaiowe/previous/aiaiowe-sensor version)" = 0.2.0 ] || fail "previous version not kept"
printed "  tested " "  installed " "  restarted   the sensor now runs 9.0.1" "  connected " "CANARY TEST  " "BLOCKED  echo rm -rf ~" "CANARY TEST PASSED" "Then you are covered."
if grep -qE "^(kept|wrote|set) " "$w/out"; then fail "internal messages shown"; fi
"$bin" check -recent 0 | grep -q "^WIRED " || fail "not wired"
recorded "changed the sensor from 0.2.0 to 9.0.1"
recorded "changed    $bin"
recorded "$(shown "$managed")"
feed='"url": "https://feed.aiaiowe.uk/community/"'
grep -qF "$feed" "$HOME/.aiaiowe/sensor.json" || fail "the community feed is not on"
grep -qF "\"dir\": \"$HOME/.aiaiowe/intel\"" "$HOME/.aiaiowe/sensor.json" || fail "no folder for the feed"
grep -qF "NEW: every 15 minutes from https://feed.aiaiowe.uk/community/" "$w/out" || fail "the installer did not announce the download"
grep -qx "5. Connection: a check of Anthropic.s own addresses" "$w/out" || fail "the endpoint check has no section of its own"
recorded "now downloads the threat feed from https://feed.aiaiowe.uk/community/"
printed "git clean of your home folder or of a folder of the system"
recorded "new: git clean of the home folder"
recorded "new: a command that env -C, sudo -D or systemd-run starts"
case "$(ls -ln "$record")" in -rw-r--r--*" 0 "*) ;; *) fail "the record is not root's alone to write" ;; esac
counted() { [ "$("$bin" setup -count-state)" = on ]; }
if counted; then fail "the weekly count was turned on with nobody there"; fi
cp "$record" "$w/record"
inst -from "$w/9.0.1" || fail "the same version again"
printed "9.0.1 is already running and every file is as it should be. Nothing was changed." "CANARY TEST PASSED" "-repair"
cmp -s "$record" "$w/record" || fail "nothing to do, but the record changed"
rm "$HOME/.claude/settings.json"
typed y -from "$w/9.0.1" || fail "put right"
printed "This will put these right:" "token is missing or different"
if counted || grep -q "count this install" "$w/out"; then fail "the count is taken for something to put right"; fi
if grep -q "the program is not" "$w/out"; then fail "a false alarm"; fi
printed "The sensor restarts:" "Restart any open Claude Code sessions. Then you are covered."
inst -repair -from "$w/9.0.1" || fail "-repair"
printed "You are covered. Open Claude Code sessions can stay open"
if grep -q "Restart any open" "$w/out"; then fail "asked for a restart that is not needed"; fi
recorded "every file was already as it should be"
ok "the same version again: nothing to do, or only what is wrong; -repair puts every file back"
ok "upgrade 0.2.0 to 9.0.1; the installer shows a block and writes down what it changed"

inst -dry-run -from "$w/9.0.2" || fail "dry run of 9.0.2"
printed "In a terminal, a yes to this list turns it on"
typed y -from "$w/9.0.2" -policy-helper || fail "upgrade with helper"
printed "NEW: count this install once a week" "To go on without it: answer n" "To turn it off later: "
counted || fail "a yes to the list did not turn the count on"
recorded "now counted once a week"
"$bin" count | grep -qF "POST https://metrics.aiaiowe.uk/v1/count?v=9.0.2&os=$goos&arch=$goarch&age=0-1w" || fail "count does not show the request"
[ ! -e "$HOME/.aiaiowe/count.log" ] || fail "a request on the first day"
answers 9.0.2; grep -q policyHelper "$managed" || fail "no policyHelper"
if grep -qF "NEW: every" "$w/out"; then fail "an old download called new"; fi
inst -from "$w/9.0.2" -no-feed || fail "-no-feed"
inst -from "$w/9.0.2" || fail "install after -no-feed"
if grep -qF "$feed" "$HOME/.aiaiowe/sensor.json"; then fail "-no-feed did not last"; fi
recorded "no longer downloads the threat feed"
inst -from "$w/9.0.2" -feed || fail "-feed"
grep -qF "$feed" "$HOME/.aiaiowe/sensor.json" || fail "-feed did not turn it on"
"$bin" check -recent 0 | grep -q "^WIRED " || fail "check does not see the hook behind the policy helper"
/usr/local/bin/aiaiowe-policy-helper | grep -q managedSettings || fail "helper"
counted || fail "an upgrade lost the count"
no_count=/usr/local/libexec/aiaiowe/no-count
sudo touch "$no_count"
"$bin" count | grep -qF "off on this machine" || fail "the file does not stop the count"
inst -from "$w/9.0.2" || fail "the same version with the file"
printed "Nothing was changed."
inst -from "$w/9.0.2" -count || fail "-count over the file"
if ! counted || [ -e "$no_count" ]; then fail "-count left the file"; fi
printed "That file is there now. -count removes it."
inst -from "$w/9.0.2" -no-count || fail "-no-count"
if counted || [ ! -e "$no_count" ]; then fail "-no-count did not turn it off"; fi
recorded "keeps the weekly count off for everybody on this machine"
recorded "no longer counted once a week"
typed y -repair -from "$w/9.0.2" || fail "repair after -no-count"
if counted; then fail "-no-count did not last"; fi
inst -from "$w/9.0.2" -yes || fail "-yes after -no-count"
if counted; then fail "-yes turned the count on"; fi
inst -from "$w/9.0.2" -count || fail "-count"
if ! counted || [ -e "$no_count" ]; then fail "-count did not turn it on"; fi
ok "the weekly count: only after a yes, off with a flag or a file, and it stays off"
conf=$HOME/.aiaiowe/sensor.json gone=/usr/local/libexec/aiaiowe/no-project-chat
allowed() { grep -qF "\"$1\"" "$conf"; }
[ -e "$gone" ] || fail "the no from the first terminal run was not kept"
sudo rm -f "$gone"
# Nobody there to ask: not allowed, and the way to allow it is shown.
inst -repair -from "$w/9.0.2" || fail "repair"
printed "9. Project chat:" "not allowed. To allow it:" "project threads cannot send you messages; to allow it:"
if allowed dynamic:hearthbot || [ -e "$gone" ]; then fail "project chat was decided with nobody there"; fi
typed yown -repair -from "$w/9.0.2" || fail "no to project chat"
[ "$(grep -oF "Do you use Claude projects here?" "$w/out" | wc -l)" -eq 3 ] || fail "an unclear answer or a why was taken for a no"
recorded "you said no to messages"
printed "No, or never heard of it:  press Enter." "Press y, n or w." "the sensor refuses tools that it does not know" "writes goes to your project at claude.ai."
if allowed dynamic:hearthbot || [ ! -e "$gone" ]; then fail "a no was not kept"; fi
typed y -repair -from "$w/9.0.2" || fail "repair after a no"
if grep -qF "Do you use Claude projects here?" "$w/out"; then fail "asked again after a no"; fi
if grep -qF "project threads cannot" "$w/out"; then fail "a no is brought up again"; fi
inst -from "$w/9.0.2" -project-chat || fail "-project-chat"
if ! allowed dynamic:hearthbot || [ -e "$gone" ]; then fail "-project-chat did not allow it"; fi
recorded "may now send you messages (dynamic:hearthbot)"
inst -from "$w/9.0.2" -no-project-chat || fail "-no-project-chat"
if allowed dynamic:hearthbot; then fail "-no-project-chat did not take it back"; fi
recorded "may no longer send you messages"
sudo rm -f "$gone"
typed yy -repair -from "$w/9.0.2" || fail "yes to project chat"
allowed dynamic:hearthbot || fail "a yes was not kept"
printed "project threads may send you messages"
sed 's/"dynamic:hearthbot"/"hearthbot"/' "$conf" > "$w/named.json"; cat "$w/named.json" > "$conf"
typed y -repair -from "$w/9.0.2" || fail "allowed by name"
printed "for any tool server called hearthbot"
allowed hearthbot || fail "an approval by name was changed unasked"
inst -from "$w/9.0.2" -project-chat || fail "-project-chat over a name"
allowed dynamic:hearthbot || fail "the name was not replaced"
if allowed hearthbot; then fail "the bare name is still approved"; fi
ok "project chat: asked once, no by default, changed with a flag, written down"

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
sed 's/"dynamic:hearthbot"/"hearthbot"/' "$conf" > "$w/named.json"; cat "$w/named.json" > "$conf"
if inst -from "$w/9.0.3" -project-chat; then fail "broken release reported success"; fi
allowed hearthbot || fail "a failed upgrade lost an approval by name"
if allowed dynamic:hearthbot; then fail "a failed upgrade left project chat changed"; fi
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
# The record after the last removal. macOS has no tac.
since_removed() { awk '/removed the sensor/ { t = ""; next } { t = t $0 "\n" } END { printf "%s", t }' "$record"; }
ok "-policy-helper -replace-managed wires the helper in, even if it was already installed"

sh /usr/local/libexec/aiaiowe/uninstall.sh >"$w/out" 2>&1 || fail uninstall
recorded "removed the sensor"
[ -e "$HOME/.aiaiowe/evidence.jsonl" ] || fail "uninstall without -purge deleted the evidence log"
# A first install that finds Claude Code settings of somebody else ends early.
# The answers must be kept and written down all the same.
[ ! -e "$managed" ] || fail "uninstall left $managed"
echo '{"cleanupPeriodDays": 30}' | sudo tee "$managed" >/dev/null
if inst -from "$w/9.0.2" -no-count -no-feed; then fail "went on over settings of somebody else"; fi
if [ ! -e "$no_count" ] || [ ! -e /usr/local/libexec/aiaiowe/no-feed ]; then fail "a no was not kept"; fi
recorded "but Claude Code is NOT connected yet"
sh /usr/local/libexec/aiaiowe/uninstall.sh >"$w/out" 2>&1 || fail "uninstall over settings of somebody else"
if inst -from "$w/9.0.2" -count; then fail "went on over settings of somebody else"; fi
counted || fail "-count did not turn it on"
since_removed | grep -qF "now counted once a week at metrics.aiaiowe.uk" || fail "the count is not in the record"
sh /usr/local/libexec/aiaiowe/uninstall.sh >"$w/out" 2>&1 || fail "second uninstall over settings of somebody else"
grep -qF '"cleanupPeriodDays": 30' "$managed" || fail "settings of somebody else were changed"
sudo rm -f "${managed:?}"
ok "a first install over settings of somebody else keeps the answers and writes them down"
typed y -from "$w/9.0.2" || fail "first install"
printed "AIAIOWE sensor 9.0.2. Signature good" "This will:" "use the settings, keys and log you already have" "What you will notice in Claude Code:" "/goal" "each check starts the sensor's program" "can no longer set GOMAXPROCS" "To undo it:     sh /usr/local/libexec/aiaiowe/uninstall.sh" "Then you are covered."
recorded "Claude Code starts $bin hook-send for each check"
printed "count this install once a week"
since_removed | grep -qF "now counted once a week" || fail "a first install over kept settings does not record the count"
since_removed | grep -qF "new check: known-bad packages" || fail "a first install does not record the check of package files"
since_removed | grep -qF "new: the sensor asks before a command stops or removes a program" || fail "a first install does not record the questions about protection"
answers 9.0.2
ok "a first install in a terminal"
old_token=$(cat "$HOME/.aiaiowe/token")
openssl rand -hex 32 > "$HOME/.aiaiowe/token"
inst -from "$w/9.0.2" -repair || fail "repair with a new token"
answers 9.0.2
if grep -qF "$old_token" "$HOME/.claude/settings.json"; then fail "the old token stayed"; fi
grep -qF "$(cat "$HOME/.aiaiowe/token")" "$HOME/.claude/settings.json" || fail "the new token is not in use"
ok "a new token, as the threat model says"
b=$w/brew; mkdir -p "$b/bin"; touch "$b/bin/aiaiowe-install"
note=$b/etc/aiaiowe-sensor/THE-SENSOR-IS-STILL-RUNNING.txt
inst_brew -from "$w/9.0.2" || fail "as aiaiowe-install"
printed "$note" "aiaiowe-uninstall"
[ -f "$note" ] || fail "no note for brew uninstall"
recorded "$note"
inst -from "$w/9.0.2" || fail "install.sh beside Homebrew"
printed "Nothing was changed."; [ -f "$note" ] || fail "install.sh forgot Homebrew's copy"
rm "$b/bin/aiaiowe-install"
"$bin" check -recent 0 | grep -qF "Homebrew's copy is gone" || fail "check does not notice"
inst -from "$w/9.0.2" || fail "install.sh after brew uninstall"
[ ! -e "$note" ] || fail "the note stayed"
if "$bin" check -recent 0 | grep -qF "Homebrew's copy"; then fail "check still speaks of Homebrew"; fi
touch "$b/bin/aiaiowe-install"
inst_brew -from "$w/9.0.2" || fail "as aiaiowe-install again"
ok "installed through Homebrew, and after brew uninstall"
sh "$top/release/uninstall.sh" -purge >"$w/out" 2>&1 || fail "uninstall -purge"
printed "brew uninstall aiaiowe-sensor"; [ ! -e "$note" ] || fail "uninstall left the note"
for f in "$bin" /usr/local/bin/aiaiowe-policy-helper /usr/local/libexec/aiaiowe "$managed" "$HOME/.aiaiowe" "$record"; do
  [ ! -e "$f" ] || fail "uninstall left $f"
done
ok "uninstall leaves nothing behind"

# From the last release that did not fix the shell variables, and back again.
sh "$top/release/install.sh" -version v0.8.1 >"$w/out" 2>&1 || fail "install v0.8.1"
answers 0.8.1; cp "$managed" "$w/managed.081"
if grep -q CLAUDE_CODE_SHELL_PREFIX "$managed"; then fail "0.8.1 has the pins already"; fi
if grep -qF "Project chat" "$w/out"; then fail "offered project chat for a version that cannot check it"; fi
unset CLAUDECODE # inside Claude Code, setup does not trust the environment
BASH_ENV=$w/mine.sh GODEBUG=cgocheck=0; export BASH_ENV GODEBUG
typed yy -from "$w/9.0.1" || fail "upgrade from 0.8.1"
unset BASH_ENV GODEBUG
printed "NEW: the sensor also reads the agent's finished replies"
printed "NEW: if the agent's words look like a notice from AIAIOWE" "NEW: the sensor asks you about a command that runs a script which is"
recorded "new checks: words that look like a notice from AIAIOWE"
printed "NEW: the sensor reads the Dockerfiles that the agent writes" "scrambled, before a command runs it" "NEW: it asks before the agent writes a file that starts a command" "NEW: the log on this machine shows which questions you said yes to"
printed "NEW: Claude Code starts the sensor's program for each check"
grep -qF hook-send "$managed" || fail "the checks do not go through the sensor's program"
printed "NEW: more commands are refused: mkswap, mke2fs and sfdisk on a disk"
printed "NEW: once in a session, a command that lends your ssh keys to a server" "NEW: more ways to write a command are read, also in scripts"
recorded "new: a tip next to a command that lends your ssh keys to a server"
printed "NEW: a command that copies, packs or reads a whole folder of keys or"
recorded "new: a command that copies, packs or reads a whole folder of keys or logins"
printed "NEW: the sensor asks you before a command stops or removes a program" "NEW: code in Python, Node, Ruby or Perl that runs what arrives over a"
recorded "new: the sensor asks before a command stops or removes a program that protects this computer"
printed "NEW: the sensor asks you about a git push or gh repo create that sends" "aiaiowe-sensor hosts trust github.com/OWNER"
recorded "new check: code that goes to an owner that you have not approved"
printed "NEW: the sensor refuses a git push whose commits hold a private" "How to turn it off: https://github.com/aiaiowe/sensor/blob/main/docs/push-secrets.md"
recorded "new check: private keys and tokens of a known form in the commits that a git push sends"
printed "NEW: the sensor compares packages that the agent adds to a file such as" "NEW: before an install, such as npm ci, uv run, or a build or test with go or cargo,"
recorded "new check: known-bad packages that the agent adds to files"
printed "NEW: the sensor asks you about a command that uses a package or" "FOR THIS THE SENSOR READS what web pages, web searches, MCP servers and"
recorded "new check: a command that uses a package or a repository whose name the agent has only met in text from outside"
printed "NEW: a project's own settings can no longer choose the shell" "Restart any open Claude Code sessions."
printed "NEW: git clean of your home folder" "NEW: a question shows an address that a command works out" "(hostname -I), as it is written"
recorded "draw no question in front of an everyday git command"
answers 9.0.1; grep -qF "\"BASH_ENV\": \"$w/mine.sh\"" "$managed" || fail "the person's own BASH_ENV was lost"
grep -qF '"CLAUDE_CODE_SHELL_PREFIX": ""' "$managed" || fail "no pins"
grep -qF /v0/hook/stop "$managed" || fail "replies are not read"
recorded "Claude Code now starts $bin hook-send for each check"
recorded "Claude Code gets GOMAXPROCS, GOMEMLIMIT and GODEBUG from its managed settings"
grep -qF '"GOMEMLIMIT": ""' "$managed" || fail "the Go variables are not fixed"
recorded "kept your BASH_ENV=$w/mine.sh"
recorded "did not keep your GODEBUG for Claude Code"
inst -from "$w/9.0.1" || fail "again"
printed "Nothing was changed."
allowed dynamic:hearthbot || fail "a yes on the first upgrade was not kept"
inst -rollback || fail "rollback to 0.8.1"
printed "that version's checks do not work with Claude Code's own sandbox on"
printed "0.8.1 cannot tell the server added when Claude" "stops, because 0.8.1 has no such count"
recorded "no longer counted once a week: 0.8.1 has no such count"
recorded "0.8.1 does not work with Claude Code's own sandbox on"
recorded "can no longer send you messages: 0.8.1"
printed "Claude Code no longer sends finished replies to the sensor."
recorded "0.8.1 does not check for words that look like a notice from AIAIOWE"
recorded "sends Claude Code's tool calls and prompts to the sensor"
answers 0.8.1; cmp -s "$managed" "$w/managed.081" || fail "0.8.1's Claude Code settings did not come back"
inst -rollback || fail "forward to 9.0.1"
printed "allowed again, as your settings say" "may send you messages again"
if counted; then fail "the count came back without a yes"; fi
recorded "may send you messages again (dynamic:hearthbot)"
recorded "sends Claude Code's tool calls, prompts and finished replies, and what tools bring back, to the sensor"
answers 9.0.1; grep -qF "\"BASH_ENV\": \"$w/mine.sh\"" "$managed" || fail "the pins did not come back"
ok "from 0.8.1, back to it with its own settings, and forward"

# 0.8.1 has no hook-send, so it must never run under settings that need it.
hand_edit() { sudo sed -i.orig 's/"allowManagedHooksOnly": true/"allowManagedHooksOnly": true, "cleanupPeriodDays": 30/' "$managed"; }
hand_edit; before=$(cat "$managed")
if inst -rollback; then fail "went back under settings that 0.8.1 cannot serve"; fi
printed "0.8.1 does not work with Claude Code's settings" "nothing was changed" "-replace-managed"
answers 9.0.1; [ "$(cat "$managed")" = "$before" ] || fail "a refused rollback changed the settings"
if sh "$top/release/install.sh" -version v0.8.1 -allow-downgrade -no-managed >"$w/out" 2>&1; then fail "downgraded under settings that 0.8.1 cannot serve"; fi
printed "0.8.1 does not work with Claude Code's settings" "-managed and -replace-managed added"
answers 9.0.1
mv ~/.aiaiowe/sensor.json "$w/sensor.json"
if inst -rollback -replace-managed; then fail "went back without settings to write"; fi
printed "sensor.json is missing" "Nothing was changed" "new tenant ID"
if inst -rollback; then fail "went back without settings to write"; fi
printed "sensor.json is missing"
if grep -qF "edited by hand" "$w/out"; then fail "a missing file was called a hand edit"; fi
sed 's/^{/{"listen": 1,/' "$w/sensor.json" > ~/.aiaiowe/sensor.json
if inst -rollback -replace-managed; then fail "went back to a version that cannot read the file"; fi
printed "0.8.1 cannot read" "Stay on 9.0.1"
answers 9.0.1; [ "$(cat "$managed")" = "$before" ] || fail "a refused rollback changed the settings"
mv "$w/sensor.json" ~/.aiaiowe/sensor.json
inst -rollback -replace-managed || fail "rollback with -replace-managed"
recorded "refuse every command, prompt and file read until they are restarted"
answers 0.8.1; cmp -s "$managed" "$w/managed.081" || fail "0.8.1's settings did not come back"
hand_edit
inst -rollback || fail "forward under edited settings"
printed "call the sensor in the old" "-replace-managed" "do not hand over what MCP"
recorded "do not hand it over"
recorded "Claude Code's settings still call the sensor in the old way"
answers 9.0.1; if grep -qF hook-send "$managed"; then fail "edited settings changed"; fi
inst -from "$w/9.0.1" -replace-managed || fail "replace the old settings"
printed "NEW: Claude Code also hands over what MCP servers and web searches bring"
recorded "now also hands what MCP servers and web searches bring back"
printed "NEW: Claude Code starts the sensor's program for each check"
grep -qF hook-send "$managed" || fail "still the old settings"
sh "$top/release/install.sh" -version v0.8.1 -allow-downgrade >"$w/out" 2>&1 || fail "-allow-downgrade"
printed "that version's checks do not work with Claude Code's own sandbox on"
if grep -qF "NEW: Claude Code starts" "$w/out"; then fail "a downgrade called new"; fi
answers 0.8.1; if grep -qF hook-send "$managed"; then fail "0.8.1 under settings it cannot serve"; fi
sh "$top/release/uninstall.sh" -purge >"$w/out" 2>&1 || fail "uninstall -purge"
ok "0.8.1 never runs under settings that need hook-send"

# From the last release that did not read Dockerfiles, and back again.
sh "$top/release/install.sh" -version v0.13.0 >"$w/out" 2>&1 || fail "install v0.13.0"
answers 0.13.0; cp "$managed" "$w/managed.0130"
files='"Edit|MultiEdit|Write|NotebookEdit"'
if grep -qF "$files" "$managed"; then fail "0.13.0 hears about files already"; fi
inst -from "$w/9.0.1" || fail "upgrade from 0.13.0"
printed "NEW: the sensor reads a Dockerfile that the agent writes" "NEW: the log on this machine shows which of the sensor's questions" "tells the sensor when it asks you about a file" "JavaScript that an obfuscator has" "NEW: if you use Claude Code's own sandbox, the sensor asks you about" "A host that a command asks the sandbox to open counts" "AFTER THIS UPGRADE, NOT BEFORE: 0.13.0 does not" "With that line in the file, 0.13.0 does not start again" "helm un and helm del" "in two to four" "NEW: the sensor asks you about a command that changes something" "IF AN AGENT DEPLOYS WITH NOBODY THERE" "NEW: the sensor asks you before the agent writes a file that starts a command" "Restart any open Claude Code sessions."
cp "$managed" "$w/managed.new"; sudo cp "$w/managed.0130" "$managed"
inst -from "$w/9.0.1" -replace-managed || fail "old settings under the new program"
printed "the log on this machine shows which"
cmp -s "$managed" "$w/managed.new" || fail "settings not brought up to date"
inst -from "$w/9.0.1" || fail "again"
if grep -qF "NEW: if the agent's words look like a notice" "$w/out"; then fail "called an old check new"; fi
recorded "new checks: base images without security fixes"
recorded "new check: commands that leave Claude Code's own sandbox"
recorded "hosts that a command asks it to open. Where nobody can answer, each of these questions is a refusal"
recorded "new check: commands that change something that is running"
recorded "Claude Code now also reports to the sensor when it asks you about a file"
answers 9.0.1; [ "$(grep -cF "$files" "$managed")" = 3 ] || fail "the three entries for files are not there"
cp ~/.aiaiowe/sensor.json "$w/sensor.json"
sed 's/"overrides": null/"overrides": {"aiw.sandbox.leave": "record"}/' "$w/sensor.json" > ~/.aiaiowe/sensor.json
grep -qF aiw.sandbox.leave ~/.aiaiowe/sensor.json || fail "the test did not change the rule"
if inst -rollback; then fail "went back to a version that does not know a rule in sensor.json"; fi
printed "0.13.0 would not start" "aiw.sandbox.leave" "Nothing was changed"
answers 9.0.1
cp "$w/sensor.json" ~/.aiaiowe/sensor.json
inst -rollback || fail "rollback to 0.13.0"
printed "0.13.0 does not ask before a command changes something that is running"
recorded "0.13.0 does not check for commands that change something that is running"
printed "0.13.0 does not ask when a command leaves Claude Code's own sandbox"
printed "command asks that sandbox to open"
recorded "0.13.0 does not check for commands that leave Claude Code's own sandbox"
printed "0.13.0 does not read Dockerfiles" "0.13.0 does not ask about scrambled JavaScript"
recorded "0.13.0 does not check for JavaScript that an obfuscator has scrambled"
recorded "0.13.0 does not check for base images without security fixes"
printed "0.13.0 refuses git clean of your home folder in fewer forms"
recorded "0.13.0 refuses git clean of the home folder in fewer forms"
recorded "0.13.0 does not look at the folder that env -C"
answers 0.13.0; cmp -s "$managed" "$w/managed.0130" || fail "0.13.0's Claude Code settings did not come back"
sh "$top/release/uninstall.sh" -purge >"$w/out" 2>&1 || fail "uninstall -purge"
ok "from 0.13.0, back to it with its own settings"
echo "all passed"
