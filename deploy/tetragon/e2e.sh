#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
# End-to-end test of the AIAIOWE Tetragon policies on a real kernel.
#
#   sudo deploy/tetragon/e2e.sh TEST_USER
#
# Run after install.sh on a disposable machine (CI runs it on a GitHub
# runner). It switches every policy to enforce, acts as TEST_USER inside and
# outside the launcher, and checks both what happened (refused or not) and what
# Tetragon exported. It writes a decoy SSH key and appends to TEST_USER's
# .bashrc: never run it on a machine you care about.
set -uo pipefail

user=${1:?usage: e2e.sh TEST_USER}
home=$(getent passwd "$user" | cut -d: -f6)
log=/var/log/tetragon/tetragon.log
run=/usr/local/libexec/aiaiowe/aiaiowe-run
fail=0
pass() { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }
as_user() { sudo -u "$user" -H -- "$@"; }

for p in aiaiowe-agent-secrets aiaiowe-agent-kernel; do
  tetra tracingpolicy set-mode --domain static "$p" enforce || bad "set-mode $p enforce"
done

as_user mkdir -p "$home/.ssh"
as_user sh -c "umask 077; echo decoy-not-a-key > '$home/.ssh/id_ed25519'"

# 1. Credentials: refused inside the launcher, readable outside it.
if as_user "$run" bash -c "cat '$home/.ssh/id_ed25519'" >/dev/null 2>&1; then
  bad "agent read ~/.ssh/id_ed25519"
else
  pass "agent read of ~/.ssh/id_ed25519 refused"
fi
if as_user cat "$home/.ssh/id_ed25519" >/dev/null 2>&1; then
  pass "same read outside the launcher still works"
else
  bad "read outside the launcher was refused: the scope leaks"
fi
# Spelling does not matter to the kernel.
if as_user "$run" bash -c "python3 -c \"open('$home/.ssh/'+'id_'+'ed25519').read()\"" >/dev/null 2>&1; then
  bad "agent read via python string concatenation"
else
  pass "obfuscated read refused"
fi

# A new name for the same file is refused too.
if as_user "$run" ln "$home/.ssh/id_ed25519" "$home/e2e-link" 2>/dev/null; then
  bad "agent hard-linked the key to a new name"
  rm -f "$home/e2e-link"
else
  pass "agent hard link of the key refused"
fi

# 2. Port squatting: refused for everything but the installed sensor.
squat='import socket; s=socket.socket(); s.bind(("127.0.0.1",47811)); s.listen()'
if as_user python3 -c "$squat" 2>/dev/null; then
  bad "python bound the sensor port"
else
  pass "python refused the sensor port"
fi
cp /usr/local/bin/aiaiowe-sensor /tmp/aiaiowe-sensor-copy
cfg=$(mktemp -d)
chown "$user" "$cfg"
as_user /usr/local/bin/aiaiowe-sensor init -dir "$cfg/s" >/dev/null
token=$(cat "$cfg/s/token")
as_user env AIAIOWE_SENSOR_TOKEN="$token" timeout 5 /tmp/aiaiowe-sensor-copy serve -config "$cfg/s/sensor.json" >"$cfg/copy.log" 2>&1
if grep -q 'address already in use' "$cfg/copy.log"; then
  pass "a copy of the sensor at another path was refused"
else
  bad "a copy of the sensor at another path was not refused: $(tail -2 "$cfg/copy.log")"
fi
as_user env AIAIOWE_SENSOR_TOKEN="$token" /usr/local/bin/aiaiowe-sensor serve -config "$cfg/s/sensor.json" >/dev/null 2>&1 &
spid=$!
sleep 2
if ss -ltn 'sport = :47811' | grep -q 47811; then
  pass "the installed sensor binds its port"
else
  bad "the installed sensor could not bind its port"
fi
# Leave the sensor running: section 6 sends it hook calls.

# 3. Kernel code: bpf(2) refused for agents, even root ones. As root a NULL
# attr gives EFAULT, so EPERM can only come from the policy.
bpf='import ctypes,os; l=ctypes.CDLL(None,use_errno=True); l.syscall(321,0,0,0); os._exit(ctypes.get_errno())'
python3 -c "$bpf"; outside=$?
"$run" python3 -c "$bpf"; inside=$?
[ "$inside" -eq 1 ] && [ "$outside" -ne 1 ] && pass "agent bpf(2) got EPERM (outside: errno $outside)" \
  || bad "bpf(2) errno inside $inside, outside $outside"

# 4. Reported, not refused: settings tamper, ptrace, outbound connect.
as_user "$run" bash -c "echo '# e2e' >> '$home/.bashrc'" && pass "agent .bashrc write allowed (report only)" || bad "agent .bashrc write refused"
as_user "$run" bash -c 'exec 3<>/dev/tcp/1.1.1.1/53' 2>/dev/null
as_user "$run" bash -c 'true --token=E2ESECRET123 sk-ant-e2eSECRETabcdef'

sleep 3   # export is asynchronous
echo "kprobe events exported:"
jq -c 'select(.process_kprobe) | .process_kprobe | {policy: .policy_name, fn: .function_name, action, args}' "$log" | cut -c1-300
# Not grep -q: it exits at the first match, jq dies of SIGPIPE and pipefail
# turns a found event into a failure.
ev() { jq -c "select(.process_kprobe.policy_name == \"$1\") | .process_kprobe" "$log" | grep -c -- "$2" >/dev/null; }
ev aiaiowe-agent-secrets '"/[^"]*/.ssh/id_ed25519"' && pass "secrets event exported" || bad "no secrets event"
ev aiaiowe-sensor-port '47811' && pass "port event exported" || bad "no port event"
ev aiaiowe-agent-kernel 'security_bpf' && pass "bpf event exported" || bad "no bpf event"
ev aiaiowe-agent-tamper '/.bashrc' && pass "tamper event exported" || bad "no tamper event"
ev aiaiowe-agent-connect '1.1.1.1' && pass "connect event exported" || bad "no connect event"

# 5. Export scope: agent processes yes, the rest of the host no.
jq -r 'select(.process_exec) | .process_exec.parent.binary + " -> " + .process_exec.process.binary' "$log" | sort | uniq -c
# The control read in step 1 ran cat under sudo, outside the launcher.
if jq -e -s '[.[] | select(.process_exec.process.binary == "/usr/bin/cat" and ((.process_exec.parent.binary // "") | endswith("/sudo")))] | length == 0' "$log" >/dev/null \
   && jq -e -s '[.[] | select(.process_exec.parent.binary == "'"$run"'")] | length > 0' "$log" >/dev/null; then
  pass "only agent process trees exported"
else
  bad "export allowlist leaks or misses"
fi
grep -q 'E2ESECRET123\|e2eSECRETabcdef' "$log" && bad "secret argument reached the export file" || pass "secret arguments redacted"
[ "$(stat -c %a "$log")" = 600 ] && pass "export file is 0600" || bad "export file mode $(stat -c %a "$log")"

# 6. Reconciliation: hook ledger against kernel ledger. A stand-in agent
# under the launcher (bash playing Claude Code) waits out the start-up grace,
# makes one Bash hook call and starts the shell it announced, then starts a
# second shell no hook announced, which connects to an address nobody named.
# The hook call itself comes from a child (curl), not the agent: that is
# what a forged hook looks like, and it must be reported too.
hookcall='curl -sf -o /dev/null -H "Authorization: Bearer $TOKEN" -H "X-Aiaiowe-Run: $AIAIOWE_RUN" -H "Content-Type: application/json" \
  -d "{\"hook_event_name\":\"PreToolUse\",\"session_id\":\"e2e\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"true\"}}" \
  http://127.0.0.1:47811/v0/hook/pre-tool-use'
# The agent also starts hook-send as Claude Code does, which is not reported,
# and a program that turns into hook-send, which is.
echo '{"hook_event_name":"PreToolUse","session_id":"e2e","tool_name":"Read","tool_input":{"file_path":"/etc/hostname"}}' > /tmp/e2e-hook.json
chmod 644 /tmp/e2e-hook.json
send='"/usr/local/bin/aiaiowe-sensor", "hook-send", "-env", "TOKEN", "http://127.0.0.1:47811/v0/hook/pre-tool-use"'
real="$(echo "$send" | tr -d '",') < /tmp/e2e-hook.json || echo hook-send failed >&2"
posing="python3 -c 'import os; os.execv(\"/usr/local/bin/aiaiowe-sensor\", [$send])' < /tmp/e2e-hook.json"
agent="sleep 11; $hookcall || echo hook call failed >&2; $real; $posing; bash -c true; sleep 20; bash -c 'exec 3<>/dev/tcp/1.1.1.1/443'; sleep 1"
as_user env TOKEN="$token" "$run" bash -c "$agent" && pass "stand-in agent ran" || bad "stand-in agent failed"
# An agent started outside the launcher.
as_user mkdir -p "$home/.local/bin"
as_user cp /usr/bin/true "$home/.local/bin/claude"
as_user "$home/.local/bin/claude"
sleep 3
kill "$spid" 2>/dev/null
sleep 1

/usr/local/bin/aiaiowe-sensor kernel -config "$cfg/s/sensor.json" -once 2>"$cfg/kernel.log" || { bad "kernel reconciler failed"; cat "$cfg/kernel.log"; }
kev="$cfg/s/kernel-evidence.jsonl"
jq -r '.body.rule + "  run=" + (.body.run // "") + "  " + .body.binary + "  " + .body.detail' "$kev"
count() { jq -s "[.[] | select(.body.rule == \"$1\")] | length" "$kev"; }
[ "$(count aiw.kernel.unaccounted_shell)" -eq 1 ] && pass "one unaccounted shell, the announced one explained" || bad "unaccounted shells: $(count aiw.kernel.unaccounted_shell), want 1"
jq -e -s '[.[] | select(.body.rule == "aiw.kernel.unaccounted_connect" and (.body.detail | startswith("1.1.1.1:443")))] | length == 1' "$kev" >/dev/null \
  && pass "unaccounted connect to 1.1.1.1:443" || bad "no unaccounted connect finding"
n=$(jq -s '[.[] | select(.body.rule == "aiw.kernel.sensor_contact" and (.body.binary | endswith("/aiaiowe-sensor")))] | length' "$kev")
[ "$n" -eq 1 ] && pass "hook-send: the real one accepted, the one that began as another program reported" || bad "hook-send: $n findings, want 1"
for r in secret_access port_squat kernel_code unguarded_agent sensor_contact; do
  [ "$(count aiw.kernel.$r)" -ge 1 ] && pass "finding aiw.kernel.$r" || bad "no aiw.kernel.$r finding"
done
/usr/local/bin/aiaiowe-sensor verify-evidence "$kev" >/dev/null && pass "kernel evidence chain intact" || bad "kernel evidence chain broken"
kegress="$cfg/s/kernel-egress.jsonl"
# The newest published schema is the one the sensor writes.
schema_ver="$(jq -r .properties.schema_version.const "$(ls "$(dirname "$0")"/../../schema/egress-event.v*.json | sort -V | tail -n 1)")"
if [ -s "$kegress" ] && jq -e -s --arg v "$schema_ver" 'all(.[]; .kind == "kernel_event" and .schema_version == $v)' "$kegress" >/dev/null \
   && ! grep -q -e '/home' -e '\.ssh' -e '1\.1\.1\.1' -e 'python' "$kegress"; then
  pass "kernel egress has no paths, binaries or addresses"
else
  bad "kernel egress missing or leaks content"
fi

exit "$fail"
