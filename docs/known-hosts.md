# Remembered hosts

ssh asks once about a new host and then stays quiet. The sensor does the same for the agent's network calls. The first time an agent contacts a host that is not on the allow-list, Claude Code shows:

```
HOST:  docs.example
First contact. Yes: allow, and remember this host so later calls pass. No: stop.
```

**Yes** runs the call and remembers the host. **No** stops it, and the next attempt asks again. Claude Code's dialog for a hook question offers only Yes and No, so there is no separate "always": as in ssh, Yes is always.

```sh
aiaiowe-sensor hosts                      # what you have approved
aiaiowe-sensor hosts forget docs.example  # ask again next time (or forget -all)
aiaiowe-sensor hosts trust docs.example   # approve ahead of time
```

Run these yourself: the agent is denied `trust` and `forget`. After an upgrade, start a new Claude Code session so that it reads the new managed settings.

## What an approval does not do

1. **It answers one question**: may the agent talk to this host. Uploading a file, sending a secret, piping a download to a shell and threat-intel matches are still stopped or asked about, on every host.
2. **It covers one exact name**, not its subdomains, on any port.
3. **It never makes the sensor say "allow".** Claude Code's own permission prompts still apply.
4. **It does not outrank the organisation.** If `aiw.egress.unknown_host` is set to `deny`, in `sensor.json` or in a [policy](policy.md), remembered hosts are ignored.

The list also holds the owners that your code may go to, such as `github.com/acme`: [git-owners.md](git-owners.md). An owner is not an approval of the host, and a host is not an approval of its owners.

A Yes is used once and not kept when the same call raised another question, names more than five new hosts, asks for a pattern of hosts, uses an internationalised (`xn--`) name, or turns off identity checks.

## Why there is no TLS pin

ssh must pin a host's key because nothing else vouches for it. TLS has certificate authorities for that, and pinning a certificate as well costs more than it gives:

* Public certificates last at most 200 days since March 2026 and 47 days from March 2029 (CA/Browser Forum ballot SC-081v3). A pinned certificate would raise a false alarm at each renewal, and large sites serve several at once.
* The sensor does not make the connection, `curl` or `git` does. To learn a pin it would have to connect to the host itself, before anyone had approved that.

What matters is that the identity check **runs**. So an approval does not count when the command turns it off: `curl -k`, `--resolve`, `wget --no-check-certificate`, `ssh -o StrictHostKeyChecking=no`, `git -c http.sslVerify=false` and similar are asked about every time, approved host or not. SSH host keys stay pinned by ssh itself in `~/.ssh/known_hosts`.

Plain `http://` has no identity to check. An approval covers it, so approve such a host only on a network you trust. Anthropic's own endpoints, which the sensor does check itself, have CA-key memory: [endpoints.md](endpoints.md).

## How a Yes is recognised

No hook reports a dialog's answer, so the sensor puts three events together:

1. `PreToolUse`: the sensor answers `ask` and notes the call.
2. `PermissionRequest`, same session, tool and input: Claude Code is about to show the dialog.
3. `PostToolUse` or `PostToolUseFailure` with the same `tool_use_id`: the call ran, so the answer was Yes.

Tested with Claude Code 2.1.355: in the default, `auto`, `dontAsk` and `bypassPermissions` modes a hook's `ask` always showed the dialog, and `claude -p` refused the call without one. Sessions started by an SDK program are never learned from, because its code may answer the dialog. If an event is lost, the host is asked about again. Sites that Claude opens in its own browser are remembered in the same way, with the managed settings of the release that added this.

## Where it is kept

`~/.aiaiowe/known_hosts.json`, mode 0600: name, dates, and whether it came from a prompt or a command. Each approval is also a `host_approval` record in the hash-chained evidence log, with the session and tool call, and calls that passed because of one list the host under `known_hosts`. Neither leaves the machine; the egress schema is unchanged. Names are not hashed as ssh can do, because the evidence log beside it already holds them and you need to be able to read the list.

A Yes to any other question of the sensor about a command, a file or a web page is only logged, except that a Yes to an old base image counts until the session ends: [dockerfiles.md](dockerfiles.md#your-yes-is-in-the-log).

A host unused for 90 days is asked about again. A damaged file counts as empty.

```json
"known_hosts": { "disabled": false, "expire_days": 90 }
```

`disabled: true` asks about every unlisted host every time.
