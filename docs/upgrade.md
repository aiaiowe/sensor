# Upgrade and roll back

Status: v0, 2026-12-23. Code: [`release/install.sh`](../release/install.sh).
Threats: T56, T57, T67 to T69 in [threat-model.md](threat-model.md).

## Commands

| | Homebrew (macOS) | Without Homebrew |
| :- | :- | :- |
| Upgrade | `brew upgrade aiaiowe-sensor && aiaiowe-install` | download and read the new `install.sh`, then `sh install.sh` |
| Go back | `aiaiowe-install -rollback` | `sh install.sh -rollback` |
| Repair | `aiaiowe-install`, or `aiaiowe-install -repair` to put every file back | `sh install.sh`, `sh install.sh -repair` |
| Remove | `aiaiowe-uninstall`, then `brew uninstall aiaiowe-sensor` | `sh /usr/local/libexec/aiaiowe/uninstall.sh` |
| See the live version | `/usr/local/bin/aiaiowe-sensor version` | the same |

If you installed with `install.sh` and want Homebrew from now on, run `brew
install aiaiowe/tap/aiaiowe-sensor` and then `aiaiowe-install`. It upgrades
the sensor in place and keeps your enrolment, keys and evidence log.

## Why Homebrew needs a second command

Homebrew's directories belong to the developer, so any process running as the
developer, a coding agent included, can write to them. The sensor watches
those agents, so the copy that runs must be one they cannot change.

So `brew` is only a courier. It downloads the signed release files and links
two commands, `aiaiowe-install` and `aiaiowe-uninstall`. `aiaiowe-install`
checks the hardware root signature and puts the sensor in root-owned
`/usr/local`. `brew upgrade`, `brew cleanup` and `brew uninstall` therefore
never touch the running sensor and cannot leave Claude Code without one.

`brew uninstall` cannot run or say anything of ours. It does list files left in
Homebrew's `etc` folder, so `aiaiowe-install` keeps a note there named
`THE-SENSOR-IS-STILL-RUNNING.txt`, and `aiaiowe-uninstall` takes it away. Once
Homebrew's copy is gone, `aiaiowe-sensor check` says so, and
`sh /usr/local/libexec/aiaiowe/uninstall.sh` still removes the sensor.
`brew uninstall` also ends Homebrew's trust in the formula, so to install again
use the full name, `aiaiowe/tap/aiaiowe-sensor`.

## What it changes on your machine

The installer shows a short list before it starts, and asks. `w` shows every
file below with the reason. `-dry-run` shows that and stops. If the same version
already runs and every file is as it should be, it says so, changes nothing and
needs no password. If something is wrong, it lists that and offers to put it
right.

| Where | What | Who can change it |
| :- | :- | :- |
| `/usr/local/bin/aiaiowe-sensor` | The sensor | root |
| `/usr/local/bin/aiaiowe-policy-helper` | Only with `-policy-helper` | root |
| `/usr/local/libexec/aiaiowe/` | The launcher, the uninstaller, and the version before the last upgrade, and an empty file for each `-no-` option that you chose, such as `no-count` | root |
| Homebrew only: `$(brew --prefix)/etc/aiaiowe-sensor/` | The note for `brew uninstall` | you |
| macOS: `~/Library/LaunchAgents/uk.aiaiowe.sensor.plist`<br>Linux: `~/.config/systemd/user/aiaiowe-sensor.service` | Starts the sensor when you log in | you |
| `~/.aiaiowe/` | Settings, keys, evidence log, marks from `review`, and `count.log` and `count.json` of the [weekly count](count.md) | you |
| `~/.claude/settings.json` | One added line: the token for the sensor | you |
| macOS: `'/Library/Application Support/ClaudeCode/managed-settings.json'`<br>Linux: `/etc/claude-code/managed-settings.json` | Sends tool calls, what tools bring back, prompts and [finished replies](replies.md) to the sensor and allows no other hooks | root |
| `/var/log/aiaiowe-changes.log` | The record of all this | root |

It also turns on one download, the signed [threat feed](intel.md), unless you
pass `-no-feed`. In a terminal, a yes to the list also turns on the
[weekly count of installs](count.md), unless you pass `-no-count`. With `-yes`,
or with nobody there to answer, that is not turned on, unless you pass `-count`.

In a terminal it asks one more question, once: may threads of a Claude project
send you messages? They do that through a tool server called `hearthbot`, and
the sensor refuses tool servers that it does not know. The usual answer is no.
A yes adds `dynamic:hearthbot` to `mcp_approved` in `~/.aiaiowe/sensor.json`:
all tools of the server that was added when Claude started, not of one that a
project's files define. What a thread writes goes to your project at claude.ai.
An organisation policy that sets `mcp.default` decides instead. With `-yes`, or with nobody there to answer, it stays refused. To change
it later, use `-project-chat` or `-no-project-chat`. A sensor from before this
question refuses `dynamic:hearthbot`, so after a rollback to one, project
threads cannot send you messages until you upgrade again.

Each install, upgrade, rollback, failed upgrade and removal adds an entry to
the record: when, who, each file that was added, changed or removed, why it is
there, and where a backup is. An agent running as you can read it but not
rewrite it. `less /var/log/aiaiowe-changes.log` shows it, and `aiaiowe-sensor
check` says where it is.

## What an upgrade does

1. Checks the root signature on `SHA256SUMS`, then the binaries' hashes. It
   refuses a release older than the installed one, unless you pass
   `-allow-downgrade`.
2. Copies the files to a root-owned directory and checks them again there.
3. Test-runs the new version: it must start, report the signed version number
   and read your existing config. If you use the policy helper, the new helper
   must produce valid settings. A failure up to here changes nothing.
4. Swaps the sensor, launcher and policy helper, each in one rename.
5. Restarts the launchd agent (or systemd user unit) and waits up to 15
   seconds for the **new** version to answer.
6. Restarts the kernel layer if it is installed.
7. Refreshes Claude Code's managed settings if the new version generates
   different ones, and keeps a backup.

While the sensor restarts, usually for a second or two, Claude Code refuses
Bash, web and MCP calls. The calls can be retried straight after. The installer
says so before it asks you to go ahead.

Open Claude Code sessions can stay open: they ask the new version about their
next call. Restart them only when the installer says so, which it does if the
token or Claude Code's managed settings changed.

## If it goes wrong

| What happens | What the installer does |
| :- | :- |
| The new version does not answer, or you press Ctrl-C | Puts the old version back, restarts it and exits with an error |
| The old version will not start either | Moves managed settings to `managed-settings.json.aiaiowe-off`, so that Claude Code does not refuse every command, and says that **no checks are running**. Fix the cause and run the installer again; it restores them |
| Managed settings were edited by hand | Leaves them alone in every case, and stops before it changes anything if the version to install cannot work with them. `-replace-managed` replaces them, with a backup |

`-rollback` returns to the version that the last upgrade replaced, kept in
root-owned `/usr/local/libexec/aiaiowe/previous`. It works offline. Running it
again goes forward. Only one earlier version is kept; for an older one, use
`-version vX.Y.Z -allow-downgrade`.

Versions before v0.13.1 lack `hook-send`, the program that Claude Code starts
for each check. Under settings that name it, Claude Code would refuse every
command, prompt and file read. So the installer puts the older settings in
place first. If it may not, because you edited them or chose `-no-managed`, it
stops, changes nothing and says what to add. It also stops if
`~/.aiaiowe/sensor.json` is missing. Restart open Claude Code sessions
after such a step back. With those versions, do not use Claude Code's own
sandbox: it cuts their checks off.

Version 0.21 no longer lets a plain name in `mcp_approved` cover a server that a
project defines in `.mcp.json`. If you use such a server, its calls are refused
until you add `project:NAME` and restart the sensor
([mcp-servers.md](mcp-servers.md)). The message shows the name to add. Better add it
**before** you upgrade: version 0.20 already accepts it. This version
also asks about commands that the agent sends to an MCP server, each time. Where
nobody can answer, as with `claude -p`, that is a refusal.

An older version does not have the newer checks, and the installer says which
ones go. One before v0.18 also forgets the owners that you approved for
[git push](git-owners.md) when it next saves its list of hosts, so you are asked
again after the next upgrade. It also refuses the whole [policy](policy.md) of an
organisation if that names an owner under `egress_allow`, and then runs on the
settings of the machine alone, so take such entries out of the policy first. The
same holds for a policy that names a rule which the older version does not know,
such as `aiw.secret.in_push`. If you also turn the feed or project chat on or off while going back,
the older version writes `sensor.json` anew and drops switches that it does not
know, such as `app_links_off`. Look at them after the next upgrade.

An older version does not start if `sensor.json` changes a rule that it does not
know. Remove that line from `overrides` first, for example
`aiw.bash.live_change` ([live-changes.md](live-changes.md)),
`aiw.egress.git_owner` ([git-owners.md](git-owners.md)), `aiw.secret.in_push`
([push-secrets.md](push-secrets.md)),
`aiw.bash.command_origin` ([command-origin.md](command-origin.md)) or `aiw.sandbox.leave`
([sandbox.md](sandbox.md)). If you forget, the installer stops before it changes
anything and names the rules.

## Limits

* The kernel layer on macOS needs Full Disk Access, which macOS ties to the
  exact binary until releases are signed with an Apple Developer ID. Expect to
  grant it again after an upgrade ([macos.md](macos.md)).
* On a Mac with several users, each user's sensor keeps running the old
  version until that user next logs in.
* On Intel Macs Homebrew uses `/usr/local` itself, and the developer can write
  to its directories. The sensor is then less protected than on Apple silicon.
