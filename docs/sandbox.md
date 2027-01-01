# Claude Code's own sandbox

Claude Code can run shell commands in a [sandbox](https://code.claude.com/docs/en/sandboxing). A command in it can write only to the project folder and a temporary one, and Claude Code can ask you before it reaches a new host. It is off by default. You turn it on with `/sandbox`.

It and the sensor do different jobs, so use both if you can. The sandbox limits what a command can do. The sensor reads the command first, and it also reads what the sandbox does not cover: file reads and edits, web fetches, MCP calls and replies. Anthropic says that the sandbox [isn't a security boundary](https://code.claude.com/docs/en/sandboxing): whoever chooses the commands can get around it.

The sensor does not turn it on for you, because some programs, such as `docker`, do not work in it. It does three things.

## 1. It tells you whether the sandbox is on

Run this in a project's folder, in your own terminal:

```
$ aiaiowe-sensor check
...
Claude Code's own sandbox, in ~/src/app:
ON       set in ~/.claude/settings.json
         Loosened by:
         -  sandbox.excludedCommands: docker *
            these commands run outside it, by this project (~/src/app/.claude/settings.json)
```

| Says | Means |
| :- | :- |
| `ON` | The settings turn it on |
| `OFF` | Nothing turns it on, or a settings file turns it off |
| `WARNING` | The settings turn it on, but `bubblewrap` or `socat` is missing on this Linux machine. Claude Code then runs commands without it. Set `"failIfUnavailable": true` under `sandbox` if it should refuse to start instead |
| `UNKNOWN` | A settings file cannot be read, or one in a folder above says something else and counts only if the session began there |

Claude Code does not tell a hook whether its sandbox runs. The sensor works it out from the settings files that Claude Code reads where the session began: the organisation's (`managed-settings.json` and `managed-settings.d`), the project's `settings.local.json` and `settings.json`, and your own.

The output shows folder names and values of settings. Passwords and keys of a known form are hidden, also in the commands that a project excludes. Read it before you share it, and also what `aiaiowe-sensor project check` shows.

## 2. It asks when a command wants to leave it

The agent can ask Claude Code to run one command outside the sandbox. In auto mode and in the mode that skips permissions, Claude Code can do that without a question. With the sandbox on, or if the sensor cannot tell, it asks each time:

```
COMMAND:  docker ps
The agent wants to run this command outside Claude Code's sandbox, so it can write to any of your
files and reach any host. If you do not see why it needs more than the project folder, say no and ask
the agent. To forbid this for good: /sandbox, Overrides, Strict sandbox mode. [aiw.sandbox.leave]
What it does, as far as AIAIOWE can tell:
- docker ps: Lists containers.
```

Claude Code's dialog for such a command is titled "unsandboxed" and does not show a hook's reason. The sensor therefore puts its reason where the agent's description of the command would stand. You then do not see the agent's own description. Nothing else in the call changes, and a command of more than 128 KB keeps the agent's description.

Where nobody can answer, as with `claude -p` or in a CI job, Claude Code refuses the command. The question also comes for a command that you have listed under `excludedCommands` yourself, if the agent asks to leave as well. A Yes counts for that one command. To let commands leave without a question, see [Turn it off](#turn-it-off).

To forbid it for good, choose `/sandbox`, Overrides, Strict sandbox mode. Claude Code then ignores the request, and the sensor does not ask. If only a project's files choose it, the sensor relies on that at the top of a git repository and asks in any other folder, because the setting may belong to a part of the project in which the session did not begin.

Rule: `aiw.sandbox.leave`. With the sandbox off there is nothing to leave, so it does not ask. If it is on and the sensor cannot find the programs that it needs, it asks, because Claude Code may find them elsewhere.

### When a command asks for a host

With the sandbox on, a command reaches only the hosts that you allow. In auto mode the agent can add hosts for one command, and Claude Code's own safety check decides about them, not you. The sensor treats each of these hosts as a destination of the command, as if the command named it:

```
HOST:  new.example
The command asks Claude Code to open its sandbox, if that is on, to this host. First contact. Yes: allow, and remember this host so later calls pass. No: stop.
```

Rule: `aiw.egress.unknown_host`, with your [remembered hosts](known-hosts.md) and the threat list. It also asks when the sandbox is off or the sensor cannot tell. A pattern such as `*.new.example` asks each time, because a Yes covers one exact name. What the agent wrote there is not repeated if it is no host: the question then says `(unreadable)`.

In auto mode the same host asks each time, as a Yes counts once and nothing is remembered. To accept a host for good, run `aiaiowe-sensor hosts trust HOST` in your own terminal. The reason: if its safety check cannot be reached, Claude Code shows a dialog of its own, which names the host and not the sensor's question. What happens after that check has said yes was not tested.

## 3. It asks when a project loosens it

A repository's settings can turn your sandbox off or make holes in it. If your own settings, your organisation's or `/sandbox` in this project turn it on, the sensor asks once before the first command, as it does for [other settings of a project](project-settings.md), but apart from them:

```
SETTING:  sandbox.excludedCommands=docker *  (in /home/you/src/app/.claude/settings.json)
You use Claude Code's sandbox, and the settings in this project's folder loosen it: they let some
commands run outside it. Yes: allow, and do not ask again until these settings change. No: stop.
```

The agent sees this question as well, with the values of the settings. Passwords of a known form are hidden in it.

Rule: `aiw.sandbox.project`. It counts:

| Kind | Settings |
| :- | :- |
| `excluded_commands` | `sandbox.excludedCommands`. The question names the entries that reach furthest first, such as `*` |
| `write_paths` | `sandbox.filesystem.allowWrite` and `allow`, `permissions.additionalDirectories` and `Edit(...)` rules under `permissions.allow`, for places outside the project and the temporary folder, and for a place in the project that your own settings close to reading: naming it opens it |
| `network` | `*` under `allowedDomains`, Unix sockets and Mach services (macOS), all Unix sockets, a proxy of the project's own |
| `weaker_mode` | `sandbox.enabled: false`, `sandbox.filesystem.allowRead` for a place that your own settings close to reading, `autoAllowBashIfSandboxed: true` in `settings.json`, `enableWeakerNestedSandbox` (Linux), `enableWeakerNetworkIsolation` (macOS) |

Single allowed domains, `WebFetch(domain:...)` rules and `allowLocalBinding` are common in ordinary projects. `check` shows them and the dashboard counts them, but nobody is asked.

It asks about both files in the project's folder, `.claude/settings.json` and `.claude/settings.local.json`. `/sandbox` writes your own choices to the second one, so if you turn the sandbox off there for one project, or exclude a command, you are asked once whether that is right. The same goes for a folder that you let Claude Code remember there, and for taking one out again: a Yes counts for exactly the settings that you saw. A new git worktree is a new folder, so it asks again. The sensor cannot tell your entry from one that came with a branch or that a program wrote.

It does not ask about your `~/.claude/settings.json`, or about a value in the project that your own file allows too. It does not ask either if only the project's `settings.json` turns the sandbox on, if the sandbox cannot start, or if your organisation's settings make Claude Code ignore the project's.

Until you say yes, every shell command and web fetch in that project asks. Where nobody can answer, as with `claude -p` or in a CI job, all of them are refused. Accept the settings first: `aiaiowe-sensor project check DIR`, then `aiaiowe-sensor project trust DIR`.

## What leaves the machine

If the sensor sends to a dashboard, each shell command's record carries three more fields: the state (`on`, `off`, `cannot_start`, `unknown`), whether the command asked to leave, and which kinds of settings loosen it, in your own settings as well as in the project's folder, and which of the two it was. `weaker_mode` also covers a few settings that only your own files can set, such as `allowAppleEvents`. It never carries the command, which commands are excluded, a path, a host, the project's name or the settings file ([schema.md](schema.md)). If you send alerts to your own SIEM, they carry these three fields too.

A host that a command asks the sandbox to open leaves as every destination does: as a keyed hash.

These fields go with the record of each shell command, also if you turn the questions below off. They cannot be left out on their own: only a sensor that is not connected to a dashboard does not send them.

## Turn it off

In `~/.aiaiowe/sensor.json`, then restart the sensor (macOS: `launchctl kickstart -k gui/$(id -u)/uk.aiaiowe.sensor`, Linux: `systemctl --user restart aiaiowe-sensor`):

* No question when a command leaves: `"aiw.sandbox.leave": "record"` under `overrides` in `rules`.
* No question about a project: `"aiw.sandbox.project": "record"` there. `"project_settings_off": true` turns off all questions about a project's settings.

While an organisation's policy is in force, only the organisation can turn these questions off.

A version of the sensor that does not know these rules does not start while they are in the file. Before you go back to one, take the lines out. If you forget, `aiaiowe-install -rollback` and `install.sh -rollback` change nothing and name the lines.

## Limits

1. It reads settings files, not the sandbox itself. It does not see settings that come another way: `--settings` or another flag, `CLAUDE_CONFIG_DIR`, a session that has kept older settings, or an organisation's settings from Anthropic's server, a macOS profile or the Windows registry. If one of these alone turns the sandbox on, the sensor takes it for off and does not ask.
2. On a Mac it takes for granted that the sandbox can start. On Linux it looks for `bubblewrap` and `socat`, and does not test whether the kernel lets them run. If it does not find them, it does not ask about projects that loosen the sandbox.
3. In folders that macOS guards, such as Documents, the sensor does not open the project's settings, and the state is `unknown`. A command that wants to leave is then asked about, a project that loosens the sandbox is not. `check` in your terminal works there.
4. If a command asks for a pattern of hosts, the threat list is checked for the name in the pattern and what is above it, not for each host that would fit. `*.example.com` does not match a listed `bad.example.com`; it asks as an unknown host, unless your allow-list covers it.
