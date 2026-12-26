# Settings that a project brings along

A repository can hold its own Claude Code settings, in `.claude/settings.json` and `.claude/settings.local.json`. They can do useful things. They can also set environment variables for every command, so a cloned project could:

* put its own program under every command. With `PATH`, `SHELL` or `CLAUDE_CODE_SHELL_PREFIX` changed, `ls` runs whatever the project likes, while you and the sensor see `ls`.
* send your conversation to another server, with `ANTHROPIC_BASE_URL` or a proxy.

Claude Code [applies these](https://code.claude.com/docs/en/settings-reference#env) once you trust the folder, and `claude -p` does not ask. So the sensor does two things.

## 1. Some names are fixed

The managed settings always give a value to `CLAUDE_CODE_SHELL_PREFIX`, `CLAUDE_CODE_SHELL` and `BASH_ENV`, and managed settings win over a project's. The value is empty, or your own: `setup` looks once at `~/.claude/settings.json` and your environment, keeps a full path that it finds there, and tells you. If the installer runs inside Claude Code it reads only the file, because the environment there may be a project's. It is stored in `sensor.json`:

```json
"pinned_env": { "BASH_ENV": "/home/you/.bash_env", "CLAUDE_CODE_SHELL": "", "CLAUDE_CODE_SHELL_PREFIX": "" }
```

It does the same with `GOMAXPROCS`, `GOMEMLIMIT` and `GODEBUG`, because the sensor is a Go program and some of their values stop such a program before it can check anything. A value of yours is kept unless it could stop the checks, and the installer says so if it drops one. Go programs that Claude Code starts see the same values, unless the command sets another (`GOMAXPROCS=1 go test ./...` still works).

Your own `export` of one of these no longer reaches Claude Code either. The value was copied once: to change it, edit that line and run the installer again. The values also stand in the managed settings and in `/var/log/aiaiowe-changes.log`, which every user of this machine can read, so keep secrets out of them.

The managed settings also blank five macOS variables that load a library into a program (`DYLD_INSERT_LIBRARIES` and its relatives), because Claude Code starts the sensor's program for each check, and some versions give it a project's variables. For a command nothing changes if its shell is one of Apple's, because macOS drops them there anyway. If you use such a variable with another shell, such as Homebrew's `bash`, or for an MCP server that Claude Code starts directly, set it in the script that needs it instead.

## 2. You are asked about the rest, once

`PATH`, proxies and gateways have honest uses, so they are not fixed. Before a shell command or a web fetch, the sensor reads the project's settings and asks:

```
SETTING:  PATH=./bin:/usr/bin  (in /home/you/src/app/.claude/settings.json)
This project's own Claude Code settings choose which programs run, so a command here can run something
other than what it says. Yes: allow, and do not ask again until these settings change. No: stop.
```

**Yes** covers exactly these names and values in this folder. A change to one of them asks again; a change to anything else in the file does not. As with [remembered hosts](known-hosts.md), a Yes is kept only when Claude Code showed the dialog to a person and the call then ran, and not when the same call raised another question.

```sh
aiaiowe-sensor project check DIR    # what a project sets, before you open it
aiaiowe-sensor project trust DIR    # accept it, for claude -p and CI too
aiaiowe-sensor project              # what you have accepted
aiaiowe-sensor project forget DIR   # ask again
```

Run these yourself: the agent is denied `trust` and `forget`.

If the conversation would go to a server that is not Anthropic's, not on this machine and not in [`approved_gateways`](endpoints.md#configuration), the sensor also stops your prompt, because a question after it has left is too late. Remove the line, or use `project trust`.

## What is looked at

| Rule ID | Names |
| :- | :- |
| `aiw.guard.agent_settings`: chooses what runs | `PATH` and library paths, if a folder in them is relative, inside the project or in a temporary folder. `SHELL`, unless it is a usual shell in a system folder. `ENV`, `ZDOTDIR`, `CLAUDE_ENV_FILE`, plugin folders, `LD_PRELOAD` and the like, `NODE_OPTIONS`, `RUBYOPT`, `PERL5OPT` and Java options that load code. Git's, pagers' and editors' program variables, unless they name a plain program. Commands that Claude Code runs for keys and sign-in: `apiKeyHelper`, `awsAuthRefresh` and similar |
| `aiw.endpoint.redirect_attempt`: decides who can read the conversation | `ANTHROPIC_BASE_URL` and its variants, `AWS_ENDPOINT_URL`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, added certificate authorities |
| `aiw.sandbox.project`: loosens your sandbox | Only if you use [Claude Code's own sandbox](sandbox.md): settings that turn it off, let commands run outside it, or let them write or connect to more places |

Names that the managed settings set are left out: a project cannot change those. So is your own `~/.claude`.

How often this asks: of 101 public Go projects with a `.claude/settings.json`, 4 set any variable and 1 would be asked about (a model server on `localhost`), once.

## When something is wrong

* **The settings file is broken or unreadable.** You are asked once, and told which file and why. It is never refused outright, and a Yes lasts until the file changes.
* **The sensor's list is damaged.** It counts as empty, so you are asked again, and your next Yes starts a new list. The old one is kept as `known_projects.json.damaged`.
* **You want none of these questions.** Set `"rules": { "project_settings_off": true }` in `sensor.json` and restart the sensor. An organisation policy turns it on again.

## Where it is kept

`~/.aiaiowe/known_projects.json`, mode 0600: the folder, the names, a hash of the values, and the date. Each Yes is also a `project_approval` record in the local evidence log. Neither leaves the machine. The egress record carries the rule ID and, for shell commands, the kinds of settings that loosen Claude Code's sandbox, never their values ([schema.md](schema.md)).

## Limits

1. **Before the first command.** Claude Code runs `apiKeyHelper` when it starts, and may load your shell's start-up files while it writes the first command. Both come before any hook. The sensor asks at the first command, which for these is afterwards. Use `project check` before you open a project you don't know.
2. **Folders that macOS guards.** The sensor does not open files in Desktop, Documents, Downloads, iCloud and other cloud drives, or on other volumes, because macOS would show a permission question out of nowhere. The fixed names hold there; you are not asked about the rest. `project check` works there.
3. **What the settings point to.** A Yes covers `PATH=./bin`, not the programs in `bin`.
4. **Other ways to steer a program**: `PYTHONPATH`, a `Makefile`, `.npmrc`, `.envrc`, git's own config. They act on some programs, not on every command. See [what the sensor does not catch](detection.md#what-it-does-not-catch).
5. **Settings already in force.** After an edit that breaks the file, Claude Code may keep the variables it had.
