<img src="https://aiaiowe.uk/img/sensor-mark.svg" width="72" alt="AIAIOWE Sensor logo">

# AIAIOWE sensor

**A trip switch for AI coding agents.** It stops the steps its rules flag before they run, or asks you first, and keeps a record you can check.

An agent-action IPS for Claude Code that runs on your machine. Claude Code asks the sensor about every tool call, prompt and finished reply through [managed hooks](https://code.claude.com/docs/en/hooks); the sensor denies dangerous actions, keeps a tamper-evident local evidence log, and sends only derived features (never prompts or code) out of your boundary.

Status: **pre-release (v0), not yet externally reviewed.** Read [docs/threat-model.md](docs/threat-model.md) before relying on it.

## What it does

* **Decides inline.** `PreToolUse` and `UserPromptSubmit` hooks POST to the sensor on `127.0.0.1`. Rules flag destructive shell commands, pipe-to-shell installs, force-pushes to protected branches, network destinations outside an allow-list ([asked once, then remembered](docs/known-hosts.md), like ssh), credential file access, secrets in tool input, and unapproved MCP servers. The sensor answers `deny`, `ask` or no opinion. It never answers `allow`, so it can only narrow what Claude Code may do.
* **Sends back what you cannot read.** If a reply asks you to paste or click something encoded, hidden or misleading, it goes back to the agent once, with the decoded text, to be explained. Replies stay on your machine ([docs/replies.md](docs/replies.md)).
* **Asks before a command changes something live.** `terraform apply`, a CloudFormation deploy, `kubectl apply` and [others on this list](docs/dangerous-commands.md): you see the target, what the command does in plain words, and decide. [How it works](docs/live-changes.md).
* **Asks before code goes to a new owner.** `git push` and `gh repo create`: once for each owner, such as `github.com/acme`, wherever the remote's name really leads, and every time `gh` makes a repository public. `git remote set-url` and `git config` count too ([docs/git-owners.md](docs/git-owners.md)).
* **Looks for keys in what you push.** Before `git push` it reads the commits that the remote does not have yet, and refuses if they hold a private key or token. It asks if it is not sure. The key itself is never shown or stored ([docs/push-secrets.md](docs/push-secrets.md)).
* **Asks when a package or repository came from something the agent read.** `npx NAME`, `pip install NAME` or `git clone`: if the name stood only on a web page, in an issue or in an MCP server's answer, and you never typed it, you decide. The text stays on your machine and is not kept ([docs/command-origin.md](docs/command-origin.md)).
* **Watches what goes to MCP servers.** Commands for them are read by the rules for the shell, and ask. A server that a project brings along does not pass under a name that you approved. If an address from one server's answer goes to another server, the local log says so; it asks nothing about that yet ([docs/mcp-servers.md](docs/mcp-servers.md)).
* **Reads the Dockerfiles that the agent writes.** A base image without security fixes goes back to the agent once; if it insists, you see why and decide. Packages in the file, and Linux packages that a command installs, are compared with the threat feed ([docs/dockerfiles.md](docs/dockerfiles.md)).
* **Checks packages in files too.** A package that the agent adds to `package.json`, `requirements.txt`, a lockfile and others is compared with the threat feed and your organisation's lists, like one in an install command ([docs/packages.md](docs/packages.md)).
* **Refuses imitations of itself.** If the agent's question, plan or description of a command looks like a notice from the sensor, it is refused and the agent is asked to use its own words ([docs/who-is-asking.md](docs/who-is-asking.md)).
* **Asks about what you cannot see.** Before a command runs a script that is mostly encoded text or that a tool has scrambled, sends a mail or message as you, or opens a link that starts another app, and before the agent writes a file that starts a command when a project is opened ([docs/detection.md](docs/detection.md)).
* **Fails safely, split by risk.** If the sensor is down, shell, web, MCP and unknown tools are blocked; read and edit tools carry on, and the gap is raised to your SIEM when the sensor returns. Prompt blocking is off unless an admin turns it on.
* **Keeps evidence locally, anchored publicly.** Every decision is appended to a hash-chained log on your machine (`verify-evidence` checks it). Once enrolled, the sensor anchors the chain head hourly in a shared transparency log and witnesses that log for everyone else: hashes only ([docs/transparency-log.md](docs/transparency-log.md)).
* **Proves what leaves.** The [egress contract](docs/schema.md) is a published JSON Schema with no free-text fields; CI fails if a field could carry content.
* **Pulls signed threat intel.** An AV-style feed of hostile destinations and packages, signed under a hardware root key and matched in memory: no lookup leaves your machine ([docs/intel.md](docs/intel.md)). The installer turns on the free community feed; `-no-feed` keeps it off. If you say yes to its list, it also [counts this install once a week](docs/count.md), with no name or ID; `-no-count` keeps that off. The format and code are open; the feed data has its own licence.
* **Watches the kernel (Linux).** Optional [Tetragon](https://tetragon.io) policies see what the agent's processes actually do, however a command was spelled: they refuse credential reads, kernel-code loading and squatting on the sensor's port, and the sensor reports any shell or connection that no hook call accounts for ([docs/ebpf.md](docs/ebpf.md)).
* **Watches the kernel (macOS).** Apple's `eslogger` (Endpoint Security) feeds the same reconciler: credential reads, settings writes, task-port requests and agents started without the launcher are reported. Detection only for now ([docs/macos.md](docs/macos.md)).
* **Shows it live.** `aiaiowe-sensor watch` fills your terminal with what was blocked, what raised an alert, and what every Claude session on this machine is doing. It changes nothing ([docs/watch.md](docs/watch.md)).
* **Measures the rules on your own calls, on your machine.** `aiaiowe-sensor review` lets you mark logged questions as needed or not, and `aiaiowe-sensor replay` shows which answers another version of the rules would change ([docs/tuning.md](docs/tuning.md)).
* **Lets you ask someone you trust.** `aiaiowe-sensor ask last` seals one blocked call, without the command unless you add it, for a contact to give an opinion on. You send the file; no server of ours sees it ([docs/ask-a-contact.md](docs/ask-a-contact.md)).
* **Checks it is really Anthropic.** The names Claude Code talks to must resolve inside Anthropic's published address ranges, with no hosts-file or base-URL redirect, and present a certificate chain from the expected CA. Corporate TLS inspection is told apart from interception ([docs/endpoints.md](docs/endpoints.md)).
* **Measures usage and cost.** Claude Code's own OpenTelemetry export goes to the sensor, which keeps only the numbers (tokens, estimated cost, errors, active time, commits) and rolls them up per minute. Content, emails and account IDs are dropped before anything leaves ([docs/usage.md](docs/usage.md)).
* **Feeds your SIEM.** CEF over syslog (UDP/TCP/TLS), OCSF 1.3 Detection Findings, or a signed webhook.

## What it does not do

Rules read the command an agent is about to run. They see through quotes, simple variables and `sh -c`, and read the script files that a command runs, but they are tripwires, not a sandbox: a determined disguise can slip past them. [docs/detection.md](docs/detection.md) lists what is caught and what is not. On Linux the kernel layer closes part of that gap for the actions its policies cover. Use Claude Code's [sandbox](https://code.claude.com/docs/en/sandboxing) and managed permission rules for containment, and this sensor for detection, evidence and policy.

## Install (macOS, Linux, WSL2)

```sh
curl -fsSLO https://github.com/aiaiowe/sensor/releases/latest/download/install.sh
less install.sh                      # read it first; the sensor blocks curl | sh
sh install.sh -code ABCD-EFGH-JKLM   # code from your dashboard; omit to send us nothing
```

On a Mac with Homebrew, use one line and the full name:

```sh
brew install aiaiowe/tap/aiaiowe-sensor && aiaiowe-install
```

Either way it first shows what it will change in about 20 lines, and asks. `w` lists every file with the reason.

It checks a release signature made with a maintainer's hardware key and installs a per-user service. Step by step, and how to verify by hand: [docs/quickstart.md](docs/quickstart.md). Homebrew, upgrades and rollback: [docs/upgrade.md](docs/upgrade.md). How releases are cut: [docs/release.md](docs/release.md).

## Build from source (macOS or Linux)

```sh
make build
./bin/aiaiowe-sensor init -dir ~/.aiaiowe
export AIAIOWE_SENSOR_TOKEN="$(cat ~/.aiaiowe/token)"
./bin/aiaiowe-sensor serve -config ~/.aiaiowe/sensor.json
```

Claude Code starts the sensor's program for every check, so put it where the settings look for it first. Then generate the managed settings and install them (needs admin):

```sh
sudo install -d /usr/local/bin
sudo install -m 0755 bin/aiaiowe-sensor /usr/local/bin/aiaiowe-sensor
./bin/aiaiowe-sensor managed-settings -config ~/.aiaiowe/sensor.json > managed-settings.json
# macOS:  sudo cp managed-settings.json "/Library/Application Support/ClaudeCode/managed-settings.json"
# Linux:  sudo cp managed-settings.json /etc/claude-code/managed-settings.json
```

Claude Code must see `AIAIOWE_SENSOR_TOKEN`; each hook call starts `aiaiowe-sensor hook-send`, which passes the call to the sensor with it as a bearer token, and it goes, through `otelHeadersHelper`, on telemetry. A session started from a GUI app, an IDE or a shell that never exported it would fail every fail-closed hook (Bash, Write, Edit), so also run `./bin/aiaiowe-sensor user-settings -config ~/.aiaiowe/sensor.json` once: it puts the token in the `env` block of `~/.claude/settings.json` (mode 0600), which Claude Code applies at start. `serve` and `otel-headers` fall back to the token file when the variable is unset, so launchd and systemd units need no wrapper. The settings expect the sensor at `/usr/local/bin/aiaiowe-sensor`; pass `-sensor-path` if it lives elsewhere, to `aiaiowe-sensor kernel` too.

To send egress to the AIAIOWE metrics server, enrol once with a code from your admin page, then restart the sensor:

```sh
./bin/aiaiowe-sensor enroll -config ~/.aiaiowe/sensor.json -code ABCD-EFGH-JKLM
```

`onFailure` on hooks needs Claude Code v2.1.295 or later.

Check it works: ask Claude Code to run `echo rm -rf ~`. It trips the same rule as the real command but only prints text, so nothing is lost if the sensor is not working. The call is denied with `[aiw.bash.destructive]`, and `egress.jsonl` gains one `tool_call` record with `"decision":"deny"` and no command text.

## Verify a release

Releases are built reproducibly (`make repro-check`), signed keylessly with Sigstore, and carry GitHub build provenance. See the header of [.github/workflows/release.yml](.github/workflows/release.yml) for the `cosign verify-blob` and `gh attestation verify` commands. The Go version is pinned in `go.mod`, and `make dist` refuses any other.

## Layout

| Path | What |
| :- | :- |
| `release/` | `install.sh` (install, upgrade, rollback), `uninstall.sh`, maintainer `sign-release.sh` and `bump-tap.sh`, Homebrew formula generator, release keys |
| `cmd/aiaiowe-sensor` | CLI: `setup`, `check`, `hosts`, `contact`, `ask`, `answer`, `init`, `serve`, `hook-send`, `kernel`, `managed-settings`, `enroll`, `otel-headers`, `endpoints`, `intel-fetch`, `verify-evidence`, `verify-intel`, `verify-policy`, `policy-helper` |
| `cmd/aiaiowe-run` | Launcher that anchors the agent's process tree for the kernel layer ([docs/ebpf.md](docs/ebpf.md)) |
| `internal/kernel` | Reconciler: kernel events against hook calls |
| `deploy/tetragon` | Tetragon policies, daemon config, installer and real-kernel test |
| `cmd/trustcheck`, `internal/trust` | Verify signed history from a pinned genesis commit ([docs/trust.md](docs/trust.md)) |
| `internal/words` | Four words to compare instead of a hash: contact cards and genesis IDs ([docs/trust.md](docs/trust.md)) |
| `internal/rules` | Rules engine and rule registry, also what the settings say about Claude Code's own sandbox ([docs/sandbox.md](docs/sandbox.md)) |
| `internal/help` | Ask a contact: cards, reports, redaction, sealing ([docs/ask-a-contact.md](docs/ask-a-contact.md)) |
| `internal/endpoint`, `cmd/endpointscheck` | Anthropic endpoint spoofing checks and the daily manifest check ([docs/endpoints.md](docs/endpoints.md)) |
| `internal/intel` | Signed threat-intel feed: verify, fetch, match ([docs/intel.md](docs/intel.md)) |
| `internal/orgpolicy` | Organisation policy: format, verify (root delegation, online key, admin passkeys), compile, sync ([docs/policy.md](docs/policy.md)) |
| `internal/mcpcfg` | Resolves an MCP server label to its real URL or command, in Claude Code's order |
| `internal/features` | Egress extractor and contract tests |
| `internal/server` | Loopback hook and OTLP endpoint |
| `internal/otlp`, `internal/usage` | Claude Code telemetry decoder and per-minute rollup ([docs/usage.md](docs/usage.md)) |
| `internal/upload` | Signed spool upload and enrolment |
| `internal/policy` | Managed settings generator (failure policy) |
| `internal/readable` | Finds commands and links in a reply that a person could not read |
| `internal/store` | Hash-chained evidence log |
| `internal/tuning` | Judges logged calls again, for `review` and `replay` ([docs/tuning.md](docs/tuning.md)) |
| `internal/watch` | Follows the evidence log for `watch` and `check` ([docs/watch.md](docs/watch.md)) |
| `internal/tlog` | Transparency-log verifier and witness ([docs/transparency-log.md](docs/transparency-log.md)) |
| `internal/siem` | CEF/syslog, OCSF, webhook export |
| `schema/` | Published egress JSON Schema |
| `docs/` | Data schema, threat model, intel feed |

## Licence

AGPL-3.0-only (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). A commercial licence is available for organisations that cannot use AGPL software. Contributions need a signed contributor licence agreement ([CLA.md](CLA.md)); see [CONTRIBUTING.md](CONTRIBUTING.md). Every source file carries an SPDX header, checked by `make license-check`.
