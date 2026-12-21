# Kernel layer: macOS

Status: M0, detection only. The reconciler reads Apple's `eslogger` (Endpoint Security) on macOS, as it reads Tetragon on Linux. Nothing is refused yet. Refusals need our own Endpoint Security system extension, which needs an entitlement Apple grants per developer team; that is the next stage, below.

## Why eslogger first

Endpoint Security (ES) is macOS's kernel event interface: every exec, file open, rename, task-port request and kext load, with the code signature of the process behind it. Writing an ES client needs the `com.apple.developer.endpoint-security.client` entitlement. Apple publishes no timeline for granting it, and reports of waits run from weeks to over two months.

`eslogger` (`/usr/bin/eslogger`, macOS 13 and later) is Apple's own ES client. It is NOTIFY-only, so it reports and never refuses, but it needs no entitlement: only root and Full Disk Access. It gives the reconciler the same ledger Tetragon gives it on Linux, today.

Apple does not promise that `eslogger`'s output format is stable. The parser reads only a few fields (`process`, `audit_token`, `executable.path`, `signing_id`, `team_id`, `ppid`, `time`, and each event's file paths) and is retested on each macOS release.

## How it works

```
 Mac (customer boundary)
  aiaiowe-run (root-owned, fixed path)
    └─ claude ──HTTP hooks──> sensor ──> evidence.jsonl
         └─ bash, python, git, curl ...
                │ exec, open, rename, get_task ...
                v
  macOS kernel ── Endpoint Security ──> eslogger (root, Full Disk Access)
                                           │ JSON on a pipe, never written to disk
                                aiaiowe-sensor kernel -source eslogger
                                   process tree, agent scoping, reconciliation
                                           │ features only (egress contract v2)
                                SIEM / AIAIOWE SaaS
```

`aiaiowe-sensor kernel` starts `eslogger` itself (`uk.aiaiowe.kernel.USER`, a root LaunchDaemon) and reads its output from a pipe. Tetragon filters in the kernel; `eslogger` sees the whole Mac, so the sensor does the scoping:

1. **Process tree.** It keeps every process's parent from `fork`, `exec` and `exit` events, seeded at start from `ps`, keyed on PID (the audit token's PID version tells reused PIDs apart).
2. **Agent scoping.** Only events from processes below the launcher reach the reconciler, plus every start of Claude Code (for unguarded-agent detection).
3. **Pre-filter.** File events are skipped before decoding unless they name a watched file. A busy Mac produces thousands of opens a second; almost none qualify.

The watched files are the same lists the Tetragon policies name: `SecretSuffixes` and `TamperSuffixes` in `internal/kernel/watch.go`, kept equal to `20-agent-secrets.yaml` and `30-agent-tamper.yaml` by `TestWatchListsMatchPolicies`.

**Claude Code by signature.** Every ES event carries the code signature. Claude Code is recognised by Anthropic's Developer ID (team `Q6L2SF6YDW`, signing ID `com.anthropic.claude-code`) as well as by path, so a Homebrew cask (`/opt/homebrew/Caskroom/claude-code/<version>/claude`), a native install or a copy at any other path is the same agent. A binary with the same signing ID from another team is not.

## Coverage against Linux

| Linux rule | macOS M0 (eslogger) | Events |
| :- | :- | :- |
| `aiw.kernel.secret_access` | Reported | `open`, `rename`, `link`, `clone`, `copyfile` |
| `aiw.kernel.settings_write` | Reported, once a minute per process and file | `open` with `FWRITE`, `rename`, `link`, `create`, `clone`, `copyfile` |
| `aiw.kernel.kernel_code` | Reported | `kextload` (macOS has no eBPF) |
| `aiw.kernel.ptrace` | Reported | `get_task`, `get_task_read`, `trace`, `remote_thread_create` |
| `aiw.kernel.unguarded_agent` | Reported, by path or signature | `exec` |
| `aiw.kernel.unaccounted_shell` | Reported | `exec` |
| `aiw.kernel.unaccounted_connect` | **Not covered** | ES has no TCP or UDP events |
| `aiw.kernel.sensor_contact` | **Not covered** | ES has no TCP or UDP events |
| `aiw.kernel.port_squat` (T3) | **Not covered** | ES has no socket bind events; see below |

Connects need a Network Extension content filter, and the port guard needs launchd socket activation (launchd binds 127.0.0.1:47811 when the job loads and holds it across sensor restarts). Both are planned; T3 stays **Open** on macOS until then.

## What stays on the machine

`eslogger`'s output holds every process's arguments and environment: asset AS1, the content we promise never to hold, and often secrets (tokens in environment variables). It is read from a pipe, used in memory to build the process tree, and never written to disk. Findings go to the same local, hash-chained `kernel-evidence.jsonl` as on Linux (path, binary and rule only), and the egress record is the same schema v2 `kernel_event`: rule ID, severity, HMACs, no paths, binaries, commands or arguments. `e2e.sh` checks that neither file holds file content or environment.

## Install

On the developer's Mac, after `aiaiowe-sensor init`:

```
make build                                   # or the darwin binaries from a release
sudo deploy/macos/install.sh bin "$USER"
```

Then, once, by hand: **System Settings > Privacy & Security > Full Disk Access**, add `/usr/local/bin/aiaiowe-sensor` and switch it on, then `sudo launchctl kickstart -k system/uk.aiaiowe.kernel.$USER`. A managed Mac grants this silently with a PPPC profile (`com.apple.TCC.configuration-profile-policy`, `SystemPolicyAllFiles`).

Start agents under the launcher. Homebrew puts `/opt/homebrew/bin` ahead of `/usr/local/bin`, so a `claude` symlink in `/usr/local/bin` is not reached; use an alias in `~/.zshrc`:

```
alias claude='/usr/local/libexec/aiaiowe/aiaiowe-run claude'
```

`sudo env PATH="$PATH" deploy/macos/e2e.sh` runs the live test on a Mac (exit 77: the terminal has no Full Disk Access). CI runs it on GitHub's macOS runner and reports it as skipped when the runner cannot grant Full Disk Access.

## Limits

* **Detection only.** Everything here is reported after the fact; nothing is refused.
* **No network.** Connects, forged hook calls from children (T42) and port squatting (T3) are not seen.
* **Root and Full Disk Access.** An administrator can unload the daemon or withdraw Full Disk Access (out of scope, as on Linux). The sensor logs an error when `eslogger` stops and restarts it; turning that into a coverage-gap alert is planned with the Linux heartbeat work (T39).
* **Start-up.** Processes are seeded from `ps` just before `eslogger` starts; an agent that forks in that gap has no known ancestry until its next `exec`.
* **Launcher bypass.** Detected (by signature, wherever the binary is), not prevented.
* **Buffering.** `eslogger` buffers its output when writing to a pipe, so on a quiet Mac a finding can lag by a few seconds. Stopped with SIGTERM it loses what it holds; the reconciler stops it with SIGINT, which writes it out (found in CI: SIGTERM lost every test event).
* **Output format.** `eslogger` is a diagnostic tool, not an API. A macOS update can change its JSON.

## Next: the system extension

An open-source Endpoint Security system extension with a Network Extension content filter, signed with our Developer ID:

* AUTH (refuse) `open`, `rename`, `link`, `clone` and `copyfile` on credentials, kext loads and task-port requests in agent trees, and starts of Claude Code without the launcher.
* A per-flow verdict on every new connection from an agent tree, loopback flows to the sensor port included.
* The same JSON lines into the same reconciler.

It needs an Apple Developer Program organisation account and the Endpoint Security entitlement. Development happens in a macOS VM with SIP disabled while the request is pending.
