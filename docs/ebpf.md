# Kernel layer: Tetragon on Linux

Status: v0, policies and launcher only. The sensor does not read Tetragon's events yet; that is the next pull request (see [Reconciliation](#reconciliation-next)).

## Why a kernel layer

Claude Code's hooks tell the sensor what the agent *says* it is about to do: a command string, a URL, a file path. That is the deputy's own account of its errand. Rules over that text are tripwires, and an agent that spells `cat ~/.ssh/id_ed25519` as `python -c "open('~/.ssh/'+'id_'+'ed25519')"` walks past them (threat model T7).

The kernel sees what actually happens: every `execve`, every file open, every `connect`, whatever the spelling. Thompson's lesson in *Reflections on Trusting Trust* applies: do not trust a program's account of itself when you can check the machine underneath. This layer is that check, and it is also where a few actions can be refused outright, synchronously, before they complete.

## Why Tetragon

| Option | Inline refusal | Filtering in kernel | Licence | Verdict |
| :- | :- | :- | :- | :- |
| [Tetragon](https://tetragon.io) (CNCF, Cilium) | Yes: `Override` return value, `Sigkill` | Yes: selectors run in BPF, only matches reach user space | Apache-2.0 (user space), GPL-2.0 (BPF) | **Chosen** |
| Falco | No (detection only) | Partly | Apache-2.0 | Detection only |
| Tracee | Limited | Partly | Apache-2.0 / GPL-2.0 | Weaker enforcement story |
| Our own BPF | Whatever we write | Whatever we write | Ours | Months of work and a new kernel attack surface we would have to defend alone |

We run Tetragon as a separate root daemon and read its JSON export. We do not link its Go code, so the sensor stays standard-library only (threat model T25). Pinned release: **v1.8.0** (30 October 2026).

## Architecture

```
 Linux host (customer boundary)
                                         +------------------------------+
  aiaiowe-run (fixed path, root-owned)   | kernel: Tetragon BPF programs |
    └─ claude ──HTTP hooks──> sensor     |  selectors match the agent's  |
         └─ bash, python, git, curl ...  |  process tree and the sensor  |
                │ execve/open/connect     |  port; Override refuses       |
                └────────────────────────>+------------------------------+
                                                     │ matches only
                                          tetragon daemon (root)
                                                     │ JSON, allow-listed, redacted
                                          /var/log/tetragon/tetragon.log (0600 root)
                                                     │ next PR
                                          sensor: reconcile with hook ledger
                                                     │ features only (egress contract)
                                          SIEM / AIAIOWE SaaS
```

## Anchoring the agent's process tree

Tetragon's `matchBinaries` with `followChildren: true` follows every descendant of a binary at a fixed path. Claude Code's native installer puts each release at a new path (`~/.local/share/claude/versions/X.Y.Z`), and `followChildren` accepts only exact paths (`In`/`NotIn`), so a policy cannot name Claude Code itself.

`cmd/aiaiowe-run` is that fixed path. Installed root-owned at `/usr/local/libexec/aiaiowe/aiaiowe-run`, it starts the agent as its **child** (not by `exec`, which would remove the anchor from the tree) and waits. Every process the agent starts, including Claude Code's own Read/Write tools and anything under its bubblewrap sandbox, is a descendant. Install it as `/usr/local/bin/claude` (a symlink) ahead of `~/.local/bin` on `PATH`.

The launcher is an anchor, not a boundary: a user can start `claude` directly. The sensor will report any Claude Code process that has no `aiaiowe-run` ancestor as an **unguarded agent** (the export allow-list already exports those `execve` events for this reason).

## Policies

| File | Hook | Scope | Action | Ships as |
| :- | :- | :- | :- | :- |
| `10-sensor-port.yaml` | `security_socket_bind` on port 47811 | Whole host, every binary except `/usr/local/bin/aiaiowe-sensor` | Refuse with `EADDRINUSE`, report | **enforce** |
| `20-agent-secrets.yaml` | `security_file_open`, `security_path_link`, `security_path_rename` on SSH keys, cloud and registry credentials, the sensor's token and HMAC key | Agent tree | Refuse with `EACCES`, report | monitor |
| `30-agent-tamper.yaml` | `security_file_permission` with `MAY_WRITE` on Claude Code settings, `.mcp.json`, `authorized_keys`, shell rc files | Agent tree | Report, at most once a minute per file per process | report only |
| `40-agent-kernel.yaml` | `bpf`, `init_module`, `finit_module` (refuse); `ptrace`, `process_vm_readv` (report) | Agent tree | `EPERM`, report | monitor |
| `50-agent-connect.yaml` | `security_socket_connect`, IPv4 and IPv6, not loopback | Agent tree | Report | report only |

`10-sensor-port.yaml` moves threat model **T3 (port squatting)** from Open to Mitigated on Linux: a process that is not the installed sensor binary cannot bind the port, so it cannot receive prompts or answer `allow`. A copy of the sensor at another path is refused too, because `matchBinaries` compares the executable path.

Monitor mode means Tetragon reports what it *would* have refused. Rollout: one week on customer zero (us) in monitor mode, review every event, then switch with `sudo tetra tracingpolicy set-mode --domain static <name> enforce` (lasts until Tetragon restarts) and make it permanent by changing `policy-mode` in the YAML.

## What stays on the machine

Tetragon's events carry command lines and file paths: asset AS1, the content we promise never to hold.

1. **Scope.** `export-allowlist` exports only `execve`/`exit` events inside agent trees (plus Claude Code and launcher starts, for unguarded-agent detection) and events from our five policies. The rest of the host's activity never reaches the file.
2. **Redaction.** `redaction-filters` replace `--password`/`--token`/`--api-key`/`--secret` values and Anthropic, GitHub, AWS and Slack key formats with `<redacted:…>` before the event is written.
3. **Storage.** `/var/log/tetragon/tetragon.log`, mode `0600`, owner root, rotated by Tetragon.
4. **Egress.** Nothing from this file crosses B3 or B4 until the reconciliation pull request adds derived fields to the egress schema, under the same contract tests as every other field: enums and HMACs, no free text.

`deploy/tetragon/e2e.sh` checks items 1 to 3 on every CI run.

## Reconciliation (next)

The novel part, and the next pull request. The sensor keeps two ledgers for each agent session:

* **What the agent asked for:** `PreToolUse` hook records (tool, command, destinations) and the sensor's decision.
* **What the kernel saw:** Tetragon `execve`, `connect` and file events under that session's process tree.

It then raises what the first ledger does not account for: a `connect` to a host no WebFetch or Bash call named, an `execve` with no Bash call in the same window, a settings write by a child process rather than by Claude Code itself, a Claude Code process with no launcher above it. That turns rule evasion (T7) from "accepted" into "detected", and lets a coverage gap (T11) say *which* calls ran unchecked, not only when. Planned egress additions: `kind: kernel_event`, rule IDs `aiw.kernel.*`, counts and classes only.

## Requirements

* Linux with BTF (`/sys/kernel/btf/vmlinux`): Ubuntu 22.04+, Debian 12+, RHEL 9+, Fedora 37+ ship it.
* Kprobes (`CONFIG_KPROBES`), and `CONFIG_BPF_KPROBE_OVERRIDE` for refusals. Stock distribution kernels have both. Some minimal VM kernels do not (the Firecracker kernel this branch was written on has neither, so the policies were schema-checked here and run for real in CI).
* `fmod_ret` support (kernel 5.7+ with BTF) to refuse `security_*` calls. Tetragon attaches those through single kprobes, not `kprobe_multi`, so the two refusing policies set `disable-kprobe-multi`.
* amd64 or arm64; root to install.
* A policy that fails to load at start-up stops the whole Tetragon daemon, not just that policy. `install.sh` waits for every policy to report enabled and fails loudly otherwise; treat a failed install as no kernel coverage.
* macOS is not covered by this layer. The equivalent there is Apple's Endpoint Security framework, a separate piece of work.

## Limits

* **Path matching.** The secrets rules match path suffixes. Hard links and renames are refused, but a bind mount inside an unprivileged user namespace can give a file a path the rules do not know. Planned: match on inode, or refuse `mount` in agent trees.
* **Root.** A local administrator can stop Tetragon or unload policies (out of scope, as in the rest of the threat model). Planned: the sensor raises a coverage gap when Tetragon's heartbeat or policy list changes.
* **Launcher bypass.** See above; detected, not prevented.
* **The kernel layer sees actions, not intent.** It cannot tell a legitimate `git push` from exfiltration to the same host. That judgement stays with the hook rules and the reconciliation.

## Supply chain

Tetragon runs as root and loads BPF into the kernel: it is now the largest component in our trusted base. Its release tarballs carry a checksum on the same server but no signature (its container images are cosign-signed). `install.sh` pins the SHA-256 we took on 2026-12-20 for each architecture, so a changed tarball fails the install. Planned: build Tetragon from a pinned source commit in our own reproducible pipeline, or extract it from the signed image.

## Files

| Path | What |
| :- | :- |
| `cmd/aiaiowe-run` | The launcher |
| `deploy/tetragon/policies/` | TracingPolicies, installed to `/etc/tetragon/tetragon.tp.d/` |
| `deploy/tetragon/tetragon.conf.d/` | Daemon drop-ins: ancestors, export allow-list, redaction, file mode |
| `deploy/tetragon/install.sh` | Pinned download, checksum, install, wait for all policies to load |
| `deploy/tetragon/e2e.sh` | Real-kernel test, run in CI by the `tetragon-e2e` job |
