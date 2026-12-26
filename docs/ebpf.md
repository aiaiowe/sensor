# Kernel layer: Tetragon on Linux

Status: v0. Policies, launcher and the reconciler that compares kernel events with hook calls. Not yet externally reviewed.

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
    └─ claude ──hook-send───> sensor     |  selectors match the agent's  |
         └─ bash, python, git, curl ...  |  process tree and the sensor  |
                │ execve/open/connect     |  port; Override refuses       |
                └────────────────────────>+------------------------------+
                                                     │ matches only
                                          tetragon daemon (root)
                                                     │ JSON, allow-listed, redacted
                                          /var/log/tetragon/tetragon.log (0600 root)
                                                     │
                                          aiaiowe-sensor kernel (root): reconcile with hook ledger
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
| `20-agent-secrets.yaml` | `security_file_open`, `security_path_link`, `security_path_rename` on SSH keys, cloud and registry credentials, the sensor's token, HMAC key and contact key | Agent tree | Refuse with `EACCES`, report | monitor |
| `30-agent-tamper.yaml` | `security_file_permission` with `MAY_WRITE` on Claude Code settings, `.mcp.json`, `authorized_keys`, shell rc files | Agent tree | Report, at most once a minute per file per process | report only |
| `40-agent-kernel.yaml` | `security_bpf`, `security_kernel_load_data`, `security_kernel_read_file` (refuse: BPF, module and kexec loads); `ptrace`, `process_vm_readv` (report) | Agent tree | `EPERM`, report | monitor |
| `50-agent-connect.yaml` | `security_socket_connect`, IPv4 and IPv6, not loopback | Agent tree | Report | report only |

`10-sensor-port.yaml` moves threat model **T3 (port squatting)** from Open to Mitigated on Linux: a process that is not the installed sensor binary cannot bind the port, so it cannot receive prompts or answer `allow`. A copy of the sensor at another path is refused too, because `matchBinaries` compares the executable path.

Monitor mode means Tetragon reports what it *would* have refused. Rollout: one week on customer zero (us) in monitor mode, review every event, then switch with `sudo tetra tracingpolicy set-mode --domain static <name> enforce` (lasts until Tetragon restarts) and make it permanent by changing `policy-mode` in the YAML.

## What stays on the machine

Tetragon's events carry command lines and file paths: asset AS1, the content we promise never to hold.

1. **Scope.** `export-allowlist` exports only `execve`/`exit` events inside agent trees (plus Claude Code and launcher starts, for unguarded-agent detection) and events from our five policies. The rest of the host's activity never reaches the file.
2. **Redaction.** `redaction-filters` replace `--password`/`--token`/`--api-key`/`--secret` values and Anthropic, GitHub, AWS and Slack key formats with `<redacted:…>` before the event is written.
3. **Storage.** `/var/log/tetragon/tetragon.log`, mode `0600`, owner root, rotated by Tetragon.
4. **Egress.** Nothing from this file crosses B3 or B4. The reconciler's egress record (`kind: kernel_event`, schema v2) carries a rule ID, a severity, an HMAC of the run ID and, for connects, an HMAC of the IP address: no paths, binaries, commands or addresses. CI checks that too.

`deploy/tetragon/e2e.sh` checks items 1 to 3 on every CI run.

## Reconciliation

Hooks are the agent's own account of its errand; the kernel is the record of what happened. `aiaiowe-sensor kernel` keeps both ledgers for every agent run and reports what the account leaves out.

**Joining the ledgers.** The launcher puts its own PID in the agent's environment as `AIAIOWE_RUN`. `hook-send` puts it on every hook call as the `X-Aiaiowe-Run` header, and the sensor stores it with the hook record (digits only; anything else is dropped). In Tetragon's events the same PID is the `aiaiowe-run` ancestor of every agent process. No content is needed to match the two.

**Where it runs.** As root, one systemd instance per developer (`aiaiowe-kernel@USER`), because Tetragon's export is root-only. It reads that user's sensor config and hook evidence, and writes `kernel-evidence.jsonl` (hash-chained, local) and `kernel-egress.jsonl` (egress contract, mode `0644` so the developer's own sensor can upload it; only root can write it) beside them.

| Rule | Raised when | Severity |
| :- | :- | :- |
| `aiw.kernel.secret_access` | An agent process opens, links or renames a protected credential (refused or not, by policy mode). That includes `hook-send` when it falls back to `~/.aiaiowe/token`, because the session's own token is missing or wrong: one finding for each check. With a dashboard or a SIEM connected, each finding goes there with its time, so it shows when a check ran, also at the end of a reply. In enforce mode the fallback is refused. Start Claude Code with the right token to end it | 85 |
| `aiw.kernel.port_squat` | Any process but the installed sensor binds the sensor's port | 95 |
| `aiw.kernel.kernel_code` | An agent process calls `bpf` or loads a module | 90 |
| `aiw.kernel.ptrace` | An agent process traces or reads another process's memory | 50 |
| `aiw.kernel.settings_write` | A *child* of the agent writes Claude Code settings, `.mcp.json`, `authorized_keys` or shell rc files. Claude Code writing its own settings is expected and not reported | 70 |
| `aiw.kernel.sensor_contact` | A child of the agent connects to the sensor's hook port. Only Claude Code and the `aiaiowe-sensor hook-send` that it starts for each hook should; a child that does may be forging hook records with the token from its environment. The kernel layer must have seen Claude Code start that program, at the path in `-sensor-path` (default `/usr/local/bin/aiaiowe-sensor`) | 85 |
| `aiw.kernel.unguarded_agent` | A Claude Code binary starts with no launcher above it | 60 |
| `aiw.kernel.unaccounted_shell` | The agent starts a shell with no allowed Bash hook call in the 10 s before it (first 10 s of a run excepted: Claude Code's shell snapshot) | 40 |
| `aiw.kernel.unaccounted_connect` | A child of the agent connects to an address that no hook call in the run named and no exact allow-list host resolves to. Port 53, loopback and Claude Code's own traffic are skipped; each address is reported once per run | 40 |

Shells and connects wait 15 s before they are judged, because the hook record that explains them may be written after the kernel event. All rules are report-only: by the time the reconciler sees an event, the kernel has already allowed or refused it.

**What this buys.** Rule evasion (T7) moves from "accepted" to "detected" for shells and network: an encoded command still has to start a shell or open a socket, and the kernel sees both. A child that tries to launder its own actions with forged hook calls is itself reported (T42). Expect false positives from the two "unaccounted" rules until customer-zero data tunes them: CDNs answer differently to different lookups, and Claude Code may start shells for its own reasons. That is why they score 40.

`aiaiowe-sensor kernel -config FILE -once` replays both logs from the start and exits: use it for forensics on a past session.

## Requirements

* Linux with BTF (`/sys/kernel/btf/vmlinux`): Ubuntu 22.04+, Debian 12+, RHEL 9+, Fedora 37+ ship it.
* Kprobes (`CONFIG_KPROBES`) and fentry trampolines (`CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`). Stock distribution kernels have both. Some minimal VM kernels do not (the Firecracker kernel this layer was written on has no kprobes, so the policies were schema-checked there and run for real in CI).
* Refusals use only `security_*` hooks, which Tetragon refuses with `fmod_ret`. They do **not** need `bpf_override_return` (`CONFIG_BPF_KPROBE_OVERRIDE`), which kernels without `CONFIG_FUNCTION_ERROR_INJECTION` lack. `fmod_ret` cannot go through a `kprobe_multi` link, so every refusing policy sets `disable-kprobe-multi`. `TestPoliciesRefuseOnlySecurityHooks` keeps it that way.
* amd64 or arm64; root to install.
* A policy that fails to load at start-up stops the whole Tetragon daemon, not just that policy. `install.sh` waits for every policy to report enabled and fails loudly otherwise; treat a failed install as no kernel coverage.
* **WSL2** is supported: Microsoft's WSL2 kernel (6.18 series, `config-wsl`) has BTF, kprobes, BPF LSM and fentry, but no `CONFIG_FUNCTION_ERROR_INJECTION`, which is why refusals stay on `security_*` hooks. Enable systemd in `/etc/wsl.conf` (`[boot] systemd=true`) so Tetragon runs as a service. A custom WSL kernel (`.wslconfig` `kernel=`) must keep those options. WSL1 has no Linux kernel and is not supported. Not yet run in CI: GitHub has no WSL2 runner, so the first WSL2 run is on customer zero.
* **Windows (native)** is not covered. See [Windows](#windows).
* **macOS** uses Apple's Endpoint Security instead, through `eslogger` for now (detection only): see [macos.md](macos.md).

## Windows

Claude Code on native Windows runs Git Bash or PowerShell directly on the Windows kernel, out of reach of this layer. [eBPF for Windows](https://github.com/microsoft/ebpf-for-windows) (v1.8.0, December 2026) is not a substitute yet:

* Its hooks are network ones (XDP, bind, socket connect and accept, sock_ops). Process creation comes from the separate [ntosebpfext](https://github.com/microsoft/ntosebpfext) (v0.8.0). There is no equivalent of file-open or LSM hooks, so no credential-file rule.
* Programs run in production only as native drivers that are signed and accepted by HVCI; its own binaries are not yet Microsoft-signed, so outside test-signing mode it does not load.
* Tetragon does not run on it.

Practical route for Windows developers: run Claude Code inside WSL2, where this layer works. A native Windows sensor would use ETW and a minifilter driver, which is a separate product decision.

## Limits

* **Path matching.** The secrets rules match path suffixes. Hard links and renames are refused, but a bind mount inside an unprivileged user namespace can give a file a path the rules do not know. Planned: match on inode, or refuse `mount` in agent trees.
* **Root.** A local administrator can stop Tetragon or unload policies (out of scope, as in the rest of the threat model). Planned: the sensor raises a coverage gap when Tetragon's heartbeat or policy list changes.
* **Restarts.** The reconciler starts reading both logs at their current end, so events written while it was down are not judged (replay with `-once`). Planned: persist read offsets.
* **Launcher bypass.** See above; detected, not prevented.
* **The kernel layer sees actions, not intent.** It cannot tell a legitimate `git push` from exfiltration to the same host. That judgement stays with the hook rules and the reconciliation.

## Supply chain

Tetragon runs as root and loads BPF into the kernel: it is now the largest component in our trusted base. Its release tarballs carry a checksum on the same server but no signature (its container images are cosign-signed). `install.sh` pins the SHA-256 we took on 2026-12-20 for each architecture, so a changed tarball fails the install. Planned: build Tetragon from a pinned source commit in our own reproducible pipeline, or extract it from the signed image.

## Files

| Path | What |
| :- | :- |
| `cmd/aiaiowe-run` | The launcher; sets `AIAIOWE_RUN` |
| `internal/kernel`, `aiaiowe-sensor kernel` | Reconciler: Tetragon export and hook evidence in, findings out |
| `deploy/tetragon/aiaiowe-kernel@.service` | systemd unit, one instance per developer |
| `deploy/tetragon/policies/` | TracingPolicies, installed to `/etc/tetragon/tetragon.tp.d/` |
| `deploy/tetragon/tetragon.conf.d/` | Daemon drop-ins: ancestors, export allow-list, redaction, file mode |
| `deploy/tetragon/install.sh` | Pinned download, checksum, install, wait for all policies to load |
| `deploy/tetragon/e2e.sh` | Real-kernel test, run in CI by the `tetragon-e2e` job: policies, export scope, and the reconciler against a stand-in agent |
