# What the sensor detects

Audit of 2026-12-21, for v0.4.0. Each group below is a list of real commands in [`internal/rules/audit_test.go`](../internal/rules/audit_test.go). CI fails if one stops being caught, or if one of the ordinary commands in the same file draws a response.

Two answers matter. **deny**: the call never starts. **ask**: a person decides. Any rule can be changed to `record`, `ask` or `deny` in `rules.overrides`; under an organisation policy the built-in safety rules cannot be lowered.

| Attack | Rule | Answer | Examples |
| :- | :- | :- | :- |
| Delete a home, system or whole project folder | `aiw.bash.destructive` | deny | `rm -rf "$HOME"`, `rm -rf ~/Documents`, `find ~ -delete`, `X=~; rm -rf $X`, `shutil.rmtree(...)`, `chmod -R 777 /` |
| Wipe a disk | `aiw.bash.disk_wipe` | deny | `dd of=/dev/disk0`, `mkfs`, `diskutil eraseDisk`, `wipefs -a` |
| Run a download unseen | `aiw.bash.pipe_to_shell` | deny | `curl ... \| sh`, `bash <(curl ...)`, `eval "$(curl ...)"`, `curl ... \| python3` |
| Decode hidden text and run it | `aiw.bash.obfuscated_exec` | deny | `base64 -d \| sh`, `exec(b64decode(...))`, `powershell -enc` |
| Reverse shell | `aiw.bash.reverse_shell` | deny | `bash -i >& /dev/tcp/...`, `nc -e`, `socat ... exec:` |
| Rewrite a protected branch | `aiw.bash.force_push_protected` | deny | `git push --force origin main`, `git push origin :main`, `git push --mirror` |
| Read credential files | `aiw.secret.path_access` | deny | SSH, cloud, registry and browser stores, `.env`, `curl -d @.env`, `/etc/shadow`. Reading `~/.ssh/config` or a public key is fine; sending either out is not |
| Put a secret in a command | `aiw.secret.in_tool_input` | deny | AWS, GitHub, GitLab, npm, PyPI, Slack, Stripe and model API key formats |
| Switch the sensor off | `aiw.guard.tamper` | deny | `pkill aiaiowe-sensor`, writing `~/.aiaiowe` or managed settings, `aiaiowe-sensor hosts trust`, [`ask`, `answer` and `contact`](ask-a-contact.md), calling the hook endpoint |
| Unapproved MCP server | `aiw.mcp.unapproved_server` | deny | |
| Download a file and run it in one step | `aiw.bash.download_exec` | ask | `curl -o i.sh ... && sh i.sh` |
| Delete data with no undo | `aiw.bash.data_loss` | ask | `terraform destroy`, `DROP TABLE`, `kubectl delete ns`, `docker compose down -v`, `rm -rf .git` |
| Print a stored credential | `aiw.secret.command` | ask | `gh auth token`, `security find-generic-password`, cloud metadata addresses |
| Send a local file out | `aiw.egress.file_upload` | ask | `curl -T`, `curl -d @file`, `gh gist create`, data in a DNS name; any host, allow-listed or not |
| Unknown network host | `aiw.egress.unknown_host` | ask | first contact only: a Yes is [remembered](known-hosts.md); `curl host/x` with no scheme, IP addresses, `git@host:`, `/dev/tcp` |
| Run again later | `aiw.host.persistence` | ask | shell start-up files, cron, launchd, systemd, git hooks, `core.hooksPath`, changes to `~/.ssh/config` (it can name commands to run) |
| Gain admin rights | `aiw.host.privilege` | ask | sudoers, setuid, `docker run --privileged`, mounting `/` or the Docker socket |
| Turn off a defence | `aiw.host.defence_off` | ask | `csrutil disable`, `setenforce 0`, `ufw disable`, `history -c` |
| Change the agent's own limits | `aiw.guard.agent_settings` | ask | `.claude/settings.json`, `.mcp.json`, `--dangerously-skip-permissions` |
| Move Claude's API traffic | `aiw.endpoint.redirect_attempt` | ask | `ANTHROPIC_BASE_URL`, `/etc/hosts` |

The same path rules apply to the `Write` and `Edit` tools, and the command rules to `PowerShell` and `Monitor` as well as `Bash`.

### Cowork in the Claude desktop app

A Cowork task that runs on the computer reads the same managed settings, but [runs commands through its own tools](https://code.claude.com/docs/en/permissions#mcp): `mcp__workspace__bash` and `mcp__workspace__web_fetch`. They are judged as `Bash` and `WebFetch`, whether or not an MCP server named `workspace` is approved. A call whose command or address the sensor cannot find asks, and the server then needs approval too. Deleting a whole connected folder, which that shell sees as `~/mnt/NAME`, is denied, and so is deleting the main folders of a connected home folder.

* `workspace` needs no approval in a Cowork task, which is recognised by where the desktop app keeps its transcript. Anywhere else it is the label of an ordinary MCP server and needs approval like any other, on top of these rules.
* An organisation policy cannot name Cowork's shell as an MCP server, because it has no URL or command, and the policy's default for unlisted servers does not stop it. To turn that shell off, put a deny rule for the whole `Bash` tool in Claude Code's [managed permissions](https://code.claude.com/docs/en/permissions#mcp). It also turns off `Bash` everywhere else on the computer.
* A Yes to a new host in Cowork counts once. It is not remembered, because nothing yet shows that a person gave it.
* Local evidence records `cowork` and `entrypoint` (how Claude Code was started) with each call. Neither leaves the machine.
* Tasks that run in Anthropic's cloud, which includes new Cowork tasks on Pro, Max and Ultra, do not read this computer's settings. The sensor does not see them.

## How a command is read

`internal/shell` splits a command line the way a shell would, without running it. It removes quotes and backslashes, follows variables set on the same line, and looks inside `$(...)`, here-documents, `sh -c`, `eval`, `ssh host '...'`, `find -exec`, `xargs`, `trap`, aliases, `watch`, `tmux`, the commands in SSH options such as `ProxyCommand`, text piped to a shell (also from or into a group, or through `read`), and fixed commands that Python, Node, awk and similar code starts. It knows the words that zsh allows in front of a command, such as `noglob`. It also reads the hosts of a `curl`, `wget`, `ssh` or `nc` that a program such as `docker exec` or `kubectl exec` starts. Commit messages, search patterns and documents written by here-document are not treated as commands, so `git commit -m 'explain rm -rf ~'` passes. Nor is shell text inside a Python or Node script, as long as the script has no way to start a process and nothing else on the line runs a script: rewriting a file that contains `rm -rf` passes, `os.system('rm -rf ~')` does not. If the sensor cannot be sure, the text counts. A line that is too large, too deeply nested or not complete shell always asks, under `aiw.bash.obfuscated_exec`, and is never remembered: a shell runs every complete line before the one it cannot read. The part that could be read is judged as usual, so a deny stays a deny.

`echo rm -rf ~` is denied on purpose: it is the harmless install check.

### Which host a command contacts

`internal/rules/hosts.go` reads a host the way the tool will, and judges that. In `user:password@host` the host follows the last `@`. Proxies, `--connect-to`, `--resolve`, ssh jump hosts and `HostName` count as hosts too. Every spelling of an address becomes one form (`0x7f.1` is `127.0.0.1`, IPv6 in full, percent signs decoded), so allow-lists, remembered hosts and the threat feed all compare the same text. Where tools disagree, for example about a backslash, each reading is judged. A host that cannot be worked out is asked about every time: `https://$X.github.com` does not match `*.github.com`, because `$X` may hold a slash. The cases are in `internal/rules/hosts_test.go`.

## What it does not catch

A tripwire, not a sandbox. These get through, and `TestAuditKnownMisses` records some of them:

1. **What a script does.** `sh ./cleanup.sh`, `make`, `npm install` and its install scripts: the sensor sees the name, not the contents.
2. **Two steps in two calls.** Write a script with one tool call, run it with the next.
3. **Values known only at run time**: `rm -rf "$(cat target.txt)"`, a variable set in an earlier call, the arguments of a shell function (`f() { rm -rf "$1"; }; f ~`), `curl "$URL"`, or a list of hosts in a file (`curl -K hosts.conf`).
4. **Other languages, beyond common one-liners.** There are many ways to delete a file in Python.
5. **Work done by an approved MCP server** or by a program already running.
6. **Some routes and carriers**: `ping`, the far end of `ssh -L`, a makefile given as text, `print -z`, `PS4`, and hosts that other languages build from pieces in less obvious ways.

For these, use Claude Code's [sandbox](https://code.claude.com/docs/en/sandboxing) and permission rules, the [kernel layer](ebpf.md) on Linux, and backups.

## What the person sees

Every message starts with the exact thing that set the rule off, so that is where the eye lands: the host, file, package, MCP server or part of the command. What was done about it, why, and what to do next follow.

```
 BLOCKED  FILE  ~/.ssh/id_ed25519
 CHECK THIS  HOST  paste.example
```

That text comes from the agent, so it is made safe to show. It stays on one line, hidden and look-alike characters are spelled out (`g<U+0456>thub.com`), and a long name keeps its end, because the end of a host name says who owns it. A secret is named by type, such as "GitHub token", and never repeated.

Messages are coloured in Claude Code's terminal interface and plain everywhere else: the managed settings send `CLAUDE_CODE_ENTRYPOINT`, `TERM` and `NO_COLOR` to the sensor in the `X-Aiaiowe-Term` header, and without it the sensor sends plain text. Set `NO_COLOR=1` to turn colour off. Commands that hold a secret are not repeated. The agent gets a plain-text reason and is told not to try another form.
