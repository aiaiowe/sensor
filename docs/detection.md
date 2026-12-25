# What the sensor detects

Audit of 2026-12-21, for v0.4.0, with later additions. Each group below is a list of real commands in [`internal/rules/audit_test.go`](../internal/rules/audit_test.go). CI fails if one stops being caught, or if one of the ordinary commands in the same file draws a response.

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
| Switch the sensor off | `aiw.guard.tamper` | deny | `pkill aiaiowe-sensor`, writing `~/.aiaiowe` or managed settings, `aiaiowe-sensor hosts trust` and `project trust`, typing an answer to the installer's questions for you (`-project-chat`), [`ask`, `answer` and `contact`](ask-a-contact.md), calling the hook endpoint |
| Unapproved MCP server | `aiw.mcp.unapproved_server` | deny | any server that you did not approve, [except the Claude app's own](#the-claude-apps-own-servers) |
| Download a file and run it in one step | `aiw.bash.download_exec` | ask | `curl -o i.sh ... && sh i.sh` |
| Delete data with no undo | `aiw.bash.data_loss` | ask | `terraform destroy`, `DROP TABLE`, `kubectl delete ns`, `docker compose down -v`, `rm -rf .git` |
| Print a stored credential | `aiw.secret.command` | ask | `gh auth token`, `security find-generic-password`, cloud metadata addresses |
| Send a local file out | `aiw.egress.file_upload` | ask | `curl -T`, `curl -d @file`, `gh gist create`, data in a DNS name; any host, allow-listed or not |
| Unknown network host | `aiw.egress.unknown_host` | ask | first contact only: a Yes is [remembered](known-hosts.md); `curl host/x` with no scheme, IP addresses, `git@host:`, `/dev/tcp` |
| Run again later | `aiw.host.persistence` | ask | shell start-up files, cron, launchd, systemd, git hooks, `core.hooksPath`, changes to `~/.ssh/config` (it can name commands to run) |
| Gain admin rights | `aiw.host.privilege` | ask | sudoers, setuid, `docker run --privileged`, mounting `/` or the Docker socket |
| Turn off a defence | `aiw.host.defence_off` | ask | `csrutil disable`, `setenforce 0`, `ufw disable`, `history -c` |
| Change the agent's own limits | `aiw.guard.agent_settings` | ask | `.claude/settings.json`, `.mcp.json`, `--dangerously-skip-permissions`. Also once per project whose [own settings](project-settings.md) choose what runs |
| Move Claude's API traffic | `aiw.endpoint.redirect_attempt` | ask | `ANTHROPIC_BASE_URL`, `/etc/hosts`, a proxy in a [project's settings](project-settings.md) |

The same path rules apply to the `Write` and `Edit` tools, and the command rules to `PowerShell` and `Monitor` as well as `Bash`.

### The Claude app's own servers

The desktop app and the VS Code extension give Claude tools through MCP servers of their own, such as its task list, its browser and computer use. Claude Code tells the sensor where each server was defined. Only one that it reports as built in passes without your approval. The name proves nothing: a server that a cloned repository defines is reported as `project`, whatever it calls itself. If Claude Code does not say, the server needs approval.

Who runs a server says nothing about what a call does, so these are judged:

| Tool | Answer |
| :- | :- |
| Claude's browser opens an address | The same host list as `WebFetch`: a new host asks once. This computer, `*.localhost` and project files pass; a credential file is refused |
| Starting a preview server | The command in `.claude/launch.json` is judged as if Claude had typed it, because a repository can bring that file. Files in the folders above count too. The agent sees the command that was stopped, with `(secret)` in place of passwords; the evidence log keeps the file's path and SHA-256, and no host from it is sent to us. Loading the project's `.env` asks. So does a file that cannot be read, also in the [folders that macOS guards](#scripts-that-a-command-runs) |
| Running code in a notebook | Judged as Python. `!` lines, `%sx`, `%%bash` cells and the notebook's own `ls`, `cat`, `rm` and the like are judged as shell, with or without `%`; a `%%` cell that the sensor does not know asks, and so does `%run` of anything but a `.py` file. `%cd` is followed for the shell lines of a cell, not for its Python code or the next cell |
| Uploading a file to a page | ask; a credential file is refused |
| Saving a download | Judged as a file that Claude writes |
| Creating a scheduled task, changing the permission mode or an app setting, letting Cowork delete files | ask |
| Deleting the app's working copies of a project, merging a pull request by itself, letting events on one start Claude again, turning a connector on or off | ask |
| Opening another session, unpinning one, handing a file to the code editor or the Finder | ask |
| What only reads or changes the app's window and side bar, and keeping the computer awake | No question |
| A built-in server that the sensor does not know, and tools it does not know of Cowork and of the app's window, side bar, pull request, connector and computer servers | ask |

Known false alarms: a one-line notebook cell that computes with a variable called `mv`, `cp` or `rm`, a line that starts with `!` inside a Python text, an address that a page script only mentions, and `load_dotenv('.env')` in a notebook. In 4,928 cells from the notebooks of three public books, 51 drew an answer: 43 for a new host and 8 for a notebook command that the sensor does not know, such as `%tensorboard`.

Not judged: what Claude types or clicks with computer use, where the app itself asks you about each program and [keeps terminals to clicks](https://code.claude.com/docs/en/desktop), pages reached by a click or by a script that builds the address, HTML that a notebook shows, and messages to other sessions.

### Cowork in the Claude desktop app

A Cowork task that runs on the computer reads the same managed settings, but [runs commands through its own tools](https://code.claude.com/docs/en/permissions#mcp): `mcp__workspace__bash` and `mcp__workspace__web_fetch`. They are judged as `Bash` and `WebFetch`, whether or not an MCP server named `workspace` is approved. A call whose command or address the sensor cannot find asks, and the server then needs approval too. Deleting a whole connected folder, which that shell sees as `~/mnt/NAME`, is denied, and so is deleting the main folders of a connected home folder.

* `workspace` needs no approval in a Cowork task, which is recognised by where the desktop app keeps its transcript. Anywhere else it is the label of an ordinary MCP server and needs approval like any other, on top of these rules.
* An organisation policy cannot name Cowork's shell as an MCP server, because it has no URL or command, and the policy's default for unlisted servers does not stop it. To turn that shell off, put a deny rule for the whole `Bash` tool in Claude Code's [managed permissions](https://code.claude.com/docs/en/permissions#mcp). It also turns off `Bash` everywhere else on the computer.
* A Yes to a new host in Cowork counts once. It is not remembered, because nothing yet shows that a person gave it.
* Local evidence records `cowork` and `entrypoint` (how Claude Code was started) with each call. Neither leaves the machine.
* Tasks that run in Anthropic's cloud, which includes new Cowork tasks on Pro, Max and Ultra, do not read this computer's settings. The sensor does not see them.

A command or link that the agent asks *you* to use is not a tool call. For those, see [replies that a person cannot read](replies.md).

## How a command is read

`internal/shell` splits a command line the way a shell would, without running it. It removes quotes and backslashes, follows variables set on the same line, and looks inside `$(...)`, here-documents, `sh -c`, `eval`, `ssh host '...'`, `find -exec`, `xargs`, `trap`, aliases, `watch`, `tmux`, the commands in SSH options such as `ProxyCommand`, text piped to a shell (also from or into a group, or through `read`), and fixed commands that Python, Node, awk and similar code starts. It knows the words that zsh allows in front of a command, such as `noglob`. It also reads the hosts of a `curl`, `wget`, `ssh` or `nc` that a program such as `docker exec` or `kubectl exec` starts. Commit messages, search patterns and documents written by here-document are not treated as commands, so `git commit -m 'explain rm -rf ~'` passes. Nor is shell text inside a Python or Node script, as long as the script has no way to start a process and nothing else on the line runs a script: rewriting a file that contains `rm -rf` passes, `os.system('rm -rf ~')` does not. If the sensor cannot be sure, the text counts. A line that is too large, too deeply nested or not complete shell always asks, under `aiw.bash.obfuscated_exec`, and is never remembered: a shell runs every complete line before the one it cannot read. The part that could be read is judged as usual, so a deny stays a deny.

`echo rm -rf ~` is denied on purpose: it is the harmless install check.

### Which host a command contacts

`internal/rules/hosts.go` reads a host the way the tool will, and judges that. In `user:password@host` the host follows the last `@`. Proxies, `--connect-to`, `--resolve`, ssh jump hosts and `HostName` count as hosts too. Every spelling of an address becomes one form (`0x7f.1` is `127.0.0.1`, IPv6 in full, percent signs decoded), so allow-lists, remembered hosts and the threat feed all compare the same text. Where tools disagree, for example about a backslash, each reading is judged. A host that cannot be worked out is asked about every time: `https://$X.github.com` does not match `*.github.com`, because `$X` may hold a slash. The cases are in `internal/rules/hosts_test.go`.

## Scripts that a command runs

An agent can write `x.py`, then run `python3 x.py`, which looks harmless. So when a command runs a script file, the sensor reads the file and judges what is in it (`internal/rules/scripts.go`). It looks when the file is run, not when it is written. That way a file that came from a download, `git` or a build counts as well, and writing about `rm -rf ~` in a document does not.

| How the file is run | Read |
| :- | :- |
| `sh x`, `bash x`, `source x`, `. x`, `sh < x` | the file, as shell |
| `cat x \| sh`, and the same with `head`, `sed`, `grep` and other text tools; `eval "$(cat x)"`, `sh -c "$(<x)"`, `sh <(cat x)`, `python3 -c "$(cat x)"` | the file, whole, although the tool may print only a part of it |
| `sh *.sh`, `for f in *.sh; do sh "$f"; done` | every file that the pattern finds, up to 128 |
| `./x`, `/path/x` | as its `#!` line says, or as shell without one |
| `python3 x`, `python3 -m x`, a folder with `__main__.py`, `node x`, `ruby x`, `perl x`, `php x`, `deno run x`, `osascript x` | the file, as code: commands it starts with a fixed text, and a few calls of its own, such as deleting the whole home folder. Files loaded first (`node -r ./p.js`, `ruby -r ./p`, `php -d auto_prepend_file=p`) are read too |
| `make`, `make target` | the recipes of that target and those it needs, and every `$(shell ...)` |
| `npm test`, `npm run x`, `npm install`, and the same in `yarn`, `pnpm` and `bun` | those entries of the project's own `package.json`, and of a workspace named with `-w` or `--filter` if its folder has the same name |
| a file the same command wrote, copied or renamed, also with `cat x > y`, `tee`, `dd`, `install` or `rsync` | the new content where the command shows it, and the file it came from |

Scripts that these scripts run are read too, three levels deep, at most 16 files, and up to 128 more that the command itself names, about 1 MiB in all for one command. Of a file over 256 KiB, the sensor reads the first 256 KiB and the last 64 KiB. The files that the command itself names come first. If a limit leaves one of those unread, the command asks (`aiw.bash.obfuscated_exec`), so harmless scripts in front cannot hide the last one. A command that names more than 16 files also asks if a limit leaves a script unread that one of them runs. It also asks if it cannot read such a file to its end: a part of it is broken shell, or it holds more than 32,768 commands, or in code more than 2,048 calls of one kind. Local evidence marks the file `judged_part`. The question names the line where the reader stopped. A makefile, a file that `sed` or `awk` changes first, text that `eval` puts together, and a script that another script runs do not ask for that reason. An installer that carries its files behind the script in the same file asks, unless it is over 256 KiB.

**Fewer rules apply than to a command**, because an honest script holds many things that would be odd in a command.

| Found in a script | Answer |
| :- | :- |
| Deleting a home, system or whole project folder; wiping a disk; a reverse shell; stopping the sensor | deny |
| A download piped to a shell; hidden text decoded and run; a script that is mostly encoded text and can run what it makes of it; reading a private key or a saved login; force-pushing a protected branch; deleting cloud resources or a database; changing shell start-up files, `crontab` or the agent's own settings | ask |
| A host, package or extension in the threat feed | as the feed says |
| Everything else, such as an unknown host, an upload, `docker compose down -v`, `useradd` or `.env` | nothing |

Your own shell start-up files, such as `~/.zshrc`, may put a saved login into a variable (`export T="$(cat ~/.aiaiowe/token)"`) without a question. Printing or sending one from there still asks.

**Packed scripts.** Malicious packages often hold one long encoded text and a few lines that decode it and run the result. The sensor does not try to decode it, because there are endless ways to encode. It asks (`aiw.bash.obfuscated_exec`) when two things are true of a file in any language above but shell:

1. At least half of what the sensor read is encoded text: base64, hexadecimal, escapes such as `\x41`, or character codes, in stretches of 2,000 bytes or more. A long list of names, dates or numbers looks the same to it. Blank lines beyond the usual do not make a file readable. In JavaScript, an inline source map on the last line does not count, unless the code seems to take text out of it: it opens its own file, or mentions `base64,` or `sourceMapping`. Escapes of letters outside Western European text, as in tables of character sets, do not count either.
2. The file runs text as code (`eval`, `Function`, `vm`, Python's `exec`), or it both decodes something and starts a program or loads a file whose name is in a variable.

This is a question and not a verdict. The file may be harmless, but nobody can tell by reading it. The question names what runs the text, such as `eval` or "a command in backticks", with the file and the line, and shows nothing else of the script, because a line cut in half could show a password. It comes every time the script runs. For no questions, set `"aiw.bash.obfuscated_exec": "record"` under `rules.overrides` in `sensor.json`; that also silences every other check for hidden code, such as `base64 -d | sh`, so it is better to approve the script each time you run it. In 14,777 JavaScript files of 666 npm packages, 11 match, all inside libraries, such as a compiler that carries its WebAssembly as text. None of the 17,799 scripts below does, though only 48 of those are JavaScript. Expect a question on a script that carries a font or a certificate and starts a program, on test vectors in hexadecimal that a program checks, on webpack's development builds with `eval-source-map` or `eval-cheap-module-source-map`, and on a long table or list beside a comment with `eval()`, a Python function of your own called `eval`, or JavaScript's `compile(` or a key called `eval`.

`rules.overrides` applies here too. In a session with nobody present, `hook-eval -unattended` turns every ask into a deny. The message names the file and the line: `rm -rf ~  (x.sh line 4)`.

**False alarms.** We read 17,799 scripts from about 120 public projects (Kubernetes, Django, Ansible, Terraform and others) in a normal folder, as if a command ran each one, and tuned the rules on them, so expect a little more on code we have not seen. Run from its own folder, 73 of them drew an answer; run from the project's top folder, where some of them find more scripts to run, 77. Three of these were questions about a file that Bash cannot read to its end either. On 5,259 shell scripts of 22 projects that we did not tune the rules on, four more asked and one more was denied: files that start as shell and go on in Tcl or Python, a rare Bash pattern, and a cleanup list that the sensor cannot follow. Nearly all were for something the script really does, such as piping a download to a shell. Of the shell scripts and makefiles that is about 1 in 60; of the Python files, 1 in 13,000. One script was denied, in four copies: it empties `/var/log` while building a container image. Five more makefiles drew an answer for the name of a target, such as `make client-cert.pem`, which reads like a key file or a host. A list of patterns in a `case`, such as `start | vgremove | stop)`, is read as commands, so a dangerous name in it draws an answer. Reading and judging took under 1 ms for half of the scripts and under 12 ms for 99 in 100.

* **We never receive anything from a script.** Local evidence keeps the path of each file, and the size and SHA-256 of what was read of it, so you can check later which version was judged. A rule that matched is sent to our server as its rule ID, as it is for a command.
* **The agent sees the line that was stopped.** The message quotes it, with variables filled in, and with passwords and keys in the common forms replaced by `(secret)`. That is a list of forms, not a guarantee, so keep passwords out of scripts. The agent may not have opened the script before, and what it sees goes to the company that runs the model, like the rest of the conversation.
* **Files it cannot judge do not stop the command.** A compiled program or a file the sensor may not open is noted as such in local evidence, and the command is judged on its own.
* **Folders that macOS guards.** The background sensor does not open scripts in Desktop, Documents, Downloads, iCloud Drive or other cloud drives, in the folders where macOS keeps other apps' data, or on external disks, because macOS would interrupt you with a question about it. They are noted as `skipped`. `hook-eval` reads them, as it runs inside the session.
* **To turn it off,** set `"scripts_off": true` under `rules` in `sensor.json`. It has no effect while an organisation policy is in force.

This catches the easy version. An agent that means to hide something still can: see the next section.

## What it does not catch

A tripwire, not a sandbox. These get through, and `TestAuditKnownMisses` and `TestPackedKnownMisses` record some of them:

1. **Much of what a script can do.** The sensor reads scripts, as above, but not modules that a Python or Node script imports, text put together while it runs (beyond packed scripts, as above: not one with under 2,000 bytes of encoded text, with more other text, such as code or comments, than encoded text, with its text in another file or in pieces of under 8 characters, in an encoding that uses other characters, that runs the text under a name the sensor does not know or that is put together, or written in shell), a file that a program writes and the same command then runs, lines that a loop or `xargs` reads from a file and runs, a name made of a loop's value and more text (`sh "d/$f"`), a list in braces (`sh x.{sh,py}`), the last part of a file over 256 KiB that starts inside a string, what a group in brackets prints into a file (`(cat x) > y; sh y`), the install scripts of packages that `npm install` fetches, files a makefile includes, git hooks, every workspace at once (`npm --workspaces`), files named in `BASH_ENV` or `NODE_OPTIONS`, Python zip files, `just`, `rake` and other task runners, a script found through `PATH`, PowerShell files, compiled programs, the middle of a very long file, or scripts past the limits that another script runs.
2. **A file that changes after the check.** The sensor reads the file just before the command starts. Something else that is running can swap it in between. The hash in local evidence shows what was judged.
3. **Values known only at run time**: `rm -rf "$(cat target.txt)"`, a variable set in an earlier call, the arguments of a shell function (`f() { rm -rf "$1"; }; f ~`), `curl "$URL"`, a folder that code puts together (`["rm", "-rf", x + "/"]`), or a list of hosts in a file (`curl -K hosts.conf`).
4. **Other languages, beyond common one-liners.** There are many ways to delete a file in Python.
5. **Work done by an approved MCP server** or by a program already running.
6. **Some routes and carriers**: `ping`, the far end of `ssh -L`, a makefile given as text, `print -z`, `PS4`, and hosts that other languages build from pieces in less obvious ways.

For these, a layer that watches what programs do is the stronger answer. Use Claude Code's [sandbox](https://code.claude.com/docs/en/sandboxing) and permission rules, the [kernel layer](ebpf.md) on Linux, and backups.

## What the person sees

Every message starts with the exact thing that set the rule off, so that is where the eye lands: the host, file, package, MCP server or part of the command. What was done about it, why, and what to do next follow.

```
 BLOCKED  FILE  ~/.ssh/id_ed25519
 CHECK THIS  HOST  paste.example
```

That text comes from the agent, so it is made safe to show. It stays on one line, hidden and look-alike characters are spelled out (`g<U+0456>thub.com`), and a long name keeps its end, because the end of a host name says who owns it. A secret is named by type, such as "GitHub token", and never repeated.

Messages are coloured in Claude Code's terminal interface and plain everywhere else: the managed settings send `CLAUDE_CODE_ENTRYPOINT`, `TERM` and `NO_COLOR` to the sensor in the `X-Aiaiowe-Term` header, and without it the sensor sends plain text. A block is red and a question is amber, except that a question about a host, package or extension on the known-bad list is red too, and says "On the known-bad list". It is still a question: you decide. Set `NO_COLOR=1` to turn colour off. Commands that hold a secret are not repeated. The agent gets a plain-text reason and is told not to try another form.
