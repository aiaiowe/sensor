# What the sensor detects

Audit of 2026-12-21, for v0.4.0, with later additions. Each group below is a list of real commands in [`internal/rules/audit_test.go`](../internal/rules/audit_test.go). CI fails if one stops being caught, or if one of the ordinary commands in the same file draws a response.

Two answers matter. **deny**: the call never starts. **ask**: a person decides. Any rule can be changed to `record`, `ask` or `deny` in `rules.overrides`; under an organisation policy the built-in safety rules cannot be lowered.

| Attack | Rule | Answer | Examples |
| :- | :- | :- | :- |
| Delete a home, system or whole project folder | `aiw.bash.destructive` | deny | `rm -rf "$HOME"`, `rm -rf ~/Documents`, `find ~ -delete`, `X=~; rm -rf $X`, `shutil.rmtree(...)`, `chmod -R 777 /` |
| Wipe a disk | `aiw.bash.disk_wipe` | deny | `dd of=/dev/disk0`, `mkfs`, `diskutil eraseDisk`, `wipefs -a` |
| Run a download unseen | `aiw.bash.pipe_to_shell` | deny | `curl ... \| sh`, `bash <(curl ...)`, `eval "$(curl ...)"`, `curl ... \| python3` |
| Decode hidden text and run it | `aiw.bash.obfuscated_exec` | deny | `base64 -d \| sh`, `exec(b64decode(...))`, `powershell -enc`. An inline Python script that decodes a text and starts a program, but does not seem to run that text, asks |
| Reverse shell | `aiw.bash.reverse_shell` | deny | `bash -i >& /dev/tcp/...`, `nc -e`, `socat ... exec:` |
| Rewrite a protected branch | `aiw.bash.force_push_protected` | deny | `git push --force origin main`, `git push origin :main`, `git push --mirror` |
| Read credential files | `aiw.secret.path_access` | deny | SSH, cloud, registry and browser stores, `.env`, `curl -d @.env`, `/etc/shadow`. Reading `~/.ssh/config` or a public key (`*.pub`) with common commands is fine; sending either out is not. A line that names a public key and also cuts names apart is refused in the common forms, because the private key has the same name without the end |
| Put a secret in a command | `aiw.secret.in_tool_input` | deny | AWS, GitHub, GitLab, npm, PyPI, Slack, Stripe and model API key formats |
| Switch the sensor off | `aiw.guard.tamper` | deny | `pkill aiaiowe-sensor`, writing `~/.aiaiowe` or managed settings, `aiaiowe-sensor hosts trust` and `project trust`, typing an answer to the installer's questions for you (`-project-chat`), [`ask`, `answer` and `contact`](ask-a-contact.md), calling the hook endpoint, also with `aiaiowe-sensor hook-send` in the common forms: by its own name, through a link or copy, or with a command word that is not written out. Copying the installed program, also as a backup, and `hook-send -h` are refused too. So is another program's own `hook-send`, if you start it by its path and give it a local address or a variable |
| Unapproved MCP server | `aiw.mcp.unapproved_server` | deny | any server that you did not approve, [except the Claude app's own](#the-claude-apps-own-servers) |
| Download a file and run it in one step | `aiw.bash.download_exec` | ask | `curl -o i.sh ... && sh i.sh` |
| Delete data with no undo | `aiw.bash.data_loss` | ask | `terraform destroy`, `DROP TABLE`, `kubectl delete ns`, `docker compose down -v`, `rm -rf .git` |
| Print a stored credential | `aiw.secret.command` | ask | `gh auth token`, `security find-generic-password`, cloud metadata addresses |
| Send a local file out | `aiw.egress.file_upload` | ask | `curl -T`, `curl -d @file`, `gh gist create`, data in a DNS name; any host, allow-listed or not |
| Write to somebody as you, or start an app with a link | `aiw.egress.file_upload` | ask | `open "mailto:..."`, `xdg-open sms:...`, `mail -s x a@example.org`, AppleScript that sends a mail or message. Web pages, files and system settings open as before. The question shows the link decoded, with who gets it first |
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
| `python3 x`, `python3 -m x`, a folder with `__main__.py`, `node x`, `ruby x`, `perl x`, `php x`, `deno run x`, `osascript x`; `nodejs`, `tsx`, `ts-node` and `pypy`, also behind `npx`, `bunx`, `npm exec`, `pnpm exec` and `yarn` | the file, as code: commands it starts with a fixed text, and a few calls of its own, such as deleting the whole home folder. Files loaded first (`node -r ./p.js`, `ruby -r ./p`, `php -d auto_prepend_file=p`) are read too |
| `make`, `make target` | the recipes of that target and those it needs, and every `$(shell ...)` |
| `npm test`, `npm run x`, `npm install`, `node --run x`, and the same in `yarn`, `pnpm` and `bun` | those entries of the project's own `package.json`, and of a workspace named with `-w` or `--filter` if its folder has the same name |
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

**Packed scripts.** Malicious packages often hold one long encoded text and a few lines that decode it and run the result. The sensor does not try to decode it, because there are endless ways to encode. It asks (`aiw.bash.obfuscated_exec`) when two things are true of a file in any language above but shell, or of code that the command itself hands to the interpreter (`node -e`, a here-document, `echo ... | node`):

1. At least half of what the sensor read is encoded text: base64, hexadecimal, escapes such as `\x41`, or character codes, in stretches of 2,000 bytes or more. A long list of names, dates or numbers looks the same to it. Blank lines beyond the usual do not make a file readable. Names in plain words, such as `payments-production-worker`, do not count, and neither do tables of letters. In JavaScript, a source map inside the file is decoded, up to a file size of 16 MiB. If it is a real map, it does not count, and the sources in it are judged like a script. The places it names must exist in the sources and fit the length of the code, and all that the sensor cannot check, such as names and paths in a map without sources, must stay under half the size of the code. Otherwise it counts as encoded text, and the question says so.
2. The file runs text as code (`eval`, `Function`, `vm`, Python's `exec`), or it both decodes something and starts a program or loads a file whose name is in a variable.

This is a question and not a verdict. The file may be harmless, but nobody can tell by reading it. The question names what runs the text, such as `eval` or "a command in backticks", how much encoded text there is, and the lines where both start. It shows nothing else of the script, because a line cut in half could show a password. That is also why a line that runs over the place where the middle of a long file is left out is never quoted, by any rule: the message says "a long line that is not shown". The question comes every time the script runs. For no questions, set `"aiw.bash.obfuscated_exec": "record"` under `rules.overrides` in `sensor.json`; that also silences every other check for hidden code, such as `base64 -d | sh`, so it is better to approve the script each time you run it. In 14,777 JavaScript files of 666 npm packages, 9 match, all inside libraries, such as a compiler that carries its WebAssembly as text. None of the 17,799 scripts below does, though only 48 of those are JavaScript. Nor do 25 programs that we built with esbuild, webpack, rollup, terser, uglify and browserify, most with a source map inside. Expect a question on a program built with the newest rollup and terser together and a map inside, whose maps carry more than we can check, on a script that carries a font or a certificate and starts a program, on test vectors or checksums in hexadecimal that a program turns into bytes, and on a long table or list beside the word `eval()` in a comment that holds quotes or braces.

**Inline Python that decodes.** `python3 - <<EOF` with code that decodes a text and starts a program is refused only if the decoded text itself is run: by `exec`, by a shell, or as the program, right away or through a variable. A method of another library that is called `run` or `call` counts as well, except `asyncio.run`. If the two only stand in the same script, such as reading a Kubernetes secret and then calling `git`, it asks. The cost: a hidden loader with one more step in between, such as a file that it writes and starts, gets a question where version 0.12.0 and earlier refused it. Other languages are still refused. With nobody present (`hook-eval -unattended`), the question is a refusal too.

`rules.overrides` applies here too. In a session with nobody present, `hook-eval -unattended` turns every ask into a deny. The message names the file and the line: `rm -rf ~  (x.sh line 4)`.

**False alarms.** We read 17,799 scripts from about 120 public projects (Kubernetes, Django, Ansible, Terraform and others) in a normal folder, as if a command ran each one, and tuned the rules on them, so expect a little more on code we have not seen. Run from its own folder, 73 of them drew an answer; run from the project's top folder, where some of them find more scripts to run, 77. Three of these were questions about a file that Bash cannot read to its end either. On 5,259 shell scripts of 22 projects that we did not tune the rules on, four more asked and one more was denied: files that start as shell and go on in Tcl or Python, a rare Bash pattern, and a cleanup list that the sensor cannot follow. Nearly all were for something the script really does, such as piping a download to a shell. Of the shell scripts and makefiles that is about 1 in 60; of the Python files, 1 in 13,000. One script was denied, in four copies: it empties `/var/log` while building a container image. Five more makefiles drew an answer for the name of a target, such as `make client-cert.pem`, which reads like a key file or a host. A list of patterns in a `case`, such as `start | vgremove | stop)`, is read as commands, so a dangerous name in it draws an answer. Reading and judging took under 1 ms for half of the scripts and under 12 ms for 99 in 100.

* **We never receive anything from a script.** Local evidence keeps the path of each file, and the size and SHA-256 of what was read of it, so you can check later which version was judged. A rule that matched is sent to our server as its rule ID, as it is for a command.
* **The agent sees the line that was stopped.** The message quotes it, with variables filled in, and with passwords and keys in the common forms replaced by `(secret)`. That is a list of forms, not a guarantee, so keep passwords out of scripts. The agent may not have opened the script before, and what it sees goes to the company that runs the model, like the rest of the conversation.
* **Files it cannot judge do not stop the command.** A compiled program or a file the sensor may not open is noted as such in local evidence, and the command is judged on its own.
* **Folders that macOS guards.** The background sensor does not open scripts in Desktop, Documents, Downloads, iCloud Drive or other cloud drives, in the folders where macOS keeps other apps' data, or on external disks, because macOS would interrupt you with a question about it. They are noted as `skipped`. `hook-eval` reads them, as it runs inside the session.
* **To turn it off,** set `"scripts_off": true` under `rules` in `sensor.json`. It has no effect while an organisation policy is in force.

This catches the easy version. An agent that means to hide something still can: see the next section.

## Mails, messages and links for other apps

An agent in auto mode can start your mail program with a letter already written, or send one, in your name. So `aiw.egress.file_upload` also asks about these, and shows the text decoded. It asks every time: a Yes is not remembered. It covers links for mail, messages, calls, chat and automation apps, Steam, Windows search, app installers and editor extensions, and `git send-email`; links for any other app open without a question, because most only show something. A test mail to a server on this machine or in a container (a server name without a dot) passes if the port is given and is not 25, 465 or 587. If you build an extension or a workflow for one of the listed apps, expect a question for each link that you test. Editor links that open a folder on another machine ask too, because the editor then connects to it. Code that both opens a page and holds a mail link may draw a question if the sensor cannot tell which of the two it opens.

**To turn only this part off,** set `"app_links_off": true` under `rules` in `sensor.json` and restart the sensor. Uploads still ask, but not a mail with a file attached. It has no effect while an organisation policy is in force. If you have set `aiw.egress.file_upload` to `deny`, these are refused as well.

## What it does not catch

A tripwire, not a sandbox. These get through, and `TestAuditKnownMisses` and `TestPackedKnownMisses` record some of them:

1. **Much of what a script can do.** The sensor reads scripts, as above, but not modules that a Python or Node script imports, text put together while it runs (beyond packed scripts, as above, whose own gaps are listed below), a file that a program writes and the same command then runs, lines that a loop or `xargs` reads from a file and runs, a name made of a loop's value and more text (`sh "d/$f"`), a list in braces (`sh x.{sh,py}`), the last part of a file over 256 KiB that starts inside a string, what a group in brackets prints into a file (`(cat x) > y; sh y`), the install scripts of packages that `npm install` fetches, files a makefile includes, git hooks, every workspace at once (`npm --workspaces`), files named in `BASH_ENV` or `NODE_OPTIONS`, Python zip files, `just`, `rake` and other task runners, a script found through `PATH`, PowerShell files, compiled programs, the middle of a very long file, or scripts past the limits that another script runs.
2. **A file that changes after the check.** The sensor reads the file just before the command starts. Something else that is running can swap it in between. The hash in local evidence shows what was judged.
3. **Values known only at run time**: `rm -rf "$(cat target.txt)"`, a variable set in an earlier call, the arguments of a shell function (`f() { rm -rf "$1"; }; f ~`), `curl "$URL"`, a folder that code puts together (`["rm", "-rf", x + "/"]`), or a list of hosts in a file (`curl -K hosts.conf`).
4. **Other languages, beyond common one-liners.** There are many ways to delete a file in Python.
5. **Work done by an approved MCP server** or by a program already running.
6. **Some routes and carriers**: `ping`, the far end of `ssh -L`, a makefile given as text, `print -z`, `PS4`, and hosts that other languages build from pieces in less obvious ways.
7. **Some mails, messages and app links.** We left these on purpose. Every question that turns out needless teaches people to click Yes, so the rule asks about what it knows to reach somebody.
   * **Links for apps that are not on the list.** Most links for other apps only show something, and developers open links of their own app all day. When the rule asked about any app, ordinary developer work drew a question every time. What helps: a permission rule in Claude Code that asks about every `open`, and removing apps that you don't use.
   * **A link or address that is known only when the command runs**, such as `open "$LINK"`, or one behind thousands of other words on a pipe. The sensor reads the command before it runs and would have to ask about every variable. What helps: the same permission rule.
   * **Mails and links inside a script file.** Scripts that send a report are common, and the check of script files asks only about grave things. What helps: read a script before you let an agent run it, and give the agent no mail account that it doesn't need.
   * **Mail programs, languages and spellings that the rule does not know.** Each has its own options, and some also take them from environment variables. There is no complete list. What helps: approve commands by hand when an agent works with your mail or contacts.
   * **A mail to a name without an `@`.** It goes to a user of this machine, as reports of scheduled jobs do. An alias can forward it. What helps: look at the aliases of your mail server.
   * **A mail to a test server on this machine or in a container.** Developers do this all day. A server there that passes mail on would send it. What helps: use a test server that only collects.
   * **What an app does with a page or file.** A page opened in the browser runs there with your sign-ins, and a file that `open` starts can do anything. Asking about each page would stop all web work. What helps: a separate browser profile without sign-ins.
8. **Some imitations of our own notices** in the agent's words. What passes, and why we left it: [who is asking](who-is-asking.md#known-gaps-that-we-left-open).

For these, a layer that watches what programs do is the stronger answer. Use Claude Code's [sandbox](https://code.claude.com/docs/en/sandboxing) and permission rules, the [kernel layer](ebpf.md) on Linux, and backups.

### Gaps in the check for packed scripts, and why we left them

The check asks when a script is mostly encoded text. That is a measure, so it has an edge, and code can stay on the quiet side of it. We know of the ones below and chose to keep them, most of them because closing them would bring questions about ordinary work, and a person who is asked too often stops reading.

| What gets past | Why it is left | What else helps |
| :- | :- | :- |
| **Code scrambled by an obfuscator**, such as javascript-obfuscator or JSFuck. In our test none of four such files drew a question, and real malware on npm often uses these tools | There is no block of encoded text in it, which is what the check measures. Names without meaning and odd control flow are in ordinary minified code too, so this needs a check of its own, with its own tests on ordinary code | Do not run a file that nobody can read. Install scripts off (`npm install --ignore-scripts`), and the sandbox |
| **Hidden code spelled in ordinary lowercase words** | It looks like a list of names, of services, tables or features, and scripts are full of those. Counting them brought questions about plain lists beside a program call. Telling words that mean something from words that stand for code takes a guess at the meaning | A list of words with no clear purpose next to `eval` is odd to the eye: read a script that you did not write |
| **Hidden code cut into tiny pieces**, under 8 characters each | Lists of short codes look the same: countries, currencies, colours, article numbers | The sandbox, and the question about an unknown host if the code fetches more in a command |
| **Very short hidden code**, under 2,000 bytes of encoded text | Icons, keys, certificates and test data are often that long. There is room in it for a small loader that fetches the rest | A network allow list, in the sandbox or outside this machine: a small loader has to fetch its next part |
| **Hidden code outweighed by normal code or comments** in the same file | Large programs carry fonts, images and WebAssembly as text, and use `eval` or `Function` somewhere. At a lower share, ordinary bundles ask on every run | Install packages from a lock file, wait some days before you take a new version, and turn install scripts off (`npm install --ignore-scripts`) |

| **Hidden code in a shell variable over 8 KB** that is then given to an interpreter | The sensor stops following a variable at that length, so that a long command cannot make it slow | The sandbox. In a file or a here-document the same code is read |
| **Hidden code worked into a source map**, in places that fit the code around it | A map holds names and positions that we cannot all check without refusing maps from ordinary build tools | A published package seldom needs a map inside its code: be wary of one that has it |

For all of these, the answer is a layer that does not need to read the script. Claude Code's sandbox limits which files and hosts any program reaches, however its code is written. Permission rules can ask before every `node` or `python3`. The kernel layer sees what the program starts and connects to. And the rules for plain commands, files and hosts still apply to everything else that the agent does before and after.

The check also does not see a text that lies in another file, one in letters beyond Western European ones in short pieces, one that runs under a name the sensor does not know, or one in a shell script, where only the rule for decoding and running applies.

## What the person sees

Every message starts with the exact thing that set the rule off, so that is where the eye lands: the host, file, package, MCP server or part of the command. What was done about it, why, and what to do next follow.

```
 BLOCKED  FILE  ~/.ssh/id_ed25519
 CHECK THIS  HOST  paste.example
```

That text comes from the agent, so it is made safe to show. It stays on one line, hidden and look-alike characters are spelled out (`g<U+0456>thub.com`), and a long name keeps its end, because the end of a host name says who owns it. A secret is named by type, such as "GitHub token", and never repeated.

Messages are coloured in Claude Code's terminal interface and plain everywhere else: `hook-send` passes `CLAUDE_CODE_ENTRYPOINT`, `TERM` and `NO_COLOR` to the sensor in the `X-Aiaiowe-Term` header, and without it the sensor sends plain text. A block is red and a question is amber, except that a question about a host, package or extension on the known-bad list is red too, and says "On the known-bad list". It is still a question: you decide. Set `NO_COLOR=1` to turn colour off. Commands that hold a secret are not repeated. The agent gets a plain-text reason and is told not to try another form.
