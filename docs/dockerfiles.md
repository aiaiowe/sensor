# Dockerfiles and Linux packages

A coding agent often picks a base image or a package from memory, and its memory is old. So the sensor reads the Dockerfiles that the agent writes, and compares the Linux packages that it installs with the [threat feed](intel.md).

## Base images that get no more fixes

```dockerfile
FROM ubuntu:20.04
```

1. The first time, the file goes back to the agent. It is told that Ubuntu 20.04 gets no more security fixes, and which release to use instead. You see a note, and have nothing to do.
2. If the project needs the old image, the agent says why in a comment above the line, and writes the file again:

   ```dockerfile
   # keep ubuntu:20.04: the vendor's driver supports nothing newer
   FROM ubuntu:20.04
   ```

3. Then you see that reason, in the agent's own words, and decide. **Yes** covers this release in every Dockerfile until the session ends. If the sensor restarts, or Claude Code does not report your yes ([below](#your-yes-is-in-the-log)), it asks again. **No** stops the file. Only a comment that names the image and that the agent has just written counts as its reason.

The sensor challenges an image only if its maker has stopped fixing it for free. A supported release that is not the newest passes, and so does a tag without a version, such as `ubuntu` or `ubuntu:latest`. In 1,231 Dockerfiles of 59 public projects, 71 files in 14 projects name such an image. All others draw no question.

It judges what the agent adds. An old release that the file already had draws no question, also if the agent writes it another way, such as with a digest. For that the sensor reads the file on disk. It cannot do so if you have set `scripts_off`, or if the project is in a folder that macOS guards, such as Documents or Desktop. An edit is then judged by the lines that it replaces. A file that is written anew as a whole goes back once if it holds an old image.

If nobody can answer, as with `claude -p`, a GitHub Action or a program that uses the SDK, the file goes back once and then passes. The log on this machine shows that it did.

**To turn this off:**

1. Set `"old_images_off": true` under `rules` in `~/.aiaiowe/sensor.json`. It has no effect while an organisation policy is in force.
2. Restart the sensor. For a second or two, Claude Code refuses shell, web and MCP calls. macOS: `launchctl kickstart -k gui/$(id -u)/uk.aiaiowe.sensor`. Linux: `systemctl --user restart aiaiowe-sensor`.

The dates come from the feed. They are facts from [endoflife.date](https://endoflife.date). Free long-term support counts as support, a paid extension does not. Without a feed there is no such check.

## Known-bad packages and addresses in a Dockerfile

`docker build` runs what the file says, and the sensor cannot see into a build. So it compares the file with the feed when the agent writes it: npm, PyPI and other packages in `RUN`, `CMD`, `ENTRYPOINT`, `HEALTHCHECK` and `SHELL`, addresses there and in `ADD`, `ENV` and `ARG`, and the registry in `FROM`, `COPY --from`, `RUN --mount` and the `# syntax` line. It fills in the values that the file itself gives with `ARG` and `ENV`. The rules are the same as for a command: `aiw.intel.package` and `aiw.intel.dest`. An entry on the feed can also refuse a package outright. To change either rule, see [intel.md](intel.md). That then holds for commands too.

Some well-known packages are on the feed because one or two of their versions were bad, such as `axios`, `nx` and `litellm`. A line that names no exact version, such as `npm install -g axios`, `npx nx build` or `pip install 'lightning>=2.6.4'`, then draws a question, because the file does not say which version the build gets. Name a good version (`axios@1.7.9`), directly or through an `ARG`, and it passes. If a lockfile decides the version, call the tool through a script of the project: `npm run build` or `pnpm exec nx build` draws no question. A yes is not remembered here, and where nobody can answer, such a file does not pass. A package that the file already held draws no new question, unless the sensor may not read the file and the agent writes it anew as a whole.

A build file can be very long. The sensor reads up to 256 KB of one `RUN`, and stops after 2 MB or about a second. If there is more, it asks you, because it has not seen all of it. That question belongs to the rule `aiw.bash.obfuscated_exec`.

## Backdoored Linux packages

Now and then somebody hides a backdoor in a package of a Linux distribution itself, as with xz in 2024 and anacron in 2026. The feed can list the exact bad versions. The sensor looks at `apt`, `apt-get`, `aptitude`, `apk`, `dnf`, `yum`, `microdnf` and `zypper` when they install something: in a command, in a script that the command runs, in `docker run`, and in a Dockerfile.

| The command | The sensor |
| :- | :- |
| names a bad version | asks you |
| names no version, and this release has no repaired one yet | asks you |
| names no version, a repaired one is out, and the package list is fetched first (`apt-get update && apt-get install ...`) | says nothing: you get the repaired one |
| the same without `apt-get update` | sends the command back to the agent, to fetch the list first. If it tries again without that, you are asked. Where nobody can answer, it does not run |
| upgrades what is there | says nothing |

It does not follow every way to fetch the list, such as an update in one call and the install in the next, or in a script that the command runs. Then the command goes back once although all is well, and the second time you are asked. Fetching the list in the same command always settles it. A yes is for that one command. If you set `aiw.intel.package` to `record`, it no longer goes back, and you are not asked.

It compares exact versions and never a range, because a repaired version can sort between two bad ones. It never refuses such a command outright, so that a mistake in the list cannot keep you from a repair. To know which release you use, it reads `/etc/os-release`, and only if the command names a package on the list. It does not look at what is already installed.

## Your yes is in the log

When you say yes to a question of the sensor about a command, a file or a web page, the log on this machine says so under `answers`: when, which rules or which image, the agent's reason, the session, the subagent and the tool call, the permission mode, and how Claude Code was started. The log is `~/.aiaiowe/evidence.jsonl`. It stays on this machine, so that you can see later what you allowed, and this part of it has no switch of its own. A yes to a new host or to a project's own settings is a record of its own, under `approval`. Any other yes is written together with the next call, so the number of records does not change. An enrolled sensor sends that number to our server once an hour ([transparency-log.md](transparency-log.md)). If the sensor stops before the next call, the yes waits in `~/.aiaiowe/pending_answers.json` until it runs again. If the sensor is killed, that yes is lost.

A no is not recorded, because Claude Code does not report it. How the sensor recognises a yes: [known-hosts.md](known-hosts.md#how-a-yes-is-recognised). Questions about reading a file, and about most MCP tools, get no such entry.

Claude Code has to report what became of a question about a file. The report comes for every file that the agent writes, and holds what the tool was given and what it returned. For a file that was there before, that includes its whole text from before the change, also the lines that the agent never touched. The report goes to the sensor on this machine, which keeps nothing of this report but your yes. What the agent gave the tool, so the text that it writes, is in the log already, from the check before the call. These reports are in the managed settings of the release that added this, so restart open sessions after the upgrade. If you keep Claude Code's settings by hand, merge `~/.aiaiowe/managed-settings.json` into them. A session that you did not restart has all the checks, but a yes about a file is not recorded, and the same image is asked about again.

## What it does not catch, or gets wrong

1. A Dockerfile that a shell command or a program writes, that you wrote, or that came with a clone or a download. A file whose name does not hold `Dockerfile` or `Containerfile`, or that ends like a program or a text, such as `Dockerfile.js`.
2. A name that only the build knows (`FROM $BASE` without a value in the file, or a value cut with a pattern, as in `${V%-*}`), a list of packages that `RUN` reads from another file, and scripts that `COPY` brings in, except shell scripts that stand in the Dockerfile itself and that a later line runs by name (not as `sh /a/*`).
3. An old system inside a newer image, such as `python:3.12-buster`, images that the feed does not list, and the release behind a moving tag such as `ubuntu:rolling`.
4. Packages that another package brings along, a pattern in place of the name such as `anacro?`, and packages in a container that is already running, unless the command names a bad version.
5. In a project that the sensor may not read, an edit in the middle of a long `RUN`: the new line alone does not say what it belongs to.
6. A comment is the agent's word. It can give a reason that is not true. That is why you decide, and not the comment.
7. Text inside a quoted word that looks like an install, as in `echo 'missing (npm install axios)'`, can draw a question. So can a file without an ending whose name starts like a Dockerfile, such as `dockerfile_lint_notes`: many projects have a `Dockerfile_prod`.
8. A Dockerfile that a tool of an MCP server writes, and calls that [`hook-eval`](threat-model.md) judges without a feed. It has none unless it is given a folder with [`-intel-dir`](intel.md#a-single-check-without-the-sensor).
