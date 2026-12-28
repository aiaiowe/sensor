# Watch it live

```sh
aiaiowe-sensor watch
```

A full-screen view for your own terminal, on a Mac or on Linux. It follows what the sensor checks, and every Claude session on this machine that the sensor covers. `q` quits.

| Key | View | What it shows |
| :- | :- | :- |
| `1` | Overview | Calls that were blocked, then alerts that were not blocked, then sessions |
| `2` | Sessions | One line for each session of the last 24 hours: what it is doing, blocks, questions, estimated cost |
| `3` | Log | Every call the sensor checked, newest first |
| `4` | Files | Files that Claude read or edited with its file tools |
| `5` | Processes | Each Claude process and what it started, with processor and memory use |
| `6` | Cost | The last 7 days by session, by model and by day: estimated cost, requests, and what most of it went on |

Enter opens a call, a file, a process or a cost, or shows only the calls of one session. `v` shows the file that a line is about, and keeps up while Claude edits it. Esc goes back. `/` filters, space pauses, `t` changes between Solarized dark and light, `?` lists the rest. `-light` starts in light. `NO_COLOR` turns colour off.

`aiaiowe-sensor check` prints the same two lists, blocked first. They hold parts of commands, file paths and web addresses: read them before you paste them into a ticket. Run it in your own terminal. Into a pipe, it lists only the blocked calls, with their commands and the names of other tools. That is what an agent usually gets, and what an agent gets becomes part of its conversation and goes to its model provider. An agent that runs it inside a terminal program, such as `script` or `tmux`, still gets both lists. The part about [Claude Code's sandbox](sandbox.md) names this folder and its settings in either case.

## What the words mean

| Word | Meaning |
| :- | :- |
| `BLOCKED` | The call did not run |
| `you said yes` | AIAIOWE asked, and you let the call run |
| `asked`, or `no yes seen` in `check` | AIAIOWE asked, and the log holds no Yes. You said no, the question is still open, or a program answered it |
| `noticed`, or `not stopped` in `check` | A rule matched, and nothing was stopped |
| `working` | The session made a call in the last 2 minutes |
| `running` | Its last command is still running. The view looks for it among the processes every 5 seconds, and cannot tell for very short commands |
| `ASKED YOU` | The last thing the sensor saw from this session, or from one of its subagents, is a question of ours without a Yes, less than an hour old. After a No it can stay for a minute or two, or longer if Claude then stops |

A Yes reaches the log only when the command has ended and the sensor checks the next call. Until then the call stands there as `asked`, also while it runs.

## What the cost figures are

They come from the numbers that Claude Code reports to the sensor on this machine ([usage.md](usage.md)), and the view sends them nowhere. The amounts are Claude Code's own estimate: tokens times list price, or your organisation's rates if its administrator set them. **They are not a bill.** On a subscription you pay for the plan, and `/usage` in Claude Code shows where you stand. New figures arrive two to three minutes after the fact.

Claude Code gives one amount for a request. "What it went on" is our split of that amount over the four kinds of token, and it is approximate. It uses how much each kind costs next to a new token that goes in: 5 times for what Claude writes, 0.025 to 0.1 times for text read from the cache, depending on the model, and 1.6 times for text stored in it. Storing really costs 1.25 or 2 times, depending on how long it is kept, and our log does not say which. We checked these on 27 December 2026 against [the price list](https://platform.claude.com/docs/en/about-claude/pricing). For a model that is not in our list, there is no split.

"Read per request" is all the text that went in, from the cache or not, divided by the number of requests. Requests of subagents and background work count too. A session's page also shows its folder, lines added and removed, commits, and requests turned away because of a rate limit: look before you share your screen.

## Is the log intact?

The line at the top says so. `watch` checks the whole evidence log when it starts, in the background, and then each new record. `check` does the same once.

| At the top | Meaning |
| :- | :- |
| `log intact 41210 records, 130 anchored` | Every record has the hash that the sensor gave it and follows from the one before. 130 times the [transparency log](transparency-log.md) has signed for a record in it, and each of those is still the same |
| `log intact`, without `anchored` | The records fit each other. But whoever can write to the file can also write a new one that fits, and that would not show. Anchors need an enrolled sensor |
| `THE LOG IS NOT INTACT` | A record was changed, taken out or damaged, or the end was cut off. The line below names the first fault |

If it is not intact, keep a copy of the log and of `tlog-receipts.jsonl` beside it before you do anything else. A full disk, a crash or two sensors that write to the same log can cause it as well as a person. So can you: if you delete the log or start a new one, move `tlog-receipts.jsonl` away together with it, or the old anchors will not fit the new log.

It has limits. Records after the last anchor, up to an hour of them, can still be cut off without a trace. Whoever can change the log can also delete the receipts: then the number of anchors drops to none. Receipts that do not check out are not counted; `aiaiowe-sensor verify-receipts` names them. And what `watch` has read once it does not read again until the next start.

## What it does not do

* **It changes nothing.** You cannot approve a call here. That happens in the Claude session that asks.
* **It sends nothing to another machine.** It reads the evidence log, asks the sensor on this machine for its version, and runs `ps`, `stty` and, on a Mac, `lsof`.
* **It is silent, except on one hidden screen.** While that is open, the view starts the sound player of your system: `/usr/bin/afplay` on a Mac, `pw-play`, `paplay` or `aplay` from `/usr/bin` on Linux. The sound is made on the spot. Most players need a file, so it lies in your temporary folder for about 3 seconds, and stays there if the view is killed by force in that time. The player gets the sound server of this machine, also if your settings name another one, because players tell the server your user name and the name of the computer. `paplay` may create its own `~/.config/pulse/cookie`. `m` turns the sound off, and it ends when you leave the screen. If the view itself is killed by force, the player can go on for up to 70 seconds. Over SSH there is no sound.
* **It does not show prompts, and a file only when you open it.** A file that you open can itself hold prompts, such as a transcript of Claude Code or the evidence log. Files that hold passwords or keys by their name, such as `.env` or `.tfvars`, are not opened. In others, passwords in common forms show as `(secret)`, and so may a harmless line of code that looks like one. The viewer is our own: it starts no pager or editor, stops after 2 MB and after 15 KB of one line, and spells out hidden characters. In the list of processes, what follows the name of Claude Code is hidden except for options that we know, because it can be a prompt. A prompt that another command passes on, as in `echo ... | claude -p`, would show.
* **It hides the secrets that we recognise.** A command that tripped a rule about secrets is hidden whole. In others, and in the list of processes, passwords in common forms are hidden. One in another form would show, so look before you share your screen.
* **It does not see everything.** Files that a command touches are not in the file list. Claude Code's own questions are not in our log. The list of processes starts from your own Claude processes, not those of other users. Sessions in the cloud or on another machine are not there.
* It starts with the last 64 MB of the log, except Cost, which reads all of it and shows the last 7 days. The line at the top says from when it counts.
* On Linux, the processor use of a process is its average since it started. That is how `ps` counts there.
* It does not work on Windows yet.
