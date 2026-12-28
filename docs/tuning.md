# Tune the rules on your own calls

The sensor writes every tool call it checks to the [evidence log](schema.md) on your machine. Two commands use that log to tell whether a rule asks too often, and whether a new version would stop asking where it should.

## 1. Say what was needed

```sh
aiaiowe-sensor review
```

It shows each question and each blocked call without a mark, if a rule was behind it, and you press `y` (needed), `n` (not needed), Enter (skip) or `q` (quit). To mark many at once, after one question:

```sh
aiaiowe-sensor review -rule aiw.bash.live_change -until 2026-12-27 -all needed
```

To correct a mark, add `-again`: it also shows the calls that have one, and Enter keeps it. It works with `-all` too, and says how many marks it would replace. To start over, delete the file with the marks; the evidence log stays as it is.

A mark changes no rule. Saying yes in Claude Code's dialog is not a mark either: you can be glad to be asked and still say yes.

The marks are in `~/.aiaiowe/verdicts.jsonl`, mode 0600, and `review` prints the full path before it asks anything: the hash and number of the log record, your answer and the time. No text of a call is in it. `aiw.guard.tamper` refuses the usual ways in which an agent would run `review` or write that file. A program that writes the file itself is not seen, so the marks are a measurement and not a protection.

## 2. Judge the calls again

```sh
aiaiowe-sensor replay
```

The rules of the version you run judge every logged call again. Nothing is run and nothing is sent. It prints the calls whose answer differs:

| List | Meaning |
| :- | :- |
| `LOST` | You marked it as needed, and this version does less. The command then ends with an error |
| `WEAKER` | This version does less than the sensor did then, and you gave no mark |
| `STRICTER` | This version does more: a possible false alarm |
| `STILL THERE` | You marked it as not needed, and it is stopped as before |
| `CANNOT TELL` | The answer differs, but a file that the command runs has changed since |

`-counts` prints only rule names and numbers. If it fails, the error can name a file or a setting. Use it if you want to show the result to someone: the other output holds your commands. Passwords that we recognise are hidden in it, and a call that held a secret is hidden whole, but a password in a form that we do not know would show. For the same reason run it in your own terminal: if an agent runs `replay`, the commands it prints become part of that conversation and go to its model provider. `-since`, `-until` and `-rule` choose a part of the log, `-n` shows more calls.

## What it cannot tell

* **Answers that come from somewhere else than the call are not compared:** unknown hosts, unapproved MCP servers, the threat feed, project and sandbox settings, and your organisation's package and server lists. All of these change without a new version. The rest of your organisation's policy counts as it is now.
* **Calls that no rule stopped, but the sensor did,** are left out: text that poses as the sensor, unreadable replies, and old base images or package lists.
* **The machine is as it is now.** Files that a command read, your `sensor.json`, test targets and the current Kubernetes context may differ from that day. The log does not hold Claude Code's environment (`KUBECONFIG`, `HELM_KUBECONTEXT`, `AWS_PROFILE`), so replay takes them as unset.
* **Only calls that this sensor saw.** Claude Code in the cloud, or on another machine, is not in this log.
* **Your own calls are one kind of work.** A rule that is quiet on them can still be loud elsewhere. Before a release, `rulescompare` also judges scripts of other projects ([reviewing.md](reviewing.md)).
