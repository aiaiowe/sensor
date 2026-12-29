# How we review a change to the sensor

A change that touches rules, the installer or what leaves the machine is reviewed by four AI agents before it becomes a pull request. Each has one job. A person signs every merge, whatever the agents say.

## Checks first

Whatever a program can check, a program checks. These run in CI, and before you ask for a review:

| Check | What it catches |
| :- | :- |
| `make test` | An attack that is no longer caught, an ordinary command that draws an answer |
| `scripts/startup-files.sh` | A wrong answer on real start-up files (nvm, oh-my-zsh, pyenv) and `./configure`, and a test that only passes in an empty home folder. About 20 seconds, fetches 15 projects |
| `go run ./cmd/rulescompare -base origin/main` | Every decision that differs from the base, stricter or weaker. About 10 seconds |

With `-scripts FOLDER`, `rulescompare` also judges every script below that folder. It judges calls through `hook-eval`, so it does not see [the check of owners](git-owners.md), which needs a memory: the tests in `gitowner_test.go` cover that one. It does see [the check for keys in a push](push-secrets.md), which looks at the repository in the folder of the call. Give it a few thousand scripts of projects that you did not tune the rules on. 17,000 scripts take about three minutes on four cores; `-every 4` takes one script in four.

If you use the sensor yourself, build the change and run `aiaiowe-sensor replay` in your own terminal: it judges the calls in your own log again and fails if a question that you marked as needed is lost ([tuning.md](tuning.md)). Its output holds your commands, so report only what `replay -counts` prints.

**Measure the noise before you claim a change.** `rulescompare` asks the base twice. Where the base disagrees with itself, the call counts as noise and not as a result. Do the same with any other number you report: run the unchanged build against itself first, and claim only a difference that is larger than that one. A time measured while something else runs is not a measurement.

## The four reviewers

They are Claude Code agents in [`.claude/agents`](../.claude/agents).

| Agent | Its one job | Run it when the change touches |
| :- | :- | :- |
| `review-bypass` | Ways round the rules | Rules, the command reader, hooks, policy |
| `review-false-alarms` | Ordinary work that gets stopped | The same |
| `review-privacy` | What leaves the machine, what is written down | The egress contract, evidence, messages, anything that reads files |
| `review-installer` | What surprises the person who installs or upgrades | `release/`, settings, background services |

1. Commit the change on your branch and run the checks above.
2. Start the reviewers whose area it touches, at the same time, each in its own context. Give them the base commit and nothing else: no summary, and not what you think is weak. They should find that.
3. Answer every finding as fixed, documented or rejected, with the reason. Add a test for each one that you fix.
4. If you rewrote the change to fix it, review it again. A fix opens gaps as easily as the first version did.
5. Give the list to whoever signs. Findings that are ways round a released version stay private until the fix is out ([SECURITY.md](../SECURITY.md)).

## What to expect of them

We tried the first version of these agents on past changes with faults that we already knew, without telling them.

| Reviewer | Known faults found |
| :- | :- |
| Ways round the rules | 5 of 7 |
| False alarms, two changes | 2 of 7 |
| Installer | 1 of 1 |
| Privacy, faults planted for the trial | 4 of 4 |

So they miss things, and false alarms most of all. That is why the start-up files and the comparison are programs: they do not depend on somebody thinking of nvm. We changed the instructions after the trial, and have not repeated it since. The numbers are small, so read them as examples and not as rates.

One reviewer uses about 120,000 to 160,000 tokens and takes 2 to 10 minutes.
