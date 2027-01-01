# Quickstart: zero to dashboard in five minutes

For one developer on macOS 13+, Linux (x86-64 or arm64) or Windows WSL2
(Ubuntu, with systemd on). You need Claude Code v2.1.295 or later, `curl`,
OpenSSH 8.2+ and `sudo`.

## 1. Get an enrolment code (1 minute)

Sign up at <https://metrics.aiaiowe.uk/signup>. The email link opens your
dashboard; **Sensors > Add a sensor** shows a single-use code such as
`ABCD-EFGH-JKLM`, valid for 7 days. Skip this step to run without an
account: no usage figures leave your machine. The sensor still downloads its
[threat feed](intel.md), which sends nothing about you; `-no-feed` turns that
off. If you agree to the installer's list, it also
[counts your install once a week](count.md), with no name or ID; `-no-count`
keeps that off. Every 15 minutes it also connects to Anthropic's own addresses to check
that they are genuine; to turn that off too, set `"disabled": true` in the
`endpoint` section of `~/.aiaiowe/sensor.json` ([endpoints](endpoints.md)).

## 2. Download, read, run (3 minutes)

```sh
curl -fsSLO https://github.com/aiaiowe/sensor/releases/latest/download/install.sh
less install.sh
sh install.sh -code ABCD-EFGH-JKLM
```

We ask you to read the installer because piping a script from the internet
into a shell is one of the things the sensor blocks.

Before it changes anything, the installer says what it will do, what you will
notice in Claude Code, and how to undo it. Then it asks: `y` goes ahead, `n`
changes nothing, `w` lists every file with the reason and asks again. `-yes`
skips the question. A second question, whose usual answer is no, is whether
threads of a Claude project may send you messages ([more](upgrade.md)). What it did is written down in `/var/log/aiaiowe-changes.log`, which only root can
change. The installer:

1. downloads the binaries for your OS and CPU, `SHA256SUMS` and
   `SHA256SUMS.sig`;
2. checks the signature with `ssh-keygen -Y verify` against the AIAIOWE root
   keys written into the script. Each release is signed by a maintainer's
   hardware key, after the maintainer rebuilt it and got the same bytes as
   CI. CI cannot sign a release on its own;
3. installs `/usr/local/bin/aiaiowe-sensor`, the `aiaiowe-run` launcher and
   the uninstaller (sudo);
4. runs `aiaiowe-sensor setup` as you: state in `~/.aiaiowe`, the hook token
   in `~/.claude/settings.json`, enrolment, and a launchd agent
   (`uk.aiaiowe.sensor`) or systemd user unit (`aiaiowe-sensor.service`);
5. installs Claude Code managed settings (sudo). If your machine already has
   managed settings from someone else, it stops and asks you to merge by
   hand. `-no-managed` skips this step.

`sh install.sh -dry-run` downloads, verifies and shows the list of changes,
and installs nothing.

Know this before you agree: with the managed settings in place, Claude Code
runs only the sensor's hooks. For each check it starts the program
`aiaiowe-sensor hook-send`, which takes about 15 ms. Other users of the
machine can see in the process list that a check ran, when and of which kind,
but not what it was about. A few variables that could stop or bend that program
are fixed ([which, and how to keep yours](project-settings.md)). Hooks and a
status line from your own settings, projects and plugins are ignored, and `/goal` stops working. That is on
purpose: a hook an agent can write must not stand in for the checks.

The sensor also reads each finished reply, on your machine only, and sends one
back if it asks you to use something you could not read
([what it reads and how to turn it off](replies.md)). It refuses a question,
a plan or a command if the agent's words for it look like a notice from the sensor
([who is asking, and how to turn this off](who-is-asking.md)).

It asks you before a command runs a script that is mostly encoded text or that a
tool has scrambled, sends a mail or message as you, or opens a link that starts
another app. It also asks before the agent writes a file that starts a command
when a project is opened, or the hooks or settings of another coding agent
([which, and how to change it](detection.md)).

It asks before a command changes something that is running, such as
`terraform apply`, `kubectl apply` or `gh pr merge`. Where nobody can answer, as
with `claude -p`, such a command is refused
([which, and how to name test accounts or turn it off](live-changes.md)).

It asks before `git push` or `gh repo create` sends code to an owner that you have
not approved, such as `github.com/acme`: once for each owner, and every time if `gh`
makes a repository public. It also asks before `git remote set-url` or `git config`
makes later pushes go to such an owner. Where nobody can answer, the command is refused. To approve your
own ahead: `aiaiowe-sensor hosts trust github.com/OWNER`
([what it looks at, and how to turn it off](git-owners.md)).

Before `git push` it also reads the commits that the remote does not have yet. It
refuses the push if they hold a private key or token, and asks if it is not sure,
as with a test key or a password in `.env`, or if it could not read all of them.
Where nobody can answer, a question is a refusal. It shows the file and the
commit, never the key ([when it asks, and how to turn it off](push-secrets.md)).

It asks before a command such as `npx NAME`, `pip install NAME` or `git clone`
uses a package or repository that the agent has only met on a web page, in an issue or in an
answer of an MCP server, and that you have not typed. For that the sensor reads what
these bring back, on your machine, and keeps no text. Where nobody can answer, the
command is refused ([when it asks, and how to turn it off](command-origin.md)).

It asks about commands that the agent sends to an MCP server, and refuses an MCP
server that a project brings along until you approve it as `project:NAME`
([mcp-servers.md](mcp-servers.md)).

It asks before a command weakens the computer's own protection: stops or removes a
virus scanner, turns a firewall off, trusts another certificate, lets others in
from outside, or empties the record of typed commands or the system's logs. It also
asks before one deletes a file of the system, changes the computer's proxy or DNS
server, or shows a window that asks for a password. Where nobody can answer, such a
command is refused. Which, and how to change it: [protection](detection.md#weaker-protection),
[files and logs](detection.md#files-and-logs-of-the-system) and
[ways in](detection.md#ways-in-from-outside).

If you use Claude Code's own sandbox, the sensor asks each time a command wants
to run outside it, and once about a project whose settings loosen it. The first
question shows our reason in place of the agent's description. A host that a
command asks the sandbox to open counts like a host in the command, also when the
sandbox is off. In auto mode such a host asks each time, until you accept it with
`aiaiowe-sensor hosts trust HOST`. A dashboard also gets whether the sandbox was
on ([what it reads, and how to turn the questions off](sandbox.md)).

If the agent writes a Dockerfile on a base image that gets no more security
fixes, the file goes back to it once; if it insists, you decide. Packages in the
file, and Linux packages that a command installs, are compared with the list of
known-bad ones. The log on your machine shows which questions you said yes to
([how this works, and how to turn it off](dockerfiles.md)).

Packages that the agent adds to files such as `package.json`, `requirements.txt` or
a lockfile are compared with the same list, and before an install the
sensor looks for known-bad ones in the project's lockfile
([how this works, and how to change it](packages.md)).

Once in a session, a command that lends the keys in your ssh-agent to a server
(`ssh -A`) gets a tip next to it. A tip stops nothing and asks nothing
([tips](explanations.md#tips)).

### Or with Homebrew (macOS)

```sh
brew install aiaiowe/tap/aiaiowe-sensor && aiaiowe-install -code ABCD-EFGH-JKLM
```

Use the full name. It tells Homebrew to trust this one formula, which Homebrew
[asks for since version 6](https://docs.brew.sh/Tap-Trust); the short name is
refused on a fresh machine.

`brew` only downloads the signed release. `aiaiowe-install` is the installer
above: it checks the root signature and does steps 2 to 5. Upgrades and
rollback: [upgrade.md](upgrade.md).

## 3. Check it (1 minute)

```sh
/usr/local/bin/aiaiowe-sensor check
```

It prints the running version, a canary test (a harmless command the sensor
must refuse), whether Claude Code is wired to the sensor, the last calls it
blocked, the last alerts that were not blocked, how many calls it checked,
blocked and asked about in the last 24 hours, whether the evidence log is
[intact](watch.md#is-the-log-intact), and whether
[Claude Code's own sandbox](sandbox.md) is on in this folder. The two lists hold
parts of commands, file paths and web addresses, so read them before you paste
them anywhere. The second list is shown only in a terminal, not into a pipe:

```
RUNNING  aiaiowe-sensor 0.6.0 on http://127.0.0.1:47811

CANARY TEST  Asking the sensor about a harmless command. Nothing is run.
BLOCKED  echo rm -rf ~
         Recursive delete of a home, system or whole project folder is blocked by AIAIOWE policy. [aiw.bash.destructive]
CANARY TEST PASSED  The sensor refused it, as it should.

WIRED    Claude Code sends tool calls to this sensor. The setting is in this file:
         '/Library/Application Support/ClaudeCode/managed-settings.json'
RECORD   What the installer changed on this machine, and why, is written down here:
         /var/log/aiaiowe-changes.log

Claude Code's own sandbox, in ~/src/app:
OFF      Nothing turns it on, which is Claude Code's default. To turn it on: /sandbox
```

To follow all of this live, with every Claude session on this machine:
`aiaiowe-sensor watch` ([watch.md](watch.md)).

The quotes are there so that you can paste the path into a shell. Claude Code
[reads the file only from that place](https://code.claude.com/docs/en/managed-settings).

`check` runs nothing: it only asks the sensor for a verdict. The canary is
logged and counted like any other denied call.

In a terminal the labels are coloured, and the canary test starts with an amber
block and ends with a green one (red if it failed). Set `NO_COLOR=1` for plain
text.

Then see it inside Claude Code: restart it and ask it to run `echo rm -rf ~`.
It is refused with `[aiw.bash.destructive]`. The `echo` trips the same rule as
the real command but only prints text, so if the sensor is not working you
lose nothing. Never test a guard with a command you would regret.

Within a minute your dashboard shows the sensor as active and the denied
call, with no command text: of that call, only the derived fields in the
[egress contract](schema.md) leave your machine.

## Verify by hand

```sh
v=v0.1.0                                   # the release you installed
b=aiaiowe-sensor_${v#v}_darwin_arm64       # your OS and CPU
for f in SHA256SUMS SHA256SUMS.sig "$b"; do curl -fsSLO "https://github.com/aiaiowe/sensor/releases/download/$v/$f"; done
curl -fsSLO "https://raw.githubusercontent.com/aiaiowe/sensor/$v/release/release_signers"
ssh-keygen -Y verify -f release_signers -I aiaiowe-root-1 -n aiaiowe-release -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c --ignore-missing SHA256SUMS
cmp "$b" /usr/local/bin/aiaiowe-sensor && echo "installed binary matches the signed release"
```

The keys in `release_signers` are the same hardware root keys that sign
every commit on `main` ([trust.md](trust.md)). You can also rebuild the
release yourself (`make dist VERSION=0.1.0` with the Go version in `go.mod`)
and compare `SHA256SUMS`; and CI's Sigstore bundle and build provenance are
attached to every release ([release.yml](../.github/workflows/release.yml)).

## Remove it

```sh
sh /usr/local/libexec/aiaiowe/uninstall.sh          # keeps ~/.aiaiowe (evidence log, keys)
sh /usr/local/libexec/aiaiowe/uninstall.sh -purge   # deletes it too
```

If that file is missing (installed before v0.7.5), download `uninstall.sh` from
the [latest release](https://github.com/aiaiowe/sensor/releases/latest).

It also shows what it will remove and asks first.

Installed with Homebrew: `aiaiowe-uninstall`, then `brew uninstall aiaiowe-sensor`.

To delete your account and the metrics we hold, use **Settings > Delete
account** on the dashboard.
