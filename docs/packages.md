# Packages in files

An agent adds a package with a command such as `npm install left-pad`, or by writing its name into `package.json` and running `npm install` later. The sensor judges both by the same lists: the [threat feed](intel.md), and the packages that your [organisation's policy](policy.md) names.

## When the agent changes such a file

| Ecosystem | Files |
| :- | :- |
| npm | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `bun.lock` |
| PyPI | `requirements*.txt`, `constraints*.txt` and their `.in` files, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `pylock.toml`, the `pip:` part of `environment.yml` |
| Go | `go.mod` |
| Cargo | `Cargo.toml`, `Cargo.lock` |
| RubyGems | `Gemfile`, `Gemfile.*`, `*.gemfile`, `gems.rb`, `*.gemspec`, `Gemfile.lock`, `*.gemfile.lock`, `gems.locked` |

The sensor compares what the file asks for after the change with what it asked for before. Only what is new counts: a package that was there already draws no question, also if it moves to another section. A new version of it does count.

| What is new | Rule | The sensor |
| :- | :- | :- |
| A package on the threat feed | `aiw.intel.package` | asks, or refuses if the feed says so |
| A package that your organisation lists | `aiw.policy.package` | does what the entry says |
| A package that no entry lists, if the policy has a `default` | `aiw.policy.package_unlisted` | does what the default says, for a name that is new to the file. In a lockfile it only records it, because an install command does not judge what a package brings along either |
| An address that packages come from | `aiw.intel.dest`, `aiw.egress.unknown_host` | asks about a host on the feed, and about one that you have not [approved](known-hosts.md). The public registries pass |
| A file that can't be read in full, or a new line that the sensor does not follow, such as a name that a `Gemfile` works out | `aiw.bash.obfuscated_exec` | asks. After an edit the question shows that line, with the forms of password left out that the sensor knows. That is a list of forms, not a guarantee |

**A `Gemfile` is a program,** and the sensor doesn't run it. It passes only plain forms: a name in quotes, a `path` that is written out once among plain options, and an `eval_gemfile` of a `Gemfile.*` or `*.gemfile`, by its name or in the same folder through `__dir__`. It asks about other ways to name a gem, about `eval`, and about an `eval_gemfile` of a file with another name, such as `common.rb`.

**Versions.** Some well-known packages are on the feed because one or two of their versions were bad, such as `axios` 1.14.1. The sensor asks only if the file allows one of those. `^1.15.0` passes. `^1.7.0` asks, and the question names the bad version. The way out is to start the range after it.

**Lockfiles** are judged by the address too. If the entry for a harmless name fetches the archive of another package, that package is compared with the lists as well.

Files that a shell command writes are judged in the same way if the command shows the text: `cat > package.json <<EOF`, `echo x >> requirements.txt`, `cp`, `sed -i`, `jq`, `npm pkg set`, `go mod edit`, and code given to Python, Node, Ruby or Perl that names such a file and has a sign of writing. A copy of a file that is in the project already, such as `cp package.json dist/`, draws no question: nothing in it is new.

## Before an install

This also holds for a build or a test with `go`, `cargo` or `uv run`, which fetch what is missing.

Files also change in ways that the sensor does not see: a program writes them, or `git pull` brings them. So before commands such as `npm ci`, `yarn`, `pip install -r FILE`, `uv sync`, `bundle install`, `cargo build` and `go test`, the sensor reads the lockfile of the project and the file that names its packages, in the folder of the command or the nearest one above it, up to the top of the repository. It asks if a package on the threat feed is in them, whoever put it there, or refuses if the feed says so. It asks each time, until the package is gone. That includes the command that repairs the project, and the question says so: a Yes is right if the command takes the package out or puts a good version in its place. Only where the sensor is sure of that does the command pass, such as `npm install axios@1.15.0` when nothing else in the lockfile asks for the bad version. A lockfile with the marks of a merge conflict counts as one that can't be read, so `npm install` asks once more before it resolves the conflict.

This looks at the feed only, and not at an organisation's lists. Without a lockfile, a range such as `^1.7.0` asks only if the version that it starts with is bad, or all versions are. A question at every install in a healthy project would teach people to click Yes.

## How often it asks

We ran it over 8,065 real changes of such files: 3,326 from the history of 27 public projects on GitLab, and 4,739 between releases of 122 npm packages, chosen because many of them use packages that are on the feed. It asked 56 times (0.7%): 50 times about a package on the feed, 40 of those `axios` with a range that allows a bad version, and 6 times about a host. None of the 50 was in the GitLab projects. Before 7,818 installs in the same projects it asked 5 times, always about the same package, which is on the feed in that exact version, and 36 times about a `pyproject.toml` that is a template for new projects, which no package manager can read either. A new template of that kind also draws one question when it is written. A change took 0.9 ms to judge in the middle case and 121 ms or less in 99 of 100. An install took 1.1 ms and 33 ms.

## To change it

* `aiw.intel.package` and `aiw.egress.unknown_host` can be set to `record`, `ask` or `deny` in `rules.overrides` of `~/.aiaiowe/sensor.json`. That then holds for commands too.
* An organisation lowers a single entry of the feed with `intel_exceptions` in its [policy](policy.md).
* Without a feed and without a policy, these files are not read.
* `scripts_off` stops the sensor reading files on disk. An edit is then judged by the lines that it replaces, and nothing is checked before an install.

A Yes is not remembered, except for a new host. Where nobody can answer, as with `claude -p`, a question is a refusal.

Everything is compared on your machine, and AIAIOWE receives no names of packages, addresses or files. The question or the refusal names the package and the file. If the agent sees that message, it goes to the company that runs the model, like the rest of the conversation. The log on this machine holds the call, as for every other.

## Packages that are only a few days old

Many malicious packages are found within days, so it helps to wait. The sensor does not ask about new releases. In the same projects, 60 of 326 changes with a known date brought in a release less than 3 days old, and a question at every fifth change is one that people stop reading. Package managers can wait by themselves, also for what a package brings along. Set it once:

| Tool | Setting for 3 days |
| :- | :- |
| npm, from 11.10 | `min-release-age=3` in `.npmrc` |
| pnpm, from 10.16 | `minimumReleaseAge: 4320` in `pnpm-workspace.yaml`. From version 11 it waits one day unless told otherwise |
| Yarn, from 4.10 | `npmMinimalAgeGate: 3d` in `.yarnrc.yml`. Newer versions wait one day unless told otherwise |
| Bun, from 1.3 | `minimumReleaseAge = 259200` under `[install]` in `bunfig.toml` |
| uv, from 0.9.17 | `exclude-newer = "3 days"` under `[tool.uv]` in `pyproject.toml` |

## What it does not catch

1. A malicious package that no list names yet.
2. For an organisation's lists: a file that a program changes in a way its command does not show, that `git` brings, or that you change yourself. The check before an install compares with the threat feed only.
3. Other files that name packages: `setup.py`, `setup.cfg`, `bun.lockb`, `deno.json`, `package.yaml`, `vendor` folders, dependencies in the head of a Python script, and a requirements file under a name that does not say so, until `pip` or `uv` is told to read it, by an option or by `PIP_REQUIREMENT` in the command. One that `pip.conf` names is not read. Packages of other ecosystems, such as Maven, NuGet and Composer.
4. A registry that is set elsewhere, such as in `.npmrc`, `pip.conf` or a variable. Commands in `scripts` of `package.json`: those are read [when they run](detection.md).
5. A file that a tool of an MCP server writes, one in Cowork's own machine, and calls that [`hook-eval`](threat-model.md) judges without a feed. It has none unless it is given a folder with [`-intel-dir`](intel.md#a-single-check-without-the-sensor).
6. A file that changes between the check and the install.
7. Text that is put together in ways the command does not show, such as a `sed` that changes only a number, or a file that a program or a download makes in the same command that installs it.
8. In a workspace of npm without a lockfile, the `package.json` of its members, when the install runs at the top. In a `Gemfile` or a script, a name that is put together from parts of which the sensor sees no sign.
9. A line that the sensor does not follow, in a file that was there already: before an install it asks about that only in a lockfile, or if the whole file can't be read.
10. In a folder that the sensor may not read, such as Documents on a Mac: what the replaced lines do not show, and all checks before an install.
