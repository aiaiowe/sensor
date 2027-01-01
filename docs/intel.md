# Threat-intelligence feed

Status: v0, 2026-12-19. Code: [`internal/intel`](../internal/intel). Threats: T29 to T35 in [threat-model.md](threat-model.md).

The sensor pulls a signed feed of indicators, like antivirus definitions, and matches it in memory. No lookup leaves the machine at decision time. The feed format, the verifier and the matcher are open source (AGPL-3.0). The **data** in a feed is licensed separately under the AIAIOWE Feed Licence and is never committed to this repository or built into a release binary.

## What v0 matches

| Indicator type | Matched in v0 | Rule ID on a match | Example |
| :- | :- | :- | :- |
| `dest` | Yes: a host and all its subdomains, an IP CIDR | `aiw.intel.dest` | `{"host":"evil.example"}` |
| `package` | Yes: packages named in `npm`, `yarn`, `pnpm`, `bun`, `npx`, `pip`, `uv`, `poetry`, `pipx`, `go get/install`, `cargo` and `gem` install commands, and after v0.18.0 in [the files that name them](packages.md) | `aiw.intel.package` | `{"ecosystem":"npm","name":"reqeusts-async","versions":["1.0.2"]}` |
| `extension` | Yes, after v0.7.5: editor extensions installed by id with `--install-extension` (VS Code, VSCodium, Cursor, Windsurf, Antigravity, Kiro, Trae, Positron, code-server) or `ovsx get` | `aiw.intel.package` | `{"ecosystem":"openvsx","name":"publisher.name","versions":["1.8.12"]}` |
| `system_package`, `system_package_fixed` | Yes, after v0.13.0: Linux packages by exact version, and the versions that repaired them. [How they are judged](dockerfiles.md#backdoored-linux-packages) | `aiw.intel.package` | `{"ecosystem":"ubuntu:26.10","name":"anacron","versions":["2.3-53"]}` |
| `base_image_old`, `base_image_current` | Yes, after v0.13.0: releases of a container image that get no more fixes, and the ones to use, best first. [What happens](dockerfiles.md#base-images-that-get-no-more-fixes) | none, only in local evidence | `{"ecosystem":"docker","name":"ubuntu","versions":["20.04","focal"]}` |
| `mcp_server`, `agent_config`, `injection`, `sequence`, `usage` | Not yet: accepted, counted, kept for later versions | | |

An `extension` names its marketplace in `ecosystem`: `vscode` for the VS Code Marketplace, `openvsx` for Open VSX and the editors that install from it. It never covers the other one, because an impostor on Open VSX can carry the exact id of an honest extension on the VS Code Marketplace. A match uses the package rule, so an override for `aiw.intel.package` covers both, and your organisation's package policy does not apply to extensions. A local `.vsix` file and a click in the editor's own window are not seen.

The four types for Linux packages and base images use only fields that older sensors know, because an unknown field makes a sensor refuse the whole feed. They have a plain form only, and always list versions. For a system package, `ecosystem` is the distribution's `ID` and its version or code name from `/etc/os-release`. A `deny` on one counts as `ask`.

A type this version does not know is also accepted and counted, so an old sensor keeps working with a newer feed.

The indicator sets the action (`record`, `ask` or `deny`) and the severity. A customer can override either rule ID in `rules.overrides`, for example to run intel in `record` mode first. Intel is checked even for hosts on the egress allow-list. A feed can never allow anything. Egress carries only the rule ID; the indicator IDs behind a match stay in local evidence.

## Why the feed is small

The feed is a precision feed by design. A `feed.json` larger than 32 MiB is refused, and AIAIOWE's releases keep a quarter of that in reserve. A feed that size downloads in seconds and matches in memory, so it stays out of the way of a customer's pipelines and production.

We do not claim to remove all risk, and nobody can. The feed aims at the threats being used now, not every record ever filed. Most malicious packages are removed from their registry within days, so last year's spam protects almost nothing. Indicators are ranked by recency, severity, independent corroboration, and whether they target the AI and agent ecosystem. When the budget is tight, the least urgent are left out.

Indicators that AIAIOWE imports from public sources are always `ask`, never `deny`, and carry their own `source_class` (for example `osv-mal`). Extensions come from Microsoft's list of [extensions removed from the VS Code Marketplace](https://github.com/microsoft/vsmarketplace/blob/main/RemovedPackages.md) (`vsmarketplace-removed`, MIT, Copyright (c) Microsoft Corporation), from Open VSX's list (`openvsx-malicious`) and from OpenSSF reports (`osv-mal`). Only indicators that AIAIOWE has verified itself can deny.

## Files

A feed directory holds three JSON documents, each with a detached OpenSSH signature (`ssh-keygen -Y sign`, file `NAME.sig`).

| File | Signed by | Namespace | Changes |
| :- | :- | :- | :- |
| `delegation.json` | A hardware root key in [`internal/intel/roots.allowed_signers`](../internal/intel/roots.allowed_signers), with touch **and PIN** | `aiaiowe-intel-delegation` | Rarely: to add, rotate or drop online keys |
| `timestamp.json` | A timestamp key named in the delegation | `aiaiowe-intel-timestamp` | Every hour; valid for 24 hours |
| `feed.json` | A feed key named in the delegation | `aiaiowe-intel-feed` | At each release |

The root keys are the keys in `trust/allowed_signers`, limited to the intel namespace. `TestRootsMatchTrust` fails if the two lists drift apart.

```json
{"type":"aiaiowe.intel.delegation.v0","serial":1,"expires":"2027-12-31T00:00:00Z",
 "feed_keys":["ssh-ed25519 AAAA..."],"timestamp_keys":["ssh-ed25519 AAAA..."]}

{"type":"aiaiowe.intel.timestamp.v0","serial":42,"delegation_serial":1,
 "feed_sha256":"<sha256 of feed.json>","expires":"2027-01-11T12:00:00Z"}

{"type":"aiaiowe.intel.feed.v0","serial":42,"issued":"2027-01-10T12:00:00Z","tier":"network",
 "salt":"<64 hex, optional>","indicators":[
  {"id":"01JF...","type":"dest","match_form":"plain","match":{"host":"evil.example"},
   "action":"deny","severity":90,"confidence":80,"atlas":["AML.T0057"],
   "tenants_bucket":"3-9","source_class":"network","tlp":"GREEN"}]}
```

Unknown fields are rejected: a signed document means exactly what this version reads. `match_form: "hashed"` replaces the readable value with `sha256(salt || key)`, where the key is `dest:host:<name>`, `dest:ip:<ip>`, `package:<ecosystem>:<name>` or `extension:<marketplace>:<name>`. This only hides the list from casual copying: anyone with the feed can test a guess.

## Verification, in order

1. `delegation.json` is signed by a root key, with the FIDO touch and PIN flags set, has not expired, and its serial is not lower than the last accepted one.
2. `timestamp.json` is signed by a delegated timestamp key, names this delegation's serial, and its feed serial is not lower than the last accepted one for that tier. If it has expired, the feed is still used but marked **stale** and a warning is logged.
3. `feed.json` hashes to the value in the timestamp, is signed by a delegated feed key, has the timestamp's serial, and every indicator validates.

A feed that fails any step is discarded and the previous one stays in use. With no valid feed the sensor runs on its built-in rules alone.

`aiaiowe-sensor verify-intel DIR` runs the same checks on a directory by hand.

## Configuration

```json
"intel": {"dir": "/var/lib/aiaiowe/intel", "url": "https://<feed host>/v0/", "refresh_minutes": 15}
```

`install.sh` (from v0.7.3) sets `url` to the free community feed, `https://feed.aiaiowe.uk/community/`, where none is set. It says so before it does, and leaves an address you chose alone. Up to v0.7.2 no address was set, so a default install matched no feed. `-no-feed` clears the address and keeps it off on later upgrades; `-feed` turns it on again. A list already downloaded stays in `dir` and in use until you delete it.

`init` alone sets only `dir`. With no `url`, place a feed in `dir` by other means (offline install). The URL must be HTTPS, except a loopback mirror. Fetches every 15 minutes, plus up to 10% jitter.

### Live feed (paid)

```json
"intel": {"dir": "...", "url": "https://feed.aiaiowe.uk/community/", "live_url": "https://feed.aiaiowe.uk/network/"}
```

The free community feed runs 72 hours behind for our own verdicts. With `live_url` set, the sensor asks the metrics server (`upload.url`) for a pass. The request is signed with its enrolment key under the context `aiaiowe-feed-pass-v1`. The pass lasts 25 hours and is renewed when it has under an hour left. The sensor sends it in `X-Aiaiowe-Pass`, and CloudFront checks it at the edge.

- If the account has no live feed (`402`), or the edge refuses the pass, the sensor uses `url` at once. Protection never stops.
- A failed renewal keeps a pass that is still valid. A metrics server outage costs nothing for up to a day.
- Each tier numbers its releases on its own, and `state.json` keeps the highest serial per tier (`tier_serials`). Moving between tiers never weakens rollback protection. Someone who blocks the pass request can push a sensor down to the current community feed at worst, and that feed is still signed and fresh.
- Every file is verified exactly as above. The pass only opens the door.
- The pass request tells the metrics server which sensor asked, and when. Matching stays on the sensor, so nobody learns what it matched.

### A single check without the sensor

`hook-eval` judges one call and keeps nothing, so on its own it has no feed. Two parts give it one:

```
aiaiowe-sensor intel-fetch -dir /full/path/feed
aiaiowe-sensor hook-eval -intel-dir /full/path/feed
```

* `intel-fetch` downloads the free community feed once, checks it as above and keeps it in the folder. Run it again for a newer one. `-url` takes another address. The download says nothing about you or your work. As with any download, the server sees your address on the internet and when you ran it. It runs only when you call it, also after `-no-feed`.
* `-intel-dir` can be given more than once, for example for a copy that came with an install and one that was downloaded. The feed that was issued last is used.
* A feed that is missing, fails a check or takes more than 2 seconds to read is not used. `hook-eval` says so on its error output if there was one, and judges the call by every other rule.
* A listed host draws an answer even if your own list allows it. With `-unattended` that answer is a refusal.
* Each check reads the whole feed. That took about 0.2 seconds more per call on a cloud machine on 30 December 2026. `Read`, `Grep`, `Glob` and `WebSearch` go without, because they name no host and no package.

### Reading a page where nobody can answer

In a session with nobody to ask, `hook-eval -unattended` refuses every site that is not on the list, also a page that the agent only wants to read. With `-reading-sites` as well, `WebFetch` may read these well-known sites:

* **Reference:** Wikipedia, MDN, W3C, IETF, RFC Editor, arXiv
* **Security and law:** NIST, CVE, CISA, OWASP, NCSC, gov.uk, legislation.gov.uk, ICO, EUR-Lex
* **Software:** the documentation of Python, Go, Kubernetes, PostgreSQL, Docker, nginx, OpenBSD, OpenSSH, X.Org, Debian, AWS, Microsoft Learn and Google Cloud
* **Written by many people:** Stack Overflow, Hugging Face, dev.to

The exact names are in [`readingsites.go`](../internal/rules/readingsites.go). For other sites use `-egress-allow-file`, which also lets commands such as `curl` reach them.

* It is off unless you give the option. It works with `-unattended`, and with `-auto-unattended` in a cloud session. Where a person can be asked, it does nothing. A version that doesn't know the option refuses every call, so update the program before you add it.
* It only covers reading with `WebFetch`: not `curl`, uploads or the fetch tool of Cowork. The address must use `https` and have no login, port, query (`?`) or `%`. So a CVE record on cve.org is refused, but the same one on nvd.nist.gov is not, and Wikipedia titles with accents are refused, as are EUR-Lex pages with `?uri=` (use the `/eli/` address) and Microsoft Learn pages with `?view=` (leave it out). On Wikipedia it covers articles in the languages listed in the file, not pages with a `:` in their name. The refusal then names the site, although it is the form of the address that was the reason. A site on the threat feed and a known kind of key in the address are still refused.
* **What it lets through:** an address can carry anything that the agent knows: the name of a file, a server or a person, or a whole key. Only keys of a known form are refused. It then reaches the site, which can log it. We chose sites whose logs a stranger normally can't read, but some publish how often each page was read, with its name. We have not checked for each site if that includes pages that do not exist. And a page there can hold orders for the agent, above all where many people write, as on Wikipedia too. The other rules then have to stop what follows.

### Any public site, where nobody can answer

With `-open-egress`, `WebFetch` may read a page of any public site in such a session, and `curl` and `wget` may download one. A site on the threat feed is still refused. Like `-reading-sites`, which it includes, it is off unless you give it, and it does nothing where a person can be asked.

**The risk we accept with it.** Whoever runs a site sees every address that is asked for, and the headers that come with it. With `http`, so does everybody on the way. An agent that was tricked, for example by a page that it read, can put what it knows into the address of a page on the attacker's own site, or into a header of a download: a name, a piece of your code or a whole key. Only keys of a known form are refused there, and the threat feed only knows sites that somebody reported. We offer this because an agent that can't look things up gets switched off altogether, and then nothing is checked. If your sessions hold something that must not get out, leave the option off and list your sites with `-egress-allow-file`.

* **It needs the threat feed** (`-intel-dir`), issued in the last 45 days. Without one, only `WebFetch` on the well-known sites above is open, and the refusal says so. If your network can't fetch the feed, bring a new copy in time.
* **A public site** is a name on the internet, with `http` or `https` on its usual port. IP addresses, names with an IP address in them, names of a local network, other ports and addresses with a login are refused. Write a name with other letters in its `xn--` form. We judge the name alone: its owner can point any name at a machine in your own network, and a short local name such as `vault.default` looks like a public one.
* **A plain download** is a `curl` or `wget` that only gets pages, with the usual options for that (the list is in `internal/rules/plaindownload.go`). The address and the headers must be spelled out in the command, and a header may have 300 characters, so what the shell puts in, such as `$(cat notes)` or `$NAME`, is refused. So are uploads and forms, logins and cookies, options from a file, a proxy, turning the identity check off, and a variable set in front of the command (`NAME=1 curl ...`). A `.curlrc` or `.wgetrc` in the home folder closes plain downloads, because it can make each of them send more, and a `.netrc` closes those with `wget`, which takes logins from it. `hook-eval` can only see such files at their usual place, not a place that a variable of the session names (`CURL_HOME`, `WGETRC`).
* **What else is on the line counts.** A line that pipes the download to a shell or another interpreter, runs the file, or changes what `curl` does is refused, as far as we can read it: `python3 -c "import a"` after a download of `a.py` passes, and so does Python code that writes a `.curlrc` under a name it puts together. Only a short list of everyday programs may stand on such a line, such as `jq`, `grep`, `tar` and `python3 -c`, each without the options that start another program. With any other, or a program given by its path, `make`, `source`, `sh -c` a new `PATH`, or a calculation in the shell such as `$((n+1))`, the line is refused even if it means no harm. Run the download as a command of its own. A later command can still run the file. If it is a script, it is [read at that moment](detection.md#scripts-that-a-command-runs). A compiled program is not.
* **Everything else that connects** is judged as before: `git clone`, package installs, scripts, and the tools of Cowork.
* `curl -L` follows the site to another address, which we don't see.
* If only the form of a command was wrong, the refusal tells the agent which form is open.

## Publishing (AIAIOWE side)

1. **Delegation (root ceremony).** A founder signs on their own machine with a root hardware key:
   `ssh-keygen -Y sign -n aiaiowe-intel-delegation -f <root key handle> delegation.json`
2. **Feed.** The intel pipeline writes `feed.json` and signs it with a feed key (`-n aiaiowe-intel-feed`).
3. **Timestamp.** Hourly, sign a new `timestamp.json` (`-n aiaiowe-intel-timestamp`).
4. Publish the six files together, and append the SHA-256 of each `feed.json` to the public transparency log, so that anyone can check every customer received the same feed.

## Not covered yet

* Stale-feed alerts reach the log only; a SIEM event needs a new egress `kind` (T31).
* A stolen online key can push false `deny` indicators until a new delegation drops it (T32).
* Matching is a tripwire like the other rules: an obfuscated install command or a host reached by IP literal outside a listed range will get past it.
