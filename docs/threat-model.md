# AIAIOWE sensor threat model v0

Status: living document. Scope: the local sensor as built in this repository, the threat feed and policies it accepts, and what the hosted service receives. The API egress proxy, the evidence vault and the threat network are not built; each gets its own section before its code is written. We did not keep that rule for the hosted service: it was running, with us as its only customer, before [its section](#hosted-service) was written.

We build in the open, so this document also lists what we got wrong: see [Found and fixed](#7-found-and-fixed). A gap that we have found but not yet closed may be missing here until its fix is out, so that we don't hand out the way in.

Method: assets, trust boundaries and adversaries first, then STRIDE per component. Each threat has a status: **Mitigated** (in code, with a test), **Planned** (named milestone), **Accepted** (documented residual risk), or **Open** (no answer yet). Security-critical claims here must be checked by an outside reviewer before general availability; the same people designed, wrote and reviewed this code.

## 1. Assets

| ID | Asset | Why it matters |
| :- | :- | :- |
| AS1 | Prompts, commands, file paths, tool inputs | Customer IP and secrets. The product promise is that AIAIOWE never holds these |
| AS2 | Evidence log | Proof for auditors; must be complete and unaltered |
| AS3 | Tenant HMAC key | Turns identifiers into hashes AIAIOWE cannot reverse |
| AS4 | Hook bearer token | Stops other local processes from talking to the sensor |
| AS5 | Decision integrity | A wrong "no opinion" lets a dangerous call through |
| AS6 | Sensor binary and release chain | A compromised sensor sees AS1 on every customer machine |

## 2. Trust boundaries

```
 Developer machine (customer boundary)                          | AIAIOWE SaaS
  Claude Code --HTTP, loopback, bearer token--> sensor          |
                                                  | evidence.jsonl (AS1, local)
                                                  | egress.jsonl --features only, signed batches--> | metrics ingest
                                                  | SIEM export --features + rule text--> customer SIEM (may be hosted)
```

* **B1** Claude Code to sensor: same machine, same user, loopback TCP. Hook calls and, since egress v3, Claude Code's OTLP telemetry.
* **B2** Sensor to disk: files `0600` in a `0700` state directory.
* **B3** Sensor to SIEM: network; the SIEM may be a third-party cloud.
* **B4** Sensor to AIAIOWE SaaS: internet. Only the egress contract crosses it.
* **B6** AIAIOWE policy service to sensor: internet, inbound data only. The organisation policy ([policy.md](policy.md)) is trusted for its signatures and the customer's admin approvals, never for where it came from.
* **B5** AIAIOWE feed server to sensor: internet, inbound data only. The threat-intel feed ([intel.md](intel.md)) is trusted for its signatures, never for where it came from.
* **B7** Kernel event source to sensor, same machine: Tetragon's root-owned export file on Linux, `eslogger` on macOS.
* **B8** A customer admin's browser to the hosted dashboard: internet.

## 3. Adversaries

| ID | Adversary | Capability |
| :- | :- | :- |
| AD1 | Prompt-injected or misaligned agent | Chooses tool calls and their arguments; reads tool output |
| AD2 | Developer who wants the guard off | Same-user shell; usually not local admin on managed devices |
| AD3 | Same-user malware | Runs as the developer; reads env vars and user files |
| AD4 | Network attacker | On-path between machine and SIEM or SaaS |
| AD5 | AIAIOWE itself (breach, rogue insider, legal compulsion) | Full control of the SaaS and the release pipeline |
| AD6 | Supply-chain attacker | Targets dependencies, CI or release signing |
| AD7 | Malicious MCP server | Returns hostile tool output; may be added by a developer |

Out of scope for v0: local admin or root (can replace the binary and managed settings; needs MDM or server-managed settings and OS controls), physical access, kernel compromise.

## 4. Threats and controls

### Hook endpoint (B1)

| ID | Threat (STRIDE) | Control | Status |
| :- | :- | :- | :- |
| T1 | A website in the developer's browser posts to `127.0.0.1` (CSRF) or uses DNS rebinding (S, T) | Requests with an `Origin` header are refused; `Host` must be loopback; bearer token required | Mitigated (`TestAuthAndOriginGuards`) |
| T2 | Another local process forges hook events to pollute evidence or probe rules (S) | Bearer token, constant-time compare | Mitigated for other users. **Accepted** for AD3: same-user malware can read the token from the environment |
| T3 | **Port squatting:** a process binds the sensor's port first, receives every prompt, tool input and tool result, and answers `allow` (S, I, E) | Sensor refuses to start if the port is taken; heartbeat gap raises a coverage alert; the managed settings pin the program that calls the sensor and its address, and `hook-send` calls only an address on this machine. Whoever holds the port still gets the token: the one from the environment, and if it answers 401 also the one from the sensor's own file, which is normally the same. **Linux:** Tetragon policy `aiaiowe-sensor-port` refuses `bind` on the port to every binary except the root-owned `/usr/local/bin/aiaiowe-sensor` ([ebpf.md](ebpf.md)) | **Mitigated on Linux with the kernel layer** (`e2e.sh`: a script and a copy of the sensor at another path are both refused). **Open, high** on macOS (the eslogger source sees no socket binds; launchd socket activation is planned, [macos.md](macos.md)) and on Linux without it. Remaining: a same-user process can still start the real sensor binary with its own config; pin the config to a root-owned path. Ask Anthropic for a Unix-socket or pinned-response hook transport |
| T4 | Oversized or slow requests exhaust the sensor (D) | 16 MiB body cap, header/read/write timeouts | Mitigated. Effect is self-limiting: a refused fail-closed call is blocked, not allowed |
| T5 | ReDoS via crafted command text (D) | Go `regexp` is RE2: linear time, no backtracking. The shell reader has fixed limits on size, depth and count; past them the raw text is matched instead. Checked by `TestAuditHostileInputIsFast` and a fuzz test; about 150 µs per ordinary Bash evaluation on a cloud VM | Mitigated |
| T6 | The sensor widens access by answering `allow` (E) | The sensor only ever returns `deny`, `ask` or no opinion; config cannot express `allow` | Mitigated (`TestOverridesValidated`) |

### Rules engine

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T7 | AD1 obfuscates a shell command (variables, base64, `eval`, a script file) to dodge the rules (T, E) | A small shell reader (`internal/shell`) removes quotes and follows simple variables, substitutions, here-documents, `sh -c` and pipes before the rules judge the command; decoding text and running it is refused outright; a line that cannot be read to its end is judged as far as it can be and always asks (`TestUnreadLineAsks`). Script files that a command runs are read as it runs them (T81). Still a tripwire, not a sandbox: compiled programs and values known only at run time are not seen ([detection.md](detection.md)). Pair with Claude Code's sandbox and managed permission deny rules for containment. **Linux:** the kernel layer refuses credential opens, kernel-code loading and port squatting whatever the spelling, and reports connects and settings writes ([ebpf.md](ebpf.md)) | **Partly mitigated on Linux**: refused for the actions the kernel policies cover, and **detected** for shells and connections no hook call accounts for (`aiw.kernel.unaccounted_*`). **Accepted** elsewhere, stated in README. Phase 2: a default-deny egress mode |
| T8 | Indirect prompt injection arrives in tool output (web page, MCP result) (T) | The sensor reads what web pages, searches, MCP servers and commands such as `gh` bring back, for names of packages and repositories (T105, T106), and for addresses and some runs of words, to note what goes from one MCP server to another (T107). It does not judge the text or look for instructions in it. What the agent does next meets the other rules | Partly mitigated: downloads (T105). **Open:** all else that such text can ask for |
| T9 | AD7: an approved MCP server turns hostile | Without an organisation policy only the server's name is checked, or its name and where it was defined if the approval says so (`user:github`). A plain name does not cover a server that a project defines (`TestProjectBorrowsAName`); a policy checks its URL or command (T64). What an approved server does is not seen; what the agent hands to it: T107 | **Accepted** for v0; Phase 3 threat network shares indicators |
| T10 | A config typo silently disables a rule (T) | Unknown rule IDs and actions are rejected at load | Mitigated |
| T97 | The agent builds on an image that gets no more fixes, or installs a Linux package with a backdoor, and nobody notices (T, E) | The Dockerfiles that it writes are compared with the feed; an old image goes back once, then a person decides and the yes is logged; bad package versions are matched exactly, and an install that may still get one goes back, then a person decides ([dockerfiles.md](dockerfiles.md)) (`TestOldImageGoesBackThenAsks`, `TestStaleListIsNeverSilent`, `TestMatchSystem`) | Partly mitigated. Files written by a shell command or a program, and what a build fetches by itself, are not seen. An old image passes where nobody can answer |
| T101 | The agent changes something live that nobody meant it to change: the wrong account, the wrong cluster, or on the word of a page that it read (T, D) | A question before each command on a list, in scripts too, with the target as far as it is known and an explanation in the sensor's own words ([live-changes.md](live-changes.md)). Only a person names a test target, in their own terminal (`TestTrustedTarget`); a cluster counts as local by its name and its address together (`TestLocalCluster`) | Partly mitigated. **Open:** deploys that a `git push` starts, code that calls a cloud service itself, and names that a file outside the sensor's sight gives to another account |
| T102 | The agent sends the project's code to somebody else's repository on a host that everybody uses, or makes it public (I) | A question once for each owner, with the address that git's settings really lead to, and at every public repository ([git-owners.md](git-owners.md)) (`TestPushAsksOncePerOwner`, `TestAddressesAsGit`, `TestPushInFunctions`) | Partly mitigated. **Open:** other ways to publish, such as `gh api` or an MCP server, and folders that the sensor may not read |
| T103 | The agent pushes a private key, token or password that is in the project's commits (I) | Before `git push` the sensor reads the commits that the remote does not have yet, also those that a later commit undoes, and refuses a sure find. It asks if it is not sure or could not read everything ([push-secrets.md](push-secrets.md)). A find is named by kind, file, line and commit; its value is never shown, stored or sent. The agent sees the find, and so does its model provider; for a password in `.env` that includes the name of the variable. A name that does not lead to a commit asks (`TestPushedSecrets`, `TestPushedNames`, `TestPushedNotRead`) | Partly mitigated. **Open:** keys without a known form, folders that the sensor may not read, other ways to publish, and what a program commits in the same command |
| T104 | The agent adds a malicious package by editing a manifest or lockfile, so no install command names it (T, E) | What the file asks for after the change is compared with what it asked for before; what is new is judged by the threat feed and the organisation's lists, versions and ranges included, and a lockfile entry by the address it is fetched from as well as by its name. Before an install, and a build or test with go or cargo, the lockfile and manifest are compared with the feed, whoever changed them ([packages.md](packages.md)) (`TestPackagesInWrittenFiles`, `TestPackagesByCommand`, `TestProjectInstalls`, `TestHiddenNames`, `TestLimitsAsk`) | Partly mitigated. **Open:** packages that no list names yet, files that a program changes in ways its command does not show (for the organisation's lists), and formats that the sensor does not know |
| T105 | Text that the agent reads, such as an issue or an answer of an MCP server, tells it to download and run something (AD7) (T, E) | A question before a command downloads a package or repository that the session knows only from such text ([command-origin.md](command-origin.md)) (`TestCommandFromOutsideAsks`, `TestSourcesOutside`); a tool that the project has and the project's own repositories pass (`TestWhatTheProjectHas`); too much text leads to a question, not to silence (`TestFull`, `TestLimitsAreNoticed`, `TestBusyText`, `TestTooLong`) | Partly mitigated. **Open:** names without an install command, files, package lists, tools that are installed, git's `insteadOf`, pieces, pasted text, and harm other than downloads |
| T86 | A rule stops harmless work, so people switch the sensor off or stop reading its questions (D) | A list of ordinary commands that must draw no response runs in CI beside the attacks (`internal/rules/audit_test.go`); changes to script reading are also measured on public scripts ([detection.md](detection.md)); a refusal shows the whole call and what set it off; most rules can be lowered | Partly mitigated. We chose both lists, and real use keeps finding cases that are not on them: see [Found and fixed](#7-found-and-fixed) |
| T87 | The agent runs in Anthropic's cloud, where this computer's sensor and settings do not apply (E) | `aiaiowe-sensor hook-eval` can judge one call inside such a session with the same rules, and denies a call it cannot read (`TestHookEvalFailsClosed`, `TestHookEvalDenyMissingCommand`). It checks the threat feed only with `-intel-dir`, and a feed that fails its checks is left out without weakening another rule (`TestHookEvalFeedNeverWeakens`). It has to be set up there; installing the sensor on a computer does not do it | **Open.** Without that, cloud sessions are not checked. With it, the check runs from files that the session itself can write, so an agent that sets out to disable it can overwrite them. It helps against an agent that follows a bad instruction, not against one that attacks the check |

### Failure policy

The sensor can be down: crash, upgrade, laptop sleep, AD2 killing it.

| Tool class | `onFailure` | Rationale |
| :- | :- | :- |
| `Bash`, `WebFetch`, `WebSearch` | `block` | Shell and web are how data leaves and damage happens |
| `mcp__.*` | `block` | Third-party code with network reach |
| Any other tool (`Task`, `Agent`, `Skill`, future tools) | `block` | A new tool must not be an unmonitored path by default |
| `Read`, `Grep`, `Glob`, `Edit`, `MultiEdit`, `Write`, `NotebookEdit` | `continue` | Keeps developers working; these cannot reach the network on their own |
| `UserPromptSubmit` | `continue` by default; `block` if the org opts in to prompt blocking | Blocking a developer's own prompt is an admin decision |
| `Stop` (the finished reply) | `continue` | It helps a person to read a reply and is not a gate ([replies.md](replies.md)) |

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T11 | AD2 kills the sensor to read secrets with `Read` while it is down (T, R) | Fail-closed tools still stop, so data read cannot be sent out by shell, web or MCP. On restart the sensor compares the last heartbeat (written every 5 s) with now and raises a `coverage_gap` event to the SIEM if the gap is over 15 s | Mitigated for exfiltration. Gap detection is time-based: it says *when* coverage was lost, not *which* calls ran. **Planned:** reconcile with the local transcript to count unchecked calls |
| T12 | AD2 removes the hooks | `allowManagedHooksOnly: true` in managed settings; user and project hooks cannot replace them | Mitigated for non-admins. Admins: out of scope |

### Evidence log (B2)

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T13 | Records edited, deleted or reordered (T, R) | SHA-256 hash chain with sequence numbers; `verify-evidence` | Mitigated (`TestChainSurvivesReopenAndDetectsTamper`) |
| T14 | Records removed from the end, or the whole file replaced (T, R) | Hourly anchor of the chain head in the community transparency log; inclusion receipts kept locally ([transparency-log.md](transparency-log.md)) | Mitigated for enrolled sensors, to the hour: records after the last anchor can still be dropped (`TestWitnessHappyPath`). Offline sensors: not detectable |
| T15 | Evidence holds secrets in plaintext on disk (I) | File `0600`, directory `0700`; same trust level as Claude Code's own transcripts in `~/.claude` | **Planned:** per-day data key, Shamir 2-of-3 (customer, AIAIOWE, escrow) |
| T98 | Nobody can show later who allowed a risky call (R) | A yes to a question of the sensor about a command, a file or a web page is in the log with the next call, only after a dialog was shown and the call ran, and never for a program that answers by itself (`TestOldImageBesideARule`) | Partly mitigated. A no, and questions about reading a file or most MCP tools, leave only the question in the log. A sensor killed before the next call loses the yes. A process with the token can forge a yes (T2) |
| T16 | Up to 1 s of evidence lost on a crash (R) | `fsync` every second keeps disk I/O off the decision path | Accepted |
| T17 | Evidence hash lets someone confirm guessed content (I) | 128-bit random salt in every record | Mitigated |

### Egress (B4)

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T18 | Raw content leaks into a feature field (I) | No free-text fields; runtime validation; CI canary test; JSON Schema with `additionalProperties: false` | Mitigated (`TestNoContentLeaks`, `TestEgressFieldsAllValidated`, `TestPublishedSchemaMatchesCode`) |
| T19 | AD5 reverses hashed hosts or user names by dictionary (I) | HMAC under a tenant key that never leaves the machine | Mitigated |
| T20 | AD5 infers activity from metadata: event counts, timing to the second, size buckets, rule hits (I) | Coarse buckets, second-level time | **Accepted.** This is the price of the product; it is disclosed here and in the public schema |
| T21 | AD5 ships a sensor update that sends content (I, E) | Open source; reproducible builds; signed releases with provenance in a public log; customers can pin versions | Partly mitigated. **Planned (Phase 2):** sensor refuses to start unless its own measurement is in the transparency log |
| T44 | Claude Code telemetry carries content (prompts, tool input, error text, email) into the sensor (I) | Managed settings force every `OTEL_LOG_*` content option off; the OTLP decoder reads named numeric fields only; rollups pass the same `Validate()` as hooks; canary test through the real receiver | Mitigated (`TestUsageEndToEnd`, `TestFromUsage`) |
| T93 | The agent's finished replies now reach the sensor, and could end up in a log or leave the machine (I) | The reply is read into a type of its own (`hook.StopInput`) that neither evidence nor egress can hold. Evidence keeps the kind of problem and the size; nothing goes to egress. A person can turn it off ([replies.md](replies.md)) | Mitigated (`TestReplyGoesBackOnce`). A message to a Claude project is a tool call, and local evidence keeps those in full |
| T106 | What tools bring back now reaches the sensor, and could end up in a log or leave the machine (I) | It is decoded into a type of its own that the evidence log cannot hold, and dropped after reading; the time that a call waits for the reading is left out of `latency_us`, which would hint at its size; keyed fingerprints of names, addresses and some runs of words stay in memory only. A saved result is read only from the session's own folder, not through a link (`TestCommandFromOutsideAsks`, `TestSavedResult`) | Mitigated. The name behind a question, and where it was read, are in local evidence |
| T107 | An answer of one MCP server, or what a stranger wrote into it, makes the agent hand data to another one, for example a mail to an address from a ticket (AD7) (I, T) | Notes in local evidence when a mail address, phone number or web host goes to a server and the session met it first in an answer of another one, on a page, or, for the first two, nowhere ([mcp-servers.md](mcp-servers.md)) (`TestAddressFromAnotherServer`, `TestWhichServer`). Memory holds keyed fingerprints, and the names of the places that they came from; nothing of it is in egress (`TestTextOfAnotherServer`) | **Open:** it only records and stops nothing. Recipients that are not addresses, the data itself, and orders without an address are not seen |
| T45 | A local process forges telemetry to inflate or hide spend (T) | Same token and loopback guard as hooks; the token comes from `otelHeadersHelper`, never the world-readable settings file; cost is labelled an estimate and reconciled with the invoice where the customer has one | Partly mitigated: a process running as the developer can read the token |
| T46 | A stolen `upload.key` lets an attacker write records into the tenant (S, T) | Key file `0600`; server binds every key to one sensor and tenant and can revoke it; records still pass the egress contract server-side | Partly mitigated |
| T47 | An enrolment code is intercepted and used to enrol a rogue sensor (S) | Codes work once, expire after 7 days, are stored only as a hash and are shown once, to the admin or operator who made them; attempts are rate-limited; every enrolled sensor is listed for the admin, who can revoke it | Partly mitigated: whoever uses an intercepted code first enrols, and the admin has to notice the extra sensor |
| T48 | Per-minute usage reveals working hours and activity of named developers to the SaaS (I) | Developers are `actor_hmac` pseudonyms; per-developer views off by default; names are resolved only in the customer's browser | Partly mitigated; disclosed |

### SIEM export (B3)

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T21a | Raw content reaches a hosted SIEM (I) | Only features and static rule text are exported; host and user name only with `include_local_context` | Mitigated (`TestDenyDestructiveBash` checks no command text in syslog) |
| T22 | AD4 forges or alters webhook deliveries (S, T) | HTTPS only (loopback HTTP allowed); HMAC-SHA256 signature over timestamp and body; 32-byte minimum secret | Mitigated (`TestWebhookSigned`) |
| T23 | AD4 reads or alters syslog in transit (I, T) | TLS transport available | Accepted when the customer picks UDP or TCP; docs recommend TLS |
| T24 | A dead SIEM stalls hook decisions (D) | Bounded async queue; drops are counted and logged | Mitigated (`TestQueueNeverBlocks`) |

### Threat-intel feed (B5)

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T29 | A forged or altered feed makes the sensor block good tools or stop blocking bad ones (S, T) | Three signed documents: a delegation signed by a hardware root key with touch and PIN (`aiaiowe-intel-delegation` namespace), a timestamp and a feed signed by separate online keys. Each key is limited to its namespace and role. Stdlib verifier, checked against OpenSSH output in CI | Mitigated (`TestVerifyRejects`, `TestSSHKeygenInterop`) |
| T30 | Rollback: an attacker replays an older, validly signed feed that lacks a new indicator (T) | Delegation and feed serials must never go down; the highest accepted serials are kept in `state.json` | Mitigated (`TestManagerRefresh`). Deleting `state.json` needs local write access (AD2/AD3) |
| T31 | Freeze: an attacker withholds new feeds so the sensor keeps an old one (T, D) | Timestamp valid 24 hours; when it expires the sensor keeps matching with the last good feed and logs a stale-feed warning | Partly mitigated. **Planned:** stale-feed event to the SIEM (needs an egress `kind`) |
| T32 | A stolen online feed key signs a malicious feed (S, E) | Feed and timestamp keys are separate; the root delegation names them and expires; a new delegation with a higher serial drops a stolen key. Indicators can only `record`, `ask` or `deny`: a feed can never allow anything | Partly mitigated. Worst case is denial of service by false `deny` indicators; customers can override `aiw.intel.*` to `ask` or `record` |
| T33 | A false-positive `deny` indicator blocks developers at every customer at once (D) | Analyst review before `deny`; customer overrides; revocation by a new feed within one refresh (15 minutes) | Partly mitigated; process controls live in the intel pipeline |
| T34 | Matching leaks what a developer is doing (I) | The feed is downloaded whole and matched in memory. No per-lookup request leaves the machine. Indicator IDs stay in local evidence; egress carries only the two published rule IDs | Mitigated |
| T35 | The feed server learns who fetches and when (I) | Every sensor fetches the same files on a jittered schedule; TLS required. The installer announces the download first, and `-no-feed` keeps it off. `intel-fetch` downloads when it is called, without the schedule or that notice ([intel.md](intel.md#a-single-check-without-the-sensor)). The paid live feed needs a pass that names the account and lasts 25 hours, so there we can tell which account fetched, and when | Accepted. A fetch shows a sensor is running, nothing about what it matched |

### Hosted service

The dashboard at `metrics.aiaiowe.uk` (B4, B8). It is not open to customers; we are its only one. Its source is private, so unlike the rest of this document you can't check these rows yourself: they describe the code and its tests as we read them. What it receives is public in [schema.md](schema.md).

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T88 | One customer reads another's figures (I) | Every dashboard query runs as that customer's own read-only database user, limited to its own rows by the database, so a mistake in our query does not open the others. Our tests check this in the database and on the page | Mitigated. The operator's own database user sees every customer's rows |
| T89 | A sensor sends records for another customer, or slips content into a field (S, I) | Each upload is signed with the sensor's key; the server sets customer and sensor from that key, checks every record against the published schema again, and drops a record with an unknown field | Mitigated. A record that a compromised machine makes up about itself is accepted (T46) |
| T90 | Somebody signs in as a customer's admin (S) | No passwords. A passkey with fingerprint, face or PIN, or an emailed link that works once. The key that signs in can't approve a policy, and the other way round. Forms sent from other sites are refused | Partly mitigated: whoever can read the admin's mail can use a link, and a stolen session works for up to 12 hours and can add a passkey |
| T91 | The server is broken into, or we are compelled to hand over what it holds (AD5) (I, D) | Prompts, commands, paths and host names are not there to take: records are checked twice against a schema with no field for them (T18). Email addresses are kept only as a keyed hash, codes and links only as hashes | Accepted: usage figures and rule hits (T20), organisation names, policies and passkey names are readable there, we can make a sign-in link for any account, and the service or its data can be destroyed. Sensors keep working without it |

### Organisation policy (B6)

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T61 | AIAIOWE, or an attacker holding the online policy key, pushes a policy to a customer (S, T, E) | A policy needs the online key's signature under a root-signed delegation **and** WebAuthn approvals from a threshold of the customer's admin passkeys, pinned in `state.json` or by `admin_pin` at install. Changing the admin set needs the old and the new set. A policy has no `allow` verb and cannot lower floor, intel or policy rules | Mitigated (`TestVerify*`, `TestAdminRotation`). With trust on first use and no `admin_pin`, the service picks the first admin set: set `admin_pin` at install |
| T62 | Rollback or freeze: an older valid policy is replayed, or new ones withheld (T, D) | Delegation and policy serials never go down; at most 90 days' lifetime; an expired policy in force is kept and reported stale (`aiw.policy.stale`), never dropped to none | Mitigated for replay (`TestManagerRefresh`); freeze is visible, not prevented |
| T63 | A local user weakens the organisation's rules in `sensor.json` (T, E) | Once a policy is in force local config may only tighten: overrides apply only if stricter, `egress_allow` comes from the policy, local MCP names are ignored | Mitigated (`TestPolicyOverridesAndFloor`). A same-user process deleting the policy directory is the residual (AD2/AD3) |
| T64 | An MCP server passes a list check by reusing an approved label (S), or because a policy lists some servers and says nothing about the rest (E) | Labels are resolved to URL or command in Claude Code's own order; unresolved means unlisted. Unlisted servers go to the sensor's own rule, which denies, unless the policy sets a `default` | Mitigated (`TestPolicyMCPByCommandNotLabel`, `TestPolicyMCPNoDefaultKeepsLocalRule`). An admin can still choose a weaker default; the sensor reports each change that lets more through (`aiw.policy.changed`) |
| T65 | A broken or hostile policy stops Claude Code starting on every machine (D) | The helper always exits 0, re-verifies locally, falls back to hooks-only settings and stays under 1 MiB | Mitigated (`TestPolicyHelper*`) |
| T66 | Policy content leaks the customer's internal tool and package lists (I) | Lists stay on the endpoint and in the tenant's store; egress carries only four rule IDs | Mitigated for egress; the hosted store holds the lists (customer-controlled data) |

### Remembered hosts

Design: [known-hosts.md](known-hosts.md).

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T70 | AD1: the agent approves a host for itself (E) | A host is kept only after the sensor asked, Claude Code showed a dialog for that same call, and the call then ran. `hosts trust`, writes to `~/.aiaiowe` and hook calls made by the agent are denied. SDK programs, which answer dialogs in code, approve nothing | Mitigated for commands the sensor can read (`TestNotRemembered`, `TestAgentCannotApproveItself`). A script run by the agent has the user's rights and can still write the file or forge the calls; on Linux `aiw.kernel.sensor_contact` reports the second |
| T71 | An approved host is used to leak data or serve malware (I, T) | An approval silences `aiw.egress.unknown_host` alone. Upload, secret, pipe-to-shell, download-and-run and threat-intel rules still run | Mitigated for what those rules see (`TestKnownHostKeepsOtherRules`). Data placed in a URL sent to an approved host is not seen |
| T72 | An approved name later belongs to someone else, or is impersonated (S) | Exact names only, no wildcards; internationalised names are never kept; unused for 90 days means asked again; a command that turns off TLS or SSH identity checks gets no benefit from an approval | Partly mitigated: a name that changes hands while in weekly use is left to threat intel (`TestUnusedHostLapses`, `TestApprovalNeedsIdentityChecks`) |
| T73 | Prompt fatigue: people say Yes without reading, and now it lasts (E) | Far fewer questions, each naming the host; one Yes covers at most five hosts and only when nothing else is being asked; every approval is in the evidence log and can be listed and undone | Accepted residual risk. Organisations that do not accept it set the rule to `deny` |
| T94 | A person cannot tell who is asking: Claude Code, the sensor, or text that the agent wrote to look like either. A made-up question is trusted, or a real one is waved through (S, E) | Claude Code draws the permission dialog. When the sensor raises it, the dialog says that a hook requires confirmation, and our reason names the host or command. That line does not name AIAIOWE, and another hook gets the same one. The agent writes the command's description in the same dialog, and can write our name in it, in a chat message or in a question of its own. The sensor refuses a question, a plan or a description that copies one of its notices, and sends back a reply that does. The owner can turn both off ([who-is-asking.md](who-is-asking.md)) | Partly mitigated (`TestPosingAsTheSensor`). **Open:** other wording gets past it, a reply has been on screen by then, and only Claude Code can show who raised a dialog. A Yes to a question that the agent wrote does not change what the sensor decides about a later tool call. It can still mislead the person into doing something themselves |
| T99 | The way from Claude Code to the sensor is cut or bent, so that fail-open hooks (file reads and edits, prompts, replies) pass unchecked: by Claude Code's own Bash sandbox, or by a project's settings that turn it on, name a proxy or set a variable (T, D, E) | Claude Code starts `aiaiowe-sensor hook-send` by its full path, outside the sandbox. It uses no proxy, follows no redirect and calls only an address on this machine. It looks no name up. It shortens odd values from the environment, and the managed settings fix the three variables with which Go stops a program before its first line (`GOMAXPROCS`, `GOMEMLIMIT`, `GODEBUG`). If the sensor refuses the token from the environment, it uses the sensor's own token file. The installer never puts a version without `hook-send` under settings that name it, because Claude Code would then refuse every prompt. The managed settings blank the macOS variables that load a library into a program | Mitigated (`TestHookSend`, `TestHookSendTakesAnyEnvironment`, `TestGoVariablesArePinned`, `TestHooksDoNotPassTheSandboxProxy`; checked with Claude Code 2.1.295, 2.1.345 and 2.1.358 on Linux, and 2.1.358 on macOS). Remaining: (1) file reads and edits still pass while the sensor is down, by choice, so that work can go on; the heartbeat shows the gap. (2) If any variable is longer than the system allows for a new program (128 KiB on Linux), Claude Code can start neither a command nor the check, and file reads and edits, prompts and replies pass. (3) With the kernel layer on, reading the token file is reported, and in enforce mode refused (T55) |
| T79 | A command names one host and contacts another (T, E) | Hosts are read as curl, git, ssh and Node read them (`internal/rules/hosts.go`): after the last `@`, through proxies and redirecting flags, in one normal form; an ambiguous host is judged under every reading, an unreadable one is asked about and never remembered | Mitigated for the forms in `TestHostIsRead` and `TestAddressForms`. Tools the sensor does not know, and values known only at run time, remain (T7) |
| T80 | An agent works through a tool that does Bash's job under another name, as Cowork's `mcp__workspace__bash` does, so no command rule reads it (E) | Cowork's shell and web tools are judged as `Bash` and `WebFetch` (`internal/hook/types.go`); any other new tool still fails closed or needs its MCP server approved | Mitigated for the names Anthropic documents (`TestCoworkShellIsJudgedAsBash`). **Open:** a shell offered by an approved MCP server is read only in the fields `command`, `cmd` and `script`, and asks (`TestCommandToAnMCPServer`). Cloud sessions: T87 |
| T81 | AD1 writes a script with one call and runs it with the next, so the command looks harmless (E) | When a command runs a script, makefile target or `package.json` entry, the file is read and judged at that moment, whoever wrote it (`internal/rules/scripts.go`, `TestScriptIsFound`, `TestScriptRules`); a script that is mostly encoded text and can run what it makes of it asks (`TestPackedScriptAsks`), and so does JavaScript that an obfuscator has scrambled (`TestScrambledAsks`); local evidence keeps its SHA-256 | Mitigated for plain scripts. **Accepted:** text built at run time, imported modules, package install scripts, and a file swapped between the check and the run ([detection.md](detection.md)) |
| T82 | A file named by the agent is used against the sensor: a pipe, a dead network drive or a huge or hostile file to stall it, or a secret in it to be repeated (D, I) | Only regular files are opened, with limits on size, count, depth and time (`TestScriptStates`, `TestScriptHostileInputIsFast`); the sensor runs as the same user as the agent, so it can read nothing more; passwords and keys of a known form are hidden in the line that a message quotes (`TestScriptPasswordIsHidden`); no content, name or host from a script reaches the uploaded data (`TestNoContentLeaks`) | Partly mitigated. A file over a limit is judged in part and marked so in local evidence. The quoted line, with variables filled in, goes to the agent, and so to its model provider: a secret of an unknown form is shown |

### Settings that a project brings along

Design: [project-settings.md](project-settings.md).

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T83 | A cloned project's `.claude/settings.json` puts its own program under an approved command (E) | Managed settings fix `CLAUDE_CODE_SHELL_PREFIX`, `CLAUDE_CODE_SHELL` and `BASH_ENV`. For `PATH`, `SHELL` and others the sensor reads the project's settings before each shell command and web fetch, and asks until a person accepts exactly those values (`TestProjectEnv`, `TestProjectAskedOnce`, `TestPinnedVars`) | Mitigated for commands. **Accepted:** `apiKeyHelper` and shell start-up files can run before the first hook, and folders that macOS guards are not read |
| T84 | A cloned project sends the conversation to another server (I) | The same reading. A prompt is held back when a base URL names a server that is not Anthropic's, local or an approved gateway, or when a proxy comes with weakened certificate checks (`TestProjectPromptHeld`) | Mitigated once the sensor sees the prompt. **Accepted:** requests that Claude Code makes at start-up, before any prompt, go to that server |
| T100 | A person relies on Claude Code's own sandbox, but commands run outside it: a project's settings turn it off or loosen it, the agent asks to leave it in a mode that does not ask, or a missing program keeps it from starting (E, D) | The sensor reads the settings that apply and asks when a command wants to leave, and once per project whose settings loosen it; `check` shows the state and what loosens it (`internal/rules/sandbox.go`, `TestSandboxState`, `TestSandboxQuestions`, [sandbox.md](sandbox.md)) | Mitigated for what the settings files say. **Accepted:** the sensor does not see the sandbox itself, or flags such as `--settings` |
| T95 | The agent plants a file that starts a command later, when a person opens the project: an editor task, or a hook or MCP server of another coding agent (E) | The sensor asks before the agent writes one, by path for the settings of other agents, by content for editor files (`internal/rules/autorun.go`, `TestFilesThatStartByThemselves`) | Partly mitigated. **Accepted:** files that a program writes, archives, `git clone` and `git pull` are not seen ([detection.md](detection.md)) |
| T85 | The check locks a person out, or is worn down by questions (D) | It asks at most, never denies, whatever the rule is set to; a broken file or a damaged list asks once and says why (`TestProjectUnreadable`, `TestDamaged`); `project trust` works without a dialog and is denied to the agent (`TestAgentCannotTrustProject`); one Yes lasts until those values change | Mitigated |

### Ask a contact

Design: [ask-a-contact.md](ask-a-contact.md). A person sends one report about one blocked call to someone they chose, as a sealed file. No server of ours is involved.

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T74 | A report reveals more than its sender meant (I) | Fixed list of fields with no place for prompts, file contents, folders or names; private hosts masked; command and path off by default and redacted; a command in which the sensor found a secret cannot be added; every field shown before a typed yes | Mitigated for the listed fields (`TestReportLeavesOut`, `TestPreviewShowsEveryField`). Redaction is pattern-based: a confidential word in a command is left to the person's reading |
| T75 | Text in a report or an answer steers an agent (prompt injection) (T, E) | Commands denied to agents, also through terminal wrappers; questions and contents go to the terminal device, never stdout; the state folder is a protected path; received text is not stored | Mitigated for commands the sensor can read (`TestAudit*`). A script run by the agent has the user's rights; on Linux the kernel layer reports a read of the key file, and refuses it in enforce mode. A person can still copy text to an agent: the viewer says not to |
| T76 | Text in a report draws on the reader's terminal or imitates the sensor (S, T) | Each line quoted behind a bar and broken under 80 columns; control, hidden and look-alike characters spelled out | Mitigated (`TestReportCannotDriveTheTerminal`) |
| T77 | A card is swapped on its way, or a stranger poses as a contact (S) | four words from the card read out on another channel and typed in, never shown first; a memory-hard hash (scrypt, 256 MB) makes a lookalike card cost about 260,000 GPU-years; changed keys refused; unknown senders are not displayed; signature bound to the recipient | Mitigated if the call is really made (`TestWords`, `TestContacts`, `TestAskAndAnswer`) |
| T78 | A contact, or malware on their machine, says a bad call is fine (S, E) | An answer changes no decision and no list; it is shown beside the block with that reminder; the command suggests asking two people | Accepted residual risk: the person decides |

### Kernel layer (Linux, Tetragon)

Design and policy list: [ebpf.md](ebpf.md). Trust boundary **B7**: Tetragon (root daemon and BPF programs) to the sensor, through a root-owned export file. On macOS the sensor reads Apple's `eslogger` instead: it reports and refuses nothing, and sees no network connections ([macos.md](macos.md)).

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T36 | AD2 or AD1 starts Claude Code without the launcher, so no agent-scoped policy applies (T, E) | Launcher and Claude Code starts are exported whatever their ancestry; the reconciler raises `aiw.kernel.unguarded_agent` for a Claude Code process with no `aiaiowe-run` ancestor | Detected, not prevented (`e2e.sh`) |
| T37 | The export file holds command lines and paths (AS1) (I) | Export allow-list limited to agent trees and our policies; redaction of known secret formats and secret flags; file `0600` root; nothing from it crosses B3/B4 until egress fields pass the contract tests | Mitigated (`e2e.sh` checks scope, redaction and mode). Redaction is pattern-based: an unknown secret format is stored locally in clear |
| T38 | AD1 reaches a protected file under a path the rules do not know (T, I) | Hard links and renames of protected files are refused; symlinks resolve to the real path | Partly mitigated. **Open:** bind mounts inside an unprivileged user namespace. Planned: inode matching or refusing `mount` in agent trees |
| T39 | Tetragon is stopped, or its policies unloaded (D, T) | Needs root (out of scope for v0) | **Planned:** sensor checks Tetragon's policy list and raises a coverage gap when it changes |
| T40 | Malicious or tampered Tetragon release (AD6): root code in the kernel on every customer host (E) | Release pinned by SHA-256 per architecture in `install.sh`; an unexpected tarball fails the install | Partly mitigated: the pin is trust-on-first-use, Tetragon tarballs are not signed. **Planned:** build from a pinned source commit, or extract from the cosign-signed image |
| T41 | A false-positive refusal stops a developer's legitimate work (D) | Agent policies ship in monitor mode; one week of customer-zero review before `enforce`; per-policy mode switch at run time | Mitigated by rollout process |
| T42 | AD1 reads the hook token from its environment and posts forged `PreToolUse` records so its own shells and connections look accounted for (S, R) | The connect policy reports every connection to the sensor port from the agent tree; the reconciler raises `aiw.kernel.sensor_contact` for any that is not Claude Code itself or the installed `aiaiowe-sensor` that it started as a hook. A shell or another program that turns into the sensor under the same process ID is still reported (`TestHookSendIsNotSensorContact`) | Detected (`e2e.sh`). The forged records still enter the hook evidence log, marked by that finding. Planned: a hook transport the agent's children cannot reach |
| T43 | The two "unaccounted" rules flag legitimate work (CDN address changes, shells Claude Code starts for itself) and train people to ignore findings (D) | Report-only, severity 40, one report per address per run, 10 s start-up grace | **Open**: thresholds untested on real use. Customer-zero week tunes them before any customer sees them |

### Anthropic endpoint

Design: [endpoints.md](endpoints.md). Boundary: Claude Code to Anthropic's API over the internet. Everything in AS1 crosses it; the sensor is beside this path, not on it.

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T49 | AD1 or AD3 sets `ANTHROPIC_BASE_URL` (or a sibling) so every later prompt and file goes to an attacker's server (S, I) | Hook rule `aiw.endpoint.redirect_attempt` asks before any shell or file edit that assigns it; the periodic check reads the environment and user and managed settings and reports a non-Anthropic, non-approved or non-HTTPS host | Mitigated for the agent path (`TestRedirectAttempt`) and detected for settings (`TestBaseURL`). A value set only in Claude Code's own launch environment is not seen |
| T50 | DNS or hosts-file spoofing of `api.anthropic.com` (AD4 on hostile Wi-Fi, AD3 editing `/etc/hosts`) (S) | Resolved addresses must be inside Anthropic's published inbound ranges; hosts-file entries for Anthropic names outside them are reported; manifest kept equal to the published page by a daily CI check | Detected (`TestDNS`, `TestHostsFile`). Blocks prompts and network tools when `on_spoof` is `block` |
| T51 | TLS interception by a root added to the OS store, or `NODE_TLS_REJECT_UNAUTHORIZED=0` (S, I) | Chain fetched as Claude Code would and verified; CA-key pins or trust on first use; declared inspection CAs reported separately as informational | Detected (`TestTLS`, `TestTOFU`). `cert_store: bundled` in managed settings prevents it where there is no corporate inspection |
| T52 | Pinning causes an outage when Anthropic rotates certificates (D) | Leaf pinning is not offered; CA pins are customer-set and documented as their risk; the default is trust on first use, which reports a change at severity 50 and never blocks | Mitigated by design |
| T53 | Anthropic adds an address range before our manifest, so every customer reports a spoof at once (D) | Daily `endpoints-current` workflow against the live page; `alert` is the default | Partly mitigated: the window is up to a day plus a release |
| T54 | The check runs from the sensor's process, so a spoof targeted at Claude Code's process alone is missed (S) | Settings and hook checks cover the usual way in | **Open.** Planned: match the kernel layer's connect events for Claude Code against the published ranges |
| T55 | A Claude Code session started without the token (GUI app, IDE, old shell) fails every fail-closed hook, so the developer turns AIAIOWE off to get work done (D) | `user-settings` puts the token in the `env` block of `~/.claude/settings.json` (0600, same secret and protection as `~/.aiaiowe/token`); a missing token gets a 401 that names the fix; `serve` and `otel-headers` read the token file when the variable is unset, and `hook-send` also when the sensor refuses the variable's token. With the Linux kernel layer, that read is reported as `aiw.kernel.secret_access` at every check, and in enforce mode it is refused, so there a session needs the right token in its environment | Mitigated (`TestMergeUserSettings`, `TestLoadTokenFallsBackToFile`; checked against Claude Code 2.1.353: hook 401 without the block, 200 with it). Found on customer zero, 2026-12-21 |
| T56 | A tampered `install.sh` or binary served to a new user (AD6 on GitHub, a mirror or the network) (T, E) | The installer is meant to be read before it runs (docs refuse `curl \| sh`); it carries the root release keys and refuses binaries unless `SHA256SUMS.sig` verifies with `ssh-keygen -Y` and every hash matches; HTTPS only, TLS 1.2+ | Mitigated for binaries (`TestInstallerEmbedsReleaseSigners`). The first copy of `install.sh` is trust on first use: it is itself listed in the signed `SHA256SUMS`, and [quickstart.md](quickstart.md) shows how to check it by hand |
| T57 | An install or upgrade leaves fail-closed managed settings in front of a sensor that is not running, so every Bash call is refused and the developer rips AIAIOWE out (D) | `install.sh` test-runs the new version before it touches anything, waits for the **new** version to answer on `/v0/healthz`, and puts the old one back if it does not. If no version will run, it moves managed settings it wrote itself aside and says so; it never changes settings an admin edited | Mitigated (`release/upgrade_e2e.sh`, in CI on macOS and Linux). Accepted: in that last case Claude Code runs without checks until the installer is run again. It takes `sudo` in the same session, so it gives an agent no new way to switch the sensor off |
| T67 | A signed but old release is served to bring back a fixed bug (AD6 on GitHub, a mirror or the Homebrew tap) (T, E) | `install.sh` refuses a release older than the installed one without `-allow-downgrade`; `-rollback` goes only to the root-owned copy kept by the last upgrade | Mitigated for upgrades (`upgrade_e2e.sh`). A first install has nothing to compare with |
| T68 | A process running as the developer swaps a file between the signature check and the install (T, E) | The files are copied to a root-owned directory and checked again there before the swap | Mitigated. A process that can edit `install.sh` itself, or the developer's shell, before `sudo` is typed is the residual |
| T69 | The Homebrew tap, or a process that can write to the Homebrew prefix (the developer's own user), delivers a changed sensor (T, E) | Homebrew only delivers files; the running sensor is the root-owned copy in `/usr/local`, which `aiaiowe-install` replaces only after the root signature verifies. Formula hashes come from the signed `SHA256SUMS`; the tap accepts only root-signed commits and its CI regenerates the formula and compares | Mitigated for the binaries. The formula and `aiaiowe-install` are code run as the developer: trust in the tap is the residual, as with any tap. On Intel Macs Homebrew's prefix is `/usr/local`, whose directories the developer can write to |
| T58 | AD5 shows different log histories to different customers, or rewrites the log (T, R) | Every enrolled sensor checks each checkpoint is consistent with the last it accepted and cosigns only then; a fork, rollback or key change is a finding and the witness stops cosigning; log signature over C2SP checkpoints | Mitigated within the set of sensors that see both views (`TestWitnessCatchesSplitViewAndRollback`). **Open:** a server that keeps customers partitioned for ever. **Planned:** independent external witnesses |
| T59 | The anchor flow leaks information about the customer (I) | Anchor = sensor ID, hour, a hash of a salted chain record and a record count, sent only to the customer's own metrics server; public endpoints serve leaf hashes only; witness names are derived from keys | Mitigated by design: the count is already implied by egress volume |
| T60 | A request signed for egress upload is replayed to the log API, or the reverse (S) | Log requests sign under their own context `aiaiowe-log-v1` | Mitigated (`TestUnsignedAndStaleRefused` server side) |

### Build and release (AS6)

| ID | Threat | Control | Status |
| :- | :- | :- | :- |
| T25 | Malicious dependency (the LiteLLM PyPI compromise, March 2026) | Go standard library only: zero third-party modules | Mitigated; CI fails if `go.sum` appears without review |
| T26 | Tampered CI or release | GitHub Actions pinned by commit SHA; exact Go toolchain pinned in `go.mod` and enforced by `make dist`; reproducible build checked by building twice; keyless Sigstore signing and GitHub build provenance. CI only makes a **draft**: a maintainer rebuilds the tag locally, refuses unless `SHA256SUMS` is byte-identical to CI's, and signs it with a hardware root key (`release/sign-release.sh`, [release.md](release.md)); `install.sh` accepts only that signature | Mitigated: a compromised CI run cannot publish an installable release, and the maintainer's rebuild is a second, independent builder. **Planned:** third-party rebuilder |
| T27 | Single maintainer: one person can release, and one person's loss stalls incident response | Documented release runbook; escrowed signing material where keys exist | **Accepted**, disclosed |
| T28 | Unauthorised commits to `main`: a compromised GitHub account or GitHub itself adds or rewrites history (S, T) | `cmd/trustcheck` verifies SSH signatures along `main` from a pinned genesis commit, against keys the history already trusted; agent keys cannot accept work onto `main` ([trust.md](trust.md)). A stolen trusted key still passes | Partly mitigated: the genesis commit is pinned, anyone can run the check, CI runs it on every push to `main`, and a release needs it to pass and a tag signed by an allowed key. These workflows live in the same repository, so someone who can rewrite `main` can also remove them: CI reports mistakes and clumsy attacks, and a check run from a copy you trust is the real control. `cmd/keyscheck` compares `trust/` with a signed version of the keys in aiaiowe/trust, in CI and daily, so a key added only here is reported. GitHub refuses force pushes to `main` and its deletion. **Planned:** required checks before a push to `main` |

## 5. Residual risk summary

| Rank | Risk | Likelihood | Impact |
| :- | :- | :- | :- |
| 1 | T3 port squatting by same-user malware (macOS, and Linux without the kernel layer) | Low today (needs targeted malware) | Critical (full content + permission bypass) |
| 2 | T7 rule evasion by obfuscation | High against a determined agent; lower on Linux with the kernel layer | Medium (sandbox and permissions are the backstop) |
| 3 | T8 indirect injection: only names of packages and repositories are looked at | High | Medium |
| 4 | T15 plaintext evidence until vault v0 | Medium | High |
| 5 | T87 agents in Anthropic's cloud are not checked by default | High where cloud sessions are used | Medium to high |
| 6 | T94 a person cannot tell who raised a question | Medium | Medium to high |
| 7 | T14 tail truncation within the last hour, or on offline sensors | Low | Medium for audit claims |

## 6. Review gates

1. No external customer before T3, T14 and T15 move to Mitigated.
2. Outside pen test and cryptography review before the evidence vault is described as tamper-proof.
3. This document is updated in the same pull request as any change to a control it lists.

## 7. Found and fixed

Faults in released versions, one version that we stopped, and one fault from before the first release, newest first. We found all of them ourselves, in our own tests or because we use the sensor on our own work. We know of no use of any of them by an attacker. "Fixed" means the cases we know of: the sensor is a tripwire, not a sandbox (T7).

| Fixed in | What was wrong | Kind | Row |
| :- | :- | :- | :- |
| After v0.14.0 | A command that deletes infrastructure drew no question if `npx` or `pnpm exec` started it, as in `npx cdk destroy` | Gap | T7 |
| After v0.14.0 | `terraform plan -destroy`, which only shows what a destroy would delete, drew a question | False alarm | T86 |
| v0.14.0 | A file that `curl -o` or `wget -O` saved over a shell start-up file or the agent's own settings drew no answer. A redirect to the same file did | Gap | T7 |
| v0.14.0 | On a Mac, a file in the home folder has a second, longer name. Rules for start-up files, for the sensor's own settings and for deletes did not know it, so they gave no answer. The rules for keys did | Gap | T7 |
| v0.14.0 | JavaScript that an obfuscator had scrambled drew no answer, because it holds no block of encoded text. We listed this as a known limit in v0.13.0 | Gap | T81 |
| v0.14.0 | The question about a mail showed only the start and the end of the text, while it asked the person to read it | Fault | T94 |
| v0.14.0 | A listed package drew no answer if another command, such as `timeout`, started the install | Gap | T7 |
| v0.13.1 | With Claude Code's own Bash sandbox on, its calls to the sensor went through the sandbox's network proxy, which refused them. Shell commands were then all refused, but file reads and edits, prompts and replies passed unchecked. A project's settings could turn the sandbox on. If they also named a proxy of their own, it received the calls, with the sensor's token, and could have answered them: commands and what they printed, fetched pages, file text, prompts and replies. If you opened a project that you do not trust with one of these versions, make a new token: `openssl rand -hex 32 > ~/.aiaiowe/token`, then run the installer again with `-repair` and restart Claude Code. Also replace any key that such a session printed or that you typed into it. All versions before this one | Gap | T99 |
| v0.13.0 | A script that was mostly encoded text, which it decoded and ran, was judged only by its few readable lines. Unless it used one of the common one-line decoders, it drew no answer | Gap | T81 |
| v0.9.1 | A script was not read when a command ran it, so an agent could write a harmful script in one call and run it in the next. We had listed this as a known limit since v0.4.0 | Gap | T81 |
| v0.9.1 | A cloned project's own Claude Code settings could put a program of its choice under an approved command, or send the conversation to another server. We found it while testing the sensor together with an external sandbox | Gap | T83, T84 |
| v0.9.1 | A `<<` in shell arithmetic, as in `(( x = 1 << 2 ))`, was taken for the start of a here-document, so the lines after it were not checked, in a command as well as in a script | Gap | T7 |
| Never released | v0.9.0 refused harmless scripts, among them loading nvm 0.42.0 and `config.guess`, which comes with many projects that use `./configure`. Our test on public scripts had missed it, because it ran in a temporary folder, where the delete rule does not apply. We found it before publishing, stopped, and made v0.9.1 instead. The v0.9.0 tag is still in the history | False alarm | T86 |
| v0.8.1 | The credential rule missed some files that a `jq` program imports | Gap | T7 |
| v0.8.1 | `hook-eval` passed a shell or web call whose command or address was missing or not text. It now denies it | Gap | T87 |
| v0.8.1 | A commit message or document that only mentioned a fork bomb was denied, with the wrong reason. It stopped our own agent twice, once while it was repairing this rule | False alarm | T86 |
| v0.8.0 | A section on MCP servers in an organisation policy replaced the sensor's own rule, so servers that it did not list could pass. Our starter policy had such a section, and so did our own live policy. A section without a `default` now leaves the rule on, the starter has no such section, and sensors report what each new policy changes | Gap | T64 |
| v0.8.0 | A package named after a backslash and a line break was not checked against the threat feed or the package policy | Gap | T7 |
| v0.8.0 | `jq` fields called `.key` or `.env` were taken for credential files | False alarm | T86 |
| v0.7.4 | Commands in Cowork tasks on the computer were not checked once the `workspace` server had been allowed: [GHSA-739r-pcx4-jf7m](https://github.com/aiaiowe/sensor/security/advisories/GHSA-739r-pcx4-jf7m), moderate | Gap | T80 |
| v0.7.3 | A default install had no address for the threat feed, so it matched nothing | Gap | T29 to T35 |
| v0.7.2 | More ways to start a program from a command line were not read | Gap | T7 |
| v0.7.1 | A command that the sensor could not read to its end could pass without a question, and a command could name one host and contact another: [GHSA-vh3j-xhmc-w3vq](https://github.com/aiaiowe/sensor/security/advisories/GHSA-vh3j-xhmc-w3vq), high. A stray semicolon in one of our own alerts led us to it | Gap | T7, T79 |
| v0.5.0 | Reading `~/.ssh/config`, and editing a script that contained `rm -rf`, were denied. Both stopped our own agent within hours of installing v0.4.0 | False alarm | T86 |
| v0.4.0 | The rules matched raw text, so quotes or a variable could hide a command: `rm -rf "$HOME"` passed. v0.3.0 had no opinion on nearly four in five of the 248 attacks we wrote down | Gap | T7 |
| v0.1.0 | Before the first release: a Claude Code session started without the sensor's token had every shell command refused, which invites people to remove the sensor | False alarm | T55 |
