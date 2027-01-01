# AIAIOWE data schema

Status: draft. Owner: AIAIOWE. Last reviewed: 2026-12-21.

AIAIOWE handles data at three tiers. Each tier has one rule about where it may go.

| Tier | What it holds | Where it lives | May leave the customer boundary? |
| :- | :- | :- | :- |
| 1. Evidence | Full hook input (prompt, command, file paths, tool input), rule hits, decision; path, size and SHA-256 of script files a command ran, never their text; the names of packages and repositories that [only text from outside](command-origin.md) had named, and where they were read, never that text (`outside`); for a call to an MCP server, its addresses that the session did not get from you, and where the session met them, such as another server or `a web page of HOST`, and the servers whose text it holds, never that text ([mcp-servers.md](mcp-servers.md)) (`passed`); a person's yes to a question (`approval`, `answers`: what it was about, session, subagent, tool call, permission mode, how Claude Code was started); old base images and package lists that the agent was challenged about, with its reason (`challenges`); the sensor version that decided (`sensor_version`); signs that an agent repeats itself (`loop`, [usage.md](usage.md#loops)): counts, times and an amount with the session, subagent and tool name, never the call's input; your marks from `review` (record hash and number, answer, time) | `evidence.jsonl`, and `verdicts.jsonl` for the marks, on the developer's machine | **Never in plaintext.** Later sealed under 2-of-3 threshold keys; only hashes are anchored publicly |
| 2. Egress | Derived features: enums, counts, buckets, keyed hashes | `egress.jsonl` spool, then the AIAIOWE SaaS | Yes. This is the published egress contract |
| 3. SIEM | Egress features + static rule text; optionally host and user name | The customer's SIEM | Customer's choice. Raw content is never exported, because many SIEMs are hosted |

## 1. Evidence record (local only)

One JSON object per line, append-only, file mode `0600`.

| Field | Type | Notes |
| :- | :- | :- |
| `seq` | uint64 | Starts at 1, no gaps |
| `time` | RFC 3339 nano, UTC | |
| `prev_hash` | hex64 | `hash` of the previous record; 64 zeros for the first |
| `salt` | hex32 | 128 random bits, so the hash can't be used to confirm guessed content |
| `body` | object | `kind` (`hook`, `reply`, `coverage_gap` and others), `input` (the raw hook JSON; for `reply` only the session ID, the hook event and the tool name), `hits`, `decision`, `reply` (why words for the person were sent back or refused, and the size in bytes of what was read, or, for a refused question, plan or command, of the lines that matched; never the text), `dest_hosts`, `outside` (the names behind an `aiw.bash.command_origin` hit, and where each was read), `sandbox` (what the settings say about Claude Code's own sandbox, and the file that turns it on or off; `left`: the command asked to run outside it; `loosened`: which kinds of settings loosen it), `latency_us`, `actor`, `gap`, `loop` (signs that an agent repeats itself, [usage.md](usage.md#loops); also in a `usage` record) |
| `hash` | hex64 | SHA-256 over length-prefixed `"aiaiowe.evidence.v0"`, `seq`, `time`, `prev_hash`, `salt`, `body` |

`aiaiowe-sensor verify-evidence FILE` checks every link. Editing, deleting or reordering a record breaks the chain. Removing records from the end is not detected by the chain alone; hourly Merkle anchoring (evidence vault v0) closes that gap.

## 2. Egress event (leaves the boundary)

Machine-readable contract: [`schema/egress-event.v9.json`](../schema/egress-event.v9.json) (JSON Schema 2020-12, `additionalProperties: false`).

| Field | Type | Why it is safe to send |
| :- | :- | :- |
| `schema_version` | const | |
| `event_id` | UUIDv4 | Random, not derived from content |
| `tenant_id`, `sensor_id` | opaque id | Assigned at `init` |
| `sensor_version` | semver | Ties events to a published build |
| `time` | UTC, whole seconds | Sub-second timing dropped |
| `kind` | enum | `tool_call`, `prompt`, `coverage_gap`, `sensor_start`, `kernel_event`, `usage`, `endpoint_check` |
| `hook_event` | enum | `PreToolUse`, `UserPromptSubmit` |
| `tool_name` | enum | Published Claude Code tool names only. MCP tools become `mcp`; anything else becomes `other` |
| `tool_class` | enum | `shell`, `web_fetch`, `web_search`, `mcp`, `file_read`, `file_write`, `agent`, `other` |
| `mcp_server_hmac` | hex64 | Keyed hash of the MCP server name |
| `permission_mode` | enum | Claude Code permission mode |
| `subagent` | bool | |
| `decision` | enum | `none` (no opinion), `ask`, `deny`, `block` |
| `rule_ids` | enum list, ≤16 | Published rule IDs only, the strictest first if there are more |
| `risk_score` | 0–100 | Highest severity of the rules that matched |
| `input_size_bucket` | 0–40 | `ceil(log2(bytes))`: exact sizes not sent |
| `dest_host_hmacs` | hex64 list, ≤16 | Keyed hashes of network destinations (host names, or a pattern such as `*.a.example` that a command asks the sandbox to open; for `kernel_event`, the IP address; for `endpoint_check`, the Anthropic host checked). 16 can stand for more: the hosts that drew a question come first |
| `session_hmac`, `actor_hmac` | hex64 | Keyed hashes of session ID and local user (for `kernel_event`, `session_hmac` hashes the launcher run ID) |
| `prompt_blocking` | bool | Whether the org has opted in |
| `latency_us` | int | Decision latency, for the p99 SLO |
| `gap_seconds` | int | Coverage-gap length |
| `evidence_hash` | hex64 | Links a finding to its sealed local record |
| `sandbox` | enum | `tool_class` `shell` only, as the next two. What the settings say about Claude Code's own sandbox: `on`, `off`, `cannot_start`, `unknown` ([sandbox.md](sandbox.md)) |
| `sandbox_left` | bool | The command asked to run outside it, and it is on, or nobody can tell, which includes `cannot_start`. False if the sandbox is off or lets nothing leave |
| `sandbox_loosened` | enum list, ≤8 | Which kinds of settings loosen it: `excluded_commands`, `write_paths`, `network`, `weaker_mode`, each with `_by_project` added when a file in the project's folder did it. Never a command, path, host or project name |
| `model` | pattern | `usage` only. A published Claude model ID (`claude-opus-5-5`), with cloud prefixes, dates and context suffixes removed, or `other` |
| `query_source`, `speed`, `effort` | enum | `usage` only. Claude Code's own values; `query_source` is folded to the five values Claude Code documents (`main`, `subagent`, `auxiliary`, `plugin_model_complete`, `plugin_model_classify`), and anything unknown becomes `other` |
| `requests`, `api_errors`, `rate_limited`, `tokens_in`, `tokens_out`, `tokens_cache_read`, `tokens_cache_write`, `cost_usd_micros`, `duration_ms_p50`, `ttft_ms_p50`, `active_seconds_user`, `active_seconds_cli`, `lines_added`, `lines_removed`, `commits`, `prs`, `edits_accepted`, `edits_rejected` | int, 0 to 2^40 | `usage` only. Sums for one minute (medians for the two `_p50` fields). Counts reveal volume, not content. See [usage.md](usage.md) |

### Why keyed hashes

Plain SHA-256 of a hostname or user name can be reversed by hashing a dictionary of likely values. Every identifier is HMAC-SHA256 under a 256-bit key that `init` generates on the customer's machine and that never leaves it. AIAIOWE can count distinct hosts and spot a new one per tenant; it cannot learn which host. Cross-tenant matching (the threat network, Phase 3) will use an oblivious PRF, not these hashes.

### How the contract is enforced

1. **Type:** `features.Event` has no free-text field. Every string field carries a validator tag.
2. **Runtime:** `Event.Validate()` runs on every record. A failing record is dropped and counted (`egress_drops`), never sent.
3. **CI:** `TestEgressFieldsAllValidated` fails if a field is added without a validator. `TestNoContentLeaks` pushes canary secrets, hostnames, paths and prompts through the real rules engine and extractor and fails if any canary reaches the wire. `TestPublishedSchemaMatchesCode` fails if the JSON Schema and the Go type drift apart.

## 2a. Transparency-log anchor (leaves the boundary, hourly)

Separate from the egress contract, enrolled sensors send one anchor per
hour to the metrics server's transparency log: `sensor`, `hour`, `head`
(the hash of the last evidence record, which is salted) and `seq` (the
record count). Nothing else. Format and reasoning:
[transparency-log.md](transparency-log.md).

## 2b. Weekly count (leaves the boundary, once a week)

Also separate from the egress contract, and sent by sensors without an account
too, if the person said yes to the installer's list or the installer was run
with `-count`: `v` (version), `os`,
`arch` and `age` (four steps). No name, ID or hash. Exact values, timing and
the off switch: [count.md](count.md).

## 3. SIEM export

* **CEF over syslog:** RFC 5424 framing; UDP, TCP or TLS (RFC 6587 octet counting on streams). Facility `local4`. `signatureId` is the highest-severity rule ID. Extension keys: `rt`, `act`, `externalId`, `cs1` rule IDs, `cs2` tool, `cs3` tool class, `cs4` session HMAC, `cs5` evidence hash, `cn1` risk score, `cn2` latency, `cn3` gap seconds, `msg` static rule text. `dhost` (the first host that has the form of a name or an IP address; where a command could not be read to its end, this can be a word from it, such as a file name) and `suser` only with `include_local_context`.
* **OCSF JSON:** Detection Finding, `class_uid` 2004, `type_uid` 200401, OCSF 1.3. `severity_id` from risk score (≥80 critical, ≥60 high, ≥40 medium, ≥20 low). `action_id` 1 allowed, 2 denied, 99 escalated. The full egress record sits in `unmapped`.
* **Webhook:** OCSF JSON over HTTPS. Header `X-AIAIOWE-Signature: sha256=HEX(HMAC-SHA256(secret, timestamp + "." + body))`, `X-AIAIOWE-Timestamp` in Unix seconds. Receivers should reject timestamps older than 5 minutes.

By default only findings (a rule matched), coverage gaps and sensor starts are exported. `export_all` sends every event.

## Change control

A change to the egress contract is a breaking change to a public promise. It needs a new `schema_version`, a changelog entry, and an update to the JSON Schema, this document and `Validate()` in the same commit. CI enforces the last three.

## Changelog

| Version | Date | Change |
| :- | :- | :- |
| `aiaiowe.egress.v9` | 2026-12-29 | Two rule IDs, `aiw.secret.in_push` for keys in what a git push sends ([push-secrets.md](push-secrets.md)) and `aiw.bash.command_origin` for downloads that only text from outside named ([command-origin.md](command-origin.md)). No new fields. The key, the file, the commit, the text, the package and the address are not in it. Kept: v8 at [`schema/egress-event.v8.json`](../schema/egress-event.v8.json). |
| `aiaiowe.egress.v8` | 2026-12-28 | One rule ID, `aiw.egress.git_owner`, for code that goes to a new owner ([git-owners.md](git-owners.md)). No new fields. The owner, the address and the approved owners are not in it. Kept: v7 at [`schema/egress-event.v7.json`](../schema/egress-event.v7.json). |
| `aiaiowe.egress.v7` | 2026-12-26 | Three fields for shell calls, `sandbox`, `sandbox_left` and `sandbox_loosened`, and two rule IDs, `aiw.sandbox.leave` and `aiw.sandbox.project`, for Claude Code's own sandbox ([sandbox.md](sandbox.md)). Enums and a bool. The settings behind them, and their values, stay on the machine. One more rule ID, `aiw.bash.live_change`, for commands that change something live ([live-changes.md](live-changes.md)). The command, its target and the names of test targets stay on the machine. Kept: v6 at [`schema/egress-event.v6.json`](../schema/egress-event.v6.json). |
| `aiaiowe.egress.v6` | 2026-12-21 | Eleven rule IDs for the attack-surface audit ([detection.md](detection.md)): four more `aiw.bash.*`, `aiw.egress.file_upload`, `aiw.secret.command`, three `aiw.host.*` and two `aiw.guard.*`. No new fields. Kept: v5 at [`schema/egress-event.v5.json`](../schema/egress-event.v5.json). |
| `aiaiowe.egress.v5` | 2026-12-21 | Four rule IDs `aiw.policy.*` for the organisation policy ([policy.md](policy.md)). No new fields. The package or MCP server behind a hit stays in local evidence. Kept: v4 at [`schema/egress-event.v4.json`](../schema/egress-event.v4.json). |
| `aiaiowe.egress.v4` | 2026-12-21 | Kind `endpoint_check` and nine rule IDs `aiw.endpoint.*` for Anthropic endpoint spoofing checks ([endpoints.md](endpoints.md)). No new fields. The address, certificate issuer and file behind a finding stay in local evidence; the host leaves only as an HMAC. Kept: v3 at [`schema/egress-event.v3.json`](../schema/egress-event.v3.json). |
| `aiaiowe.egress.v3` | 2026-12-21 | Kind `usage`: one-minute rollups of Claude Code's OpenTelemetry usage (model, tokens, estimated cost, errors, active time, lines, commits, PRs, edit decisions), 22 new fields, all enums, a model pattern or bounded integers, valid on `usage` only ([usage.md](usage.md)). Kept: v2 at [`schema/egress-event.v2.json`](../schema/egress-event.v2.json). |
| `aiaiowe.egress.v2` | 2026-12-20 | Kind `kernel_event` and nine rule IDs `aiw.kernel.*` for kernel-layer findings ([ebpf.md](ebpf.md)). No new fields. Paths, binaries, commands and addresses behind a finding stay in the local kernel evidence log; a destination IP leaves only as an HMAC. |
| `aiaiowe.egress.v1` | 2026-12-19 | Two rule IDs added to `rule_ids`: `aiw.intel.dest` and `aiw.intel.package` (threat-intel feed matches, see [intel.md](intel.md)). No new fields. The indicator IDs behind a match stay in local evidence. Kept at [`schema/egress-event.v1.json`](../schema/egress-event.v1.json). |
| `aiaiowe.egress.v0` | 2026-12-19 | First published contract. Kept at [`schema/egress-event.v0.json`](../schema/egress-event.v0.json). |
