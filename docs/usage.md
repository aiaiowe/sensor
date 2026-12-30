# Usage and cost telemetry

Status: slice A of the community edition metrics server. Owner: AIAIOWE. Last reviewed: 2026-12-21.

The sensor receives Claude Code's own OpenTelemetry export on its loopback port, keeps the numbers, drops everything else, and rolls the numbers up into one egress record per minute. Those records are what the AIAIOWE metrics server draws spend, adoption and reliability from. Prompts, responses, tool input, error text, email addresses and account IDs never leave the machine.

## How it is wired

`aiaiowe-sensor managed-settings` adds this to Claude Code's managed settings (unless the config sets `"disable_usage": true`):

| Setting | Value | Why |
| :- | :- | :- |
| `CLAUDE_CODE_ENABLE_TELEMETRY` | `1` | Turn telemetry on for every developer |
| `OTEL_METRICS_EXPORTER`, `OTEL_LOGS_EXPORTER` | `otlp` | Metrics (active time, lines, commits, PRs, edit decisions) and events (API requests and errors) |
| `OTEL_TRACES_EXPORTER` | `none` | Spans are not used |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `http/json` | The sensor parses JSON with the standard library; protobuf would need a third-party module (T25) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://127.0.0.1:47811` | The sensor itself. Claude Code appends `/v1/logs` and `/v1/metrics` |
| `OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE` | `delta` | Counters arrive as increments. Cumulative points are converted, but delta needs no state |
| `OTEL_LOG_USER_PROMPTS`, `OTEL_LOG_ASSISTANT_RESPONSES`, `OTEL_LOG_TOOL_DETAILS`, `OTEL_LOG_TOOL_CONTENT`, `OTEL_LOG_RAW_API_BODIES` | `0` | Claude Code does not serialise content at all. The sensor would drop it anyway; this is defence in depth |
| `otelHeadersHelper` | `/usr/local/bin/aiaiowe-sensor otel-headers -env AIAIOWE_SENSOR_TOKEN` | Prints the bearer header from the developer's environment, or from `~/.aiaiowe/token` when the variable is unset, so the token is never written into the world-readable managed settings file |

The OTLP endpoints share the hook endpoint's guard: loopback only, no browser `Origin`, and the same bearer token.

## What is kept

From events: `api_request` (model, query source, speed, effort, input, output, cache read and cache creation tokens, `cost_usd_micros`, duration, time to first token) and `api_error` (status code). From metrics: `active_time.total`, `lines_of_code.count`, `commit.count`, `pull_request.count`, `code_edit_tool.decision`. Every other event and attribute is ignored at decode time, including `user_prompt`, `tool_result`, `user.email`, `user.account_uuid`, `organization.id` and `error`.

Cost is Claude Code's own estimate, not an invoice.

## The rollup

Signals are summed per (UTC minute, session, model, query source, speed, effort). Durations become the minute's median. A minute closes 90 seconds after it ends (Claude Code exports metrics every 60 s). Each closed minute is:

1. appended to the local evidence log as `{"kind":"usage"}`, with the raw session ID and model name, for the customer and their auditor;
2. turned into one `kind: usage` egress record (schema v3): the model is normalised to a published Claude model ID or `other`, unknown enum values become `other`, the session ID becomes `session_hmac` in the same HMAC domain as hook calls (so usage and findings for a session join without the ID leaving), and the developer becomes `actor_hmac` from the local user name, as for hooks.

Signals with no time, or a time more than an hour from the sensor's clock, count at the current minute. At most 20,000 minutes are open at once; beyond that signals are dropped and counted (`usage_dropped`).

## Loops

The sensor counts how often an agent repeats itself. For now it only writes down what an alarm would have done: nobody is told or asked, and nothing about it leaves the machine.

| Sign | When | What the alarm would do |
| :- | :- | :- |
| `repeat` | The same call with the same input, 5 times in a row; then at 20, 40, 80 and so on | Tell the person at 5, ask from 20 on |
| `circle` | The last 30 calls were 2 to 4 different ones; then at 60, 120 and so on | Ask |
| `spend` | $10 by Claude Code's own estimate since the person's last message, then at each doubling. Needs the usage numbers, so not with `disable_usage` | Tell the person |

These start all counts again, the money too: a message that the person typed, and the person's answer to a question that Claude asked. Claude's own wake-ups and a question that nobody answered don't. An hour without a call, or an edit with one of Claude Code's edit tools, starts the counts of calls again. The edit doesn't if the sensor refused it, or if it is one of the last eight once more. Each subagent counts for itself; the money is summed for the whole session. For a shell command, its description, its time limit and spaces around it don't count as a difference.

The counts are kept in memory only: a salted hash of each of an agent's last 30 calls and 8 edits, with the session, the subagent, the times and the amount, for at most 2,000 agents. They go when the person types a message, when newer ones need the room, or when the sensor restarts. A money sign that was already reached is still written with the next usage record. The counting has no switch of its own. A sign is kept in the local evidence log, in the field `loop` of the call's own record or, for the money, of the usage record: the sign, what the alarm would do, the session, the subagent, the tool's name, the counts, the seconds and the amount. It never makes a record of its own, because the number of records is sent each hour ([transparency-log.md](transparency-log.md)) and could hint at a loop.

* **Also counted:** honest repetition, such as waiting for a build by asking again and again, or stepping through pages or a debugger. That is why the alarm is silent at first.
* **Not seen:** a loop whose commands differ a little each time, such as one that holds the time of day; one of five or more different calls, or with others mixed in; one with a new edit in each round; one that is handed to a new subagent every few calls. The money still shows these.

## Uploading

The egress spool (`egress.jsonl`) and the kernel layer's spool (`kernel-egress.jsonl`) are sent to the metrics server once the sensor is enrolled:

```sh
aiaiowe-sensor enroll -config ~/.aiaiowe/sensor.json -code ABCD-EFGH-JKLM
```

Enrolment creates `upload.key` (an Ed25519 key, `0600`), registers its public half with a single-use code from the tenant's admin page, and records the tenant ID and server URL in the config. After that, every request is a gzip batch of whole spool lines, signed over `aiaiowe-ingest-v1\n<sensor_id>\n<unix time>\n<sha256 of body>`. The server takes the tenant from the key, never from the records.

Progress is kept in `<spool>.offset` and moves only after the server accepts a batch, so nothing is lost across restarts or outages, and anyone can compare the spool with what was sent. A batch the server rejects as malformed (400, 413, 422) is skipped and counted (`upload_rejected`); a refused key (401, 403) stops uploading until re-enrolment; anything else retries with backoff up to 5 minutes.

For hashes to match across a tenant's machines (one developer on two laptops, one new host seen by two developers), give every sensor the same HMAC key at install: `aiaiowe-sensor init -dir DIR -hmac-key FILE`. The key still never leaves the customer.
