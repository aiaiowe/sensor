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

## Uploading

The egress spool (`egress.jsonl`) and the kernel layer's spool (`kernel-egress.jsonl`) are sent to the metrics server once the sensor is enrolled:

```sh
aiaiowe-sensor enroll -config ~/.aiaiowe/sensor.json -code ABCD-EFGH-JKLM
```

Enrolment creates `upload.key` (an Ed25519 key, `0600`), registers its public half with a single-use code from the tenant's admin page, and records the tenant ID and server URL in the config. After that, every request is a gzip batch of whole spool lines, signed over `aiaiowe-ingest-v1\n<sensor_id>\n<unix time>\n<sha256 of body>`. The server takes the tenant from the key, never from the records.

Progress is kept in `<spool>.offset` and moves only after the server accepts a batch, so nothing is lost across restarts or outages, and anyone can compare the spool with what was sent. A batch the server rejects as malformed (400, 413, 422) is skipped and counted (`upload_rejected`); a refused key (401, 403) stops uploading until re-enrolment; anything else retries with backoff up to 5 minutes.

For hashes to match across a tenant's machines (one developer on two laptops, one new host seen by two developers), give every sensor the same HMAC key at install: `aiaiowe-sensor init -dir DIR -hmac-key FILE`. The key still never leaves the customer.
