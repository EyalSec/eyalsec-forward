# eyalsec-forward: es-python security events in OpenTelemetry, Datadog, Sentry, Splunk, Elastic and syslog

[![PyPI](https://img.shields.io/pypi/v/eyalsec-forward.svg)](https://pypi.org/project/eyalsec-forward/)
[![Python versions](https://img.shields.io/pypi/pyversions/eyalsec-forward.svg)](https://pypi.org/project/eyalsec-forward/)
[![CI](https://github.com/EyalSec/eyalsec-forward/actions/workflows/ci.yml/badge.svg)](https://github.com/EyalSec/eyalsec-forward/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[es-python](https://github.com/EyalSec/es-python) is runtime application self-protection (RASP) and interactive application security testing (IAST) for Python, made by [EyalSec](https://eyalsec.com). It runs your Django, Flask or FastAPI application, worker, script or test suite unchanged and reports or blocks SQL injection, command injection, insecure deserialization, path traversal and SSRF at the operation.

`eyalsec-forward` puts those events where your team already looks. It is a small open-source (MIT) daemon and CLI that reads your events from the [EyalSec API](https://eyalsec.com/docs/api-events) and forwards each one to:

| Sink | Destination | Sent as |
|---|---|---|
| [`otlp`](#opentelemetry-otlp) | OpenTelemetry Collector, Grafana Loki, Grafana Alloy, any OTLP backend | OpenTelemetry Logs over OTLP/HTTP, with semantic-convention attributes |
| [`datadog`](#datadog) | Datadog Log Management, and optionally Datadog Events | Logs HTTP intake v2, Events API v1 |
| [`sentry`](#sentry) | Sentry | one event (and issue) per finding, through `sentry-sdk` |
| [`splunk`](#splunk) | Splunk Enterprise and Splunk Cloud | HTTP Event Collector, JSON events |
| [`elastic`](#elasticsearch) | Elasticsearch, Elastic Security | `_bulk`, documents in Elastic Common Schema (ECS) |
| [`syslog`](#syslog) | rsyslog, syslog-ng, QRadar, any SIEM with a syslog input | RFC 5424 over UDP, TCP or TLS |
| [`webhook`](#webhook) | anything that accepts an HTTPS POST | JSON array or JSON lines, optionally signed |

Every event keeps what makes an es-python finding useful: the operation that was reached, where the untrusted data came from, the value, the machine, the severity, the stack trace and the file and line.

## Quick start

```bash
pip install "eyalsec-forward[all]"       # or pick extras: [otlp], [sentry]; the other sinks need none

export EYALSEC_API_KEY=es2_your_key      # Settings > API access; a read-only key is enough
export EYALSEC_FORWARD_SINKS=otlp        # one or more of: otlp,datadog,sentry,splunk,elastic,syslog,webhook
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://localhost:4318/v1/logs

eyalsec-forward test                     # send one made-up event, marked "test", to every sink
eyalsec-forward --dry-run                # print what would be sent; send nothing
eyalsec-forward                          # run: poll every 30 s and forward what is new
```

Python 3.9 to 3.14. To get an API key, sign in at [eyalsec.com](https://eyalsec.com) and open **Settings > API access** ([API keys](https://eyalsec.com/docs/api-keys)). No account yet? Sign-up is self-service at [eyalsec.com](https://eyalsec.com), and the first month is free.

## Destinations

Each block is complete: set the variables, run `eyalsec-forward`. The same settings can live in a [TOML file](#configuration) instead.

### OpenTelemetry (OTLP)

Logs over OTLP/HTTP (protobuf, `/v1/logs`), built with the official `opentelemetry-sdk` and sent by `opentelemetry-exporter-otlp-proto-http`.

```bash
pip install "eyalsec-forward[otlp]"
export EYALSEC_API_KEY=es2_your_key
export EYALSEC_FORWARD_SINKS=otlp
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://localhost:4318/v1/logs   # a Collector
# Grafana Loki directly:  http://loki:3100/otlp/v1/logs
# With a token:           export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer <token>"
eyalsec-forward
```

Each event is one LogRecord. The body is a readable line, `severity_text` is the EyalSec severity and `severity_number` follows it (critical 21, high 17, medium 13, low 10, info 9).

| Where | Attribute | Value |
|---|---|---|
| resource | `service.name` | `es-python` (or your `service_name`) |
| resource | `host.name` | the machine that reported the event |
| record | `event.name` and the EventName field | `eyalsec.security_event` |
| record | `code.file.path`, `code.line.number`, `code.function.name` | the line of your code that performed the operation |
| record | `code.stacktrace` | the stack trace at the operation |
| record | `process.command_line` | the command line of the run |
| record | `eyalsec.sink`, `eyalsec.source`, `eyalsec.value`, `eyalsec.severity`, `eyalsec.machine`, `eyalsec.count`, `eyalsec.exploit`, `eyalsec.impact`, `eyalsec.event.id` ... | the event itself |

A ready [OpenTelemetry Collector config](contrib/otel-collector/config.yaml) and a [Grafana dashboard](contrib/grafana) for Loki are in `contrib/`.

### Datadog

Logs HTTP intake, API v2 (`POST https://http-intake.logs.<site>/api/v2/logs`).

```bash
pip install eyalsec-forward
export EYALSEC_API_KEY=es2_your_key
export EYALSEC_FORWARD_SINKS=datadog
export DD_API_KEY=your_datadog_api_key
export DD_SITE=datadoghq.com             # datadoghq.eu, us3.datadoghq.com, us5.datadoghq.com, ap1.datadoghq.com ...
eyalsec-forward
```

Each log has `ddsource:es-python`, `service:es-python`, the machine as `hostname`, a `status` from the severity, tags (`severity`, `sink`, `taint_source`, `exploit`, `impact`) and the whole event under `@eyalsec`. Search `source:es-python status:error`. Set `EYALSEC_FORWARD_DATADOG_EVENTS=true` to also post each finding to the Events API v1 (`POST https://api.<site>/api/v1/events`). Datadog accepts timestamps up to 18 hours old, so pair it with a recent `--since`. Searches, facets and a monitor: [contrib/datadog](contrib/datadog).

### Sentry

One Sentry event per finding, through the official `sentry-sdk` (`capture_event`), so findings sit next to the errors of the same service.

```bash
pip install "eyalsec-forward[sentry]"
export EYALSEC_API_KEY=es2_your_key
export EYALSEC_FORWARD_SINKS=sentry
export SENTRY_DSN=https://<key>@<org>.ingest.sentry.io/<project>
eyalsec-forward
```

The `level` follows the severity (critical is `fatal`, high `error`, medium `warning`, low and info `info`). The `fingerprint` is `["eyalsec", <event id>]`, so every finding is its own issue. The Sentry `event_id` is derived from the EyalSec event, so a repeat delivery is stored once. Tags: `eyalsec.sink`, `eyalsec.source`, `eyalsec.machine`, `eyalsec.severity`, `eyalsec.exploit`, `eyalsec.impact`.

### Splunk

HTTP Event Collector, JSON event endpoint (`POST /services/collector/event`).

```bash
pip install eyalsec-forward
export EYALSEC_API_KEY=es2_your_key
export EYALSEC_FORWARD_SINKS=splunk
export SPLUNK_HEC_URL=https://splunk.example.com:8088
export SPLUNK_HEC_TOKEN=your_hec_token
export EYALSEC_FORWARD_SPLUNK_INDEX=security     # optional
eyalsec-forward
```

Events arrive with `sourcetype="eyalsec:event"`, `source="eyalsec"` and the machine as `host`. Search `sourcetype="eyalsec:event" severity IN (critical, high)`. The [TA-eyalsec add-on](contrib/splunk) maps them to the CIM Intrusion Detection data model.

### Elasticsearch

The `_bulk` API, with documents in Elastic Common Schema (ECS 8.17 field names), into the data stream `logs-eyalsec.events-default`.

```bash
pip install eyalsec-forward
export EYALSEC_API_KEY=es2_your_key
export EYALSEC_FORWARD_SINKS=elastic
export ELASTICSEARCH_URL=https://elastic.example.com:9200
export ELASTICSEARCH_API_KEY=your_encoded_api_key
eyalsec-forward
```

ECS fields are used where ECS defines one: `@timestamp`, `message`, `event.kind: alert`, `event.category: intrusion_detection`, `event.module`, `event.provider`, `event.action`, `event.severity`, `host.name`, `observer.vendor`, `observer.product`, `rule.name`, `log.level`, `vulnerability.scanner.vendor`, `vulnerability.severity`, `vulnerability.category`, `process.command_line`, `related.hosts`. The rest of the event is under `eyalsec.*`. Each document has a stable `_id`, so a repeat delivery is stored once. Install the [index template](contrib/elastic) first for the best mappings.

### Syslog

RFC 5424 messages over UDP, TCP (octet counting or newline framing, RFC 6587) or TLS (RFC 5425).

```bash
pip install eyalsec-forward
export EYALSEC_API_KEY=es2_your_key
export EYALSEC_FORWARD_SINKS=syslog
export SYSLOG_ADDRESS=siem.example.com:6514
export EYALSEC_FORWARD_SYSLOG_PROTOCOL=tls       # udp (default), tcp or tls
eyalsec-forward
```

```
<131>1 2026-12-10T08:11:59.000000Z web-01 es-python - eyalsec - {"time":"2026-12-10T08:11:59Z","severity":"high","sink":"os system",...}
```

HOSTNAME is the machine, APP-NAME the product, and the syslog severity follows the event (critical 2, high 3, medium 4, low 5, info 6). The message is the event as one line of JSON, or a readable line with `format = "text"`. Set `enterprise_id` to your IANA private enterprise number to also get the main fields as RFC 5424 structured data.

### Webhook

An HTTPS POST with the events as a JSON array (or JSON lines with `format = "ndjson"`).

```bash
pip install eyalsec-forward
export EYALSEC_API_KEY=es2_your_key
export EYALSEC_FORWARD_SINKS=webhook
export WEBHOOK_URL=https://hooks.example.com/eyalsec
export EYALSEC_FORWARD_WEBHOOK_SIGNING_SECRET=a-long-random-string   # optional
eyalsec-forward
```

With a signing secret, every request carries `X-EyalSec-Signature: sha256=<HMAC-SHA256 of the body>`, the same scheme [EyalSec event forwarding](https://eyalsec.com/docs/event-forwarding#signature) uses, so one receiver checks both.

## What an event looks like

The `webhook`, `syslog` and `splunk` sinks send this JSON, and the structured sinks attach it. The field names are those of [EyalSec event forwarding](https://eyalsec.com/docs/event-forwarding#what), so a search written for one works on the other.

```json
{
  "time": "2026-07-05T12:00:00Z",
  "id": 12345,
  "vendor": "EyalSec",
  "product": "es-python",
  "agent_kind": "python",
  "severity": "high",
  "message": "es-python high: os system from socket on web-01",
  "machine": "web-01",
  "sink": "os system",
  "source": "socket",
  "value": "'id'",
  "count": 1,
  "exploit": "unproven",
  "trace": "Traceback (most recent call last):\n  File \"/srv/app/handler.py\", line 12, in handle ...",
  "sink_code": "/srv/app/db.py:40\n> 40    cur.execute(sql)",
  "impact_tags": [{"label": "command injection", "sev": "critical"}]
}
```

## How delivery works

- **Cursor.** The forwarder asks the events API for events from a point in time (`from`), follows `next_cursor` to the last page, and keeps a watermark per sink in a small state file (`state_file`, mode 0600, written atomically).
- **At-least-once.** A sink's watermark moves only after that sink accepted the batch. If the process stops in between, the batch is sent again on the next start. Sentry and Elasticsearch store a repeat once, because each event carries a stable id.
- **Retries.** A timeout, a connection error and HTTP 408, 425, 429 and 5xx are retried with exponential backoff (about 1, 2, 4, 8 seconds, `Retry-After` honoured). Other 4xx answers are reported at once. Either way the events stay queued for the next poll.
- **Independent sinks.** One destination being down never holds back the others, and it catches up from its own watermark when it returns.
- **First run.** Forwarding starts with events that arrive from now on. `--since 2026-12-01` (or an RFC 3339 time) starts from a date instead, in day-sized windows, oldest first.
- **No secrets in logs.** Keys, tokens, DSNs and signed URLs are masked in every log line, error message and `--dry-run` output.

`eyalsec-forward --once` forwards what is new and exits with 0 when everything was delivered and 1 otherwise, which suits cron and CI. `--dry-run` prints each request as JSON and neither sends nor saves.

## Push instead of poll

EyalSec can also push events to an HTTPS address as they arrive ([Event forwarding](https://eyalsec.com/docs/event-forwarding)). `eyalsec-forward receive` is such an address: it checks the `X-EyalSec-Signature` of every request and hands the batch to the same sinks, so pushed events can reach OTLP, Sentry, syslog or an ECS index too.

```bash
export EYALSEC_FORWARD_SIGNING_SECRET=esfwd_...   # shown once when you add the destination
export EYALSEC_FORWARD_SINKS=otlp
eyalsec-forward receive --listen 0.0.0.0:8443 --tls-cert fullchain.pem --tls-key privkey.pem
```

It answers 2xx only when every sink accepted the batch, so EyalSec retries anything else, and a retried batch skips the sinks that already have it.

## Configuration

Everything can be set in the environment or in a TOML file (`--config`, or `EYALSEC_FORWARD_CONFIG`); the environment wins. A complete file is in [examples/config.toml](examples/config.toml).

```toml
[eyalsec]
view = "python"            # es-python events
min_severity = "medium"    # info, low, medium, high or critical
poll_interval = 30

[sinks.splunk]
url = "https://splunk.example.com:8088"
token = "env:SPLUNK_HEC_TOKEN"     # or "file:/run/secrets/hec"

[sinks.soc]                # a second destination of the same type
type = "webhook"
url = "env:SOC_WEBHOOK_URL"
```

| `[eyalsec]` setting | Environment | Default | Meaning |
|---|---|---|---|
| (none) | `EYALSEC_API_KEY` | required | The API key. It is never written in the file; a file may point at it with `api_key = "env:NAME"` or `"file:/path"`. |
| `url` | `EYALSEC_URL` | `https://eyalsec.com` | Your EyalSec address. |
| `view` | `EYALSEC_FORWARD_VIEW` | every product | `python` for es-python events. |
| `min_severity` | `EYALSEC_FORWARD_MIN_SEVERITY` | `medium` | The lowest severity to forward. |
| `bucket` | `EYALSEC_FORWARD_BUCKET` | `live` | `live`, `suppressed` or `all`. |
| `machine` | `EYALSEC_FORWARD_MACHINE` | every machine | One machine, by display name. |
| `detail` | `EYALSEC_FORWARD_DETAIL` | `true` | Fetch the stack trace, origin and code listings of each new event. |
| `poll_interval` | `EYALSEC_FORWARD_POLL_INTERVAL` | `30` | Seconds between polls. |
| `since` | `EYALSEC_FORWARD_SINCE` | now | Where the first run starts. |
| `state_file` | `EYALSEC_FORWARD_STATE_FILE` | `~/.local/state/eyalsec-forward/state.json` | Where the cursor is kept. |
| `batch_size` | `EYALSEC_FORWARD_BATCH_SIZE` | `100` | Events per request to a sink. |
| `attempts` | `EYALSEC_FORWARD_ATTEMPTS` | `5` | Tries per batch before waiting for the next poll. |
| `overlap` | `EYALSEC_FORWARD_OVERLAP` | `300` | Seconds each poll looks back before the watermark. |

A sink setting `x` of the sink named `splunk` is `x = ...` under `[sinks.splunk]`, or `EYALSEC_FORWARD_SPLUNK_X` in the environment.

| Sink | Settings (environment fallback) |
|---|---|
| `otlp` | `endpoint` (`OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`, `OTEL_EXPORTER_OTLP_ENDPOINT`), `headers` (`OTEL_EXPORTER_OTLP_HEADERS`), `compression`, `service_name`, `resource_attributes`, `timeout` |
| `datadog` | `api_key` (`DD_API_KEY`), `site` (`DD_SITE`), `service` (`DD_SERVICE`), `source`, `tags` (`DD_TAGS`), `logs`, `events`, `gzip`, `logs_url`, `events_url`, `timeout` |
| `sentry` | `dsn` (`SENTRY_DSN`), `environment` (`SENTRY_ENVIRONMENT`), `timeout` |
| `splunk` | `url` (`SPLUNK_HEC_URL`), `token` (`SPLUNK_HEC_TOKEN`), `index`, `source`, `sourcetype`, `ca_file`, `verify_tls`, `timeout` |
| `elastic` | `url` (`ELASTICSEARCH_URL`), `api_key` (`ELASTICSEARCH_API_KEY`) or `username` and `password`, `dataset`, `namespace`, `index`, `pipeline`, `ca_file`, `verify_tls`, `timeout` |
| `syslog` | `address` (`SYSLOG_ADDRESS`), `protocol`, `facility`, `format`, `framing`, `msgid`, `enterprise_id`, `max_size`, `ca_file`, `verify_tls`, `timeout` |
| `webhook` | `url` (`WEBHOOK_URL`), `format`, `headers`, `signing_secret`, `timeout` |

## Commands

```
eyalsec-forward [run] [--config FILE] [--once] [--dry-run] [--since TIME] [--sink NAME] [-v]
eyalsec-forward receive [--listen HOST:PORT] [--tls-cert PEM --tls-key PEM]
eyalsec-forward test      send one made-up event, marked "test", to every sink
eyalsec-forward check     read the configuration and call the EyalSec API once
```

## Run it as a service

- **systemd:** [contrib/systemd/eyalsec-forward.service](contrib/systemd/eyalsec-forward.service)
- **Docker:** [contrib/docker/Dockerfile](contrib/docker/Dockerfile), then `docker run -e EYALSEC_API_KEY -e EYALSEC_FORWARD_SINKS=otlp -e OTEL_EXPORTER_OTLP_LOGS_ENDPOINT -v eyalsec-forward:/var/lib/eyalsec-forward <image>`
- **cron or CI:** `eyalsec-forward --once`

## Dashboards and content

| Path | What it is |
|---|---|
| [contrib/grafana/dashboard.json](contrib/grafana) | Grafana dashboard for the OTLP logs in Loki |
| [contrib/otel-collector/config.yaml](contrib/otel-collector/config.yaml) | OpenTelemetry Collector pipeline: OTLP in, Loki out |
| [contrib/splunk/TA-eyalsec](contrib/splunk) | Splunk add-on: field extraction and CIM mapping for `eyalsec:event` |
| [contrib/elastic/index-template.json](contrib/elastic) | Elasticsearch index template for `logs-eyalsec.events-*` |
| [contrib/datadog](contrib/datadog) | Datadog searches, facets and a monitor |

## API versions and tests

| Sink | Targets |
|---|---|
| `otlp` | OTLP/HTTP 1.x logs (`/v1/logs`, protobuf), `opentelemetry-sdk` 1.41 and newer, stable `code.*` semantic conventions |
| `datadog` | Logs API v2 (`/api/v2/logs`), Events API v1 (`/api/v1/events`) |
| `sentry` | `sentry-sdk` 2.x and 3.x, envelope endpoint |
| `splunk` | HTTP Event Collector `/services/collector/event` (Splunk Enterprise and Splunk Cloud) |
| `elastic` | Elasticsearch 8 and 9 `_bulk`, data streams, ECS 8.17 field names |
| `syslog` | RFC 5424, with RFC 5426 (UDP), RFC 6587 (TCP) and RFC 5425 (TLS) transport |
| `webhook` | JSON over HTTPS, HMAC-SHA256 signature |
| EyalSec | `POST /api/get_all_events_with_count/` and `GET /api/event/{id}` ([API reference](https://eyalsec.com/docs/api-events)) |

The test suite runs on Python 3.9 to 3.14. Each sink is tested against a local server that asserts the exact request it receives, built from the destination's public API reference: the OTLP request is decoded with `opentelemetry-proto`, the Sentry envelope is read as the SDK sent it, the syslog messages are matched against the RFC 5424 grammar. The poller is tested against a local EyalSec API built from the documented response shapes.

```bash
pip install -e ".[test]" && pytest
```

## Related

- [es-python](https://github.com/EyalSec/es-python): the product, with install and docs at [eyalsec.com/docs](https://eyalsec.com/docs) and guides at [eyalsec.com/docs/python-security-guides](https://eyalsec.com/docs/python-security-guides)
- [eyalsec](https://github.com/EyalSec/eyalsec-python): the Python client for the EyalSec API, which this forwarder is built on
- [eyalsec-cli](https://github.com/EyalSec/eyalsec-cli): the EyalSec API from your terminal
- [eyalsec-guard](https://github.com/EyalSec/eyalsec-guard): open-source audit-hook guard for Python

## License

MIT. See [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
