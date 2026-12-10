# Changelog

## 1.0.0 (2026-12-10)

First release.

- `eyalsec-forward run`: polls the EyalSec events API with a persisted per-sink cursor and forwards new events, at least once, with retries and backoff. `--once`, `--dry-run`, `--since`.
- `eyalsec-forward receive`: accepts events pushed by EyalSec event forwarding, checks the signature and forwards them.
- Sinks: `otlp` (OpenTelemetry Logs over OTLP/HTTP), `datadog` (Logs intake v2, Events API v1), `sentry`, `splunk` (HTTP Event Collector), `elastic` (`_bulk`, ECS), `syslog` (RFC 5424 over UDP, TCP, TLS) and `webhook`.
- Configuration from environment variables and a TOML file. Secrets are masked in every log line.
- `contrib/`: Grafana dashboard for Loki, OpenTelemetry Collector config, Splunk add-on, Elasticsearch index template, Datadog notes, systemd unit, Dockerfile.
