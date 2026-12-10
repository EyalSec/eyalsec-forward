# Grafana dashboard

`dashboard.json` shows the events that `eyalsec-forward` sends to Grafana Loki over OTLP: totals, events by severity over time, the operations untrusted data reached, where the data came from, the machines reporting, and the log lines themselves.

## Import

1. Send events to Loki with the `otlp` sink (directly to Loki's `/otlp/v1/logs`, or through the Collector config in [`../otel-collector`](../otel-collector)).
2. In Grafana: **Dashboards > New > Import**, upload `dashboard.json`, and pick your Loki data source.

## What it queries

Loki stores an OTLP log's resource attribute `service.name` as the label `service_name`, and the other attributes as structured metadata with dots turned into underscores. The dashboard uses:

| OTLP field | In Loki |
|---|---|
| resource `service.name` | label `service_name` |
| `severity_text` | `severity_text` |
| attribute `event.name` | `event_name` |
| attribute `eyalsec.sink` | `eyalsec_sink` |
| attribute `eyalsec.source` | `eyalsec_source` |
| attribute `eyalsec.machine` | `eyalsec_machine` |

Structured metadata needs Loki 3.0 or newer. The dashboard is built on the Grafana dashboard JSON model (schema version 39, Grafana 10 or newer).
