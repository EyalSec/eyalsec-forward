# Datadog

The `datadog` sink sends each event to the Logs HTTP intake with `ddsource:es-python`, `service:es-python`, the machine as `hostname`, a `status` taken from the severity, and the whole event under the `eyalsec` attribute.

## Find the events

In **Logs > Explorer**:

```
source:es-python status:(error OR critical)
source:es-python @eyalsec.sink:"os system"
source:es-python @eyalsec.machine:web-01 @eyalsec.exploit:unproven
```

Tags sent with every log: `severity`, `product`, `sink`, `taint_source`, `exploit` and `impact`, so `source:es-python impact:command_injection` works without a facet.

## Facets worth adding

Create facets on `@eyalsec.sink`, `@eyalsec.source`, `@eyalsec.machine`, `@eyalsec.exploit` and `@eyalsec.impact_tags.label`, and a measure on `@eyalsec.count`.

## A log monitor

```
logs("source:es-python status:(error OR critical)").index("*").rollup("count").by("@eyalsec.machine").last("5m") > 0
```

## Events API

Set `events = true` on the sink to also post each finding to the Events API (`POST /api/v1/events`), with `aggregation_key` `eyalsec-<event id>`, so it appears in the Event Explorer and can drive an event monitor.
