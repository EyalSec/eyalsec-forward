# Splunk add-on

`TA-eyalsec` is a small technology add-on for the sourcetype `eyalsec:event`. It makes every field of an EyalSec event searchable and maps the events to the Common Information Model's Intrusion Detection data model, so they show up in Splunk Enterprise Security and in any search over `tag=ids tag=attack`.

It serves both ways events can reach Splunk: the `splunk` sink of `eyalsec-forward`, and the Splunk HEC format of [EyalSec event forwarding](https://eyalsec.com/docs/event-forwarding#splunk). Both write the same JSON to the same sourcetype.

## Install

Copy the `TA-eyalsec` folder to `$SPLUNK_HOME/etc/apps/` on your search heads and restart Splunk, or package it and install it from **Apps > Manage Apps > Install app from file**:

```bash
tar -czf TA-eyalsec.tgz TA-eyalsec
```

## What it sets

| File | What it does |
|---|---|
| `default/props.conf` | JSON field extraction for `eyalsec:event`; CIM aliases `dest`, `dvc`, `signature`; `vendor_product`, `ids_type`, `category` |
| `default/transforms.conf`, `lookups/eyalsec_severity.csv` | maps the EyalSec severity to the CIM severity and adds `severity_id` |
| `default/eventtypes.conf`, `default/tags.conf` | event type `eyalsec_event`, tagged `ids` and `attack` |

## Searches to start from

```
sourcetype="eyalsec:event" severity IN (critical, high) | stats sum(count) AS hits BY machine, sink, source
sourcetype="eyalsec:event" | timechart span=1h count BY severity
| datamodel Intrusion_Detection IDS_Attacks search | search IDS_Attacks.vendor_product="EyalSec es-python"
```
