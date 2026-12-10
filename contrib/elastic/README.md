# Elasticsearch index template

`index-template.json` is a composable index template for the data stream the `elastic` sink writes to, `logs-eyalsec.events-<namespace>`. It maps the ECS fields the sink sends and the `eyalsec.*` fields, so severity, machine, sink and source are keywords you can aggregate on, and the stack trace and code listings are stored without being indexed word by word.

## Install

```bash
curl -X PUT "$ELASTICSEARCH_URL/_index_template/logs-eyalsec.events" \
  -H "Authorization: ApiKey $ELASTICSEARCH_API_KEY" \
  -H "Content-Type: application/json" \
  --data-binary @index-template.json
```

Then start the forwarder with the `elastic` sink. The data stream is created by the first event.

## In Kibana

Create a data view for `logs-eyalsec.events-*`. Because `event.kind` is `alert` and `event.category` is `intrusion_detection`, the events also appear in Elastic Security under a data view that includes `logs-*`.

An API key for the sink needs the `create_doc` and `auto_configure` privileges on `logs-eyalsec.events-*`.
