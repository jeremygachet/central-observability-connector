# Example: Elasticsearch

One example among others: any tool that reads JSON lines or OpenTelemetry will do. There are two ways:

| | A. Filebeat | B. OpenTelemetry Collector |
|---|---|---|
| `collector.py` writes | simple JSON lines, `--format flat` | OpenTelemetry log records, the default |
| Read by | [Filebeat](https://www.elastic.co/beats/filebeat) | [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/), contrib distribution |
| Names of the fields | those of the [event format](event-format.md): `route`, `status` | [standard names](event-format.md#opentelemetry-output): `http.response.status_code`, `centobs.route` |
| Types of the fields | to prepare yourself | chosen by Elasticsearch, with its template for OpenTelemetry |
| Choose it if | you know the Elastic tools, or used version 0.1.0 | your other data already comes through OpenTelemetry |

Both refuse a repeated event instead of counting it twice. In both cases, the files can only be read by the account of `collector.py` (0600):
run Filebeat or the Collector under the same account.

## A. Filebeat

```sh
python3 collector.py --url https://example.com --site example.com --format flat \
  --token example.token --state example.state --output /var/lib/centobs/example.ndjson
```

The configuration of Filebeat is in [Other tools](other-tools.md#filebeat). It builds `_id` from `site` and `event_id`.

- A data stream only accepts `op_type: create`, which refuses repeats. In an ordinary index, keep `op_type: create` in the configuration.
- Create the index with these types before the first event, for example in the Dev Tools of Kibana. Without them, Elasticsearch guesses, and
  each text becomes two fields:

```
PUT wordpress-events
{
  "mappings": {
    "dynamic_templates": [
      { "messages": { "match": ["*_message"], "mapping": { "type": "text" } } },
      { "durations": { "match": ["*_ms", "memory_peak_mb"], "mapping": { "type": "double" } } },
      { "texts": { "match_mapping_type": "string", "mapping": { "type": "keyword", "ignore_above": 1024 } } }
    ],
    "properties": {
      "@timestamp": { "type": "date" }
    }
  }
}
```

## B. OpenTelemetry Collector

Start `collector.py` as in [OpenTelemetry](opentelemetry.md), and read that page first: the settings of the receiver are explained there.
Only the `transform` processor and the exporter are new:

```yaml
receivers:
  otlp_json_file:
    include: [/var/lib/centobs/*.jsonl, /var/lib/centobs/*.jsonl.1]
    start_at: beginning
    force_flush_period: 0s
    storage: file_storage
    include_file_name: false
processors:
  transform:
    log_statements:
      - set(log.attributes["elasticsearch.document_id"], log.attributes["log.record.uid"])
exporters:
  elasticsearch:
    endpoints: ["https://elasticsearch.example.com:9200"]
    user: wordpress-events
    password: ${env:ELASTIC_PASSWORD}
    logs_dynamic_id:
      enabled: true
    retry:
      max_retries: 1000000
    sending_queue:
      storage: file_storage
      block_on_overflow: true
      queue_size: 10000
extensions:
  file_storage:
    directory: /var/lib/otelcol/offsets
service:
  extensions: [file_storage]
  pipelines:
    logs:
      receivers: [otlp_json_file]
      processors: [transform]
      exporters: [elasticsearch]
```

- The events arrive in the data stream `logs-generic.otel-default`.
- In Kibana, the attributes can be searched by their name: `centobs.route: "page:post"`, `http.response.status_code >= 500`. The text of
  `centobs.php.warning.message` or `exception.message` only exists if the site records messages.
- The `transform` line gives each document the identifier `<site>/<event_id>`. A repeated event is then refused, and the Collector logs an
  error `version_conflict_engine_exception`: it is already stored, nothing is lost. This works within the current index of the data stream: a
  repeat that comes after a rollover is stored again.
- `ELASTIC_PASSWORD` comes from the environment of the Collector, so that the password is not written in the configuration. The account must
  be allowed to create and write the data stream `logs-generic.otel-default`.
- **Check that account before you start.** In our test, an Elasticsearch that refused the whole request (401, 404, 500, 503) was asked again,
  and nothing was lost. But when it accepts the request and refuses each event (403, for example an account that may not write), **the events
  are lost**: the Collector logs `failed to index document` and goes on. Set an alert on these words. To send everything in the files again,
  stop the Collector, correct the account, empty the `offsets` folder and start it: what is already stored is refused, not repeated.
- `max_retries`: with the default, 2, events are given up soon after Elasticsearch stops answering.
- `queue_size`: with the default, 10, our Collector only stored 140 events in the first two minutes. With 10000, it stored 6,000 in
  less than 30 seconds.

Tested with version 0.167.0 of the Collector and Elasticsearch 9.6.0, security turned off, on the events of a real WordPress: first read,
new events, file renamed while the Collector runs and while it is stopped, restart, Collector killed while Elasticsearch did not answer, and
`offsets` folder lost. Every event was stored exactly once. The refusals, and the sending of the account, were tested with a small server that
imitates Elasticsearch.

Elasticsearch and Filebeat are trademarks of Elasticsearch B.V. This project is not affiliated with or endorsed by Elastic.
