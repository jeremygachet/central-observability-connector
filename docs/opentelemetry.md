# OpenTelemetry

By default, the collector of this project (`collector.py`) writes its file in the format of [OpenTelemetry](https://opentelemetry.io/), a
standard that most monitoring tools understand. Each event of the site is one **log record**.

`collector.py` does not send anything itself. The **OpenTelemetry Collector**, a separate program, reads the file and sends the events to
your monitoring:

```
 WordPress site ◄── HTTPS ── collector.py → example.jsonl → OpenTelemetry Collector → your monitoring
```

The names are close: on this page, "the script" is `collector.py`, and "the Collector" is the program of OpenTelemetry.

## 1. Start the script

As in the [README](../README.md#connect-your-monitoring), with an output that the Collector can read:

```sh
python3 collector.py --url https://example.com --site example.com \
  --token example.token --state example.state --output /var/lib/centobs/example.jsonl
```

## 2. Configure the Collector

You need the **contrib** distribution (`otelcol-contrib`, or the image `otel/opentelemetry-collector-contrib`): the ordinary one does not
have the `otlp_json_file` receiver. Replace the address in `endpoint` and, if your monitoring asks for something else than a token, the
`headers`. `OTLP_TOKEN` comes from the environment of the Collector: do not write a password or a token in this file.

```yaml
receivers:
  otlp_json_file:
    include: [/var/lib/centobs/*.jsonl, /var/lib/centobs/*.jsonl.1]
    start_at: beginning
    force_flush_period: 0s
    storage: file_storage
    include_file_name: false
exporters:
  otlp_http:
    endpoint: https://otlp.example.com
    headers:
      Authorization: "Bearer ${env:OTLP_TOKEN}"
    retry_on_failure:
      max_elapsed_time: 0s
    sending_queue:
      storage: file_storage
      block_on_overflow: true
extensions:
  file_storage:
    directory: /var/lib/otelcol/offsets
service:
  extensions: [file_storage]
  pipelines:
    logs:
      receivers: [otlp_json_file]
      exporters: [otlp_http]
```

Every line matters:

| Setting | Without it |
|---|---|
| `*.jsonl.1` in `include` | At 50 MB the script renames its file to `.jsonl.1`. Lines written just before would not be read if the Collector was stopped |
| `start_at: beginning` | The default, `end`, ignores what is already in the file |
| `force_flush_period: 0s` | If the script is stopped in the middle of a line, the Collector would read half of it. The script writes that line again |
| `storage: file_storage` in the receiver | After a restart, the Collector reads everything again |
| `include_file_name: false` | The name of the file is added to each event |
| `max_elapsed_time: 0s` | Events are given up after five minutes without an answer from your monitoring. This does not cover a refusal: [see below](#3-four-things-to-check) |
| `storage` in `sending_queue` | Events that wait for your monitoring are lost if the Collector stops |
| `block_on_overflow: true` | Events are lost when too many are waiting |

## 3. Four things to check

- **Same account.** The files of the script can only be read by its own account (0600). Run the Collector under the same one.
- **The `offsets` folder must survive.** It holds the position in the files and the events that wait. Create it first, on a disk that is
  kept: in a container, use a volume. If it is lost, everything still in the files is sent again.
- **Only one renamed file is kept.** The next `.jsonl.1` replaces the previous one. A file holds 50 MB, about 54,000 ordinary requests. If the
  Collector stays stopped for longer than that, events are lost.

- **A refusal loses events, whatever the settings.** When your monitoring answers 401 or 403 (wrong or expired token), 404 (wrong
  address) or 500, the Collector drops the events, logs `Exporting failed. Dropping data`, and goes on. A restart does not bring them back.
  Only an absence of answer and answers such as 503 are tried again. Set an alert on these words. To send everything in the files again,
  stop the Collector, correct the cause, empty the `offsets` folder and start it: the events already received then arrive twice.

**An event can arrive twice**, also when the Collector is killed while your monitoring does not answer: in our test, about 1,000 events out of
6,000 did. Both copies have the same `log.record.uid`: use it to remove repeats.

## What an event looks like

One line of the file, spread out to be readable, for a page that failed. Some attributes are left out:

```json
{
  "resourceLogs": [{
    "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "example.com" } }] },
    "scopeLogs": [{
      "scope": { "name": "central-observability-connector", "version": "0.2.0" },
      "logRecords": [{
        "timeUnixNano": "1798761599123000000",
        "observedTimeUnixNano": "1798761661250000000",
        "severityNumber": 17,
        "eventName": "centobs.request",
        "attributes": [
          {"key": "log.record.uid", "value": {"stringValue": "example.com/0123456789abcdef-41"}},
          {"key": "http.request.method", "value": {"stringValue": "GET"}},
          {"key": "centobs.route", "value": {"stringValue": "page:post"}},
          {"key": "http.response.status_code", "value": {"intValue": "500"}},
          {"key": "centobs.request.duration", "value": {"doubleValue": 0.1824}},
          {"key": "centobs.db.query_count", "value": {"intValue": "31"}},
          {"key": "centobs.request.fatal", "value": {"boolValue": true}},
          {"key": "error.type", "value": {"stringValue": "DomainException"}},
          {"key": "exception.type", "value": {"stringValue": "DomainException"}},
          {"key": "exception.stacktrace", "value": {"stringValue": "#0 plugins/shop/cart.php(88)\n#1 wp-includes/class-wp-hook.php(364)"}},
          {"key": "code.file.path", "value": {"stringValue": "plugins/shop/cart.php"}},
          {"key": "code.line.number", "value": {"intValue": "120"}}
        ]
      }],
      "schemaUrl": "https://opentelemetry.io/schemas/1.46.0"
    }]
  }]
}
```

- `service.name` is the value of `--site`: use it to tell your sites apart.
- `eventName` is the kind of event: `centobs.request`, `centobs.login.failed`, `centobs.site.state`, `centobs.site.change` or
  `centobs.admin.login`.
- `severityNumber` is 17 for an error, 13 for a warning, 9 for the rest.
- Names that start with `centobs.` belong to this plugin. The others are the standard names of OpenTelemetry.
- Large numbers are written between quotation marks: the standard asks for it.
- There is no `body`: everything is in the attributes. Some tools show an empty line for such an event; display `eventName` or `centobs.route`
  instead.

The full list is in the [event format](event-format.md#opentelemetry-output).

## Good to know

- **Logs only.** There are no metrics and no traces: PHP forgets everything between two requests. Your tool can compute metrics from the
  events, for example the average of `centobs.request.duration`, in seconds.
- The `otlp_json_file` receiver is still marked "alpha" by OpenTelemetry: read its release notes before you update the Collector.
- Your tool does not read OpenTelemetry? Use `--format flat` and [another tool](other-tools.md).
- For Elasticsearch, see [its own page](elasticsearch.md).

Tested with version 0.167.0 of the Collector, on the events of a real WordPress: first read, new events, file renamed while the Collector
runs and while it is stopped, restart, and destination stopped: no event was lost. The refusals were tested with
a small server that answered 401, 403, 404, 500, then 503. `tests/test_opentelemetry.py` repeats the part about
reading, with the same receiver, in `tests/otel-collector.yml`.
