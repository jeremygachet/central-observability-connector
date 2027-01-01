# Other tools: OpenTelemetry Collector, Logstash, Filebeat, Vector, Fluent Bit, Grafana Alloy, curl

Two ways to bring the events into your monitoring:

- **[A. Read the file written by the collector](#a-read-the-file-of-the-collector).** Recommended. The collector resumes where it was,
  refuses a cut answer, recognises a restored backup and checks every field. Your tool only reads a local file.
- **[B. Call the address of the plugin](#b-call-the-address-of-the-plugin)**, without the collector. One program less, but your tool
  then has to do that work, and most cannot.

| | Tool | Resumes after a restart | Repeated events | Cut answer noticed | Restored backup noticed | Fields checked |
|---|---|---|---|---|---|---|
| A | Collector + [OpenTelemetry Collector](#opentelemetry-collector) | yes | recognised by their `log.record.uid`, refused by [Elasticsearch](elasticsearch.md#b-opentelemetry-collector) | yes | yes | yes |
| A | Collector + [Filebeat](#filebeat), [Logstash](#logstash), [Vector](#vector) or [Fluent Bit](#fluent-bit) | yes | refused by their `_id` | yes | yes | yes |
| A | Collector + [Grafana Alloy](#grafana-alloy-and-loki) | yes, with [two gaps](#grafana-alloy-and-loki) | stored twice | yes | yes | yes |
| B | [Filebeat `cel`](#filebeat-cel-input) | yes | refused by their `_id` | yes | yes | **no** |
| B | [curl in a script](#curl-in-a-script) | yes | one page, after a crash at the wrong moment | yes | yes | **no** |
| B | [Logstash `http_poller`](#logstash-http_poller-small-sites-only) | **no: reads everything again each time** | refused by their `_id` | **no** | **no** | **no** |

Every configuration below was run on the events of a WordPress 7.2 with version 0.2.0 of this plugin: first read of several pages, new
events, then restart; in part A, also renaming of the file. The stop of the destination while events were waiting was tested with the lines
of version 0.1.0, except for the OpenTelemetry Collector. Of Logstash `http_poller`, only the repeated first read was run again with 0.2.0.
Versions: Filebeat, Logstash and Elasticsearch 9.6.0, Vector 0.64.0, Fluent Bit
5.2.2, Grafana Alloy 1.23.0 with Loki 3.7.11, OpenTelemetry Collector 0.167.0, curl 8.23.0. They are examples: replace the addresses, and
add the account of your destination.

**Same event, same identifier.** `event_id` is only unique within one site. With Filebeat, Logstash and Vector, the identifier of a
document is made from `site` **and** `event_id`, and Elasticsearch refuses a second document with the same one (`create`). Fluent Bit makes
it from the whole event, which contains both. The OpenTelemetry Collector sends both in `log.record.uid`. Loki has no identifier: it
stores a repeated event twice.

**When the site numbers its events again:**

- After a restored backup, up to 3 days of events can arrive twice, under other identifiers.
- Deactivating the plugin empties its table. Nothing arrives twice, but the events that were not pulled yet are lost.

## A. Read the file of the collector

Start the collector as in the [README](../README.md#connect-your-monitoring). Its default output is made for the
[OpenTelemetry Collector](#opentelemetry-collector). **For every other tool below, add `--format flat`**: one simple object per event,
with the field names of the [event format](event-format.md).

```sh
python3 collector.py --url https://example.com --site example.com --format flat \
  --token example.token --state example.state --output /var/lib/centobs/example.com.ndjson
```

- The files are readable only by the account of the collector (0600): run your tool under the same account.
- One file never holds both formats: the collector refuses a file that starts with the other one.
- At 50 MB the file is renamed to `.ndjson.1` and replaces the previous one. Tools that recognise a renamed file watch both names, so
  that nothing is lost if this happens once while they are stopped.
- **Only one renamed file is kept.** A tool that is still stopped at the next renaming loses what it had not read. A file holds about
  190,000 ordinary requests with `--format flat`.

### OpenTelemetry Collector

The only tool here that reads the default output, without `--format flat`. Its configuration, explained line by line, is in
[OpenTelemetry](opentelemetry.md), and the one for Elasticsearch in [Elasticsearch](elasticsearch.md#b-opentelemetry-collector).

### Filebeat

```yaml
filebeat.inputs:
  - type: filestream
    id: wordpress-events
    paths: [/var/lib/centobs/*.ndjson, /var/lib/centobs/*.ndjson.1]
    parsers:
      - ndjson: { target: "", overwrite_keys: true, add_error_key: true }
processors:
  - fingerprint:
      fields: [site, event_id]
      target_field: "@metadata._id"
output.elasticsearch:
  hosts: ["https://elasticsearch.example.com:9200"]
  index: wordpress-events
  op_type: create
setup.template.enabled: false
```

Advice on the types of the fields: [Elasticsearch](elasticsearch.md).

### Logstash

```
input {
  file {
    path => ["/var/lib/centobs/*.ndjson", "/var/lib/centobs/*.ndjson.1"]
    start_position => "beginning"
    sincedb_path => "/usr/share/logstash/data/centobs.sincedb"
    codec => json { ecs_compatibility => disabled }
  }
}
filter {
  fingerprint {
    source => ["site", "event_id"]
    concatenate_sources => true
    method => "SHA256"
    target => "[@metadata][id]"
  }
  mutate { remove_field => ["host", "path", "log", "event", "@version"] }
}
output {
  elasticsearch {
    hosts => ["https://elasticsearch.example.com:9200"]
    index => "wordpress-events"
    document_id => "%{[@metadata][id]}"
    action => "create"
    silence_errors_in_log => ["version_conflict_engine_exception"]
  }
}
```

Set `queue.type: persisted` in `logstash.yml`. With the default queue, in memory, events already read are lost if Logstash is killed while
Elasticsearch does not answer (seen in our tests). After a renaming at 50 MB while it is stopped, Logstash reads the renamed file again:
the identifiers refuse the repeats.

### Vector

```yaml
data_dir: /var/lib/vector
sources:
  centobs:
    type: file
    include: [/var/lib/centobs/*.ndjson, /var/lib/centobs/*.ndjson.1]
transforms:
  events:
    type: remap
    inputs: [centobs]
    drop_on_error: true
    source: |
      . = object!(parse_json!(string!(.message)))
      .id = sha2(string!(.site) + "/" + string!(.event_id))
sinks:
  elasticsearch:
    type: elasticsearch
    inputs: [events]
    endpoints: ["https://elasticsearch.example.com:9200"]
    bulk: { action: create, index: wordpress-events }
    id_key: id
    encoding: { except_fields: [id] }
    acknowledgements: { enabled: true }
```

With `acknowledgements`, the position in the file only moves once Elasticsearch has the events. A repeated event is logged as an error
`version_conflict_engine_exception`: it is already stored, nothing is lost.

### Fluent Bit

```yaml
service:
  flush: 5
  storage.path: /var/lib/fluent-bit/buffer
parsers:
  - name: centobs
    format: json
    time_key: "@timestamp"
    time_format: "%Y-%m-%dT%H:%M:%S.%LZ"
pipeline:
  inputs:
    - name: tail
      tag: centobs
      path: /var/lib/centobs/*.ndjson,/var/lib/centobs/*.ndjson.1
      parser: centobs
      read_from_head: true
      storage.type: filesystem
      db: /var/lib/fluent-bit/centobs.db
  outputs:
    - name: es
      match: centobs
      host: elasticsearch.example.com
      port: 9200
      tls: on
      index: wordpress-events
      suppress_type_name: on
      write_operation: create
      generate_id: on
      buffer_size: 10M
      retry_limit: no_limits
```

- `generate_id` makes the identifier from the whole event, which contains `site` and `event_id`.
- Without `storage.type: filesystem` and `retry_limit: no_limits`, Fluent Bit gives up after one more try: events are lost when the
  destination stops.

### Grafana Alloy and Loki

Promtail has not been maintained since March 2026; Alloy replaces it.

```
local.file_match "centobs" {
  path_targets = [{ __path__ = "/var/lib/centobs/*.ndjson" }]
}

loki.source.file "centobs" {
  targets    = local.file_match.centobs.targets
  forward_to = [loki.process.centobs.receiver]
}

loki.process "centobs" {
  stage.json {
    expressions = { time = "\"@timestamp\"", site = "", event_name = "" }
  }
  stage.timestamp {
    source = "time"
    format = "RFC3339Nano"
  }
  stage.labels {
    values = { site = "", event_name = "" }
  }
  stage.label_drop {
    values = ["filename"]
  }
  forward_to = [loki.write.default.receiver]
}

loki.write "default" {
  endpoint {
    url = "https://loki.example.com/loki/api/v1/push"
    max_backoff_retries = 0
  }
}
```

Loki has no identifier for an event. Two gaps to know, both seen in our tests:

- The position moves before Loki has the events: if Alloy is killed while Loki does not answer, the events in transit are lost. If only
  Loki stops, `max_backoff_retries = 0` makes Alloy wait for it.
- If the collector renames the file at 50 MB while Alloy is stopped, what Alloy had not read yet is lost. Adding `*.ndjson.1` to the
  paths is not a solution: Alloy recognises a file by its name and would read it again, and Loki counts an event sent twice as two.

## B. Call the address of the plugin

`https://example.com/wp-json/central-observability-connector/v1/events`, with the token in the `X-Centobs-Token` header. The parameters
and the headers of the answer are described in the [pull protocol](event-format.md#pull-protocol). The lines are the
[event format](event-format.md) without `site`, which your tool has to add.

- **Token and fingerprint:** create them with `python3 collector.py --new-token example.token`, even if you do not
  use the collector afterwards.
- **Keep the token out of the configuration and of the command line**: use a file readable by one account, environment variable or keystore of
  the tool. Never put it in the address, which ends up in logs.
- **Never turn off the verification of certificates.** Whoever answers in place of the site would receive the token.
- **Do not follow redirects.** Filebeat (by default) and Logstash sent `X-Centobs-Token` along to another domain in our tests. Give the
  final address of the site.
- **Plain permalinks:** if `/wp-json/` does not exist on the site, the address is
  `https://example.com/?rest_route=/central-observability-connector/v1/events`, and the parameters follow with `&` instead of `?`.
- **Fields are not checked.** If the site records the text of error messages, the second search for e-mail addresses and links, made by the
  collector, does not happen either. A hacked site can send any field, of any size: do not let an event choose its `site`, its identifier or
  its destination. The configurations below take care of these three.
- One reader per site: `buffer_dropped` is counted for a single one.

### Filebeat, `cel` input

The best choice without the collector. Needs Filebeat 9.6 or later (`resource.redirect.follow`).

```yaml
filebeat.inputs:
  - type: cel
    id: wordpress-example.com
    interval: 1m
    resource.url: https://example.com/wp-json/central-observability-connector/v1/events?
    resource.timeout: 120s
    resource.redirect.follow: false
    secret_state:
      token: ${CENTOBS_TOKEN}
    program: |
      state.?cursor.orValue({"stream": "", "after": "0", "checkpoint": "0"}).as(position,
        request("GET", state.url + {
          "stream": [position.stream],
          "after": [position.after],
          "checkpoint": [position.checkpoint],
          "limit": ["1000"],
        }.format_query()).with({
          "Header": {"X-Centobs-Token": [state.secret.token]},
        }).do_request().as(answer,
          answer.StatusCode != 200 || !("X-Centobs-Count" in answer.Header) ?
            state.with({
              "events": {"error": {"message": "refused, or not from the plugin: status " + string(answer.StatusCode)}},
              "want_more": false,
            })
          :
            answer.Body.decode_json_stream().as(events,
              string(size(events)) != answer.Header["X-Centobs-Count"][0] ?
                state.with({"events": {"error": {"message": "cut answer"}}, "want_more": false})
              :
                state.with({
                  "events": events.map(e, {"message": e.drop("@metadata").encode_json()}),
                  "cursor": {
                    "stream": answer.Header["X-Centobs-Stream"][0],
                    "after": answer.Header["X-Centobs-Cursor"][0],
                    "checkpoint": answer.Header["X-Centobs-Checkpoint"][0],
                  },
                  "want_more": answer.Header["X-Centobs-More"][0] == "1",
                })
            )
        )
      )
processors:
  - drop_event:
      when.has_fields: [error.message]
  - decode_json_fields:
      fields: [message]
      target: ""
      overwrite_keys: true
  - drop_fields:
      fields: [message]
  - add_fields:
      target: ""
      fields: { site: example.com }
  - fingerprint:
      fields: [site, event_id]
      target_field: "@metadata._id"
output.elasticsearch:
  hosts: ["https://elasticsearch.example.com:9200"]
  index: wordpress-events
  op_type: create
setup.template.enabled: false
```

- `CENTOBS_TOKEN` comes from the environment or, better, from the [keystore](https://www.elastic.co/docs/reference/beats/filebeat/keystore)
  of Filebeat: `filebeat keystore add CENTOBS_TOKEN`.
- Filebeat keeps the position (stream, cursor and checkpoint) in its registry, and moves it only when Elasticsearch has the events.
  The registry goes with the address: if you change it, Filebeat reads again from the oldest event, and the identifiers refuse the repeats.
- `drop("@metadata")` matters: without it, a hacked site could write to another index of yours.
- After an error or a cut answer, the position does not move and the page is asked again one minute later.
- For several sites, move the `add_fields` processor into each input.

### curl, in a script

Appends to a file that any tool of part A can read, with the same field names. Needs curl 7.84 or later, and [jq](https://jqlang.org/).

```sh
#!/bin/sh
set -eu
umask 077
site=example.com
url=https://example.com/wp-json/central-observability-connector/v1/events
cd /var/lib/centobs
stream='' after=0 checkpoint=0 pages=0 more=1
[ ! -s position ] || read -r stream after checkpoint < position
# After a crash or a full disk, the last line may be cut: the next one must not stick to it.
[ ! -s events.ndjson ] || [ -z "$(tail -c 1 events.ndjson)" ] || echo >> events.ndjson
while [ "$more" = 1 ] && [ "$pages" -lt 50 ]; do
  : > page
  curl -fsS --proto =https --max-time 120 --max-filesize 5000000 -H @token.header -o page \
    -w '%header{x-centobs-stream} %header{x-centobs-cursor} %header{x-centobs-checkpoint} %header{x-centobs-count} %header{x-centobs-more}\n' \
    -G -d "stream=$stream" -d "after=$after" -d "checkpoint=$checkpoint" -d limit=1000 "$url" > answer
  read -r stream after checkpoint count more < answer
  # Only ordinary field names, then our own "site": an event can choose neither its site nor its destination ("@metadata").
  grep '^{"event_id":' page | jq -c --arg site "$site" \
    'with_entries(select(.key | test("\\A(@timestamp|[a-z_]+)\\z"))) + {site: $site}' > clean
  if [ "$(grep -c '^{"event_id":' clean || true)" != "$count" ]; then
    echo "cut answer, or not from the plugin" >&2; exit 1
  fi
  cat clean >> events.ndjson
  echo "$stream $after $checkpoint" > position.tmp
  mv position.tmp position
  pages=$((pages + 1))
done
```

- `token.header`, readable by this account only, contains one line: `X-Centobs-Token: centobs_...`. curl reads it from the file, so the
  token does not appear in the list of processes. curl does not follow redirects unless you add `-L`: do not.
- Run it every minute with cron or a systemd timer, never twice at the same time (`flock -n`).
- A line that is not valid JSON, or a number of events other than the one announced by the site, stops the script: nothing of that page is
  written, the position does not move, and the same page is asked again next time. Watch its exit code.
- If the machine stops after `cat` and before the position is saved, one page is written twice: refuse repeats at the destination, as in
  part A. If it stops during `cat`, one line can also be cut: your tool must ignore a line that is not valid JSON.
- Nothing limits the size of `events.ndjson`: rotate it, for example with logrotate.

### Logstash, `http_poller` (small sites only)

This input keeps no position and cannot use the headers of an answer to ask for the next page. It can only read the same first page, the
oldest 1,000 events, again and again: the site never sends more at once. This suits a site that records **fewer than 1,000 events in 3
days**. Beyond that, new events only appear once older ones are deleted: they arrive up to 3 days late. Prefer the collector with the
[`file` input](#logstash).

```
input {
  http_poller {
    urls => {
      site => {
        url => "https://example.com/wp-json/central-observability-connector/v1/events?limit=1000"
        headers => { "X-Centobs-Token" => "${CENTOBS_TOKEN}" }
      }
    }
    schedule => { every => "5m" }
    request_timeout => 120
    codec => json_lines { ecs_compatibility => disabled decode_size_limit_bytes => 5000000 }
  }
}
filter {
  if [@metadata][input][http_poller][response][status_code] != 200 or ![event_id] { drop {} }
  mutate { replace => { "site" => "example.com" } }
  fingerprint {
    source => ["site", "event_id"]
    concatenate_sources => true
    method => "SHA256"
    target => "[@metadata][id]"
  }
}
output {
  elasticsearch {
    hosts => ["https://elasticsearch.example.com:9200"]
    index => "wordpress-events"
    document_id => "%{[@metadata][id]}"
    action => "create"
    silence_errors_in_log => ["version_conflict_engine_exception"]
  }
}
```

- `CENTOBS_TOKEN` comes from the environment or from the [keystore](https://www.elastic.co/docs/reference/logstash/keystore) of Logstash.
- **Redirects:** with Logstash 9.6.0, `follow_redirects => false` had no effect in our tests, and the token was sent to the new address.
  Check with `curl -I` that the address of the site does not redirect.
- A cut answer is not noticed, but the missing events come with the next reading.
- After a restored backup, the site gives numbers already used to new events, because only a tool that sends its position lets it notice:
  these events are refused as repeats, and lost.

## Tools that do not fit

- **Calling the address:** Vector `http_client` and Telegraf `http` keep no position and cannot use the headers of the answer. Fluent Bit,
  Grafana Alloy and the OpenTelemetry Collector have no input that reads events from such an address. Use part A.
- **Filebeat `httpjson`:** Elastic recommends `cel` for new configurations.
- **Telegraf, reading the file:** it stores metrics, where two events with the same time and the same tags overwrite each other.

The names of products are trademarks of their owners. This project is not affiliated with or endorsed by them.
