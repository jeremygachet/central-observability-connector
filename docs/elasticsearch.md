# Example: Elasticsearch

One example among others: any tool that reads JSON lines will do. This configuration is an illustration; the tests of this repository
do not cover it.

Filebeat reads the file written by `--output` and builds `_id` from `site` and `event_id`, so that a repeated event is refused
instead of counted twice:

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
```

- A data stream only accepts `op_type: create`, which refuses duplicates. In an ordinary index, set `op_type: create` yourself.
- Map `event_name`, `route`, `threat`, `ip_reputation`, `method`, `site`, `fatal_*` and the versions as `keyword`, the counters as `long`.
- The collector creates its files with permissions 0600: Filebeat must run as the same account, or as root.

Elasticsearch and Filebeat are trademarks of Elasticsearch B.V. This project is not affiliated with or endorsed by Elastic.
