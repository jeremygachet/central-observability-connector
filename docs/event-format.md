# Event format

Contract between the plugin, the collector and whatever reads the output. `schema_version` is 1.

One JSON object per line, UTF-8. Every event has:

| Field | Type | Content |
|---|---|---|
| `event_id` | text | `<stream>-<number>`: 16 hexadecimal digits, a dash, the row number |
| `schema_version` | integer | Version of this document |
| `@timestamp` | text | End of the request, UTC, `2026-01-31T12:34:56.789Z` |
| `event_name` | text | `request`, `login_failed` or `site_state` |
| `site` | text | Value of `--site`, **added by the collector** |

To tell events apart, use **`site` and `event_id` together**. The site chooses `event_id`: alone, it would let one hacked site
overwrite the events of another.

## `request`: one request handled by PHP

| Field | Type | Content |
|---|---|---|
| `method` | text | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `CLI` (none given), `OTHER` |
| `route` | text | See below |
| `status` | integer | Response code, 0 if unknown |
| `duration_ms` | number | Since PHP received the request |
| `db_queries` | integer | Queries counted by WordPress |
| `memory_peak_mb` | number | Peak memory of PHP |
| `fatal` | boolean | PHP stopped on an error |
| `fatal_type` | text | Only if `fatal`: `E_ERROR`, `E_PARSE`… |
| `fatal_class` | text | Only if `fatal` and certain: class of the exception. Absent when the exception has a previous one |
| `fatal_file` | text | Only if `fatal`: file relative to `wp-content` or WordPress, `other` (also for `cache`, `tmp` and `uploads` folders) or `outside` |
| `fatal_line` | integer | Only if `fatal` |
| `threat` | text | Only if an attack is recognised: `sql_injection`, `code_injection`, `path_traversal`, `xss`, `webshell`, `jndi`, `enumeration`, `scanner` |
| `ip_reputation` | text | Only if the address is listed: `malicious` (IPsum score of 3 or more) or `suspicious` (score 1 or 2) |

`route` is one of: `front`, `page`, `page:<post type>`, `archive`, `search`, `feed`, `sitemap`, `robots`, `favicon`, `404`, `login`,
`admin`, `ajax`, `cron`, `xmlrpc`, `other`, `rest:<model>`, `rest:/<namespace>/{...}` (path hidden), `rest:unknown` (no such route).
`{redacted}` replaces a part that looks like an identifier.

## `login_failed`: failed login, in addition to the `request` event

`route`, `attempts` (integer), and `ip_reputation` if the address is listed. The name that was tried is never kept.

## `site_state`: at most once an hour, during a pull

| Field | Type | Content |
|---|---|---|
| `wp_version`, `php_version`, `theme`, `theme_version` | text | `theme` is the name of its folder |
| `plugins_active`, `plugins_installed` | integer | |
| `updates_core` (0 or 1), `updates_plugins`, `updates_themes` | integer | Pending updates known to WordPress |
| `failed_logins` | integer | Over the period |
| `period_s` | integer | Seconds since the previous state, 3 days at most; 0 for the first |
| `cron_late` | integer | Scheduled tasks more than 10 minutes late |
| `page_cache` | text | Cache plugin recognised, `other` or `none` |
| `buffer_rows` | integer | Rows waiting in the site |
| `buffer_dropped` | integer | Events deleted before they were pulled, since the previous state. An estimate based on row numbers |
| `ip_list_age_h` | integer | Only if the list was downloaded: age in hours |

## Changes

New optional fields may appear without a new version: ignore those you do not know. The bundled collector removes them.
Renaming or removing a field, or changing its meaning, increases `schema_version`.

## Pull protocol

`GET /wp-json/central-observability-connector/v1/events` (or `/?rest_route=/central-observability-connector/v1/events`)

| Parameter | Content |
|---|---|
| `after` | Last row number received, 0 at first |
| `limit` | 1 to 5000, 1000 by default |
| `stream` | Stream received last, empty at first |
| `checkpoint` | Checkpoint received last, 0 at first |

The token goes in `X-Centobs-Token`, or in `Authorization: Bearer`. Without the right token, or without HTTPS, the answer is the
usual 404 of WordPress. A missing or locked table gives 503.

The answer is `application/x-ndjson` with these headers:

| Header | Content |
|---|---|
| `X-Centobs-Stream` | Name of the current numbering. It changes when the table is emptied or a backup is restored |
| `X-Centobs-Cursor` | Next value of `after` |
| `X-Centobs-Checkpoint` | Date of that row, in milliseconds: reveals a restored backup |
| `X-Centobs-Count` | Number of events in the body. Fewer lines means a cut answer |
| `X-Centobs-More` | `1` if another page is waiting |

Events less than 5 seconds old wait for the next pull, so that a row still being written is never skipped.
