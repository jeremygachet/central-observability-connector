# Event format

Contract between the plugin, the collector and whatever reads the output. `schema_version` is 1.

The tables below describe the events as the plugin sends them, and as the collector writes them with `--format flat`. By default the
collector writes [OpenTelemetry log records](#opentelemetry-output) made from the same fields.

One JSON object per line, UTF-8. Every event has:

| Field | Type | Content |
|---|---|---|
| `event_id` | text | `<stream>-<number>`: 16 hexadecimal digits, a dash, the row number |
| `schema_version` | integer | Version of this document |
| `@timestamp` | text | End of the request, UTC, `2026-01-31T12:34:56.789Z` |
| `event_name` | text | `request`, `login_failed`, `site_state`, `site_change` or `admin_login` |
| `site` | text | Value of `--site`, **added by the collector** (`--format flat`) |

To tell events apart, use **`site` and `event_id` together**. The site chooses `event_id`: alone, it would let one hacked site
overwrite the events of another.

A field is either present with a value of the given form, or absent: never `null`. The bundled collector discards a whole event
when a field has a wrong form, and a line above 4096 bytes. Some fields are only **removed**, the event being kept: they are marked
"removed if invalid". `tests/sample-events.json` holds a complete and a minimal example of each event, as the site sends them.

Three kinds of text are used below:

- **file**: path relative to `wp-content` or WordPress, ending in `.php`, 201 characters and `.php` at most, without `..`; or `other`
  (also for `cache`, `tmp` and `uploads` folders), or `outside`.
- **message**: the text of an error, masked by the plugin, only if the option for messages is on. 1 to 300 characters, on one line,
  removed if invalid: also when it holds a control or invisible format character, a lone surrogate, or a recognised shape of e-mail
  address, link or IPv4 address. These shapes are a second barrier, not a guarantee, and IPv6 addresses are not looked for.
  The plugin hides the values that the visitor sent. It does not compare the names of form fields, nor the content of uploaded files, only
  their names.
- **version**: 40 characters at most, letters, digits, `_ . + ~ -`.

## `request`: one request handled by PHP

| Field | Type | Content |
|---|---|---|
| `method` | text | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `CLI` (none given), `OTHER` |
| `route` | text | See below |
| `status` | integer | Response code, 0 if unknown |
| `duration_ms` | number | Since PHP received the request, 86,400,000 at most |
| `db_queries` | integer | Queries counted by WordPress, 10,000,000 at most |
| `memory_peak_mb` | number | Peak memory of PHP, 1,000,000 at most |
| `fatal` | boolean | PHP stopped on an error |
| `fatal_type` | text | Only if `fatal`: `E_ERROR`, `E_PARSE`… |
| `fatal_class` | text | Only if `fatal` and certain: class of the exception. Absent when the exception has a previous one |
| `fatal_file` | file | Only if `fatal` |
| `fatal_line` | integer | Only if `fatal`, 10,000,000 at most |
| `fatal_message` | message | Only if `fatal` |
| `fatal_stack` | list of texts | Only if `fatal`: 1 to 10 frames, innermost first, each `<file>(<line>)`, for example `plugins/a/b.php(12)`; no `other`, no `outside`, no function, no argument |
| `threat` | text | Only if an attack is recognised: `sql_injection`, `code_injection`, `path_traversal`, `xss`, `webshell`, `jndi`, `enumeration`, `scanner` |
| `ip_reputation` | text | Only if the address is listed: `malicious` (IPsum score of 3 or more) or `suspicious` (score 1 or 2) |
| `warnings` | integer | PHP warnings not silenced with `@`, only if their option is on and there is at least one; 10,000,000 at most. Not seen: those before this plugin is loaded, those of WP-CLI, and those that an error handler installed later keeps for itself. If another error handler is already there when this plugin is loaded, warnings are not counted at all |
| `warning_type` | text | Of the first warning: `E_WARNING` or `E_USER_WARNING` |
| `warning_file` | file | Of the first warning |
| `warning_line` | integer | Of the first warning, 10,000,000 at most |
| `warning_message` | message | Of the first warning |
| `http_calls` | integer | Blocking outgoing HTTP calls made with the functions of WordPress, not directly with cURL; 1,000,000 at most |
| `http_calls_failed` | integer | Of these, failed or answered with 400 or more; 1,000,000 at most |
| `http_calls_ms` | number | Time spent in these calls, 86,400,000 at most |
| `http_call_host` | text | Host of the worst call (a failure first, then the slowest), only if it failed or took 1 second or more. Lower case, 253 characters at most; labels of `a-z 0-9 _ -` or `{redacted}`; `ip` for an IP address; the last label is never a number, decimal or hexadecimal (`0x…`); `{request}` for a host sent by the visitor, a part of one (`api.example.com` after `example.com`), or one built from a value sent (`jane-doe.example.com` after `jane-doe`, `Jane Doe` or `jané_doe`, but not after `janedoe` or `jane-doe-shop`: every part but the last two is compared, except words such as `www` or `api`. Not hidden: `smith.com` after `Smith`, as the last two parts are only compared as a whole, and `v2.api.example.com` after `example.com`, as only one level of subdomain is recognised; letters written out in another way are not recognised: `joerg-mueller` for "Jörg Müller"), for a request too large to be compared, and for every host during an XML-RPC request. Only the current request is compared: a host given earlier, and called later by WP-Cron, is recorded. Removed if invalid |
| `http_call_ms` | number | Duration of that call, 86,400,000 at most |
| `http_call_error` | text | If that call failed: `timeout`, `dns`, `connect`, `tls`, `blocked`, `other`, or the status code from 400 (`"503"`) |
| `mail_failures` | integer | E-mails that WordPress could not hand over, 1,000,000 at most |
| `mail_message` | message | Of the first failed e-mail. Absent if it repeats, outside an address, a name or a domain of the sender, of a recipient, of a copy, of the reply address or of the login of the mail server ("user jane.doe unknown"), or if these are not known for certain, as with some plugins that send e-mails themselves. A login that is an ordinary word (`smtp`, `error`) makes it absent whenever the text contains that word |
| `cron_hook` | text | Scheduled task running at a fatal error, or the first that could not be rescheduled or removed. 80 characters of `A-Z a-z 0-9 _ . / -` and `{redacted}` at most, or `other`. The name is chosen by the developer of the site or of a plugin. Not known with `ALTERNATE_WP_CRON`. Removed if invalid |
| `cron_errors` | integer | Scheduled tasks that could not be rescheduled or removed, 1,000,000 at most |
| `db_ms` | number | Time in the database, only if the site already sets `SAVEQUERIES`; 86,400,000 at most |

`route` is one of: `front`, `page`, `page:<post type>`, `archive`, `search`, `feed`, `sitemap`, `robots`, `favicon`, `404`, `login`,
`admin`, `ajax`, `cron`, `xmlrpc`, `other`, `rest:<model>`, `rest:/<namespace>/{...}` (path hidden), `rest:unknown` (no such route).
`{redacted}` replaces a part that looks like an identifier.

## `login_failed`: failed login, in addition to the `request` event

| Field | Type | Content |
|---|---|---|
| `route` | text | As for `request` |
| `attempts` | integer | 65,535 at most |
| `ip_reputation` | text | Only if the address is listed |

The name that was tried is never kept.

## `site_state`: at most once an hour, during a pull

| Field | Type | Content |
|---|---|---|
| `wp_version`, `php_version`, `theme_version` | version | |
| `theme` | text | Name of its folder, 60 characters of `a-z 0-9 _ -` at most |
| `plugins_active`, `plugins_installed` | integer | |
| `updates_core` (0 or 1), `updates_plugins`, `updates_themes` | integer | Pending updates known to WordPress |
| `failed_logins` | integer | Over the period |
| `period_s` | integer | Seconds since the previous state, 3 days at most; 0 for the first |
| `cron_late` | integer | Scheduled tasks more than 10 minutes late |
| `page_cache` | text | Cache plugin recognised, `other` or `none` |
| `buffer_rows` | integer | Rows waiting in the site |
| `buffer_dropped` | integer | Events deleted before they were pulled, since the previous state. An estimate based on row numbers |
| `ip_list_age_h` | integer | Only if the list was downloaded: age in hours |
| `administrators` | integer | Accounts with the `administrator` role, read from the database; another role with the same rights is not counted; 1,000,000,000 at most |
| `plugin_version` | version | Version of this plugin |

## `site_change`: something was changed on the site

Never who did it. 20 per request at most, WP-CLI commands included.

Not seen: files changed without WordPress (FTP, a hacker), direct writes to the database, a command run with `--skip-plugins`, a
single update whose download fails, and the deactivation of this plugin itself: **alert on silence too**.

| Field | Type | Content |
|---|---|---|
| `change` | text | `administrator_added`, `plugin_activated`, `plugin_deactivated`, `plugin_installed`, `plugin_updated`, `plugin_deleted`, `theme_switched`, `theme_installed`, `theme_updated`, `theme_deleted`, `core_updated` or `file_editor_used` (a save was asked for in the file editor) |
| `component` | text | Folder of the plugin or theme, or file name of a plugin without a folder. 100 characters of `A-Z a-z 0-9 _ . -` at most, not starting with a dot, without `..`. Removed if invalid |
| `outcome` | text | `ok` or `failed`, absent when unknown: when several updates are made at once, WordPress only gives the last result |

A plugin or theme replaced by an uploaded zip is `plugin_installed` or `theme_installed`. An automatic update of WordPress that fails
and is then undone gives two `core_updated` with `ok`: compare with `wp_version`. When WordPress undoes the automatic update of a
plugin that causes a fatal error, only `plugin_updated` with `ok` is seen. A parent theme installed along with its child is not seen.

## `admin_login`: an administrator logged in

Only if its option is on. No name, number or address. Counts the accounts that can manage the site (`manage_options`), before any
second factor asked by another plugin. Application passwords are not seen.

| Field | Type | Content |
|---|---|---|
| `route` | text | As for `request` |
| `ip_reputation` | text | Only if the address is listed |

## Changes

New optional fields and new event names may appear without a new version: ignore those you do not know. The bundled collector
removes such fields and discards such events, so update it before the plugin.
Renaming or removing a field, or changing its meaning, increases `schema_version`.

## Pull protocol

`GET /wp-json/central-observability-connector/v1/events` (or `/?rest_route=/central-observability-connector/v1/events`)

| Parameter | Content |
|---|---|
| `after` | Last row number received, 0 at first |
| `limit` | 1 to 5000, 1000 by default. A page never holds more than 1000 events, or 1 KB per event asked |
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

## OpenTelemetry output

Default format of the collector (`--format otlp`): [OTLP JSON](https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding) as in the
[file exporter](https://opentelemetry.io/docs/specs/otel/protocol/file-exporter/), one `LogsData` per line, one log record per event.
`tests/sample-events.otlp.jsonl` holds the line made from each event of `tests/sample-events.json`. A file never holds both formats: the
collector refuses a file that starts with the other one.

| OTLP field | Content |
|---|---|
| Resource `service.name` | Value of `--site` |
| Scope `name`, `version` | `central-observability-connector`, version of the collector |
| `schemaUrl` of the scope | `https://opentelemetry.io/schemas/1.46.0` |
| `timeUnixNano` | `@timestamp` |
| `observedTimeUnixNano` | When the collector received the page |
| `eventName` | `centobs.request`, `centobs.login.failed`, `centobs.site.state`, `centobs.site.change` or `centobs.admin.login` |
| `severityNumber` | 17 (ERROR): `fatal`, or `status` from 500. 13 (WARN): `login_failed`; `administrator_added`, `file_editor_used` or outcome `failed`; `threat`, or a number above 0 in `warnings`, `mail_failures`, `http_calls_failed` or `cron_errors`. 9 (INFO): the rest |
| Attribute `log.record.uid` | `<site>/<event_id>`: records with the same value are duplicates |

A file is renamed to `<name>.1` above 50 MB: about 54,000 ordinary requests, or 193,000 with `--format flat`.

`traceId`, `spanId`, `severityText` and `body` are absent. `schema_version` is not written. An empty text is left out.

Names without `centobs.` are those of the OpenTelemetry [semantic conventions](https://opentelemetry.io/docs/specs/semconv/) 1.46.0. All are
stable there, except `log.record.uid` (development) and `process.runtime.*` (release candidate).

| Field | Attribute | Type | Content |
|---|---|---|---|
| `method` | `http.request.method` | string | `OTHER` becomes `_OTHER`; left out for `CLI` |
| `route` | `centobs.route` | string | Always. Also `http.route` (string), without `rest:`, when it is a complete REST template: `/wp/v2/posts/{id}`, never `/` alone nor with `{...}` or `{redacted}`. The prefix (`/wp-json`) is not in it |
| `status` | `http.response.status_code` | int | Left out when unknown (0) |
| `duration_ms` | `centobs.request.duration` | double | Seconds |
| `db_queries` | `centobs.db.query_count` | int | |
| `memory_peak_mb` | `centobs.php.memory.peak` | int | Bytes, precise to 0.1 MiB |
| `fatal` | `centobs.request.fatal` | boolean | With it, `error.type` (string) is `fatal_class`, else `fatal_type`. Without either, or without a fatal error, `error.type` is the status from 500, as text |
| `fatal_class` | `exception.type` | string | |
| `fatal_message` | `exception.message` | string | |
| `fatal_stack` | `exception.stacktrace` | string | One line per frame: `#0 plugins/a/b.php(12)` |
| `fatal_type` | `centobs.php.error.level` | string | |
| `fatal_file` | `code.file.path` | string | `other` and `outside` are not paths: they go to `centobs.php.error.hidden_file` (string) |
| `fatal_line` | `code.line.number` | int | |
| `threat` | `centobs.threat.category` | string | |
| `ip_reputation` | `centobs.client.reputation` | string | |
| `warnings` | `centobs.php.warning.count` | int | |
| `warning_type` | `centobs.php.warning.level` | string | |
| `warning_file` | `centobs.php.warning.file` | string | |
| `warning_line` | `centobs.php.warning.line` | int | |
| `warning_message` | `centobs.php.warning.message` | string | |
| `http_calls` | `centobs.outgoing.count` | int | |
| `http_calls_failed` | `centobs.outgoing.failed_count` | int | |
| `http_calls_ms` | `centobs.outgoing.duration` | double | Seconds |
| `http_call_host` | `centobs.outgoing.worst.host` | string | |
| `http_call_ms` | `centobs.outgoing.worst.duration` | double | Seconds |
| `http_call_error` | `centobs.outgoing.worst.error` | string | |
| `mail_failures` | `centobs.mail.failure_count` | int | |
| `mail_message` | `centobs.mail.failure_message` | string | |
| `cron_hook` | `centobs.cron.hook` | string | |
| `cron_errors` | `centobs.cron.error_count` | int | |
| `db_ms` | `centobs.db.duration` | double | Seconds |
| `attempts` | `centobs.login.attempts` | int | |
| `php_version` | `process.runtime.version` | string | With `process.runtime.name` (string), always `php` |
| `wp_version` | `centobs.wordpress.version` | string | |
| `theme` | `centobs.theme.name` | string | |
| `theme_version` | `centobs.theme.version` | string | |
| `plugins_active` | `centobs.plugins.active_count` | int | |
| `plugins_installed` | `centobs.plugins.installed_count` | int | |
| `updates_core` | `centobs.updates.core_count` | int | |
| `updates_plugins` | `centobs.updates.plugins_count` | int | |
| `updates_themes` | `centobs.updates.themes_count` | int | |
| `failed_logins` | `centobs.site.failed_login_count` | int | |
| `period_s` | `centobs.site.period` | int | Seconds |
| `cron_late` | `centobs.cron.late_count` | int | |
| `page_cache` | `centobs.page_cache.name` | string | |
| `buffer_rows` | `centobs.buffer.row_count` | int | |
| `buffer_dropped` | `centobs.buffer.dropped_count` | int | |
| `ip_list_age_h` | `centobs.ip_list.age` | int | Seconds |
| `administrators` | `centobs.site.administrator_count` | int | |
| `plugin_version` | `centobs.plugin.version` | string | |
| `change` | `centobs.change.type` | string | |
| `component` | `centobs.change.component` | string | |
| `outcome` | `centobs.change.outcome` | string | |

Fields are checked one by one, not against each other: a broken or hacked site can send `fatal_message` with `fatal` false. It is then
written as `exception.message`, and only a status from 500 gives an `error.type`.

`exception.stacktrace` can also come without `exception.type` or `exception.message`, which the conventions ask for: the class is not
always certain, and messages are off by default. `centobs.php.error.level` is there in that case.
