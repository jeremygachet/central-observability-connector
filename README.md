# Central Observability Connector

*[Version française](README.fr.md)*

Brings a WordPress site into your central monitoring when you cannot install an agent on its server, as on shared hosting.

```
 WordPress site                                  your machine
┌──────────────────────────────┐                ┌───────────────────────────────────┐
│ request → plugin → table     │ ◄── HTTPS ───  │ collector.py → JSON lines → your  │
│ (about 3 days, 50,000 rows)  │    + token     │                monitoring tool    │
└──────────────────────────────┘                └───────────────────────────────────┘
```

- **The plugin** measures each request and keeps the result in a table of the site.
- **`collector/collector.py`** pulls the measurements. The site never connects to your machine, which needs no open port.
- **The output** is plain JSON lines ([event format](docs/event-format.md)). [Elasticsearch](docs/elasticsearch.md) is one example.

## What it records, and what it does not

Recorded: kind of page, method, status, duration, database queries, memory, PHP fatal errors (type, class, file, line), number of failed
logins, category of a recognised attack and, once an hour, versions and counters of the site.

**Never recorded or sent:** page address, parameters, slug, search terms, IP address, browser, referrer, cookies, user name, e-mail,
token, submitted content, text of error messages. The page address, IP address and browser name are compared in memory with descriptions
of attacks, then forgotten. Nothing is blocked.

Two names of your own can appear: the technical name of a post type (`page:book`) and the namespace of a plugin's REST routes
(`rest:/shop/v3/{...}`). Their paths are hidden, because a plugin can put a name or a secret there.

## Install

Requirements: WordPress 6.5 or later, 64-bit PHP 8.1 or later, MySQL or MariaDB, HTTPS. Not supported: multisite, SQLite, and a
`wp-content/db.php` that replaces the database class (HyperDB, LudicrousDB; the one of Query Monitor is fine). The plugin then refuses to
start, and says why. The collector needs Python 3.12 or later on Linux or macOS, and nothing else.

1. Create the token on your machine. It stays there; the command prints its **fingerprint**:

   ```sh
   python3 collector/collector.py --new-token example.token
   ```

2. In WordPress, install `central-observability-connector.zip` from the [releases](https://github.com/jeremygachet/central-observability-connector/releases)
   (Plugins > Add New > Upload Plugin) and activate it.
3. In Settings > Observability, paste the fingerprint and save.
4. Start the collector. It pulls every minute:

   ```sh
   python3 collector/collector.py --url https://example.com --site example.com \
     --token example.token --state example.state --output example.ndjson
   ```

Have it restarted automatically (systemd, or a container with `restart: always`): it waits and tries again when the site does not
answer, but stops if the disk is full. It then resumes where it was. Its files are readable by its own account only. At 50 MB the output
becomes `example.ndjson.1`, which replaces the previous one. A container limited to 64 MB of memory is enough.

To change the token, repeat steps 1 and 3 with a new file. To close access, use the "Revoke access" button.

### Collector options

| Option | Default | Use |
|---|---|---|
| `--url`, `--site`, `--token`, `--state` | required | Address of the site, name added to events, token file, cursor file |
| `--output FILE` | standard output | File of JSON lines |
| `--interval SECONDS` | 60 | Time between two pulls; grows up to 15 minutes after failures |
| `--limit N` | 1000 | Events per page, 5000 at most |
| `--bearer` | off | Sends the token in `Authorization: Bearer`. Some login plugins then refuse the request |
| `--once` | off | Pulls once, then stops |
| `--allow-http` | off | For tests on 127.0.0.1 only |

### Plugin options

| Where | Name | Default | Use |
|---|---|---|---|
| Settings > Observability | Recognise known attacks | on | Fills `threat`. Happens on the site only |
| Settings > Observability | Lists of malicious addresses | **off** | Fills `ip_reputation`. Your server then contacts GitHub and Spamhaus once a day |
| `wp-config.php` | `CENTOBS_MAX_ROWS` | 50000 (about 13 MB) | Rows kept, 200,000 at most |
| `wp-config.php` | `CENTOBS_ALLOW_HTTP` | not set | `true` accepts pulls without HTTPS. For local tests only |
| filter | `centobs_trusted_rest_namespaces` | `array()` | Namespaces whose full route models are safe to record |
| filter | `centobs_rest_namespace_name` | the namespace | Changes or hides (empty string) the name recorded |

```php
add_filter( 'centobs_trusted_rest_namespaces', fn( $namespaces ) => array( ...$namespaces, 'shop/v3' ) );
```

### HTTPS behind a proxy

If a proxy or CDN receives HTTPS and talks to the site in HTTP, WordPress does not know that the visit is secure and every pull gets a
404. Add this to `wp-config.php`, above "That's all, stop editing!", **only if the proxy always sets this header itself**:

```php
if ( 'https' === ( $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '' ) ) {
	$_SERVER['HTTPS'] = 'on';
}
```

## Limits

- **Cost:** about 1 ms per page in our tests (0.3 to 1.6 ms, WordPress 7.2, one processor core), mostly for one database write.
- **What the web server answers without PHP is not seen:** cached pages, images, files, refusals. With a page cache, most visits are
  therefore missing. The `page_cache` field names the cache that was recognised.
- `threat` is a hint, not proof. Only the first 4,096 characters of the address, and the browser name, are examined; not forms or cookies.
  Words typed in common search fields only count when they form an obvious attack.
- A plugin that adds its own path *under* a WordPress route, such as `/wp/v2/posts/smith`, is not told apart from WordPress: that path is
  recorded as the plugin declares it.
- Behind a proxy, WordPress may see the address of the proxy: `ip_reputation` then stays absent. `X-Forwarded-For` is ignored, as
  anyone can forge it.
- Not recorded: errors before the plugin is loaded, a request during which another plugin calls `exit` in the `shutdown` action or forgets
  an open transaction, and WP-CLI commands.
- If a backup locks the table, a page waits one second at most, then nothing is recorded for a minute, and so on until the lock ends. If
  the uploads folder is not writable, this pause cannot be noted and each page waits its second.
- Measurements are deleted **at the first cleanup after 3 days**: at each pull, daily by WP-Cron, and after one write in a hundred. Without
  visits, pulls or WP-Cron, they stay longer. The last row stays until a newer one is written. `buffer_dropped` counts what was lost before
  being pulled.
- Deactivating empties the table. If it stays locked for more than five seconds, a message says so and the rows remain until you activate
  the plugin again or delete it. A deactivation through the REST API shows no message. Copies in your database backups are not touched.
- While the plugin is stopped by an incompatibility, WP-Cron still deletes old rows.
- After a restored backup, up to 3 days of events can arrive twice, with another `event_id`.

## Security

- The route is declared only for a request in HTTPS with the right token. Otherwise WordPress gives its usual 404.
- The site only knows the SHA-256 fingerprint of the token, which has 256 random bits, and compares it in constant time.
- The collector treats the site as a stranger: size, duration, number of lines, dates and fields are limited, and redirects are not followed.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Alternatives

If you can install software on the server, an agent sees more: the [OpenTelemetry](https://opentelemetry.io/) instrumentation for PHP, or
the agent of your monitoring tool. [Query Monitor](https://wordpress.org/plugins/query-monitor/) shows far more detail, for the
administrator looking at a page. The logs of the web server, if your host provides them, also cover cached pages.

## More

[Event format](docs/event-format.md) · [Elasticsearch example](docs/elasticsearch.md) · [Sources and credits](docs/credits.md) ·
[WordPress.org review](docs/wordpress-org-review.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

Licence: [GPL-2.0-or-later](LICENSE).
