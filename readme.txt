=== Central Observability Connector ===
Contributors: jeremygachet
Tags: monitoring, observability, performance, security, logs
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 0.2.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Records durations, errors and site state, with no field for personal data by default, for a collector you run to pull into your monitoring stack.

== Description ==

Shared hosting rarely lets you install a monitoring agent. This plugin measures the site from the inside and keeps the measurements for about three days. A small Python script, run on your own machine, pulls them over HTTPS and writes OpenTelemetry log records, or plain JSON lines, that your monitoring can read. The site never connects to your monitoring system.

**What it records**

* For each request handled by PHP: kind of page (such as `page:post`), method, status, duration, number of database queries, memory.
* What fails: PHP fatal errors (type, exception class, file, line, and the files and lines that led there), scheduled tasks that fail, number of e-mails that WordPress could not send.
* What is slow: calls that the site makes to other servers, with the name of the server when a call fails or takes one second or more.
* Security: number of failed logins, without the name that was tried, and category of a well-known attack recognised in the address (such as `sql_injection`). Nothing is blocked.
* Changes: plugin or theme installed, updated, activated, deactivated or deleted, WordPress updated, file editor used, new administrator. Never who did it.
* If you turn the list of malicious addresses on: the word `malicious` or `suspicious` when the address of the visitor is on it.
* At most once an hour, during a pull: versions, folder name of the active theme, number of plugins and administrators, pending updates and late scheduled tasks, name of a page cache plugin.

**Three options, all off**

They are off after an installation, and an update never turns them on.

* Count PHP warnings: how many for each request, file and line of the first one.
* Record the text of error messages: e-mail and IP addresses, links, file paths, quoted text, long codes and numbers, and what the visitor sent are masked first. This is not a guarantee: a message can still contain a name read from your database, such as "Customer Smith not found", or from an uploaded file, or the name of a form field.
* Record administrator logins: date and time, without the name and, if you use the list of malicious addresses, whether the address is on it.

**What it never records**

Page address, parameters, slug, search terms, IP address, browser, referrer, cookies, user name, e-mail, token, submitted content. The page address and the browser name are compared in memory with descriptions of attacks, then forgotten. So is the IP address, with the list of malicious addresses, only if you turn that list on. The text of error messages is not recorded either, unless you turn its option on.

**What can still concern a person**

No field is meant for personal data by default, but two things can still say something about a person, even with every option off:

* The date of each request to the login page or the administration, and of each change made to the site, when one person runs the site.
* A technical name that contains a person's name: server called, REST path, theme, plugin, PHP file, exception class, post type, scheduled task.

**What it cannot see**

Pages served by a page cache, images and other files do not go through PHP: they are not recorded. Nor are files changed by FTP or by a hacker.

The collector, the event format and the source code are on [GitHub](https://github.com/jeremygachet/central-observability-connector). The collector needs Python 3.12 or later on Linux or macOS.

== Installation ==

Everything happens in the WordPress administration, as an administrator: no command line, no FTP.

1. Download [central-observability-connector.zip](https://github.com/jeremygachet/central-observability-connector/releases/latest/download/central-observability-connector.zip) and do not unzip it. The green "Code > Download ZIP" button of GitHub gives the source code: do not install it, updates would not work.
2. In WordPress, open Plugins > Add Plugin ("Add New Plugin" in older versions) and click "Upload Plugin".
3. Choose the zip, click "Install Now", then "Activate Plugin".
4. Open Settings > Observability.

To update, do the same with the new zip and choose "Replace current with uploaded". Settings and measurements are kept. If you use the collector, update it first: an older one throws away the events it does not know.

The site must use HTTPS. Multisite, SQLite, 32-bit PHP and plugins that replace the database class (HyperDB, LudicrousDB) are not supported: the plugin then refuses to start and says why.

= Connect your monitoring =

This part happens on your monitoring machine, not on the site. It needs Python 3.12 or later on Linux or macOS.

1. Download `collector/collector.py` from the GitHub repository and run `python3 collector.py --new-token example.token`. It prints a fingerprint of 64 characters.
2. In WordPress, in Settings > Observability, paste the fingerprint and save.
3. Run `python3 collector.py --url https://example.com --site example.com --token example.token --state example.state --output example.jsonl`.

The file holds [OpenTelemetry log records](https://github.com/jeremygachet/central-observability-connector/blob/main/docs/opentelemetry.md). Add `--format flat` for simple JSON lines.

To use Logstash, Filebeat, Vector, Fluent Bit, Grafana Alloy or curl, see [Other tools](https://github.com/jeremygachet/central-observability-connector/blob/main/docs/other-tools.md).

== External services ==

By default the plugin contacts no external service.

If an administrator ticks "Compare visitors' IP addresses with a public list of malicious addresses", the site downloads this list once a day, and again after 1, 3, 9 then 23 hours if a download fails. Unticking the box stops the downloads and deletes the list.

What is sent: an ordinary download request. GitHub sees the IP address of your server, the time, the name `central-observability-connector` and the version label (ETag) of the list already held. It receives neither the address of your site nor anything about your visitors: the comparison happens on your server.

* **IPsum**, a list of IP addresses, downloaded from raw.githubusercontent.com, a service of GitHub: [project](https://github.com/stamparm/ipsum), [GitHub terms of service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service), [GitHub privacy statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).

IPsum is published under the Unlicense. It is compiled from more than 30 public blocklists, whose own terms may differ: the project page links to them.

This plugin is not affiliated with IPsum or GitHub.

== Frequently Asked Questions ==

= The collector gets a 404. Why? =

The route only exists for a request in HTTPS that carries the right token. Otherwise WordPress gives its usual 404. Check the fingerprint in Settings > Observability, then "HTTPS behind a proxy" below.

= The collector gets a 401. Why? =

Another plugin closes the REST API to anonymous visitors. Allow the route `/central-observability-connector/v1/events` in it. The route checks the token itself.

= HTTPS behind a proxy =

If a proxy or CDN receives HTTPS and talks to the site in HTTP, WordPress does not know that the visit is secure. Add this to wp-config.php, above "That's all, stop editing!", only if the proxy always sets this header itself:

`if ( 'https' === ( $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '' ) ) { $_SERVER['HTTPS'] = 'on'; }`

= Can an error message reveal personal data? =

Not by default: the text of messages is not recorded. If you turn the option on, what looks personal is masked first, but this cannot be guaranteed: a name or a postal address read from your database or from an uploaded file has no shape that can be recognised. Turn it on only if your privacy policy allows it. Unticking the box stops new messages; those already stored are deleted after about three days, and stay in your monitoring system as long as you decide.

= How long are the measurements kept? =

They are deleted at the first cleanup after 3 days. Cleanup runs at each pull, once a day by WP-Cron, and after one write in a hundred. A site without visits, pulls or WP-Cron keeps them longer. The very last row always stays until a newer one is written. Each cleanup also brings the table back to 50,000 rows at most: it can hold more between two cleanups. Change this number with `define( 'CENTOBS_MAX_ROWS', 20000 );` in wp-config.php (200,000 at most).

= What happens when I deactivate or delete the plugin? =

Deactivating empties the table and keeps the settings. If the table stays locked for more than five seconds, by a backup for example, a page or a WP-CLI message says so, and the table is emptied when you activate the plugin again. WordPress refuses to delete the plugin while the table is locked. Deleting the plugin removes its table, options, tasks and files.

= Can it slow down my site? =

Each request adds one short database write at its very end. If another process locks the table, a page waits one second at most, then nothing is recorded for a minute.

= Can a plugin's REST routes reveal names? =

The full model of a route is kept only for routes that WordPress itself declares. For the others only the namespace is kept, for example `rest:/shop/v3/{...}`. A path that a plugin adds under a WordPress route, such as `/wp/v2/posts/smith`, is not told apart and can be recorded in full. The filters `centobs_trusted_rest_namespaces` and `centobs_rest_namespace_name` change this.

== Changelog ==

= 0.2.0 =
**Update the collector first, then the plugin.** An older collector throws away the events it does not know, and they are lost.

* The collector writes OpenTelemetry log records by default. Add `--format flat` to keep the lines of 0.1.0.
* New: files and lines that led to a fatal error, scheduled tasks that fail, e-mails not sent, calls to other servers.
* New: changes to plugins, themes and WordPress, use of the file editor, new administrators, number of administrators.
* New options, all off: PHP warnings, text of error messages, administrator logins.

= 0.1.0 =
First public version.

== Upgrade Notice ==

= 0.2.0 =
If you use the collector, update it before the plugin: an older one throws away the new events. The three new options are off.
