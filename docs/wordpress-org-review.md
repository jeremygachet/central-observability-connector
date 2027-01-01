# Review against the WordPress.org rules

Self-review of version 0.2.0 by its authors, against the pages read in December 2026:
[Detailed Plugin Guidelines](https://developer.wordpress.org/plugins/wordpress-org/detailed-plugin-guidelines/),
[common issues](https://developer.wordpress.org/plugins/wordpress-org/common-issues/), the
[Plugin Handbook](https://developer.wordpress.org/plugins/) and [Plugin Check](https://wordpress.org/plugins/plugin-check/) 2.2.0.
Only the WordPress.org team can accept a plugin; this one has not been submitted.

Status: **OK**, **Exception** (a tool complains, with the reason), **To decide** (needs the owner before a submission).

## Detailed Plugin Guidelines

| # | Rule | Status | Evidence |
|---|---|---|---|
| 1 | GPL-compatible licence | OK | GPL-2.0-or-later in the header, `readme.txt` and `LICENSE`. No third-party code |
| 2 | Developers answer for the content of their plugin, terms of third parties included | OK | One outside source, IPsum: see "List of addresses" below |
| 3 | A stable version is available from the directory | OK | Nothing published elsewhere takes its place; to respect after a submission |
| 4 | Human-readable code | OK | No minified or generated code. The source is linked in `readme.txt` |
| 5 | No trialware | OK | No locked feature, no quota, no paid version |
| 6 | Software as a service allowed if documented | OK | No service is needed. The collector runs on the user's machine and is in the same repository |
| 7 | No contact with outside servers without consent | OK | Version 0.2.0 adds no contact: calls that the site makes to other servers are only counted. The only outside contact is the download of a list, off by default (`test_off_by_default`), explained next to the checkbox and in `readme.txt`. The collector is only answered once an administrator has saved a fingerprint (`test_closed_without_a_fingerprint`) |
| 8 | No executable code from outside | OK | The list is data: each entry must be a valid address, the rest is refused (`test_wrong_lists_refused`). No update checker, no `Update URI` |
| 9 | Nothing illegal, dishonest or offensive | OK | The plugin says what it does not see and does not promise protection |
| 10 | No credit on the public site without consent | OK | Nothing is ever displayed on the public site |
| 11 | No hijacking of the dashboard | OK | One settings page. A notice elsewhere only when the plugin cannot run, for administrators, and it disappears with its cause |
| 12 | No spam in the public pages | OK | Five tags, no affiliate link, no competitor named in `readme.txt` |
| 13 | Use the libraries of WordPress | OK | No library is bundled |
| 14 | Avoid frequent commits | OK | Concerns the SVN repository after a submission |
| 15 | Increase the version for each release | OK | `test_build.py` compares the main file, `readme.txt`, `CHANGELOG.md` and the collector. The tag is made by hand, see [Contributing](../CONTRIBUTING.md#release) |
| 16 | Complete plugin at submission | OK | |
| 17 | Respect trademarks | OK | Neither the name nor the slug contains the mark of another. GitHub, IPsum and others are only named to say what is contacted or tested, with a line that denies any affiliation |
| 18 | The directory may change its rules | OK | Nothing to do |

### List of addresses

**IPsum** is published under the Unlicense and served by raw.githubusercontent.com, under the terms of GitHub. It is compiled from more
than 30 public blocklists whose own terms may differ and were not checked. The plugin contains no copy: each site downloads the list itself,
only if the administrator ticks the box.

## Common issues and handbook

| Rule | Status | Evidence |
|---|---|---|
| Sanitise and validate input | OK | `$_POST` after `check_admin_referer()`, exact form expected for a fingerprint. `$_SERVER` goes through `sanitize_text_field()` (`server_value()`), then a list, an exact pattern or `filter_var()`. Two values are only unslashed, the requested address and the browser name, because sanitising would remove the attacks to recognise (`raw_server_value()`): they are compared in memory, never stored or displayed |
| Escape output | OK | Late escaping everywhere. One exception: JSON lines sent as `application/x-ndjson`, which HTML escaping would break |
| Nonces and capabilities | OK | `manage_options` and a nonce for each form (`test_refusals`) |
| Safe SQL | OK | Every query that is not constant text goes through `$wpdb->prepare()`, table names included (`%i`). Two exceptions: the definition given to `dbDelta()`, and the groups of placeholders of an INSERT of several rows |
| REST route with a permission check | OK | The route is only declared for a request that carries the right token, compared with `hash_equals()`. Otherwise: usual 404 (`test_same_404_as_a_missing_route`) |
| Prefixes of at least four characters | OK | `centobs_`, `CENTOBS_`, namespace `CentralObservabilityConnector`. `DONOTCACHEPAGE` is shared by the cache plugins |
| No direct access to files | OK | Each file checks `ABSPATH` or `WP_UNINSTALL_PLUGIN` |
| No change of PHP or site settings | OK | A silent error handler and database wait times are set for a few milliseconds at the end of a request, then restored (`test_wordpress_gets_its_timeouts_back`). For the handler of a whole request, see [Error handler](#error-handler) |
| Direct use of mysqli | Exception | `SET SESSION` and `mysqli_errno()` in `lock.php`. `$wpdb->query()` reconnects after a lost connection, up to five times with a pause of one second, and prints an error page on failure: at the end of a visitor's page, that would freeze the site. `$wpdb` has no equivalent without this risk. The two queries are constant text, and the plugin refuses to start if the connection is not mysqli. `SHOW ERRORS` could replace `mysqli_errno()`, but returns nothing on a server where `max_error_count` is 0: a lock would then go unnoticed and slow down every page |
| HTTP API | OK | `wp_safe_remote_get()`, maximum size, time limit, no redirect, certificate checked (`test_etag_redirect_and_size_limit`) |
| Files in the uploads folder | OK | `wp_get_upload_dir()` only, own subfolder, removed at uninstall. If uploads are on remote storage, nothing is written. The name of the list file is drawn at random, as nginx ignores `.htaccess` (`test_file_name_cannot_be_guessed`). File functions of PHP instead of WP_Filesystem, which may ask for FTP credentials and cannot read a few bytes in the middle of a file |
| Cron | OK | Two daily tasks, removed at deactivation |
| Deactivation | OK | The table is emptied. If a lock prevents it, deactivation still completes and one page, or a WP-CLI warning, says what remains (`test_long_lock_warns_and_purges_later`), unless another plugin redirects first (`test_another_plugin_redirects_during_a_bulk_deactivation`) |
| Uninstall | OK | `uninstall.php` removes the table, options, tasks and files (`test_no_trace_left`). If the table is locked, the deletion is refused and nothing is lost (`test_activation_and_deletion_do_not_wait_for_the_lock`). Copies in the user's backups remain |
| Privacy | OK | No field is meant for personal data by default (`test_no_sensitive_value_in_the_database`). Dates and technical names can still say something about a person, and two options can add more, off until an administrator ticks them, each with an explanation next to it: see [Data and options](#data-and-options). The text for the privacy policy, given through `wp_add_privacy_policy_content()`, names what is recorded and follows the options (`test_privacy_text_follows_the_options`) |
| Personal data exporter and eraser | None, on purpose | See [Why there is no exporter or eraser](#why-there-is-no-exporter-or-eraser) |
| Translation | OK | Literal texts, text domain equal to the slug, `.pot` and French translation in `languages/`. `load_plugin_textdomain()` is only called before WordPress 6.8, which needs it for a bundled translation |
| Headers and `readme.txt` | OK | Checked by Plugin Check. Short description under 150 characters, "Tested up to" in `readme.txt` only |
| Contributors | **To decide** | `jeremygachet` must be an account on WordPress.org; not checked |
| Versions declared | OK | WordPress 6.5 and PHP 8.1 are the lowest versions supported. Before each release, the whole test suite is run by hand on them: see [Contributing](../CONTRIBUTING.md#release) |
| Only useful files in the zip | OK | `test_build.py` compares the exact list. The collector is not in the zip: it does not run on the site |
| Name of the main file, folder and slug | OK | `central-observability-connector` |

## Data and options

New in 0.2.0, always recorded: files and lines that led to a fatal error (never the arguments), scheduled tasks that fail, number of e-mails not
sent, calls to other servers (host of the worst one, never the address or parameters), changes made to the site (never who made them),
number of administrators. No field is meant for personal data, and a host that the visitor has just sent is hidden
(`test_host_sent_by_the_visitor`). Two things can still say something about a person, and the suggested privacy text tells the owner so:

- the date of each request to the login page or the administration, and of each change, when one person runs the site;
- a technical name that contains a person's name: a server called (`smith.com` after "Smith", or a host given earlier and called by WP-Cron),
  a REST path added under a WordPress route (`/wp/v2/posts/smith`), a theme, plugin, PHP file, exception class, post type or scheduled task.

Three new options, all off after an installation (`test_off_by_default`) and after an update (`test_update_from_the_first_version`):

| Option | Personal data? |
|---|---|
| PHP warnings: number, file and line of the first one | No. Off because it adds a function around the whole site |
| Text of error messages | **Possible.** What has a recognisable shape, and what the visitor sent, is masked first (`tests/message-cases.php`). A name read from the database or from an uploaded file is not recognised. The checkbox says so |
| Administrator logins: date and time, no name | **Possible.** On a site with a single administrator, the date is about that person. The checkbox says so |

### Why there is no exporter or eraser

The tools of WordPress look for the data of a person from an e-mail address. No row of this plugin holds an address, an account number
or a name in a field of its own. If a message lets a name through, nothing links it to an account, and a search by e-mail address could not
find it. An administrator login has no name either. An exporter would always answer "nothing", which would be misleading.

What exists instead: rows are deleted at the first cleanup after 3 days, deactivating the plugin empties the table at once, and unticking an
option stops new rows.

### Error handler

`set_error_handler()` and `error_reporting()` often announce debugging code. Here:

- `includes/warnings.php` installs a handler for the whole request, **only if the option for warnings is on**. PHP has no other way to
  see a warning that does not end the page. It only receives `E_WARNING` and `E_USER_WARNING`, counts them, and returns `false`: PHP then
  displays and logs them as usual, and `error_get_last()` still works (`test_the_page_sees_no_difference`,
  `test_error_still_visible_to_other_plugins`). If another handler is already there, ours is removed at once and nothing is counted.
- The same file calls `error_reporting()` **without an argument**: it reads the level, to leave out the warnings silenced with `@`. The level is
  never changed.
- `includes/request.php` and `includes/fatal-errors.php` install a handler for a few milliseconds, around the plugin's own code, so
  that its own warnings do not replace the error of the site. It is restored in a `finally` block.

## Plugin Check

`wp plugin check central-observability-connector --include-experimental`, and the checks that need a running site: **no error, no warning**, with
these exceptions written in the code, each next to its reason:

| Code | Where | Reason |
|---|---|---|
| `Offloading.OffloadedContent` (error) | `ip-list.php`, address of IPsum | The rule targets scripts, styles and images. This is a list of IP addresses, read by the server and only if the administrator turns it on |
| `Offloading.OffloadedContent` (error) | `settings.php`, text of the checkbox | The sentence names the service that is contacted. Nothing is loaded from it |
| `DiscouragedFunctions.load_plugin_textdomainFound` (warning) | `environment.php` | WordPress 6.5 to 6.7 only |
| `PHPErrorReporting.DirectErrorReportingCall` (warning) | `warnings.php` | `error_reporting()` without an argument only reads the level: see [Error handler](#error-handler) |

A human reviewer may see these differently. The coding standards (WPCS), PHPCompatibilityWP and PHPStan level 6 report nothing else; every
other exception is a `phpcs:ignore` or `phpcs:disable` comment with its reason.
