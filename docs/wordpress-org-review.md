# Review against the WordPress.org rules

Self-review of version 0.1.0 by its authors, against the pages read in December 2026:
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
| 7 | No contact with outside servers without consent | OK | The only outside contact is the download of a list, off by default (`test_off_by_default`), explained next to the checkbox and in `readme.txt`. The collector is only answered once an administrator has saved a fingerprint (`test_closed_without_a_fingerprint`) |
| 8 | No executable code from outside | OK | The list is data: each entry must be a valid address, the rest is refused (`test_wrong_lists_refused`). No update checker, no `Update URI` |
| 9 | Nothing illegal, dishonest or offensive | OK | The plugin says what it does not see and does not promise protection |
| 10 | No credit on the public site without consent | OK | Nothing is ever displayed on the public site |
| 11 | No hijacking of the dashboard | OK | One settings page. A notice elsewhere only when the plugin cannot run, for administrators, and it disappears with its cause |
| 12 | No spam in the public pages | OK | Five tags, no affiliate link, no competitor named in `readme.txt` |
| 13 | Use the libraries of WordPress | OK | No library is bundled |
| 14 | Avoid frequent commits | OK | Concerns the SVN repository after a submission |
| 15 | Increase the version for each release | OK | `test_build.py` compares the main file, `readme.txt` and `CHANGELOG.md`; the release workflow also compares the tag |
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
| No change of PHP or site settings | OK | An error handler and database wait times are set for a few milliseconds at the end of a request, then restored (`test_wordpress_gets_its_timeouts_back`) |
| Direct use of mysqli | Exception | `SET SESSION` and `mysqli_errno()` in `lock.php`. `$wpdb->query()` reconnects after a lost connection, up to five times with a pause of one second, and prints an error page on failure: at the end of a visitor's page, that would freeze the site. `$wpdb` has no equivalent without this risk. The two queries are constant text, and the plugin refuses to start if the connection is not mysqli. `SHOW ERRORS` could replace `mysqli_errno()`, but returns nothing on a server where `max_error_count` is 0: a lock would then go unnoticed and slow down every page |
| HTTP API | OK | `wp_safe_remote_get()`, maximum size, time limit, no redirect, certificate checked (`test_etag_redirect_and_size_limit`) |
| Files in the uploads folder | OK | `wp_get_upload_dir()` only, own subfolder, removed at uninstall. If uploads are on remote storage, nothing is written. The name of the list file is drawn at random, as nginx ignores `.htaccess` (`test_file_name_cannot_be_guessed`). File functions of PHP instead of WP_Filesystem, which may ask for FTP credentials and cannot read a few bytes in the middle of a file |
| Cron | OK | Two daily tasks, removed at deactivation |
| Deactivation | OK | The table is emptied. If a lock prevents it, deactivation still completes and one page, or a WP-CLI warning, says what remains (`test_long_lock_warns_and_purges_later`), unless another plugin redirects first (`test_another_plugin_redirects_during_a_bulk_deactivation`) |
| Uninstall | OK | `uninstall.php` removes the table, options, tasks and files (`test_no_trace_left`). If the table is locked, the deletion is refused and nothing is lost (`test_activation_and_deletion_do_not_wait_for_the_lock`). Copies in the user's backups remain |
| Privacy | OK | No personal data is stored (`test_no_sensitive_value_in_the_database`), so there is nothing to export or erase. The suggested text names what is derived from a visitor: category of an attack, `malicious` or `suspicious`, number of failed logins. It is given for the privacy policy through `wp_add_privacy_policy_content()` |
| Translation | OK | Literal texts, text domain equal to the slug, `.pot` and French translation in `languages/`. `load_plugin_textdomain()` is only called before WordPress 6.8, which needs it for a bundled translation |
| Headers and `readme.txt` | OK | Checked by Plugin Check. Short description under 150 characters, "Tested up to" in `readme.txt` only |
| Contributors | **To decide** | `jeremygachet` must be an account on WordPress.org; not checked |
| Versions declared | OK | WordPress 6.5 and PHP 8.1 are the lowest versions on which the whole test suite runs. The matrix is in `.github/workflows/ci.yml` |
| Only useful files in the zip | OK | `test_build.py` compares the exact list. The collector is not in the zip: it does not run on the site |
| Name of the main file, folder and slug | OK | `central-observability-connector` |

## Plugin Check

`wp plugin check central-observability-connector --include-experimental`, and the checks that need a running site: **no error, no warning**, with
these exceptions written in the code, each next to its reason:

| Code | Where | Reason |
|---|---|---|
| `Offloading.OffloadedContent` (error) | `ip-list.php`, address of IPsum | The rule targets scripts, styles and images. This is a list of IP addresses, read by the server and only if the administrator turns it on |
| `Offloading.OffloadedContent` (error) | `settings.php`, text of the checkbox | The sentence names the service that is contacted. Nothing is loaded from it |
| `DiscouragedFunctions.load_plugin_textdomainFound` (warning) | `environment.php` | WordPress 6.5 to 6.7 only |

A human reviewer may see these differently. The coding standards (WPCS), PHPCompatibilityWP and PHPStan level 6 report nothing else; every
other exception is a `phpcs:ignore` or `phpcs:disable` comment with its reason.
