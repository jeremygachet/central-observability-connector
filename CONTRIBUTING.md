# Contributing

Bug reports and pull requests are welcome. For a large change, please open an issue first.

## Rules

- Code, comments, messages and commits are in English. French is an extra: `README.fr.md` and the translation in `languages/`.
- Write the test first, and see it fail.
- **Never recorded:** page address, parameters, slug, search terms, IP address, browser, referrer, cookies, user name, e-mail, token,
  submitted content. No field may hold them, whatever the options. The text of an error is the only place where one can slip through: hence
  the next rule.
- **Anything new that can say something about a person is an option, off by default** (the exceptions are dates and technical names, see
  the README), that no update turns on, with a text next to the checkbox and in the
  privacy text. The text of an error always goes through `mask_message()`. Never call this a guarantee: it lets some names through, and
  `tests/message-cases.php` lists its known limits.
- Any new field needs a line in [docs/event-format.md](docs/event-format.md), with its OpenTelemetry attribute, a check in
  `collector/collector.py`, an example in `tests/sample-events.json` and `tests/sample-events.otlp.jsonl`, and must pass the `Privacy`
  tests, which run without any option, then with all of them.
- No dependency at run time, neither for the plugin nor for the collector.
- Do not copy detection rules from another project: describe the attack from a public source, and add it to
  [docs/credits.md](docs/credits.md).

## Tests

You need Docker, Python 3.12 or later, Git, `rsync` and `zip`. Work in a clone, not in a downloaded
archive: the zip only contains files that Git tracks. `git add` a new one first. The clone needs the tag `v0.1.0`: a test
pulls with the first collector.

```sh
python3 -m unittest discover -s tests -p test_collector.py   # collector alone, 30 seconds
python3 -m unittest discover -s tests -p test_opentelemetry.py   # its output read by the real OpenTelemetry Collector, 1 minute
tests/run.sh                                                 # everything but the line above, on a disposable WordPress
WP_IMAGE=6.5-php8.1-apache tests/run.sh                      # another WordPress and PHP
DB_IMAGE=mysql:8.4 tests/run.sh                              # another database
MEASURE=1 tests/run.sh                                       # also measures the cost per page
```

Static checks, with [Composer](https://getcomposer.org/) and [Ruff](https://docs.astral.sh/ruff/):

```sh
composer install
composer lint      # WordPress coding standards and PHP compatibility
composer analyse   # PHPStan
ruff check .
```

[Plugin Check](https://wordpress.org/plugins/plugin-check/), on the disposable WordPress:

```sh
KEEP=1 TESTS=test_plugin.Settings tests/run.sh   # installs the plugin and leaves the site running
cd tests
docker compose exec -T cli wp plugin install plugin-check --activate
docker compose exec -T cli wp plugin check central-observability-connector --include-experimental
docker compose down -v && rm .env
```

Nothing runs by itself on GitHub: run all of this before you propose a change.

## Translations

After changing a text, with [WP-CLI](https://wp-cli.org/):

```sh
bin/translations.sh
```

Then complete `languages/central-observability-connector-fr_FR.po` and run it again.

## Release

1. Change the version in `central-observability-connector.php` (twice), `collector/collector.py`, `readme.txt` and `CHANGELOG.md`. A test
   compares them. Then run `bin/translations.sh`, which copies it.
2. Run everything above: the tests on the default WordPress, on `WP_IMAGE=6.5-php8.1-apache` (the lowest versions supported) and with
   `DB_IMAGE=mysql:8.4`, `test_opentelemetry.py`, the static checks and Plugin Check.
3. Commit, then put the tag `v<version>` on that commit and push both.
4. Run `bin/build.sh` on that commit. It writes `dist/central-observability-connector.zip` and its checksum, `.zip.sha256`.
5. Create the release on GitHub from the tag, with these two files, without renaming them: the README links to the zip by its name.
