# Changelog

This project follows [Semantic Versioning](https://semver.org/). The version of the event format is separate: see
[docs/event-format.md](docs/event-format.md).

## 0.2.0

**Update the collector first, then the plugin.** A 0.1.0 collector throws away the new events `site_change` and `admin_login`, which are
then lost, and removes the new fields. The 0.2.0 collector understands the 0.1.0 plugin.

**The output of the collector changes format.** Add `--format flat` to keep the lines of 0.1.0, or give a new file to `--output`: the
collector refuses to mix both in one file. Steps: [Update the collector first](README.md#update-the-collector-first).

### Added

- OpenTelemetry log records (OTLP JSON), the new default of the collector, and `--format flat`. See [OpenTelemetry](docs/opentelemetry.md).
- Failures: files and lines that led to a fatal error, scheduled tasks that fail, number of e-mails not sent.
- Slowness: calls to other servers, with the name of the worst one when it fails or takes one second or more; time in the database, if
  the site already sets `SAVEQUERIES`.
- Security: `site_change` events (plugins, themes, WordPress, file editor, new administrator), also from WP-CLI, and number of administrators.
- Three options, all off, that an update never turns on: PHP warnings, text of error messages (masked, without guarantee), administrator logins.
- Documentation of [other tools](docs/other-tools.md), with or without the collector.

### Changed

- A page of the pull holds 1,000 events and 1 KB per event asked at most, whatever `limit` says.
- The privacy text suggested by the plugin names the new measurements and follows the options.

`schema_version` is still 1: only optional fields and new events were added.

## 0.1.0

First public version.
