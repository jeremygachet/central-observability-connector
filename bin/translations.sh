#!/bin/sh
# Updates languages/ from the source code. Needs WP-CLI ("wp").
set -eu
cd "$(dirname "$0")/.."
base=languages/central-observability-connector
wp i18n make-pot . "$base.pot" --exclude=bin,collector,dist,docs,tests,vendor \
	--headers='{"Report-Msgid-Bugs-To":"https://github.com/jeremygachet/central-observability-connector/issues","Last-Translator":"","Language-Team":""}'
wp i18n update-po "$base.pot" languages
wp i18n make-mo languages
