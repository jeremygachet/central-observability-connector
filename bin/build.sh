#!/bin/sh
# Builds dist/central-observability-connector.zip, the file to install in WordPress, and its checksum.
# The same code always gives the same zip: dates, permissions and order are fixed.
set -eu
cd "$(dirname "$0")/.."
slug=central-observability-connector
mkdir -p dist
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Only files known to git: a token or a measurement file left in the folder never goes into the zip.
git ls-files -z -- "$slug.php" uninstall.php includes languages readme.txt LICENSE | rsync --from0 --files-from=- ./ "$tmp/$slug/"
find "$tmp/$slug" -type d -exec chmod 755 {} +
find "$tmp/$slug" -type f -exec chmod 644 {} +
find "$tmp/$slug" -exec touch -d '2026-01-01T00:00:00Z' {} +
(cd "$tmp" && find "$slug" | LC_ALL=C sort | TZ=UTC zip -q -X -@ "$slug.zip")
mv "$tmp/$slug.zip" "dist/$slug.zip"
(cd dist && sha256sum "$slug.zip" | tee "$slug.zip.sha256")
