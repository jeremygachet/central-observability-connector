#!/bin/sh
# Runs every test on a new WordPress, then removes everything it created. Needs Docker, Python 3.12+, Git, rsync and zip.
#   tests/run.sh                                    WordPress 7.2, PHP 8.3, MariaDB
#   WP_IMAGE=6.5-php8.1-apache tests/run.sh         another tag of the "wordpress" image
#   DB_IMAGE=mysql:8.4 tests/run.sh                 another database
#   TESTS="test_plugin.Threats" tests/run.sh        some tests only
#   KEEP=1 tests/run.sh                             leaves the site running
set -eu
cd "$(dirname "$0")"
export PORT="${PORT:-18087}"
new_password() { python3 -c 'import secrets; print(secrets.token_hex(16))'; }
# Disposable passwords, in a file that git ignores.
[ -f .env ] || (umask 077; printf 'DB_PASSWORD=%s\nUSER_PASSWORD=%s\n' "$(new_password)" "$(new_password)" > .env)
finish() { [ -n "${KEEP:-}" ] || { docker compose down -v --remove-orphans >/dev/null 2>&1; rm -f .env; }; }
trap finish EXIT
../bin/build.sh
docker compose down -v --remove-orphans >/dev/null 2>&1 # Left over from a run with KEEP=1.
docker compose up -d --quiet-pull
python3 set_up_site.py
python3 -m unittest ${TESTS:-test_build test_collector test_plugin}
[ -z "${MEASURE:-}" ] || python3 measure.py
