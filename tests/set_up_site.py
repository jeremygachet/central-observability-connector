"""Installs WordPress, the built zip and the neighbour plugin in the disposable site."""
import time
import urllib.error
import urllib.request

from bench import SLUG, URL, compose, shell, test_password, wp

for _ in range(90):
    try:
        urllib.request.urlopen(URL, timeout=5).close()
        break
    except (urllib.error.URLError, OSError):
        time.sleep(1)
password = test_password()
wp("core", "install", f"--url={URL}", "--title=Test", "--admin_user=test-admin",
   f"--admin_password={password}", "--admin_email=admin@example.invalid", "--skip-email")
wp("user", "create", "test-editor", "editor@example.invalid", "--role=editor", f"--user_pass={password}")
wp("option", "update", "permalink_structure", "/%postname%/")
shell("""cat > .htaccess <<'F'
RewriteEngine On
RewriteBase /
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
F
cp /usr/local/etc/php/php.ini-production /usr/local/etc/php/php.ini && apachectl graceful 2>/dev/null""", "web")
# The disposable site is in HTTP: without this constant, the plugin refuses every pull.
wp("config", "set", "CENTOBS_ALLOW_HTTP", "true", "--raw")
# Otherwise WordPress 6.5 updates itself in the middle of a test, which is then recorded, rightly, as a site change.
wp("config", "set", "AUTOMATIC_UPDATER_DISABLED", "true", "--raw")
compose("exec", "-T", "cli", "cp", "-r", "/neighbour-plugin", "/var/www/html/wp-content/plugins/")
wp("plugin", "install", f"/dist/{SLUG}.zip", "--activate", "--force")
wp("plugin", "activate", "neighbour-plugin")
# Loaded after ours, it reads the last error at the end of the request, as an error logger would.
shell("cat > wp-content/plugins/zz-error-reader.php", stdin="""<?php
/** Plugin Name: ZZ error reader */
register_shutdown_function( function () {
	if ( isset( $_GET['test_reader'] ) ) {
		$e = error_get_last();
		echo 'last=' . ( $e ? $e['type'] . ':' . substr( $e['message'], 0, 60 ) : 'none' );
	}
} );
""")
wp("plugin", "activate", "zz-error-reader")
wp("post", "create", "--post_type=book", "--post_status=publish", "--post_title=Book", "--post_name=confidential-slug-book")
wp("rewrite", "flush")
