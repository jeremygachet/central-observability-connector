"""Tests of collector/collector.py alone, against a fake site."""
import contextlib
import datetime
import hashlib
import http.server
import io
import json
import os
import pathlib
import re
import resource
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "collector" / "collector.py"
sys.path.insert(0, str(SCRIPT.parent))
import collector

STREAM = "0123456789abcdef"
TOKEN = "centobs_" + "s" * 43


def moment(offset=0):
    d = datetime.datetime.fromtimestamp(time.time() + offset, datetime.UTC)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + "123Z"


YESTERDAY = moment(-86400)
CHECKPOINT = str(round(datetime.datetime.fromisoformat(YESTERDAY).timestamp() * 1000))


def event(n, stream=STREAM, **more):
    e = {"event_id": f"{stream}-{n}", "schema_version": 1, "@timestamp": YESTERDAY, "event_name": "request", "method": "GET",
         "route": "page:post", "status": 200, "duration_ms": 12.5, "db_queries": 20, "memory_peak_mb": 8.0, "fatal": False}
    e.update(more)
    return e


def ndjson(*events):
    return b"".join(json.dumps(e).encode() + b"\n" for e in events)


class FakeSite(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        s = self.server
        s.received.append((self.path, dict(self.headers)))
        if s.answer:
            with contextlib.suppress(OSError):  # The collector may hang up first.
                s.answer(self)
            return
        self.serve()

    def serve(self):
        s = self.server
        q = dict(p.split("=") for p in self.path.split("?")[1].split("&"))
        after = int(q["after"]) if q["stream"] in ("", s.stream) else 0
        left = [e for e in s.events if int(e["event_id"].split("-")[1]) > after]
        page = left[:int(q["limit"])]
        self.send(ndjson(*page), len(page), page[-1]["event_id"].split("-")[1] if page else after, len(left) > len(page))

    def send(self, body=b"", count=0, cursor=0, more=False, code=200, stream=None, **headers):
        self.send_response(code)
        ours = {"X-Centobs-Stream": stream or self.server.stream, "X-Centobs-Cursor": cursor, "X-Centobs-Checkpoint": CHECKPOINT if count else 0,
                "X-Centobs-Count": count, "X-Centobs-More": int(more)}
        for name, value in {**ours, **{k.replace("_", "-"): v for k, v in headers.items()}}.items():
            self.send_header(name, str(value))
        self.end_headers()
        self.wfile.write(body)


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = pathlib.Path(t.name)
        self.output, self.state = self.dir / "out.ndjson", self.dir / "state.json"
        self.site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeSite)
        self.site.received, self.site.answer, self.site.stream = [], None, STREAM
        self.site.events = [event(n) for n in range(1, 8)]
        threading.Thread(target=self.site.serve_forever, daemon=True).start()
        self.addCleanup(self.site.server_close)
        self.addCleanup(self.site.shutdown)
        (self.dir / "token").write_text(TOKEN + "\n")
        (self.dir / "token").chmod(0o600)

    def arguments(self, *more):
        return ["--url", f"http://127.0.0.1:{self.site.server_port}", "--site", "example.com", "--allow-http",
                "--token", str(self.dir / "token"), "--state", str(self.state), "--once", *more]

    def pull(self, *more, output=True):
        args = self.arguments("--limit", "3", *more)
        if output:
            args += ["--output", str(self.output)]
        self.out, self.err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.err):
            code = collector.main(args)
        self.assertNotIn(TOKEN, self.out.getvalue() + self.err.getvalue())
        return code

    def written(self):
        return [json.loads(line) for line in self.output.read_text().splitlines()] if self.output.exists() else []

    def ids(self):
        return [int(e["event_id"].split("-")[1]) for e in self.written()]

    def answer(self, body=b"", count=0, cursor=0, **more):
        self.site.answer = lambda h: h.send(body, count, cursor, **more)


class Pull(Base):
    def test_every_page_then_resume(self):
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])
        self.assertEqual(self.written()[0], {**event(1), "site": "example.com"})
        self.site.events.append(event(8))
        self.pull()
        self.assertEqual(self.ids()[-2:], [7, 8])
        path, headers = self.site.received[0]
        self.assertEqual((headers.get("Authorization"), headers["X-Centobs-Token"]), (None, TOKEN))
        self.assertEqual(headers["User-Agent"], "central-observability-connector")
        self.assertNotIn(TOKEN, path)

    def test_standard_output(self):
        self.assertEqual(self.pull(output=False), 0)
        self.assertEqual(len(self.out.getvalue().splitlines()), 7)

    def test_killed_between_output_and_state(self):
        with mock.patch.object(collector, "write_state", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.pull()
        with self.output.open("a") as f:
            f.write('{"event_id": "0123')  # A line cut while it was written.
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])

    def test_unreadable_state(self):
        self.pull()
        self.state.write_text("{brok")
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])

    def test_absurd_cursor(self):
        for cursor in (-5, 10**30):
            self.state.write_text(json.dumps({"stream": STREAM, "cursor": cursor, "checkpoint": 0, "output_size": 0}))
            self.output.unlink(missing_ok=True)
            self.assertEqual(self.pull(), 0)
            self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])

    def test_new_stream(self):
        self.pull()
        self.site.stream = "f" * 16
        self.site.events = [event(1, "f" * 16), event(2, "f" * 16)]
        self.pull()
        self.assertEqual(self.ids()[-2:], [1, 2])

    def test_checkpoint_of_the_last_row(self):
        self.pull()
        self.site.received.clear()
        self.pull()
        self.assertIn(f"checkpoint={CHECKPOINT}", self.site.received[0][0])
        # Found again at the end of the output if the state could not be written.
        self.state.unlink()
        self.site.received.clear()
        self.pull()
        self.assertIn("after=7&", self.site.received[0][0])
        self.assertIn(f"checkpoint={CHECKPOINT}", self.site.received[0][0])

    def test_rotation(self):
        with mock.patch.object(collector, "MAX_OUTPUT_BYTES", 500):
            self.pull()
            self.site.events.append(event(8))
            self.pull()
        self.assertTrue((self.dir / "out.ndjson.1").read_text().splitlines())
        self.assertEqual(self.ids()[-1], 8)
        self.pull()
        self.assertEqual(self.ids().count(8), 1)

    def test_bearer_option(self):
        self.assertEqual(self.pull("--bearer"), 0)
        headers = self.site.received[0][1]
        self.assertEqual((headers["Authorization"], headers.get("X-Centobs-Token")), (f"Bearer {TOKEN}", None))

    def test_plain_permalinks(self):
        self.site.answer = lambda h: h.send(code=404) if h.path.startswith("/wp-json/") else h.serve()
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])
        paths = [p for p, _ in self.site.received]
        self.assertEqual(sum(p.startswith("/wp-json/") for p in paths), 1)  # Once found, the right address is kept.
        self.assertIn("/?rest_route=/central-observability-connector/v1/events&after=0&", "".join(paths))

    def test_plain_permalinks_when_every_address_reaches_wordpress(self):
        def home(h):
            h.send_response(200)
            h.end_headers()
            h.wfile.write(b"<html>" + b"x" * 300_000)
        for name, other in {"redirect": lambda h: h.send(code=301, Location="/"), "home page": home}.items():
            with self.subTest(name):
                self.state.unlink(missing_ok=True)
                self.output.unlink(missing_ok=True)
                self.site.answer = lambda h, other=other: other(h) if h.path.startswith("/wp-json/") else h.serve()
                self.assertEqual(self.pull(), 0, self.err.getvalue())
                self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])
                # With a wrong token, the useful message is the one about the 404.
                self.site.answer = lambda h, other=other: other(h) if h.path.startswith("/wp-json/") else h.send(code=404)
                self.assertEqual(self.pull(), 1)
                self.assertIn("token not recognised", self.err.getvalue())

    def test_output_shorter_than_the_state_says(self):
        self.pull()
        self.output.write_text("".join(self.output.read_text().splitlines(keepends=True)[:3]))
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])

    def test_lines_of_another_site_in_the_output(self):
        self.pull()
        with self.output.open("a") as f:
            f.write(json.dumps({**event(90, "a" * 16), "site": "other.example"}) + "\n")
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7, 90])


class Validation(Base):
    def test_route_models(self):
        routes = ["rest:/", "rest:/wp/v2/posts/{id}", "rest:/shop/v3/{...}", "rest:/{redacted}/v1/{...}", "rest:unknown",
                  "rest:/a/{é}", "rest:/a b", "/real/address"]
        self.site.events = [event(n, route=r) for n, r in enumerate(routes, 1)]
        self.pull()
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5])

    def test_unknown_fields_removed_and_wrong_lines_discarded(self):
        self.site.events = [
            event(1, email="user@example.com"), event(2, route="/real/address?x=1"), event(3, status="200"),
            event(4, duration_ms=True), event(5, event_name="other"),
            event(6, fatal=True, fatal_type="E_ERROR", fatal_class="App\\Err", fatal_file="plugins/a/b.php", fatal_line=3),
            event(7, fatal=True, fatal_file="/srv/x/../y.php"), event(8, **{"@timestamp": "yesterday"}),
            event(9, route="rest:/wp/v2/posts/{id}"), event(10, "a" * 16), event(11, schema_version=2),
        ]
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 6, 9])
        self.assertNotIn("user@", self.output.read_text() + self.err.getvalue())
        self.assertIn("8 line(s) discarded", self.err.getvalue())
        self.pull()
        self.assertEqual(self.ids(), [1, 6, 9])

    def test_site_state(self):
        e = {"event_id": f"{STREAM}-1", "schema_version": 1, "@timestamp": YESTERDAY, "event_name": "site_state",
             "wp_version": "7.2", "php_version": "8.3.1", "theme": "a-theme", "theme_version": "1.0.0",
             "plugins_active": 5, "plugins_installed": 6, "updates_core": 0, "updates_plugins": 1, "updates_themes": 0,
             "failed_logins": 3, "period_s": 3600, "cron_late": 0, "page_cache": "wp-fastest-cache", "buffer_rows": 12, "buffer_dropped": 4}
        self.site.events = [e]
        self.pull()
        self.assertEqual(self.written(), [{**e, "site": "example.com"}])

    def test_threat_reputation_and_failed_login(self):
        failed = {"event_id": f"{STREAM}-4", "schema_version": 1, "@timestamp": YESTERDAY, "event_name": "login_failed",
                  "route": "login", "attempts": 2, "ip_reputation": "suspicious"}
        self.site.events = [event(1, threat="sql_injection", ip_reputation="malicious"), event(2, threat="' or 1=1"),
                            event(3, ip_reputation="203.0.113.7"), failed,
                            {**failed, "event_id": f"{STREAM}-5", "user": "someone"}, {**failed, "event_id": f"{STREAM}-6", "attempts": "2"}]
        self.pull()
        self.assertEqual(self.ids(), [1, 4, 5])
        lines = self.written()
        self.assertEqual((lines[0]["threat"], lines[0]["ip_reputation"]), ("sql_injection", "malicious"))
        self.assertEqual(lines[1], {**failed, "site": "example.com"})
        self.assertNotIn("user", lines[2])

    def test_impossible_or_distant_dates(self):
        dates = [moment(0), moment(-3.9 * 86400), moment(3000), "2026-99-99T99:99:99.999Z", "2026-02-30T10:00:00.000Z",
                 "2099-01-01T00:00:00.000Z", moment(4200), moment(-4.1 * 86400)]
        self.site.events = [event(n, **{"@timestamp": d}) for n, d in enumerate(dates, 1)]
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3])
        self.assertIn("5 line(s) discarded", self.err.getvalue())


class Refusals(Base):
    def test_html_instead_of_events(self):
        def html(h):
            h.send_response(200)
            h.end_headers()
            h.wfile.write(b"<html>maintenance</html>")
        self.site.answer = html
        self.assertEqual(self.pull(), 1)

    def test_token_refused(self):
        self.answer(code=404)
        self.assertEqual(self.pull(), 1)
        self.assertIn("token", self.err.getvalue())

    def test_redirect_never_followed(self):
        self.answer(code=302, Location=f"http://127.0.0.1:{self.site.server_port}/elsewhere?after=0")
        self.assertEqual(self.pull(), 1)
        self.assertEqual([p for p, _ in self.site.received if "elsewhere" in p], [])
        self.assertIn("answered 302", self.err.getvalue())

    def test_http_refused_by_default(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            collector.main(["--url", "http://example.invalid", "--site", "x", "--token", "t", "--state", "s"])

    def test_line_missing(self):
        self.answer(ndjson(event(1)), 2, 2)
        self.assertEqual(self.pull(), 1)
        self.assertEqual(self.written(), [])

    def test_answer_cut_inside_the_last_line(self):
        whole = ndjson(event(1), event(2))
        for cut in (1, 20, 100):
            with self.subTest(cut):
                self.answer(whole[:-cut], 2, 2)
                self.assertEqual(self.pull(), 1)
                self.assertIn("incomplete", self.err.getvalue())
                self.assertFalse(self.output.exists())

    def test_answer_shorter_than_content_length(self):
        whole = ndjson(event(1), event(2))
        self.answer(whole, 2, 2, Content_Length=len(whole) + 50)
        self.assertEqual(self.pull(), 1)
        self.assertIn("incomplete", self.err.getvalue())
        self.assertFalse(self.output.exists())

    def test_foreign_lines(self):
        # Other plugins of the site may write before, between or after our lines.
        one, two = ndjson(event(1)), ndjson(event(2))
        for name, text in {"blank": b"\n" + one + two, "byte order mark": b"\xef\xbb\xbf" + one + two, "glued": b"<br />Notice: x" + one + two,
                           "comment": one + b"<!-- cache -->\n" + two + b"<!-- end -->"}.items():
            with self.subTest(name):
                self.output.unlink(missing_ok=True)
                self.state.unlink(missing_ok=True)
                self.answer(text, 2, 2)
                self.assertEqual(self.pull(), 0)
                self.assertEqual(self.ids(), [1, 2])
                self.assertIn("foreign", self.err.getvalue())


class HostileSite(Base):
    """A broken or hacked site must not block the collector, exhaust memory, fill the disk or invent events."""

    def pull_in_little_memory(self, *more, megabytes=64):
        return subprocess.run([sys.executable, str(SCRIPT), *self.arguments("--output", str(self.output), *more)], capture_output=True, text=True,
                              timeout=60, preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_DATA, (megabytes * 2**20,) * 2))

    def test_64_megabytes_are_enough(self):
        self.site.events = [event(n) for n in range(1, 5001)]
        r = self.pull_in_little_memory("--limit", "5000")
        self.assertEqual((r.returncode, len(self.ids())), (0, 5000), r.stderr[-500:])
        start = b'{"event_id":"'
        bodies = {"new lines": (b"\n" * 19_900_000, 0), "empty arrays": (start + b'x",[' + b"[]," * 6_000_000 + b"[]]}\n", 1),
                  "many lines": ((start + b'"}\n') * 1_200_000, 1_200_000), "one long line": (b"x" * 19_900_000, 0),
                  "new lines under the size limit": (b"\n" * 5_000_000, 0)}
        for name, (body, count) in bodies.items():
            with self.subTest(name):
                self.answer(body, count, 5001)
                r = self.pull_in_little_memory("--limit", "5000")
                self.assertEqual(r.returncode, 1, r.stderr[-300:])
                self.assertNotIn("Traceback", r.stderr)

    def test_size_limit_follows_the_number_of_lines_asked(self):
        self.answer(b"x" * 300_000 + b"\n" + ndjson(event(1)), 1, 1)
        self.assertEqual(self.pull(), 1)
        self.assertIn("too large", self.err.getvalue())

    def test_too_many_foreign_lines(self):
        self.answer(b"\n" * 5000 + ndjson(event(1)), 1, 1)
        self.assertEqual(self.pull(), 1)
        self.assertIn("too many lines", self.err.getvalue())

    def test_long_line_never_reaches_the_json_parser(self):
        self.answer(ndjson(event(1, x="y" * 5000), event(2)), 2, 2)
        seen, real = [], json.loads
        with mock.patch.object(collector.json, "loads", side_effect=lambda t, *a: seen.append(len(t)) or real(t, *a)):
            self.assertEqual(self.pull(), 0)
        self.assertLessEqual(max(seen), 4096)
        self.assertEqual(self.ids(), [2])

    def test_memory_error_is_an_ordinary_failure(self):
        with mock.patch.object(collector, "split_lines", side_effect=MemoryError):
            self.assertEqual(self.pull(), 1)
        self.assertIn("failure 1", self.err.getvalue())

    def test_deeply_nested_json(self):
        self.answer(b'{"event_id":"' + STREAM.encode() + b'-1","event_name":' + b"[" * 4000 + b"\n", 1, 1)
        self.pull()
        self.assertEqual(self.written(), [])
        self.assertIn("discarded", self.err.getvalue())

    def test_more_lines_than_asked(self):
        self.answer(ndjson(*(event(n) for n in range(1, 5))), 4, 4)
        self.assertEqual(self.pull(), 1)
        self.assertIn("more lines than asked", self.err.getvalue())
        self.assertFalse(self.output.exists())

    def test_cursor_that_stays_or_goes_back(self):
        self.assertEqual(self.pull(), 0)
        before = self.output.read_text()
        for cursor, events, more in ((7, [], True), (3, [], False), (7, [event(8)], False), (9, [event(5)], False),
                                     (9, [event(9), event(8)], False), (10**19, [event(8)], False)):
            with self.subTest(cursor=cursor, more=more):
                self.answer(ndjson(*events), len(events), cursor, more=more)
                self.assertEqual(self.pull(), 1)
                self.assertEqual(self.output.read_text(), before)
        self.assertEqual(json.loads(self.state.read_text())["cursor"], 7)

    def test_endless_pages(self):
        self.site.events = [event(n) for n in range(1, 200)]
        with mock.patch.object(collector, "MAX_LINES_PER_PASS", 30):
            self.assertEqual(self.pull(), 1)
            self.assertEqual(len(self.ids()), 30)
            self.assertIn("next pull", self.err.getvalue())
            self.pull()
        self.assertEqual(self.ids(), list(range(1, 61)))  # Nothing is lost, the rest comes later.

    def test_new_stream_on_every_page(self):
        n = iter(range(10**6))
        self.site.answer = lambda h: h.send(cursor=1, more=True, stream=f"{next(n):016x}")
        self.assertEqual(self.pull(), 1)
        self.assertLess(len(self.site.received), 10)

    def test_slow_drip(self):
        def headers(h):
            h.wfile.write(b"HTTP/1.0 200 OK\r\n")
            for i in range(80):
                h.wfile.write(f"X-{i}: 1\r\n".encode())
                time.sleep(0.1)

        def body(h):
            h.send_response(200)
            h.send_header("X-Centobs-Stream", "a" * 16)
            h.end_headers()
            for _ in range(80):
                h.wfile.write(b" ")
                time.sleep(0.1)
        for drip in (headers, body):
            self.site.answer = drip
            with self.subTest(drip.__name__), mock.patch.object(collector, "PAGE_SECONDS", 1):
                start = time.monotonic()
                self.assertEqual(self.pull(), 1)
                self.assertLess(time.monotonic() - start, 3)
                self.assertIn("too slow", self.err.getvalue())

    def test_slow_drip_over_many_pages(self):
        self.site.events = [event(n) for n in range(1, 100)]

        def slow(h):
            time.sleep(0.4)
            h.serve()
        self.site.answer = slow
        with mock.patch.object(collector, "PASS_SECONDS", 1):
            start = time.monotonic()
            self.assertEqual(self.pull(), 1)
            self.assertLess(time.monotonic() - start, 2.5)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6])  # Complete pages are kept.


class Files(Base):
    def test_permissions(self):
        previous = os.umask(0)
        try:
            with mock.patch.object(collector, "MAX_OUTPUT_BYTES", 500):
                self.pull()
        finally:
            os.umask(previous)
        self.assertEqual({f.name: oct(stat.S_IMODE(f.stat().st_mode)) for f in self.dir.iterdir()},
                         dict.fromkeys(("token", "state.json", "state.json.lock", "out.ndjson", "out.ndjson.lock", "out.ndjson.1"), "0o600"))

    def test_token_readable_by_others(self):
        self.pull()
        self.assertNotIn("chmod 600", self.err.getvalue())
        (self.dir / "token").chmod(0o644)
        self.assertEqual(self.pull(), 0)
        self.assertIn("chmod 600", self.err.getvalue())

    def test_clear_messages(self):
        (self.dir / "empty").write_text("")
        (self.dir / "other").write_text("a" * 64)
        (self.dir / "binary").write_bytes(b"\xff\xfe")
        missing = self.dir / "no" / "x"
        cases = {
            "token missing": (["--token", str(self.dir / "no")], "token"), "token empty": (["--token", str(self.dir / "empty")], "empty"),
            "something else": (["--token", str(self.dir / "other")], "does not contain a token"),
            "binary": (["--token", str(self.dir / "binary")], "does not contain a token"),
            "token is a folder": (["--token", str(self.dir)], "is a folder"),
            "state folder missing": (["--state", str(missing)], "does not exist"), "state is a folder": (["--state", str(self.dir)], "is a folder"),
            "output folder missing": (["--output", str(missing)], "does not exist"), "output is a folder": (["--output", str(self.dir)], "is a folder"),
            "huge interval": (["--interval", "1" + "0" * 30], "--interval"), "no interval": (["--interval", "0"], "--interval"),
            "empty site": (["--site", ""], "--site"), "strange site": (["--site", "a\nb"], "--site"),
            "credentials": (["--url", "https://u:hunter2@example.invalid"], "--url"), "parameters": (["--url", "https://example.invalid/?a=1"], "--url"),
            "no name": (["--url", "https://"], "--url"),
        }
        for name, (args, expected) in cases.items():
            with self.subTest(name):
                r = subprocess.run([sys.executable, str(SCRIPT), *self.arguments(*args)], capture_output=True, text=True, timeout=20)
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("Traceback", r.stderr)
                self.assertIn(expected, r.stderr.splitlines()[-1])
                self.assertNotIn("hunter2", r.stderr)
        self.assertEqual(self.site.received, [])
        r = subprocess.run([sys.executable, str(SCRIPT), "--new-token", str(missing)], capture_output=True, text=True)
        self.assertEqual((r.returncode, "Traceback" in r.stderr, "folder" in r.stderr), (1, False, True))

    def test_disk_full(self):
        with mock.patch.object(collector.os, "fsync", side_effect=OSError(28, "No space left on device")):
            self.assertEqual(self.pull(), 1)
        self.assertIn("cannot write", self.err.getvalue())

    def test_new_token(self):
        f = self.dir / "new"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(collector.main(["--new-token", str(f)]), 0)
        token = f.read_text().strip()
        self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        self.assertRegex(token, r"\Acentobs_[\w-]{43}\Z")
        self.assertIn(hashlib.sha256(token.encode()).hexdigest(), out.getvalue())
        self.assertNotIn(token, out.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(collector.main(["--new-token", str(f)]), 1)  # Never overwritten.
        self.assertEqual(f.read_text().strip(), token)


class Continuous(Base):
    """Without --once: the way the collector runs every day."""

    def start(self, *more):
        args = [a for a in self.arguments("--output", str(self.output), *more) if a != "--once"]
        p = subprocess.Popen([sys.executable, str(SCRIPT), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.kill(), p.communicate()))
        end = time.monotonic() + 10
        while not self.state.exists() and time.monotonic() < end:
            time.sleep(0.05)
        self.assertTrue(self.state.exists())
        return p

    def test_waits_between_two_pulls(self):
        self.site.answer = lambda h: h.send(cursor=7)  # Nothing new: one request per pull.
        self.start("--interval", "1")
        time.sleep(3.5)
        self.assertTrue(3 <= len(self.site.received) <= 6, len(self.site.received))

    def test_stops_when_asked(self):
        p = self.start()
        p.terminate()
        _, err = p.communicate(timeout=5)
        self.assertEqual((p.returncode, "Traceback" in err), (0, False))
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])

    def test_state_and_output_belong_to_one_collector(self):
        self.start()
        received = len(self.site.received)
        for option, other, expected in (("--output", "other.ndjson", "state file"), ("--state", "other.json", "output file")):
            with self.subTest(expected):
                r = subprocess.run([sys.executable, str(SCRIPT), *self.arguments("--output", str(self.output), option, str(self.dir / other))],
                                   capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 1)
                self.assertIn(f"another collector already uses this {expected}", r.stderr)
        self.assertEqual(len(self.site.received), received)


def samples():
    return json.loads((ROOT / "tests" / "sample-events.json").read_text())


def documented():
    """{event name, or "" for the common fields: fields in the first column of the tables of docs/event-format.md}."""
    text = (ROOT / "docs" / "event-format.md").read_text().split("\n## Changes")[0]
    found = {}
    for part in text.split("\n## "):
        title = re.match(r"`(\w+)`", part)
        cells = [line.split("|")[1] for line in part.splitlines() if line.startswith("| ")]
        found[title[1] if title else ""] = {name for cell in cells for name in re.findall(r"`([^`]+)`", cell)}
    return found


class Contract(unittest.TestCase):
    """tests/sample-events.json and docs/event-format.md describe the same events."""

    def test_complete_and_minimal_sample_of_each_event(self):
        fields, common = documented(), {"event_id", "schema_version", "@timestamp", "event_name"}
        self.assertEqual(fields.pop(""), common | {"site"})
        self.assertEqual(set(fields), {"request", "login_failed", "site_state", "site_change", "admin_login"})
        for name, expected in fields.items():
            with self.subTest(name):
                pair = [set(e) for e in samples() if e["event_name"] == name]
                self.assertEqual(len(pair), 2)
                minimal, complete = sorted(pair, key=len)
                self.assertEqual(complete, common | expected)
                self.assertLess(minimal, complete)

    def test_samples_can_be_served_as_one_page(self):
        events = samples()
        self.assertEqual([e["event_id"] for e in events], [f"{STREAM}-{n}" for n in range(1, len(events) + 1)])
        for e in events:
            self.assertEqual(next(iter(e)), "event_id")
            self.assertLessEqual(len(ndjson(e)), 4096)


class Delay(unittest.TestCase):
    def test_grows_up_to_a_limit(self):
        delays = [collector.delay(n, 60, jitter=lambda: 1.0) for n in range(12)]
        self.assertEqual(delays[0], 60)
        self.assertEqual(delays, sorted(delays))
        self.assertEqual(delays[-1], 900)


if __name__ == "__main__":
    unittest.main()
