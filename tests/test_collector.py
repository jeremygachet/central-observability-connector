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
    format = "flat"  # Easier to read back. The classes about the file itself run again with the default format.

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
                "--token", str(self.dir / "token"), "--state", str(self.state), "--once", "--format", self.format, *more]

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
        return [int((e["event_id"] if "event_id" in e else attributes(e)["log.record.uid"]).split("-")[1]) for e in self.written()]

    def line(self, e, site="example.com"):
        """The line expected in the output for this event."""
        return collector.to_line(e, site, self.format, 1769862900123456789)

    def answer(self, body=b"", count=0, cursor=0, **more):
        self.site.answer = lambda h: h.send(body, count, cursor, **more)


class Pull(Base):
    def test_every_page_then_resume(self):
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])
        self.assertEqual(without_observed_time(self.output.read_text().splitlines()[0]), without_observed_time(self.line(event(1))))
        self.site.events.append(event(8))
        self.pull()
        self.assertEqual(self.ids()[-2:], [7, 8])
        path, headers = self.site.received[0]
        self.assertEqual((headers.get("Authorization"), headers["X-Centobs-Token"]), (None, TOKEN))
        self.assertEqual(headers["User-Agent"], "central-observability-connector")
        self.assertNotIn(TOKEN, path)

    def test_standard_output(self):
        self.assertEqual(self.pull(output=False), 0)
        self.assertEqual([without_observed_time(line) for line in self.out.getvalue().splitlines()],
                         [without_observed_time(self.line(event(n))) for n in range(1, 8)])

    def test_standard_output_is_utf8_whatever_the_locale(self):
        self.site.events = [event(1, fatal_message="Échec")]
        r = subprocess.run([sys.executable, str(SCRIPT), *self.arguments()], capture_output=True, timeout=20,
                           env={**os.environ, "PYTHONIOENCODING": "ascii"})
        self.assertEqual(r.returncode, 0, r.stderr[-500:])
        self.assertIn('"Échec"', r.stdout.decode())
        self.assertEqual(json.loads(self.state.read_text())["cursor"], 1)

    def test_killed_between_output_and_state(self):
        with mock.patch.object(collector, "write_state", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.pull()
        with self.output.open("a") as f:
            f.write(self.line(event(4))[:30])  # A line cut while it was written.
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])

    def test_stopped_at_any_byte_of_a_page(self):
        self.pull()
        whole = self.output.read_bytes()
        for cut in range(0, len(whole), 101):
            with self.subTest(cut):
                self.output.write_bytes(whole[:cut])
                self.state.unlink()
                self.assertEqual(self.pull(), 0)
                self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])

    def test_stopped_during_a_rotation(self):
        def stop(*_):
            raise KeyboardInterrupt
        self.site.events = [event(n) for n in range(1, 7)]
        self.pull()  # Two pages.
        first, state = self.output.read_bytes(), self.state.read_text()
        self.site.events += [event(n) for n in range(7, 13)]
        old = self.dir / "out.ndjson.1"
        for moment_of_stop, function in {"before the new file": "open", "before the state": "write_state"}.items():
            with self.subTest(moment_of_stop), mock.patch.object(collector, "MAX_OUTPUT_BYTES", len(first) - 1):
                self.output.write_bytes(first)
                self.state.write_text(state)
                old.unlink(missing_ok=True)
                real = open
                # The second case leaves a new file shorter than the size written in the state.
                fake = stop if function == "write_state" else lambda f, *a, **k: stop() if f == self.output else real(f, *a, **k)
                with mock.patch.object(collector, function, fake, create=True), self.assertRaises(KeyboardInterrupt):
                    self.pull()
                self.assertEqual(old.read_bytes(), first)
                self.assertEqual(self.output.exists(), function == "write_state")
                self.assertEqual(self.pull(), 0)
                self.assertEqual(old.read_bytes(), first)
                self.assertEqual(self.ids(), list(range(7, 13)))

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
            f.write(self.line(event(90, "a" * 16), "other.example"))
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7, 90])

    def test_strange_lines_in_the_output(self):
        self.pull()
        good, state = self.output.read_text(), self.state.read_text()
        record = '{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"%s","attributes":[%s]}]}]}]}'
        uid = '{"key":"log.record.uid","value":{"stringValue":%s}}'
        for line in ("[]", "5", "null", '{"resourceLogs":[]}', '{"resourceLogs":5}', record % (1, ""), record % (1, uid % 5), record % (1, uid % '"a-9"'),
                     record % ("x", uid % f'"example.com/{STREAM}-9"'), record % (1, uid % '"example.com/x-9"'),
                     (record % (1, uid % f'"example.com/{STREAM}-9"')).replace('"1"', "1e999"),
                     '{"event_id":5,"site":"example.com"}', '{"event_id":"x-9","site":"example.com","@timestamp":"2026-01-31T12:34:56.789Z"}'):
            with self.subTest(line):
                self.output.write_text(good + line + "\n")
                self.state.write_text(state)  # Which says that this line was not read yet.
                self.assertEqual(self.pull(), 0)
                self.assertEqual(self.output.read_text(), good + line + "\n")
                self.assertEqual(json.loads(self.state.read_text())["cursor"], 7)

    def test_file_of_the_other_format_refused(self):
        self.pull()
        before, state = self.output.read_bytes(), self.state.read_text()
        self.site.events.append(event(8))
        self.site.received.clear()
        other = {"otlp": "flat", "flat": "otlp"}[self.format]
        self.assertEqual(self.pull("--format", other), 1)
        self.assertIn(f"this file holds the other format: add --format {self.format}, or choose a new file", self.err.getvalue())
        self.assertEqual((self.output.read_bytes(), self.state.read_text(), self.site.received), (before, state, []))
        # A new file keeps the cursor.
        self.output = self.dir / "new"
        self.assertEqual(self.pull("--format", other), 0)
        self.assertEqual(self.ids(), [8])

    def test_other_format_after_blank_or_foreign_lines(self):
        other = {"otlp": "flat", "flat": "otlp"}[self.format]
        for start in ("\n", " \n\n", "a note\n", "  "):
            with self.subTest(start):
                self.output.write_text(start + self.line(event(1)))
                self.assertEqual(self.pull("--format", other), 1)
                self.assertIn("the other format", self.err.getvalue())
                self.state.unlink()

    def crash(self):
        """Stops after the first page is written, before the state is."""
        def stop(*a, write=collector.write_events):
            write(*a)
            raise KeyboardInterrupt
        with mock.patch.object(collector, "write_events", stop), self.assertRaises(KeyboardInterrupt):
            self.pull()

    def saved(self, **changes):
        state = {**json.loads(self.state.read_text()), **changes}
        self.state.write_text(json.dumps({k: v for k, v in state.items() if v is not None}))

    def test_other_format_after_a_crash(self):
        # The lines written after the last state must count, whether the state comes from 0.1.0 (no path), is missing, or knows the file.
        other = {"otlp": "flat", "flat": "otlp"}[self.format]
        for name in ("0.1.0", "missing", "same version"):
            with self.subTest(name):
                self.output = self.dir / f"first {name}"
                self.state.unlink(missing_ok=True)
                self.site.events = [event(1)]
                if name != "missing":
                    self.pull()
                if name == "0.1.0":
                    self.saved(output=None)
                self.site.events = [event(n) for n in range(1, 8)]
                self.crash()
                with self.output.open("a") as f:
                    f.write(self.line(event(9))[:50])
                written = self.output.read_bytes()
                self.assertEqual(self.pull("--format", other), 1)
                self.assertEqual(self.output.read_bytes(), written)
                first = [n for n in range(1, 8) if f"{STREAM}-{n}\"" in self.output.read_text()]
                self.assertGreaterEqual(len(first), 3)
                self.output = self.dir / f"second {name}"
                self.assertEqual(self.pull("--format", other), 0)
                self.assertEqual(first + self.ids(), [1, 2, 3, 4, 5, 6, 7])

    def test_new_file_after_a_crash(self):
        self.site.events = [event(1)]
        self.pull()
        self.site.events = [event(n) for n in range(1, 8)]
        self.crash()
        first, self.output = self.ids(), self.dir / "second"
        self.assertEqual(self.pull(), 0)
        self.assertEqual(first + self.ids(), [1, 2, 3, 4, 5, 6, 7])

    def test_back_to_an_older_file(self):
        first, second = self.output, self.dir / "second"
        other = {"otlp": "flat", "flat": "otlp"}[self.format]
        self.pull()
        self.site.events = [event(n) for n in range(1, 13)]
        self.output = second
        self.assertEqual(self.pull("--format", other), 0)
        self.assertEqual(self.ids(), [8, 9, 10, 11, 12])
        for end in (self.line(event(13))[:50], ""):  # Also with a cut line at the end of the older file.
            with self.subTest(end):
                self.site.events.append(event(len(self.site.events) + 1))
                self.output = first
                with first.open("a") as f:
                    f.write(end)
                self.crash()  # The state must name this file before the first line is written in it.
                self.assertEqual(self.pull(), 0)
                self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7, *range(13, len(self.site.events) + 1)])

    def test_renamed_folder(self):
        folder = self.dir / "old"
        folder.mkdir()
        self.output = folder / "out"
        self.site.events = [event(1)]
        self.pull()
        self.site.events = [event(n) for n in range(1, 8)]
        self.crash()
        with self.output.open("a") as f:
            f.write(self.line(event(9))[:50])
        self.output = folder.rename(self.dir / "new") / "out"
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])

    def test_link_followed_by_two_dots(self):
        (self.dir / "real" / "sub").mkdir(parents=True)
        (self.dir / "link").symlink_to(self.dir / "real" / "sub")
        unrelated = self.dir / "out"
        unrelated.write_text("not ours")
        self.output = pathlib.Path(f"{self.dir}/link/../out")  # That is real/out.
        for _ in range(2):
            self.assertEqual(self.pull(), 0)
            self.assertEqual((self.ids(), unrelated.read_text()), ([1, 2, 3, 4, 5, 6, 7], "not ours"))
        self.assertTrue((self.dir / "real" / "out").exists())

    @unittest.skipIf(os.getuid() == 0, "root can read everything")
    def test_old_output_that_cannot_be_read(self):
        for name, closed in (("file", "old/out"), ("folder", "old")):
            for new in ("new", "out"):  # Another name, or the same one in another folder.
                with self.subTest(closed=name, new=new):
                    folder = self.dir / f"{name} {new}"
                    (folder / "old").mkdir(parents=True)
                    self.state.unlink(missing_ok=True)
                    self.site.events = [event(n) for n in range(1, 8)]
                    self.output = folder / "old" / "out"
                    self.assertEqual(self.pull(), 0)
                    self.site.events.append(event(8))
                    (folder / closed).chmod(0)
                    try:
                        if name == "file":
                            self.assertEqual(self.pull(), 1)  # The current file: nothing can go on.
                            self.assertIn("Permission denied", self.err.getvalue())
                        self.output = folder / new
                        self.assertEqual(self.pull(), 0, self.err.getvalue())
                        self.assertIn("some events may be written again", self.err.getvalue())
                        self.assertEqual(self.ids(), [8])
                        self.pull()
                        self.assertNotIn("again", self.err.getvalue())
                    finally:
                        (folder / closed).chmod(0o700)

    def test_two_crashes_around_a_rotation(self):
        self.site.events = [event(n) for n in range(1, 4)]
        self.pull()
        self.site.events = [event(n) for n in range(1, 10)]
        self.crash()  # 4, 5 and 6 are written, not the state.
        with mock.patch.object(collector, "MAX_OUTPUT_BYTES", self.output.stat().st_size - 1):
            self.crash()  # The old file goes away with them.
            self.assertEqual(self.pull(), 0)
        old = self.output.with_name(self.output.name + ".1").read_text()
        self.assertEqual([n for n in range(1, 10) for _ in range(old.count(f"{STREAM}-{n}\""))], [1, 2, 3, 4, 5, 6])
        self.assertEqual(self.ids(), [7, 8, 9])

    def test_strange_path_in_the_state(self):
        self.pull()
        for path in (5, ["a"], "", "a\0b", "/absent/file", str(self.dir)):
            with self.subTest(path):
                self.saved(output=path)
                self.assertEqual(self.pull(), 0, self.err.getvalue())
                self.assertEqual(self.ids(), [1, 2, 3, 4, 5, 6, 7])


class PullOtlp(Pull):
    """Every test above, with the default format."""
    format = "otlp"


class Otlp(unittest.TestCase):
    """Native event to OTLP JSON. See the table in docs/event-format.md."""

    def record(self, e):
        found = json.loads(collector.to_line(e, "example.com", "otlp", 1))["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
        self.assertEqual(len({a["key"] for a in found["attributes"]}), len(found["attributes"]))
        return found

    def attributes(self, **fields):
        return attributes(collector.to_otlp(event(1, **fields), "example.com", 1))

    def test_exact_line_of_each_sample(self):
        expected = (ROOT / "tests" / "sample-events.otlp.jsonl").read_text().splitlines(keepends=True)
        self.assertEqual(len(expected), len(samples()))
        with mock.patch.object(collector, "VERSION", "0.2.0"):
            for e, line in zip(samples(), expected):
                for order in (e, dict(reversed(e.items()))):  # The site chooses the order of the fields.
                    with self.subTest(e["event_id"]):
                        self.assertEqual(collector.to_line(order, "example.com", "otlp", 1769862900123456789), line)

    def test_every_field_has_an_attribute(self):
        native = {name for table in (collector.REQUIRED, collector.OPTIONAL) for fields in table.values() for name in fields}
        self.assertEqual(native - set(collector.ATTRIBUTES), set())
        names = [attribute for attribute, *_ in collector.ATTRIBUTES.values()]
        self.assertEqual(len(names), len(set(names)))
        rows = [line for line in (ROOT / "docs" / "event-format.md").read_text().split("\n## OpenTelemetry")[1].splitlines() if line.startswith("|")]
        for name in native:
            with self.subTest(name):
                self.assertTrue(any(f"`{name}`" in row and f"`{collector.ATTRIBUTES[name][0]}`" in row for row in rows))

    def test_dates_keep_every_digit(self):
        for text, expected in (("2026-01-31T12:34:56.789Z", "1769862896789000000"), ("2026-12-31T23:59:59.999Z", "1798761599999000000"),
                               ("2026-12-31T23:59:59.001Z", "1798761599001000000")):
            self.assertEqual(self.record(event(1, **{"@timestamp": text}))["timeUnixNano"], expected)

    def test_type_comes_from_the_table(self):
        found = self.attributes(duration_ms=12, db_ms=0, memory_peak_mb=8, http_calls_ms=12.3)
        self.assertEqual([repr(found[f"centobs.{n}"]) for n in ("request.duration", "db.duration", "php.memory.peak", "outgoing.duration")],
                         ["0.012", "0.0", "'8388608'", "0.0123"])
        self.assertEqual(self.attributes(memory_peak_mb=8.1)["centobs.php.memory.peak"], "8493466")  # 8493465.6

    def test_values_left_out(self):
        found = self.attributes(method="CLI", status=0)
        self.assertEqual({"http.request.method", "http.response.status_code", "error.type"} & set(found), set())
        self.assertEqual(self.attributes(method="OTHER")["http.request.method"], "_OTHER")
        state = {**next(e for e in samples() if e["event_name"] == "site_state"), "php_version": "", "theme": ""}
        self.assertEqual({"process.runtime.name", "process.runtime.version", "centobs.theme.name"} & set(attributes(collector.to_otlp(state, "a", 1))), set())

    def test_http_route_only_for_a_complete_template(self):
        for route, expected in {"rest:/wp/v2/posts/{id}": "/wp/v2/posts/{id}", "rest:/": None, "rest:/shop/v3/{...}": None, "rest:/{redacted}/v1": None,
                                "rest:unknown": None, "page:post": None}.items():
            with self.subTest(route):
                found = self.attributes(route=route)
                self.assertEqual((found["centobs.route"], found.get("http.route")), (route, expected))

    def test_error_type(self):
        for fields, expected in (({"fatal": True, "fatal_type": "E_PARSE", "status": 500}, "E_PARSE"), ({"status": 503}, "503"), ({"status": 404}, None),
                                 ({"fatal": True, "fatal_type": "E_ERROR", "fatal_class": "App\\Err"}, "App\\Err"), ({"fatal": True, "status": 500}, "500")):
            with self.subTest(fields):
                self.assertEqual(self.attributes(**fields).get("error.type"), expected)

    def test_hidden_file_is_not_a_path(self):
        for name in ("other", "outside"):
            found = self.attributes(fatal=True, fatal_file=name)
            self.assertEqual((found.get("code.file.path"), found["centobs.php.error.hidden_file"]), (None, name))

    def test_severity(self):
        change = {"event_id": f"{STREAM}-1", "schema_version": 1, "@timestamp": YESTERDAY, "event_name": "site_change"}
        cases = [(event(1), 9), (event(1, fatal=True), 17), (event(1, status=500), 17), (event(1, status=499), 9), (event(1, status=503, threat="xss"), 17),
                 (event(1, threat="xss"), 13), (event(1, ip_reputation="malicious"), 9),
                 *((event(1, **{name: n}), 13 if n else 9) for name in ("warnings", "mail_failures", "http_calls_failed", "cron_errors") for n in (0, 1)),
                 ({**change, "change": "administrator_added", "outcome": "ok"}, 13), ({**change, "change": "file_editor_used"}, 13),
                 ({**change, "change": "core_updated", "outcome": "ok"}, 9), ({**change, "change": "core_updated", "outcome": "failed"}, 13)]
        for e, expected in cases:
            with self.subTest(e):
                self.assertEqual(self.record(e)["severityNumber"], expected)

    def test_fields_that_contradict_each_other(self):
        # Each field is checked alone: a hacked site can send any mixture, which must neither stop the collector nor look like an error.
        complete = next(e for e in samples() if e["event_name"] == "request")
        found = attributes(collector.to_otlp({**complete, "fatal": False, "status": 200}, "example.com", 1))
        self.assertEqual((found["centobs.request.fatal"], found["exception.message"], found.get("error.type")), (False, "No cart for {email}", None))
        for name, optional in collector.OPTIONAL.items():
            whole = next(e for e in samples() if e["event_name"] == name)
            for field in optional:
                with self.subTest(field):
                    self.record({k: v for k, v in whole.items() if k not in optional or k == field})  # Alone.
                    self.record({k: v for k, v in whole.items() if k != field})  # All the others.


class DefaultFormat(Base):
    def test_otlp(self):
        args = self.arguments("--output", str(self.output))
        at = args.index("--format")
        before = time.time_ns()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(collector.main(args[:at] + args[at + 2:]), 0)
        self.assertEqual({tuple(line) for line in self.written()}, {("resourceLogs",)})
        observed = {line["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["observedTimeUnixNano"] for line in self.written()}
        self.assertEqual(len(observed), 1)  # One page.
        self.assertTrue(before <= int(observed.pop()) <= time.time_ns())

    def test_pull_page_returns_native_events(self):
        a = collector.parse_arguments(self.arguments("--format", "otlp"))
        good, *_ = collector.pull_page(a, TOKEN, collector.read_state(self.state), 10)
        self.assertEqual(good, self.site.events)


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


class NewEvents(Base):
    """Events and fields of the 0.2.0 plugin, and lines of the 0.1.0 one."""

    def check(self, **fields):
        return collector.check(json.dumps(event(1, **fields)).encode(), STREAM)

    def test_samples_accepted(self):
        self.site.events = [{**e, "@timestamp": YESTERDAY} for e in samples()]
        self.assertEqual(self.pull(), 0)
        self.assertEqual(self.written(), [{**e, "site": "example.com"} for e in self.site.events])

    def test_samples_show_every_field_of_the_collector(self):
        for name, required in collector.REQUIRED.items():
            with self.subTest(name):
                minimal, complete = sorted((set(e) for e in samples() if e["event_name"] == name), key=len)
                self.assertEqual(minimal, {*collector.COMMON, *required, "event_name"})
                self.assertEqual(complete, minimal | set(collector.OPTIONAL[name]))

    def test_lines_of_the_0_1_0_plugin(self):
        line = event(1, fatal=True, fatal_type="E_ERROR", fatal_class="Error", fatal_file="other", fatal_line=1, threat="xss", ip_reputation="malicious")
        self.assertEqual(collector.check(json.dumps(line).encode(), STREAM), line)

    def test_wrong_message_removed_and_event_kept(self):
        wrong = {"lone surrogate": "a \ud800 b", "control character": "a \x1b b", "line break": "a\nb", "line separator": "a\u2028b",
                 "301 characters": "a" * 301, "empty": "", "not a text": ["a"], "null": None, "e-mail": "No user for jane.doe@example.com",
                 "encoded e-mail": "jane%40example.com refused", "link": "Loading https://example.com/a failed", "web address": "see www.example.com",
                 "IPv4": "Call from 203.0.113.77:443 refused", "IPv4 ending a sentence": "Refused 203.0.113.77.",
                 "IPv4 after a version": "v1.203.0.113.77", "IPv4 before a number": "203.0.113.77.5", "IPv4 after a digit": "1203.0.113.77",
                 "web address in capitals": "see WWW.Example.com", "delete": "a \x7f b", "next line": "a \x85 b", "last C1 control": "a \x9f b",
                 "zero width space": "jane\u200b@example.com", "bidirectional override": "a \u202e b", "soft hyphen": "a \xad b"}
        for field in ("fatal_message", "warning_message", "mail_message"):
            for name, text in wrong.items():
                with self.subTest(field=field, case=name):
                    self.assertEqual(self.check(**{field: text}), event(1))

    def test_message_kept(self):
        for text in ("a" * 300, "é" * 300, "No user for {email} from {ip}", "Class A::B not found", "Allowed memory size of 134217728 bytes exhausted"):
            with self.subTest(text[:20]):
                self.assertEqual(self.check(fatal_message=text), event(1, fatal_message=text))

    def test_text_chosen_outside_the_plugin(self):
        # A visitor may choose a host, and whoever adds a plugin its folder: a strange one must not hide the event.
        cases = {
            "http_call_host": (["ip", "{request}", "localhost", "0x1.example", "api.0xg", "{redacted}.example.com", "xn--caf-dma.example",
                                "a" * 63 + ".example"],
                               ["203.0.113.7", "0xcb00714d", "203.0.0x71.0x4d", "a.0x", "Example.com", "a b.com",
                                "example.com/path", "jane@example.com", "a" * 64, "a." * 130 + "com", 5]),
            "cron_hook": (["shop_send/reminders.v2", "purge_{redacted}", "other"], ["a b", "jane@example.com", "a" * 81, "", None]),
        }
        for field, (good, bad) in cases.items():
            for value in good:
                with self.subTest(field=field, value=value):
                    self.assertEqual(self.check(**{field: value}), event(1, **{field: value}))
            for value in bad:
                with self.subTest(field=field, value=value):
                    self.assertEqual(self.check(**{field: value}), event(1))
        change = {"event_id": f"{STREAM}-1", "schema_version": 1, "@timestamp": YESTERDAY, "event_name": "site_change", "change": "plugin_installed"}
        for value, expected in {"shop": "shop", "hello.php": "hello.php", "My_Plugin-1.2": "My_Plugin-1.2", "my plugin": None, "../x": None,
                                "a/b": None, "a" * 101: None, "a..b": None, ".hidden": None}.items():
            with self.subTest(component=value):
                kept = collector.check(json.dumps({**change, "component": value}).encode(), STREAM)
                self.assertEqual(kept, {**change, "component": expected} if expected else change)

    def test_wrong_new_field_discards_the_line(self):
        wrong = [("fatal_stack", v) for v in ([], "a.php(1)", ["a.php(1)"] * 11, ["other(1)"], ["a.php"], ["/srv/a.php(1)"], ["a/../b.php(1)"],
                                              ["a.php(1): f('x')"], ["a.php(123456789)"], [1])]
        wrong += [("warning_type", "E_NOTICE"), ("warning_file", "/srv/a.php"), ("warnings", -1), ("http_calls", 1.5),
                  ("http_calls_failed", True), ("http_calls_ms", "12"), ("http_call_ms", -1), ("http_call_error", "could not resolve x"),
                  ("http_call_error", "200"), ("http_call_error", "302"), ("cron_errors", "1"), ("db_ms", float("nan"))]
        for field, value in wrong:
            with self.subTest(field=field, value=value):
                self.assertIsNone(self.check(**{field: value}))
        for value in ("tls", "503"):
            self.assertIsNotNone(self.check(http_call_error=value))
        for name, field, value in (("site_change", "change", "user_added"), ("site_change", "change", "theme_activated"),
                                   ("site_change", "change", "theme_deactivated"), ("site_change", "outcome", "maybe"), ("site_state", "administrators", -1),
                                   ("site_state", "plugin_version", "1 0"), ("admin_login", "route", "/wp-login.php"),
                                   ("admin_login", "ip_reputation", "clean")):
            with self.subTest(field=field, value=value):
                complete = max((e for e in samples() if e["event_name"] == name), key=len)
                self.assertIsNone(collector.check(json.dumps({**complete, "@timestamp": YESTERDAY, field: value}).encode(), STREAM))

    def test_highest_value_of_each_number(self):
        limits = {
            "status": 999, "duration_ms": 86_400_000, "db_queries": 10**7, "memory_peak_mb": 10**6, "fatal_line": 10**7, "warnings": 10**7,
            "warning_line": 10**7, "http_calls": 10**6, "http_calls_failed": 10**6, "http_calls_ms": 86_400_000, "http_call_ms": 86_400_000,
            "mail_failures": 10**6, "cron_errors": 10**6, "db_ms": 86_400_000, "attempts": 65535, "plugins_active": 10_000,
            "plugins_installed": 10_000, "updates_core": 1, "updates_plugins": 10_000, "updates_themes": 10_000, "failed_logins": 10**9,
            "period_s": 10**7, "cron_late": 10**6, "buffer_rows": 10**9, "buffer_dropped": 10**12, "ip_list_age_h": 10**6,
            "administrators": 10**9,
        }
        seen = set()
        for name in collector.REQUIRED:
            for field, valid in {**collector.REQUIRED[name], **collector.OPTIONAL[name]}.items():
                if valid(0):
                    seen.add(field)
                    with self.subTest(field):
                        self.assertEqual((valid(limits[field]), valid(limits[field] + 1)), (True, False))
        self.assertEqual(seen, set(limits))


class OtherPrograms(unittest.TestCase):
    """Another program imports this script: see the names below."""

    def test_names_still_there(self):
        for name in ("PATHS", "TOKEN_FORMAT", "NOT_FOUND", "NOT_THE_PLUGIN", "COMMON", "REQUIRED", "OPTIONAL", "Failure", "pull_page",
                     "read_state", "write_state", "delay", "say"):
            with self.subTest(name):
                self.assertTrue(hasattr(collector, name))

    def test_type_of_each_field_can_be_found_by_trying_values(self):
        doubles = set()
        for table in (*collector.REQUIRED.values(), *collector.OPTIONAL.values()):
            for field, valid in table.items():
                if not valid(True) and valid(0.5):
                    doubles.add(field)
                valid(0), valid(1)
        self.assertEqual(doubles, {"duration_ms", "memory_peak_mb", "http_calls_ms", "http_call_ms", "db_ms"})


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
        for self.format in ("flat", "otlp"):
            with self.subTest(self.format):
                self.output.unlink(missing_ok=True)
                self.state.unlink(missing_ok=True)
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


def attributes(line):
    """{name: value} of the only record of an OTLP line."""
    return {a["key"]: next(iter(a["value"].values())) for a in line["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["attributes"]}


def without_observed_time(line):
    return re.sub(r'"observedTimeUnixNano":"\d+"', "", line.rstrip("\n"))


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
