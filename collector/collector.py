#!/usr/bin/env python3
"""Pulls the events recorded by the WordPress plugin "Central Observability Connector".

The site never connects to your monitoring system: this script asks the site, over HTTPS.
Each event becomes one line of JSON, in a file (--output) or on standard output: an OpenTelemetry log record (OTLP JSON), or with
--format flat a simple object with the fields of the plugin. Both are described in docs/event-format.md.

  collector.py --new-token FILE             creates the token and prints its fingerprint
  collector.py --url https://example.com --site example.com --token FILE --state FILE --output example.jsonl

The token travels in the X-Centobs-Token header (with --bearer: in "Authorization"). The site is treated as a stranger that may
be broken or hacked: size, duration, number of lines, dates and fields are all limited.

After a crash: events are written first, the cursor second. With --output, the end of the file is read again at startup, so that
nothing is lost or repeated. On standard output an event can be repeated: "log.record.uid" identifies it (flat: "site" and
"event_id" together).
"""
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import io
import itertools
import json
import os
import pathlib
import random
import re
import secrets
import signal
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

NAME = "central-observability-connector"
VERSION = "0.2.0"
ROUTE = f"/{NAME}/v1/events"
# The second address is for sites that use plain permalinks. Such a site answers the first one with a 404, a redirect or its home page.
PATHS = (f"/wp-json{ROUTE}?", f"/?rest_route={ROUTE}&")
TOKEN_FORMAT = r"centobs_[A-Za-z0-9_-]{43}"
PAGE_SECONDS = 120  # For one whole page, connection and headers included.
PASS_SECONDS = 600  # For all the pages of one pull.
MAX_LINES_PER_PASS = 100_000  # The site keeps 50,000 by default.
MAX_STREAMS_PER_PASS = 3
MAX_CURSOR = 2**63 - 1
MAX_AGE, MAX_ADVANCE = 4 * 86400, 3600  # The site keeps 3 days; one hour covers a clock that is wrong.
MAX_INTERVAL = 86400
MAX_LINE_BYTES = 4096  # An event takes about 300 bytes.
MAX_FOREIGN_LINES = 1000
MAX_OUTPUT_BYTES = 50_000_000
MAX_DELAY = 900
START_OF_EVENT = b'{"event_id":'
START_OF_LINE = {"otlp": b'{"resourceLogs":', "flat": START_OF_EVENT}
SCHEMA_URL = "https://opentelemetry.io/schemas/1.46.0"
NOT_FOUND = "the site answered 404: token not recognised, plugin missing, or a site that does not know it is in HTTPS (see the README)"
NOT_THE_PLUGIN = "the answer is not from the plugin (waiting page, cache, or text written too early by another plugin?)"


def pattern(expression):
    r = re.compile(expression, re.ASCII)
    return lambda v: isinstance(v, str) and r.fullmatch(v) is not None


def integer(highest):
    return lambda v: type(v) is int and 0 <= v <= highest


def number(highest):
    return lambda v: type(v) in (int, float) and 0 <= v <= highest


VERSION_TEXT = pattern(r"[\w.+~-]{0,40}")
PHP_PATH = r"(?!.*\.\.)[\w-][\w./-]{0,200}\.php"
PHP_FILE = pattern(rf"other|outside|{PHP_PATH}")
STACK_FRAME = pattern(rf"{PHP_PATH}\(\d{{1,8}}\)")
ROUTE_MODEL = pattern(r"front|page(:[a-z0-9_-]{1,20})?|archive|search|feed|sitemap|robots|favicon|404|login"
                      r"|admin|ajax|cron|xmlrpc|other|rest:(unknown|/[\w/.{}-]{0,160})")
REPUTATION = pattern(r"malicious|suspicious")
LABEL = r"(?:[a-z0-9_-]{1,63}|\{redacted\})"
# A last label that is a number, decimal or hexadecimal, would let an IPv4 address through.
HOST = pattern(rf"ip|\{{request\}}|(?=.{{1,253}}\Z)(?:{LABEL}\.)*(?!(?:[0-9]+|0x[0-9a-f]*)\Z){LABEL}")
# Shapes refused in a message: control characters, line breaks, lone surrogates, links, e-mail and IPv4 addresses (not IPv6).
UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]|://|\b(?i:www)\.|\S(?:@|%40)(?:[\w-]+\.)+[^\W\d_]{2}"
                    r"|(?:\d{1,3}\.){3}\d{1,3}")


def message(v):
    return isinstance(v, str) and 0 < len(v) <= 300 and not UNSAFE.search(v) and all(unicodedata.category(c) != "Cf" for c in v)


def stack(v):
    return isinstance(v, list) and 1 <= len(v) <= 10 and all(map(STACK_FRAME, v))


# Text chosen outside the plugin: when wrong, only the field is removed, so that it cannot be used to hide an event.
REMOVABLE = ("fatal_message", "warning_message", "mail_message", "http_call_host", "cron_hook", "component")

# Only these fields, in this form, leave this script: a second barrier after the plugin's own. See docs/event-format.md.
COMMON = {
    "event_id": pattern(r"[0-9a-f]{16}-\d{1,20}"),
    "schema_version": lambda v: type(v) is int and v == 1,
    "@timestamp": pattern(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z"),
}
REQUIRED = {
    "request": {
        "method": pattern(r"GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CLI|OTHER"),
        "route": ROUTE_MODEL,
        "status": integer(999),
        "duration_ms": number(86_400_000),
        "db_queries": integer(10_000_000),
        "memory_peak_mb": number(1_000_000),
        "fatal": lambda v: type(v) is bool,
    },
    "login_failed": {"route": ROUTE_MODEL, "attempts": integer(65535)},
    "site_state": {
        "wp_version": VERSION_TEXT, "php_version": VERSION_TEXT, "theme": pattern(r"[a-z0-9_-]{0,60}"), "theme_version": VERSION_TEXT,
        "plugins_active": integer(10_000), "plugins_installed": integer(10_000),
        "updates_core": integer(1), "updates_plugins": integer(10_000), "updates_themes": integer(10_000),
        "failed_logins": integer(10**9), "period_s": integer(10**7), "cron_late": integer(10**6),
        "page_cache": pattern(r"[a-z0-9-]{1,40}"), "buffer_rows": integer(10**9), "buffer_dropped": integer(10**12),
    },
    "site_change": {
        "change": pattern(r"administrator_added|plugin_(activated|deactivated|installed|updated|deleted)"
                          r"|theme_(switched|installed|updated|deleted)|core_updated|file_editor_used"),
    },
    "admin_login": {"route": ROUTE_MODEL},
}
OPTIONAL = {
    "request": {
        "fatal_type": pattern(r"E_[A-Z_]{1,30}"), "fatal_class": pattern(r"[A-Za-z_][\w\\]{0,99}"),
        "fatal_file": PHP_FILE, "fatal_line": integer(10**7),
        "threat": pattern(r"jndi|webshell|sql_injection|code_injection|path_traversal|xss|enumeration|scanner"),
        "ip_reputation": REPUTATION,
        "fatal_message": message, "fatal_stack": stack,
        "warnings": integer(10**7), "warning_type": pattern(r"E_WARNING|E_USER_WARNING"), "warning_file": PHP_FILE,
        "warning_line": integer(10**7), "warning_message": message,
        "http_calls": integer(10**6), "http_calls_failed": integer(10**6), "http_calls_ms": number(86_400_000),
        "http_call_host": HOST, "http_call_ms": number(86_400_000), "http_call_error": pattern(r"timeout|dns|connect|tls|blocked|other|[4-9]\d\d"),
        "mail_failures": integer(10**6), "mail_message": message,
        "cron_hook": pattern(r"(?=.{1,80}\Z)(?:[A-Za-z0-9_./-]|\{redacted\})+"), "cron_errors": integer(10**6),
        "db_ms": number(86_400_000),
    },
    "login_failed": {"ip_reputation": REPUTATION},
    "site_state": {"ip_list_age_h": integer(10**6), "administrators": integer(10**9), "plugin_version": VERSION_TEXT},
    "site_change": {"component": pattern(r"(?!.*\.\.)[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}"), "outcome": pattern(r"ok|failed")},
    "admin_login": {"ip_reputation": REPUTATION},
}

# OTLP: {field: (attribute, type, factor)}. The type comes from here, not from the value: a duration received as 12 is still a double.
# to_otlp() makes "http_route", "error", "hidden_file" and "runtime". The reasons are in docs/event-format.md.
TEXT, INT, DOUBLE, BOOL = "stringValue", "intValue", "doubleValue", "boolValue"
ATTRIBUTES = {
    "method": ("http.request.method", TEXT, 1), "route": ("centobs.route", TEXT, 1), "http_route": ("http.route", TEXT, 1),
    "status": ("http.response.status_code", INT, 1), "duration_ms": ("centobs.request.duration", DOUBLE, 0.001),
    "db_queries": ("centobs.db.query_count", INT, 1), "memory_peak_mb": ("centobs.php.memory.peak", INT, 2**20),
    "fatal": ("centobs.request.fatal", BOOL, 1), "error": ("error.type", TEXT, 1), "fatal_class": ("exception.type", TEXT, 1),
    "fatal_message": ("exception.message", TEXT, 1), "fatal_stack": ("exception.stacktrace", TEXT, 1),
    "fatal_type": ("centobs.php.error.level", TEXT, 1), "fatal_file": ("code.file.path", TEXT, 1),
    "hidden_file": ("centobs.php.error.hidden_file", TEXT, 1), "fatal_line": ("code.line.number", INT, 1),
    "threat": ("centobs.threat.category", TEXT, 1), "ip_reputation": ("centobs.client.reputation", TEXT, 1),
    "warnings": ("centobs.php.warning.count", INT, 1), "warning_type": ("centobs.php.warning.level", TEXT, 1),
    "warning_file": ("centobs.php.warning.file", TEXT, 1), "warning_line": ("centobs.php.warning.line", INT, 1),
    "warning_message": ("centobs.php.warning.message", TEXT, 1), "http_calls": ("centobs.outgoing.count", INT, 1),
    "http_calls_failed": ("centobs.outgoing.failed_count", INT, 1), "http_calls_ms": ("centobs.outgoing.duration", DOUBLE, 0.001),
    "http_call_host": ("centobs.outgoing.worst.host", TEXT, 1), "http_call_ms": ("centobs.outgoing.worst.duration", DOUBLE, 0.001),
    "http_call_error": ("centobs.outgoing.worst.error", TEXT, 1), "mail_failures": ("centobs.mail.failure_count", INT, 1),
    "mail_message": ("centobs.mail.failure_message", TEXT, 1), "cron_hook": ("centobs.cron.hook", TEXT, 1),
    "cron_errors": ("centobs.cron.error_count", INT, 1), "db_ms": ("centobs.db.duration", DOUBLE, 0.001),
    "attempts": ("centobs.login.attempts", INT, 1), "runtime": ("process.runtime.name", TEXT, 1), "php_version": ("process.runtime.version", TEXT, 1),
    "wp_version": ("centobs.wordpress.version", TEXT, 1), "theme": ("centobs.theme.name", TEXT, 1),
    "theme_version": ("centobs.theme.version", TEXT, 1), "plugins_active": ("centobs.plugins.active_count", INT, 1),
    "plugins_installed": ("centobs.plugins.installed_count", INT, 1), "updates_core": ("centobs.updates.core_count", INT, 1),
    "updates_plugins": ("centobs.updates.plugins_count", INT, 1), "updates_themes": ("centobs.updates.themes_count", INT, 1),
    "failed_logins": ("centobs.site.failed_login_count", INT, 1), "period_s": ("centobs.site.period", INT, 1),
    "cron_late": ("centobs.cron.late_count", INT, 1), "page_cache": ("centobs.page_cache.name", TEXT, 1),
    "buffer_rows": ("centobs.buffer.row_count", INT, 1), "buffer_dropped": ("centobs.buffer.dropped_count", INT, 1),
    "ip_list_age_h": ("centobs.ip_list.age", INT, 3600), "administrators": ("centobs.site.administrator_count", INT, 1),
    "plugin_version": ("centobs.plugin.version", TEXT, 1), "change": ("centobs.change.type", TEXT, 1),
    "component": ("centobs.change.component", TEXT, 1), "outcome": ("centobs.change.outcome", TEXT, 1),
}


class Failure(Exception):
    """This page cannot be pulled for now; none of it was written."""


class TooSlow(Exception):
    """The time limit of a page is over."""


@contextlib.contextmanager
def time_limit(seconds):
    """Interrupts everything when time is up: the "timeout" of urllib starts again with each byte received."""
    def ring(*_):
        raise TooSlow
    previous = signal.signal(signal.SIGALRM, ring)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def say(text):
    print(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {text}", file=sys.stderr, flush=True)


def plausible_date(text):
    try:
        moment = datetime.datetime.fromisoformat(text).timestamp()
    except ValueError:  # 30 February, 99 hours…
        return False
    return -MAX_AGE <= moment - time.time() <= MAX_ADVANCE


def check(line, stream):
    """Returns the event reduced to the allowed fields, or None if its form or its date is wrong."""
    if len(line) > MAX_LINE_BYTES:
        return None
    try:
        e = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(e, dict) or not isinstance(e.get("event_name"), str) or e["event_name"] not in REQUIRED:
        return None
    required, optional = {**COMMON, **REQUIRED[e["event_name"]]}, OPTIONAL[e["event_name"]]
    if any(name not in e or not valid(e[name]) for name, valid in required.items()):
        return None
    for name in REMOVABLE:
        if name in optional and name in e and not optional[name](e[name]):
            del e[name]
    if any(name in e and not valid(e[name]) for name, valid in optional.items()):
        return None
    if e["event_id"].split("-")[0] != stream or not plausible_date(e["@timestamp"]):
        return None
    return {name: e[name] for name in e if name == "event_name" or name in required or name in optional}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Following a redirect would send the token elsewhere."""

    def redirect_request(self, *a, **k):
        return None


def row_number(e):
    return int(e["event_id"].split("-")[1])


def max_body_bytes(limit):
    """About three times what the plugin sends for this number of lines."""
    return 65536 + 1024 * limit


def download(url, headers, max_bytes):
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.build_opener(NoRedirect).open(request, timeout=60) as r:
        if "X-Centobs-Stream" not in r.headers:
            return None  # Not our plugin: no need to read the rest.
        announced = r.headers.get("Content-Length", "")
        announced = int(announced) if re.fullmatch(r"[0-9]{1,15}", announced) else None
        body = b"" if announced is not None and announced > max_bytes else r.read(max_bytes + 1)
        if len(body) > max_bytes or (announced or 0) > max_bytes:
            raise Failure("answer too large")
        if announced is not None and len(body) < announced:
            raise Failure("incomplete answer")
        return body, r.headers


def ask(a, token, state, seconds):
    """Returns (body, headers) of the next page. If the plugin is not behind one address, tries the other one."""
    q = urllib.parse.urlencode({"after": state["cursor"], "checkpoint": state["checkpoint"], "limit": a.limit, "stream": state["stream"]})
    headers = {"Accept": "application/x-ndjson", "User-Agent": NAME}
    headers.update({"Authorization": f"Bearer {token}"} if a.bearer else {"X-Centobs-Token": token})
    refusals = []
    for path in tuple(a.paths):
        try:
            with time_limit(min(PAGE_SECONDS, seconds)):
                answer = download(f"{a.url}{path}{q}", headers, max_body_bytes(a.limit))
            if answer:
                a.paths.sort(key=lambda p: p != path)  # The right address first, next time.
                return answer
            refusals.append(NOT_THE_PLUGIN)
        except Failure:
            raise
        except TooSlow:
            raise Failure("site too slow: no complete answer in time") from None
        except urllib.error.HTTPError as e:
            e.close()
            refusals.append(NOT_FOUND if e.code == 404 else f"the site answered {e.code}")
            if e.code != 404 and not 300 <= e.code < 400:
                raise Failure(refusals[-1]) from None
        except (OSError, ValueError) as e:
            raise Failure(f"site unreachable ({type(e).__name__})") from None
        except Exception as e:  # http.client.IncompleteRead and the like.
            raise Failure(f"reading interrupted ({type(e).__name__})") from None
    raise Failure(NOT_FOUND if NOT_FOUND in refusals else refusals[0])


def split_lines(body, limit):
    """Separates our lines from text that other plugins of the site may have written. Returns (ours, number of others)."""
    if body.count(b"\n") > limit + MAX_FOREIGN_LINES:  # Counted first: millions of tiny lines would use too much memory.
        raise Failure("too many lines")
    ours, others = [], 0
    for line in io.BytesIO(body):
        start = line.find(START_OF_EVENT)
        if start >= 0:
            if not line.endswith(b"\n"):
                raise Failure("incomplete answer")
            ours.append(line[start:-1])
        others += start != 0
    return ours, others


def read_headers(h):
    """Returns (stream, cursor, checkpoint, number of lines, more), or fails if the answer is not from the plugin."""
    stream, cursor = h.get("X-Centobs-Stream", ""), h.get("X-Centobs-Cursor", "")
    checkpoint, count = h.get("X-Centobs-Checkpoint", ""), h.get("X-Centobs-Count", "")
    if not re.fullmatch(r"[0-9a-f]{16}", stream) or not re.fullmatch(r"[0-9]{1,20}", cursor) or int(cursor) > MAX_CURSOR \
            or not re.fullmatch(r"[0-9]{1,15}", checkpoint) or not re.fullmatch(r"[0-9]{1,9}", count):
        raise Failure(NOT_THE_PLUGIN)
    return stream, int(cursor), int(checkpoint), int(count), h.get("X-Centobs-More") == "1"


def pull_page(a, token, state, seconds):
    """Returns (valid events, lines discarded, foreign lines, new position, more)."""
    try:
        body, h = ask(a, token, state, seconds)
        stream, cursor, checkpoint, count, more = read_headers(h)
        lines, foreign = split_lines(body, a.limit)
        if len(lines) != count:
            raise Failure("incomplete answer")
        if count > a.limit:
            raise Failure("more lines than asked")
        good = [e for e in (check(line, stream) for line in lines) if e]
    except MemoryError:
        raise Failure("not enough memory for this answer") from None
    # Numbers go up, from the last row already read to the new cursor.
    start = state["cursor"] if stream == state["stream"] else 0
    numbers = [start, *(row_number(e) for e in good)]
    if any(n >= m for n, m in itertools.pairwise(numbers)) or cursor < numbers[-1]:
        raise Failure("inconsistent row numbers")
    if cursor == start and (more or lines):
        raise Failure("the site does not move forward")
    return good, len(lines) - len(good), foreign, {"stream": stream, "cursor": cursor, "checkpoint": checkpoint}, more


def private(path, flags):
    return os.open(path, flags, 0o600)


def sync_folder(path):
    d = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def write_state(path, state):
    """Replaces the file in one go: it is the old one or the new one, never half written."""
    temporary = path.with_name(path.name + ".tmp")
    with open(temporary, "w", opener=private) as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    temporary.replace(path)
    sync_folder(path)


def read_state(path):
    new = {"stream": "", "cursor": 0, "checkpoint": 0, "output": None, "output_size": 0, "last_success": None}
    try:
        saved = json.loads(path.read_text())
        if re.fullmatch(r"[0-9a-f]{0,16}", saved["stream"]) and integer(MAX_CURSOR)(saved["cursor"]) \
                and integer(10**15)(saved["checkpoint"]) and integer(MAX_CURSOR)(saved["output_size"]):
            path = saved.get("output")
            return {**new, **{name: saved.get(name) for name in new}, "output": path if isinstance(path, str) else None}
    except FileNotFoundError:
        return new
    except (ValueError, KeyError, TypeError, RecursionError):
        pass
    say("unreadable state: starting again from the oldest event kept by the site")
    return new


def severity(e):
    """OpenTelemetry number: 17 is ERROR, 13 WARN, 9 INFO. A PHP fatal error ends one request, not the site: never FATAL."""
    if e.get("fatal") or e.get("status", 0) >= 500:
        return 17
    if e["event_name"] == "login_failed" or e.get("change") in ("administrator_added", "file_editor_used") or e.get("outcome") == "failed":
        return 13
    return 13 if any(e.get(name) for name in ("threat", "warnings", "mail_failures", "http_calls_failed", "cron_errors")) else 9


def milliseconds(date):
    return round(datetime.datetime.fromisoformat(date).timestamp() * 1000)


def to_otlp(e, site, observed):
    """Returns the event as OTLP LogsData. Each field was checked, but not that they agree with each other: a site can send any mixture."""
    route, file, status = e.get("route", ""), e.get("fatal_file"), e.get("status", 0)
    hidden = file in ("other", "outside")
    values = {  # An empty text is left out.
        **e,
        "method": {"CLI": "", "OTHER": "_OTHER"}.get(e.get("method"), e.get("method", "")),
        "http_route": route[5:] if route.startswith("rest:/") and route != "rest:/" and "{...}" not in route and "{redacted}" not in route else "",
        "status": status or "",
        "error": (e.get("fatal") and (e.get("fatal_class") or e.get("fatal_type"))) or (str(status) if status >= 500 else ""),
        "fatal_stack": "\n".join(f"#{n} {frame}" for n, frame in enumerate(e.get("fatal_stack", ()))),
        "fatal_file": "" if hidden else file,
        "hidden_file": file if hidden else "",
        "runtime": "php" if e.get("php_version") else "",
    }
    attributes = [{"key": "log.record.uid", "value": {TEXT: f"{site}/{e['event_id']}"}}]
    for name, (attribute, kind, factor) in ATTRIBUTES.items():
        v = values.get(name)
        if v is None or v == "":
            continue
        if kind == INT:
            v = str(round(v * factor))  # 64-bit integers are texts in OTLP JSON.
        elif kind == DOUBLE:
            v = round(v * factor, 4)
        attributes.append({"key": attribute, "value": {kind: v}})
    record = {"timeUnixNano": str(milliseconds(e["@timestamp"]) * 10**6), "observedTimeUnixNano": str(observed), "severityNumber": severity(e),
              "eventName": "centobs." + e["event_name"].replace("_", "."), "attributes": attributes}
    return {"resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name", "value": {TEXT: site}}]},
        "scopeLogs": [{"scope": {"name": NAME, "version": VERSION}, "logRecords": [record], "schemaUrl": SCHEMA_URL}],
    }]}


def to_line(e, site, form, observed):
    line = to_otlp(e, site, observed) if form == "otlp" else {**e, "site": site}
    return json.dumps(line, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"


def read_back(line):
    """Returns (site, position) of a line of the output, in either format."""
    e = json.loads(line)
    if "resourceLogs" in e:
        record = e["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
        site, event_id = record["attributes"][0]["value"][TEXT].split("/")
        checkpoint = int(record["timeUnixNano"]) // 10**6
    else:
        site, event_id, checkpoint = e["site"], e["event_id"], milliseconds(e["@timestamp"])
    if not COMMON["event_id"](event_id):
        raise ValueError
    stream, n = event_id.split("-")
    return site, {"stream": stream, "cursor": int(n), "checkpoint": checkpoint}


def read_lines(path, position, use=lambda line: None):
    """Gives each line after this position to use(). Returns the position after the last complete line."""
    try:
        f = path.open("rb")
    except FileNotFoundError:
        return 0
    with f:
        if position > f.seek(0, os.SEEK_END):
            position = 0
        f.seek(position)
        for line in f:
            if not line.endswith(b"\n"):
                break
            position += len(line)
            use(line)
    return position


def is_there(path):
    """Like path.exists(), which hides a closed folder since Python 3.14."""
    try:
        os.stat(path)
    except FileNotFoundError:
        return False
    return True


def format_of(path):
    """Format of the first line that has one, or None."""
    if path.is_file():
        with path.open("rb") as f:
            for line in f:
                for form, start in START_OF_LINE.items():
                    if line.lstrip().startswith(start):
                        return form
    return None


def recover_output(a, state):
    """After a stop between output and state: moves the cursor forward according to the end of the file."""
    def use(line):
        try:
            site, last = read_back(line)
        except (ValueError, LookupError, TypeError, AttributeError, OverflowError, RecursionError):
            return
        if site == a.site:  # Not left by a collector of another site: its numbers mean nothing here.
            state.update(last)

    # Only the file that the state describes says where the last pull stopped: another one may hold older events.
    before = state["stream"], state["cursor"]
    output = a.output.absolute()  # Keeps "..", which may follow a link.
    previous = pathlib.Path(state["output"] or output)  # Version 0.1.0 did not write the path.
    try:
        there = is_there(previous)
        if previous.name == output.name and not there:
            previous = output  # Its folder was renamed.
        if previous == output or (there and previous.is_file()):
            state["output_size"] = read_lines(previous, state["output_size"], use)
    except (OSError, ValueError):
        if previous == output:
            raise
        say(f"cannot read the last output, some events may be written again: {previous}")
    found = format_of(output)
    wrong = found not in (None, a.format)
    switched = not wrong and previous != output
    if switched:
        previous, state["output_size"] = output, read_lines(output, 0)
    state["output"] = str(previous)
    if not wrong and output.is_file():
        os.truncate(output, state["output_size"])  # A cut line: it will be asked for again.
    if wrong or switched or before != (state["stream"], state["cursor"]):
        write_state(a.state, state)  # Before the first line: another file, or a rotation, would hide what was just read.
    if wrong:
        raise Failure(f"{a.output}: this file holds the other format: add --format {found}, or choose a new file")


def write_events(a, events, state):
    observed = time.time_ns()
    lines = (to_line(e, a.site, a.format, observed) for e in events)  # One at a time: OTLP is several times larger than the page.
    output = a.output
    if output is None:
        sys.stdout.writelines(lines)
        sys.stdout.flush()
        return
    if state["output_size"] > MAX_OUTPUT_BYTES:
        # The cursor is up to date at this point, so the file can change. Only one old file is kept.
        output.replace(output.with_name(output.name + ".1"))
        state["output_size"] = 0
    with open(output, "ab", opener=private) as f:
        f.writelines(line.encode() for line in lines)
        f.flush()
        os.fsync(f.fileno())
        state["output_size"] = f.tell()


def pull(a, token, state):
    """Pulls everything that is waiting, page by page, within limits that a healthy site does not reach."""
    total = discarded = foreign = read = 0
    streams = set()
    deadline = time.monotonic() + PASS_SECONDS
    more = True
    try:
        while more:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Failure(f"stopped after {PASS_SECONDS} s, the rest comes with the next pull")
            good, bad, others, position, more = pull_page(a, token, state, left)
            streams.add(position["stream"])
            if len(streams) > MAX_STREAMS_PER_PASS:
                raise Failure("the site keeps changing its numbering")
            write_events(a, good, state)
            state.update(position, last_success=int(time.time()))
            write_state(a.state, state)
            total, discarded, foreign = total + len(good), discarded + bad, foreign + others
            read += max(1, len(good) + bad)
            if more and read >= MAX_LINES_PER_PASS:
                raise Failure(f"stopped after {read} lines, the rest comes with the next pull")
    finally:
        if discarded:
            say(f"{discarded} line(s) discarded: unexpected form, or date out of range")
        if foreign:
            say(f"{foreign} foreign line(s) or text(s) ignored: another plugin of the site writes into the answer")
    return total


def delay(failures, interval, jitter=random.random):
    """Seconds before the next try: the interval, doubled after each failure, up to 15 minutes."""
    if not failures:
        return interval
    return max(interval, min(MAX_DELAY, interval * 2 ** min(failures, 10)) * (0.75 + 0.25 * jitter()))


def read_token(path):
    if path.is_dir():
        raise Failure(f"--token: {path} is a folder")
    try:
        token = path.read_text().strip()
    except UnicodeDecodeError:
        token = "binary"
    except OSError as e:
        raise Failure(f"cannot read the token ({e.strerror}): {path}") from None
    if not token:
        raise Failure(f"the token file is empty: {path}")
    if not re.fullmatch(TOKEN_FORMAT, token):
        raise Failure(f"{path} does not contain a token: create one with --new-token")
    return token


def check_files(a):
    """Clear message, before any call to the site, for a path that cannot work."""
    for option, path in (("--state", a.state), ("--output", a.output)):
        if path and path.is_dir():
            raise Failure(f"{option}: {path} is a folder, a file name is needed")
        if path and not path.parent.is_dir():
            raise Failure(f"{option}: the folder {path.parent} does not exist")
    read_token(a.token)
    if a.token.stat().st_mode & 0o077:
        say(f"warning: other accounts of this machine can read or change the token. To fix it: chmod 600 {a.token}")


def new_token(path):
    token = "centobs_" + secrets.token_urlsafe(32)
    try:
        d = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        say(f"{path} already exists: nothing was changed")
        return 1
    except OSError as e:
        say(f"cannot create {path} ({e.strerror}): does the folder exist?")
        return 1
    with os.fdopen(d, "w") as f:
        f.write(token + "\n")
    print("Token created. Fingerprint to paste into WordPress (Settings > Observability):")
    print(hashlib.sha256(token.encode()).hexdigest())
    return 0


def parse_arguments(arguments):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--new-token", type=pathlib.Path, metavar="FILE")
    p.add_argument("--url", help="address of the site, in https")
    p.add_argument("--site", help="name added to each event (OpenTelemetry: service.name)")
    p.add_argument("--token", type=pathlib.Path, help="file that contains the token")
    p.add_argument("--state", type=pathlib.Path, help="file for the cursor")
    p.add_argument("--output", type=pathlib.Path, help="file of JSON lines (default: standard output)")
    p.add_argument("--format", choices=("otlp", "flat"), default="otlp",
                   help="otlp: OpenTelemetry log records (default); flat: one simple object per event, as in version 0.1.0")
    p.add_argument("--interval", type=int, default=60, help="seconds between two pulls (60)")
    p.add_argument("--limit", type=int, default=1000, help="events per page (1000, 5000 at most)")
    p.add_argument("--bearer", action="store_true",
                   help='send the token in "Authorization: Bearer" instead of X-Centobs-Token (some login plugins then refuse the request)')
    p.add_argument("--once", action="store_true", help="pull once, then stop")
    p.add_argument("--allow-http", action="store_true", help="for local tests on 127.0.0.1 only")
    a = p.parse_args(arguments)
    if a.new_token:
        return a
    if not (a.url and a.site is not None and a.token and a.state):
        p.error("--url, --site, --token and --state are required")
    if not a.url.startswith("https://") and not (a.allow_http and a.url.startswith("http://127.0.0.1:")):
        p.error("--url must start with https://")
    try:
        address = urllib.parse.urlsplit(a.url)
        correct = address.hostname and address.port != 0 and not address.username and not address.password
    except ValueError:
        correct = False
    if not correct or re.search(r"[?#@\s]", a.url):
        p.error("--url: give only the address of the site, without credentials or parameters, for example https://example.com")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", a.site):
        p.error("--site: letters, digits, dots, dashes and underscores only, 100 characters at most")
    if not 1 <= a.limit <= 5000 or not 1 <= a.interval <= MAX_INTERVAL:
        p.error(f"--limit goes from 1 to 5000 and --interval from 1 to {MAX_INTERVAL} seconds")
    a.url = a.url.rstrip("/")
    a.paths = list(PATHS)
    return a


def main(arguments=None):
    a = parse_arguments(arguments)
    if a.new_token:
        return new_token(a.new_token)
    try:
        check_files(a)
        return collect(a)
    except Failure as e:
        say(str(e))
    except OSError as e:
        say(f"cannot write ({e.strerror}): {e.filename or a.output or a.state}")
    except MemoryError:
        say("not enough memory")
    return 1


@contextlib.contextmanager
def only_user(path, kind):
    """Two collectors on the same file would mix their cursors, or their lines."""
    with open(path.with_name(path.name + ".lock"), "w", opener=private) as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure(f"another collector already uses this {kind} file") from None
        yield


def collect(a):
    with only_user(a.state, "state"), only_user(a.output, "output") if a.output else contextlib.nullcontext():
        state = read_state(a.state)
        if a.output:
            recover_output(a, state)
        failures = 0
        while True:
            try:
                n = pull(a, read_token(a.token), state)
                if failures or n:
                    say(f"{n} event(s) pulled")
                failures = 0
            except Failure as e:
                failures += 1
                say(f"failure {failures}: {e}")
            if a.once:
                return 1 if failures else 0
            time.sleep(delay(failures, a.interval))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # Whatever the locale says: a character it lacks would stop every pull.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
