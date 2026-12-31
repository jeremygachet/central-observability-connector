"""Tools shared by the tests: talking to the disposable WordPress and to its database."""
import contextlib
import http.cookiejar
import json
import os
import pathlib
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
PORT = os.environ.get("PORT", "18087")
URL = f"http://127.0.0.1:{PORT}"
SLUG = "central-observability-connector"
TABLE = "wp_centobs_events"
CLIENT = 'MYSQL_PWD="$MYSQL_PASSWORD" exec $(command -v mariadb || command -v mysql) -u"$MYSQL_USER" -N'


def test_password():
    return dict(line.split("=", 1) for line in (HERE / ".env").read_text().split())["USER_PASSWORD"]


def compose(*args, stdin=None, check=True):
    r = subprocess.run(["docker", "compose", *args], cwd=HERE, input=stdin,
                       capture_output=True, text=True, env={**os.environ, "PORT": PORT})
    if check and r.returncode:
        raise RuntimeError(f"{args[:4]}: {r.stdout[-500:]} {r.stderr[-1500:]}")
    return r.stdout.strip()


def shell(command, service="cli", **k):
    return compose("exec", "-T", service, "sh", "-c", command, **k)


def wp(*args, check=True):
    return compose("exec", "-T", "cli", "wp", *args, check=check)


def php(code):
    """Runs PHP inside WordPress, in the namespace of the plugin."""
    return wp("eval", "namespace CentralObservabilityConnector; global $wpdb; " + code)


def sql(query):
    return shell(f'{CLIENT} --raw "$MYSQL_DATABASE"', "db", stdin=query)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    def __init__(self):
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def __call__(self, path, data=None, headers=None, method=None):
        if isinstance(data, dict):
            data = urllib.parse.urlencode(data).encode()
        request = urllib.request.Request(URL + path, data=data, headers=headers or {}, method=method)
        try:
            r = self.opener.open(request, timeout=60)
        except urllib.error.HTTPError as e:
            r = e
        with r:
            return r.status, r.headers, r.read().decode("utf-8", "replace")

    def log_in(self, name):
        self("/wp-login.php")
        code, _, _ = self("/wp-login.php", {"log": name, "pwd": test_password(), "testcookie": "1"})
        assert code == 302, f"{name} cannot log in ({code})"
        return self


def last_id():
    return int(sql(f"SELECT COALESCE(MAX(id),0) FROM {TABLE}") or 0)


def count_rows(where="1"):
    return int(sql(f"SELECT COUNT(*) FROM {TABLE} WHERE {where}"))


def events(after=0):
    return [json.loads(line) for line in sql(f"SELECT data FROM {TABLE} WHERE id > {int(after)} ORDER BY id").splitlines()]


def add_rows(count, ts_ms=None, data="{}"):
    """Adds rows directly; large numbers by doubling, which works on MariaDB and MySQL alike."""
    ts_ms = ts_ms or int(time.time() * 1000)
    first = min(count, 1000)
    before = last_id()
    sql(f"INSERT INTO {TABLE} (ts_ms, data, failed_logins) VALUES " + ",".join([f"({ts_ms}, '{data}', 0)"] * first))
    done = first
    while done < count:
        n = min(done, count - done)
        sql(f"INSERT INTO {TABLE} (ts_ms, data, failed_logins) SELECT ts_ms, data, 0 FROM {TABLE} WHERE id > {before} ORDER BY id LIMIT {n}")
        done += n


@contextlib.contextmanager
def lock(tables, seconds=60):
    """Holds a real LOCK TABLES from another connection, as mysqldump does."""
    p = subprocess.Popen(["docker", "compose", "exec", "-T", "db", "sh", "-c", f'{CLIENT} -n "$MYSQL_DATABASE"'],
                         cwd=HERE, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env={**os.environ, "PORT": PORT})
    p.stdin.write(f"SET SESSION wait_timeout={seconds}; LOCK TABLES {tables}; SELECT 'ready';\n")
    p.stdin.flush()
    assert p.stdout.readline().strip() == "ready"
    try:
        yield
    finally:
        p.stdin.close()
        p.wait(timeout=30)
        p.stdout.close()


def timed(f, *a, **k):
    """Returns (seconds, result)."""
    t = time.perf_counter()
    r = f(*a, **k)
    return time.perf_counter() - t, r
