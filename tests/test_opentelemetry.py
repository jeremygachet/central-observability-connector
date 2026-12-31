"""The real OpenTelemetry Collector reads the output of collector/collector.py. Needs Docker, and downloads about 116 MB."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import unittest
from collections import Counter
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_collector import ROOT, YESTERDAY, Base, collector, event, samples

IMAGE = "otel/opentelemetry-collector-contrib:0.167.0@sha256:f563e1c93442c64c14b6922c9ec92ef611b74af509987e17014e685d64f2b8d0"


def docker(*args, **more):
    return subprocess.run(["docker", *args], capture_output=True, text=True, **more)


def records(text):
    """What must survive the journey, for each record: resource, scope, schema, dates, severity, name, and attributes with their types."""
    found = []
    for line in text.splitlines():
        for resource in json.loads(line)["resourceLogs"]:
            for scope in resource["scopeLogs"]:
                for r in scope["logRecords"]:
                    found.append({"resource": resource["resource"], "scope": scope["scope"], "schemaUrl": scope["schemaUrl"],
                                  "attributes": sorted(r["attributes"], key=lambda a: a["key"]),
                                  **{k: r.get(k) for k in ("timeUnixNano", "observedTimeUnixNano", "severityNumber", "eventName")}})
    return found


def number(record):
    uid = next(a["value"]["stringValue"] for a in record["attributes"] if a["key"] == "log.record.uid")
    return int(uid.split("-")[-1])


@unittest.skipUnless(shutil.which("docker") and docker("info").returncode == 0, "Docker is needed for the test with the OpenTelemetry Collector")
class RealCollector(Base):
    format = "otlp"

    def setUp(self):
        super().setUp()
        self.data = self.dir / "data"
        (self.data / "offsets").mkdir(parents=True)
        self.output, self.received = self.data / "example.jsonl", self.data / "received.jsonl"

    def start(self):
        self.container = f"centobs-otel-{os.getpid()}-{time.time_ns()}"  # A new name: Docker frees the last one a little after the stop.
        self.addCleanup(docker, "rm", "-f", self.container)
        r = docker("run", "-d", "--rm", "--name", self.container, "--network", "none", "--read-only", "--memory", "256m", "--cap-drop", "ALL",
                   "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{self.data}:/data",
                   "-v", f"{ROOT / 'tests' / 'otel-collector.yml'}:/etc/otelcol-contrib/config.yaml:ro", IMAGE)
        self.assertEqual(r.returncode, 0, r.stderr)

    def stop(self):
        docker("stop", self.container)

    def arrived(self, expected):
        """Waits for this number of records, then a little longer: a repeated one would come next."""
        def read():
            text = self.received.read_text() if self.received.exists() else ""
            return records(text[:text.rfind("\n") + 1])  # The last line may be half written.
        end = time.monotonic() + 30
        while time.monotonic() < end and len(read()) < expected:
            time.sleep(0.2)
        time.sleep(3)
        return read()

    def assert_once(self, last):
        self.assertEqual(Counter(map(number, self.arrived(last))), Counter(range(1, last + 1)), docker("logs", self.container).stderr[-1500:])

    def add(self, *numbers):
        self.site.events += [event(n) for n in numbers]
        self.assertEqual(self.pull(), 0)

    def test_every_value_arrives_with_its_type(self):
        self.site.events = [{**e, "@timestamp": YESTERDAY} for e in samples()]
        self.assertEqual(self.pull(), 0)
        self.start()
        sent = records(self.output.read_text())
        self.assertEqual(len(sent), len(samples()))
        self.assertEqual(sorted(self.arrived(len(sent)), key=number), sorted(sent, key=number))

    def test_each_line_read_once(self):
        self.pull()
        self.start()
        self.assert_once(7)
        self.add(8, 9)  # Appended.
        self.assert_once(9)
        with mock.patch.object(collector, "MAX_OUTPUT_BYTES", 5000):
            self.add(10, 11)  # Rotation.
            self.assertTrue((self.data / "example.jsonl.1").exists())
            self.assert_once(11)
        self.stop()
        self.start()
        self.assert_once(11)
        self.add(12)
        self.assert_once(12)
        self.stop()
        self.add(13)
        with mock.patch.object(collector, "MAX_OUTPUT_BYTES", 2000):
            self.add(14)  # Rotation while the Collector is stopped: 13 is only in the old file.
        self.assertEqual([number(r) for r in records(self.output.read_text())], [14])
        self.start()
        self.assert_once(14)

    def test_line_cut_by_a_crash(self):
        self.pull()
        self.start()
        self.assert_once(7)
        with self.output.open("a") as f:
            f.write(self.line(event(8))[:400])
        time.sleep(2)
        self.add(8, 9)
        self.assert_once(9)

    def test_wrong_line_does_not_arrive_unchanged(self):
        # Shows that the comparison above can fail.
        self.site.events = [event(1)]
        self.pull()
        wrong = self.output.read_text().replace('"severityNumber":9', '"severityNumber":"ERROR"')
        self.assertIn("ERROR", wrong)
        self.output.write_text(wrong + self.line(event(2)))
        self.start()
        found = self.arrived(1)
        self.assertIn(2, map(number, found))
        self.assertNotIn(records(wrong)[0], found)


if __name__ == "__main__":
    unittest.main()
