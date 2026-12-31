"""The zip holds the plugin and nothing else, and depends only on the code: not on the umask, not on the date."""
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SLUG = "central-observability-connector"
ZIP = ROOT / f"dist/{SLUG}.zip"


class Build(unittest.TestCase):
    def build(self, umask=0o022):
        subprocess.run([str(ROOT / "bin/build.sh")], check=True, capture_output=True, preexec_fn=lambda: os.umask(umask))
        return hashlib.sha256(ZIP.read_bytes()).hexdigest()

    def test_same_zip_whatever_the_permissions(self):
        file = ROOT / "uninstall.php"
        mode = file.stat().st_mode
        expected = self.build()
        for umask in (0o002, 0o027, 0o077):
            self.assertEqual(self.build(umask), expected)
        try:
            file.chmod(0o600)
            self.assertEqual(self.build(), expected)
        finally:
            file.chmod(mode)
        with zipfile.ZipFile(ZIP) as z:
            self.assertEqual({i.external_attr >> 16 & 0o777 for i in z.infolist()}, {0o755, 0o644})
        self.assertIn(expected, (ROOT / f"dist/{SLUG}.zip.sha256").read_text())

    def test_exact_content(self):
        self.build()
        with zipfile.ZipFile(ZIP) as z:
            found = {n.removeprefix(SLUG + "/") for n in z.namelist() if not n.endswith("/")}
        includes = {f"includes/{f.name}" for f in (ROOT / "includes").glob("*.php")}
        languages = {f"languages/{SLUG}{end}" for end in (".pot", "-fr_FR.po", "-fr_FR.mo")}
        self.assertEqual(found, {f"{SLUG}.php", "uninstall.php", "readme.txt", "LICENSE"} | includes | languages)

    def test_files_of_the_collector_stay_out(self):
        names = [ROOT / n for n in ("test-build.token", "test-build.state", "test-build.ndjson", "test-build.ndjson.1", "test-build.jsonl",
                                    "test-build.jsonl.1", "includes/test-build.token")]
        try:
            for f in names:
                f.write_text("secret")
            self.build()
            with zipfile.ZipFile(ZIP) as z:
                self.assertEqual([n for n in z.namelist() if "test-build" in n], [])
            r = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, check=True, capture_output=True, text=True)
            self.assertNotIn("test-build", r.stdout)  # Ignored by git as well.
        finally:
            for f in names:
                f.unlink(missing_ok=True)
        r = subprocess.run(["git", "check-ignore", "--no-index", "tests/sample-events.otlp.jsonl"], cwd=ROOT, capture_output=True)
        self.assertEqual(r.returncode, 1)  # The sample is not ignored.

    def test_refuses_a_copy_without_its_repository(self):
        # Without git, or inside another repository, git lists none of our files.
        for other_repository in (False, True):
            with self.subTest(other_repository=other_repository), tempfile.TemporaryDirectory() as d:
                if other_repository:
                    subprocess.run(["git", "init", "-q", d], check=True)
                copy = pathlib.Path(d) / "copy"
                for name in ("bin", "includes", "languages"):
                    shutil.copytree(ROOT / name, copy / name)
                for name in (f"{SLUG}.php", "uninstall.php", "readme.txt", "LICENSE"):
                    shutil.copy(ROOT / name, copy)
                environment = {**os.environ, "GIT_CEILING_DIRECTORIES": str(pathlib.Path(d).parent)}
                r = subprocess.run([str(copy / "bin/build.sh")], capture_output=True, text=True, env=environment)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("needs a clone", r.stderr)
                self.assertEqual(list((copy / "dist").glob("*")), [])

    def test_french_is_complete(self):
        text = (ROOT / f"languages/{SLUG}-fr_FR.po").read_text()
        self.assertNotIn("#, fuzzy", text)
        self.assertNotRegex(text, r'msgstr ""\n(?!")')
        known = lambda content: set(re.findall(r'^msgid "(.+)"$', content, re.M))
        self.assertEqual(known((ROOT / f"languages/{SLUG}.pot").read_text()), known(text))
        code = "".join(f.read_text() for f in [ROOT / "uninstall.php", *(ROOT / "includes").glob("*.php")])
        for single in re.findall(r"_(?:_|e)\( '((?:[^'\\]|\\.)*)', 'central-observability-connector'", code):
            self.assertIn(single.replace("\\'", "'").replace('"', '\\"'), known(text))

    def test_versions_agree(self):
        main, readme = (ROOT / f"{SLUG}.php").read_text(), (ROOT / "readme.txt").read_text()
        version = main.split("const VERSION")[1].split("'")[1]
        for text in (f"* Version:           {version}\n", "* Requires at least: 6.5\n", "* Requires PHP:      8.1\n"):
            self.assertIn(text, main)
        for text in (f"Stable tag: {version}\n", "Requires at least: 6.5\n", "Requires PHP: 8.1\n", f"= {version} =\n"):
            self.assertIn(text, readme)
        self.assertIn(f"## {version}", (ROOT / "CHANGELOG.md").read_text())
        self.assertIn(f'\nVERSION = "{version}"\n', (ROOT / "collector/collector.py").read_text())


if __name__ == "__main__":
    unittest.main()
