"""End-to-end project discovery, local inventory and offline diffs."""
from pathlib import Path
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make
from test_workspace import evidence

ADG = Path(os.environ.get("ADG", ROOT / "target/debug/adg")).resolve()
LINUX = "cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64"
MAC = "cp312-cp312-macosx_11_0_arm64"
WINDOWS = "cp312-cp312-win_amd64"
# The start of a compiled file for Linux, and nothing after it that runs.
COMPILED = b"\x7fELF" + bytes(60)
POLICY = ROOT / "examples/demo.toml"


class Project(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.dir = Path(work.name)
        self.wheels = self.dir / "wheels"
        self.wheels.mkdir()
        self.artifact = make(self.wheels, "alpha", ["alpha.py"])
        self.digest = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.req = self.dir / "requirements.txt"
        self.uv = self.dir / "uv.lock"
        self.project = self.dir / "pyproject.toml"

    def call(self, *args, code=0):
        result = subprocess.run([ADG, "--json", "--offline", *args], cwd=self.dir,
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertFalse(data["install_authorized"])
        return data

    def scan(self, path=".", code=0):
        return self.call("--policy",POLICY,"scan",path,"--wheelhouse","wheels",code=code)

    def uv_text(self):
        return f'''version = 1
revision = 3
[[package]]
name = "example"
version = "0.1"
source = {{ virtual = "." }}
[[package]]
name = "alpha"
version = "1.0"
source = {{ registry = "https://pypi.org/simple" }}
wheels = [{{ url = "https://files.pythonhosted.org/packages/example/{self.artifact.name}", hash = "sha256:{self.digest}" }}]
'''

    def test_uv_precedence(self):
        self.project.write_text('[project]\ndependencies=["alpha>=1"]')
        self.uv.write_text(self.uv_text())
        result = self.scan()
        self.assertEqual(result["project"]["manifest"],"uv.lock")
        self.assertEqual(list(result["project"]["packages"]),["alpha"])
        self.assertEqual(result["wheels"][0]["sha256"],self.digest)
        self.assertEqual(result["scope"],"project-inventory-only")
        self.assertEqual(self.scan(self.project,12)["findings"][0]["rule"],"project.unpinned")

    def test_poetry(self):
        (self.dir / "poetry.lock").write_text(f'''[[package]]
name = "alpha"
version = "1.0"
files = [{{file="{self.artifact.name}",hash="sha256:{self.digest}"}}]
[metadata]
lock-version = "2.1"
''')
        self.assertEqual(self.scan()["project"]["manifest"],"poetry.lock")

    def test_unsupported_origin_is_private(self):
        self.uv.write_text(self.uv_text().replace("pypi.org","private.local/dummy-secret"))
        self.assertNotIn("dummy-secret",json.dumps(self.scan(code=12)))

    def test_hash_mismatch(self):
        self.uv.write_text(self.uv_text().replace(self.digest,"0"*64))
        self.assertEqual(self.scan(code=11)["findings"][0]["rule"],"project.hash")

    def test_hash_continuation(self):
        self.req.write_text("Alpha==1.0 " + chr(92) + "\n --hash=sha256:"+self.digest+"\n")
        self.scan()
        self.req.write_text("alpha==1.0 --hash=sha256:"+"1"*64)
        self.scan(code=11)

    def test_ambiguous(self):
        self.req.write_text("alpha==1.0")
        self.project.write_text('[project]\ndependencies=["alpha==1.0"]')
        self.scan(code=12)
        self.scan(self.req)

    def test_no_evidence(self):
        self.req.write_text("alpha==1.0")
        report = self.call("scan",".",code=12)
        self.assertIn("alpha",report["project"]["packages"])
        self.assertEqual(report["decision"],"UNKNOWN")
        self.call("scan",".","--wheelhouse",self.wheels,code=12)

    def test_duplicate_or_unsupported(self):
        for content in ["alpha==1.0\nAlpha==2", "-r other.txt","--index-url https://dummy-secret",
                        "alpha==1.0\nbeta @ https://dummy-secret", "alpha==1.0 --hash=md5:abc"]:
            self.req.write_text(content)
            self.assertNotIn("dummy-secret", json.dumps(self.scan(code=12)))

    def test_non_pure_lock(self):
        # The lock names a compiled wheel that the wheel folder does not hold.
        self.artifact.unlink()
        self.uv.write_text(self.uv_text().replace("py3-none-any","cp313-cp313-linux_x86_64"))
        self.assertEqual(self.scan(code=12)["findings"][0]["rule"], "project.artifact-unavailable")

    def native(self, name="speedy", tag=LINUX, extra={}):
        return make(self.wheels, name, [f"{name}/__init__.py"], platform=tag,
                    contents={f"{name}/_speed.cpython-312.so": COMPILED, **extra})

    def lock(self, *packages):
        """A uv.lock of (name, [wheel files]) pairs."""
        text = 'version = 1\nrevision = 3\n'
        for name, files in packages:
            wheels = ", ".join(
                f'{{ url = "https://files.pythonhosted.org/packages/example/{f.name}", '
                f'hash = "sha256:{hashlib.sha256(f.read_bytes()).hexdigest()}" }}' for f in files)
            text += (f'[[package]]\nname = "{name}"\nversion = "1.0"\n'
                     f'source = {{ registry = "https://pypi.org/simple" }}\nwheels = [{wheels}]\n')
        self.uv.write_text(text)

    def cached(self, name, files):
        """Keep what PyPI would answer about one project, and no advisory."""
        cache = self.dir / "cache"
        cache.mkdir(mode=0o700, exist_ok=True)
        rows = []
        for f in files:
            data = f.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            (cache / ("wheel-" + sha)).write_bytes(data)
            rows.append(dict(filename=f.name, url="https://files.pythonhosted.org/packages/" + f.name,
                             hashes={"sha256": sha}, yanked=False))
        evidence(cache, f"pypi:{name}", {"name": name, "files": rows})
        evidence(cache, f"advisories:{name}==1.0", {})

    def from_cache(self, code=0):
        return self.call("--policy", POLICY, "--cache", "cache", "scan", "uv.lock", code=code)

    def test_compiled_wheel_is_checked(self):
        # The tools that build compiled wheels list folders as members too.
        wheel = self.native(extra={"speedy/": b""})
        self.lock(("speedy", [wheel]))
        result = self.scan()
        self.assertEqual([w["filename"] for w in result["wheels"]], [wheel.name])
        self.assertIn("speedy._speed", result["wheels"][0]["imports"])
        # Nobody reads compiled code here, and the report says so.
        self.assertIn("1 compiled file", result["checks"]["compiled-code"])

    def test_a_compiled_name_on_other_content_is_not_accepted(self):
        for extra in [{"speedy/_other.so": b"#!/bin/sh\n"}, {"speedy/_other.pth": COMPILED},
                      {"speedy-1.0.data/data/lib/x.cfg": b"x"},
                      {"speedy-1.0.data/scripts/run": b"#!/bin/sh\n"}]:
            with self.subTest(extra=list(extra)):
                for old in self.wheels.glob("speedy-*"):
                    old.unlink()
                self.lock(("speedy", [self.native(extra=extra)]))
                rules = [f["rule"] for f in self.scan(code=12)["findings"]]
                self.assertIn("layout.unsupported", rules)

    def test_a_compiled_program_and_headers_are_accepted(self):
        wheel = self.native(extra={"speedy-1.0.data/scripts/speedy": COMPILED,
                                   "speedy-1.0.data/headers/speedy.h": b"int speedy(void);\n"})
        self.lock(("speedy", [wheel]))
        self.assertEqual(len(self.scan()["wheels"]), 1)

    def test_how_real_compiled_wheels_write_their_metadata(self):
        # Several tags on one line, and a tab in the text of a license.
        license = "License: agreement\n        E-Mail:\tsomeone@example.invalid\n"
        wheel = make(self.wheels, "speedy", ["speedy/__init__.py"], platform=LINUX,
                     wheel_tags=[LINUX], metadata=license)
        self.lock(("speedy", [wheel]))
        self.assertEqual(len(self.scan()["wheels"]), 1)
        for bad in [dict(wheel_tags=[MAC]), dict(wheel_tags=[LINUX + "." + "win32"]),
                    dict(metadata="Summary: a\tb\n"), dict(metadata="License: a\nSummary:\tb\n")]:
            with self.subTest(bad=bad):
                wheel.unlink()
                wheel = make(self.wheels, "speedy", ["speedy/__init__.py"], platform=LINUX, **bad)
                self.lock(("speedy", [wheel]))
                self.assertEqual(self.scan(code=12)["findings"][0]["rule"], "project.artifact-unavailable")

    def test_two_modules_that_differ_in_capitals(self):
        wheel = self.native(extra={"Speedy2/__init__.py": b"", "speedy2.py": b""})
        self.lock(("speedy", [wheel]))
        self.scan()
        wheel.unlink()
        self.lock(("speedy", [self.native(extra={"two.py": b"", "two/__init__.py": b""})]))
        self.assertIn("import.collision", [f["rule"] for f in self.scan(code=11)["findings"]])

    def test_many_packages(self):
        for count, args in [(12, self.from_cache), (101, self.scan)]:
            with self.subTest(count=count):
                packages = []
                for i in range(count):
                    name = f"part{count}x{i}"
                    wheel = make(self.wheels, name, [name + ".py"])
                    self.cached(name, [wheel])
                    packages.append((name, [wheel]))
                self.lock(*packages)
                result = args()
                self.assertEqual(len(result["wheels"]), count, result["findings"][:3])

    def test_the_wheel_for_this_machine_is_taken(self):
        wheels = [self.native(tag=tag) for tag in (LINUX, MAC, WINDOWS)]
        self.cached("speedy", wheels)
        self.lock(("speedy", wheels))
        system = {"Darwin": wheels[1], "Windows": wheels[2]}.get(platform.system(), wheels[0])
        self.assertEqual([w["filename"] for w in self.from_cache()["wheels"]], [system.name])

    def test_every_file_in_the_lock_must_be_one_the_registry_lists(self):
        wheels = [self.native(tag=tag) for tag in (LINUX, MAC)]
        self.cached("speedy", wheels[:1])
        # Either order: the second file is not on the registry's list.
        for order in [wheels, wheels[::-1]]:
            self.lock(("speedy", order))
            result = self.from_cache(code=11)
            self.assertIn("project.hash", [f["rule"] for f in result["findings"]])

    def test_one_blocked_package_does_not_hide_the_others(self):
        good, bad = make(self.wheels, "alpha", ["alpha2.py"], version="2.0"), self.artifact
        wheels = [make(self.wheels, name, [name + ".py"]) for name in ("bravo", "charlie")]
        for name, wheel in zip(("alpha", "bravo", "charlie"), [bad, *wheels]):
            self.cached(name, [wheel])
        good.unlink()
        evidence(self.dir / "cache", "advisories:alpha==1.0",
                 {"vulns": [{"id": "MAL-2026-1", "modified": "2026-01-01T00:00:00Z"}]})
        self.lock(("alpha", [bad]), ("bravo", [wheels[0]]), ("charlie", [wheels[1]]))
        result = self.from_cache(code=11)
        self.assertEqual([w["name"] for w in result["wheels"]], ["bravo", "charlie"])

    def test_symlink_rejected(self):
        self.req.symlink_to(POLICY)
        self.scan(code=12)

    def test_two_manifests(self):
        old = self.dir / "old"
        old.mkdir()
        (old/"requirements.txt").write_text("a==1\nb==2\nc==3")
        self.req.write_text("a==2\nB==2\nd>=1")
        data = self.call("diff","--before",old)
        self.assertEqual([(v["name"],v["kind"]) for v in data["changes"]],
                         [("a","changed"),("c","removed"),("d","added")])

    def test_git_default(self):
        def git(*args):
            subprocess.run(["git",*args],cwd=self.dir,check=True,capture_output=True)
        self.uv.write_text(self.uv_text())
        git("init","-q")
        git("add","uv.lock")
        git("-c","user.name=Test","-c","user.email=test@example.invalid",
            "commit","--no-gpg-sign","-qm","baseline")
        self.assertEqual(self.call("diff")["changes"],[])
        self.uv.write_text(self.uv_text().replace(self.digest,"1"*64))
        self.assertEqual(self.call("diff")["changes"][0]["kind"],"hashes_changed")


if __name__ == "__main__":
    unittest.main()
