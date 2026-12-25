"""Shared CLI and HTML handoff, exact wheel review and incomplete evidence."""
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from test_workspace import ADG, ROOT, evidence

sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make


class Check(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cache = self.root / "private"
        self.cache.mkdir(mode=0o700)
        self.wheels = self.root / "wheels"
        self.wheels.mkdir()

    def check(self, code, *args):
        proc = subprocess.run([ADG, "check", "--json", *args], cwd=self.root,
                              capture_output=True, text=True, env={"PATH": ""}, timeout=15)
        self.assertEqual(proc.returncode, code, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertFalse(data["install_authorized"])
        if code != 2:
            self.assertFalse(data["network"])
        return data

    def html(self, *args):
        out = self.root / "snapshot.html"
        subprocess.run([ADG, "ui", *args, "--output", out], cwd=self.root,
                       capture_output=True, check=True, env={"PATH": ""}, timeout=15)
        blob = re.search(r'<script id="data"[^>]*>([^<]+)</script>', out.read_text()).group(1)
        return json.loads(base64.b64decode(blob))["reports"]

    def test_empty_and_detected_only_give_a_working_first_step(self):
        for name in [None, "Dockerfile"]:
            if name:
                (self.root / name).write_text("FROM scratch")
            before = set(self.root.iterdir())
            first = subprocess.check_output([ADG], cwd=self.root, text=True, env={"PATH": ""})
            self.assertIn("adg ui --demo", first)
            self.assertNotIn("adg check         Review", first)
            self.assertEqual(before, set(self.root.iterdir()))
            self.assertEqual(self.check(12)["decision"], "UNKNOWN")

    def test_guidance_follows_the_evidence_and_preserves_severity(self):
        (self.root / "package.json").write_text("{}")
        clean = self.check(0)["reports"][0]
        self.assertIn("Only the manifest", clean["next_step"])
        self.assertNotIn("--cache", clean["next_step"])
        (self.root / "go.sum").write_text("example.org/demo v1.0.0 h1:abc")
        before = self.check(12)
        advice = next(r for r in before["reports"] if r["manifest"] == "go.sum")
        self.assertIn("adg audit go.sum --cache DIR", advice["next_step"])
        self.assertNotIn("--public", advice["next_step"])
        evidence(self.cache, "advisories:Go:example.org/demo==v1.0.0", {}, age=100000)
        stale = self.check(12, "go.sum", "--cache", self.cache)["reports"][0]
        self.assertIn("expired", stale["next_step"])
        (self.root / "requirements.txt").write_text("sample==1.0")
        req = self.check(12, "requirements.txt")["reports"][0]
        self.assertIn("--wheelhouse", req["next_step"])
        self.assertNotIn("--cache", req["next_step"])
        p = subprocess.run([ADG, "check"], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(p.returncode, 12)
        self.assertIn("2 UNKNOWN", p.stdout)
        self.assertLess(p.stdout.index("UNKNOWN  go.sum"), p.stdout.index("ALLOW  package.json"))

    def test_archive_binding_consistent_in_terminal_and_html(self):
        import hashlib
        import io
        import tarfile
        path = self.root / "archive.tgz"
        with tarfile.open(path, "w:gz") as t:
            meta = tarfile.TarInfo("package/package.json")
            meta.size = 2
            t.addfile(meta, io.BytesIO(b"{}"))
        unbound = self.check(12, path)["reports"][0]
        self.assertIn("--integrity", unbound["next_step"])
        for data, code in [(path.read_bytes(), 0), (b"different", 11)]:
            sri = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
            args = [path, "--integrity", sri]
            result = self.check(code, *args)
            self.assertEqual(self.html(*args), result["reports"])
            (self.root / "snapshot.html").unlink()
        self.check(2, ".", "--integrity", sri)
        (self.root / "package.json").write_text("{}")
        self.check(2, "package.json", "--integrity", sri)
        self.assertFalse((self.root / "package").exists())

    def test_mixed_directory(self):
        (self.root / "requirements.txt").write_text("openia>=1")
        (self.root / "go.sum").write_text("example.org/demo v1.0.0 h1:abc")
        (self.root / "Cargo.lock").write_text("bad input PRIVATE_STRING")
        before = set(self.root.iterdir())
        data = self.check(12)
        self.assertEqual(before, set(self.root.iterdir()))
        self.assertEqual(data["decision"], "UNKNOWN")
        rendered = self.html()
        for row in data["reports"] + rendered:
            row.pop("evaluated_at", None)
        self.assertEqual(data["reports"], rendered)
        self.assertNotIn("PRIVATE_STRING", str(data))
        self.assertEqual({r["manifest"] for r in data["reports"]},
                         {"Cargo.lock", "go.sum", "requirements.txt"})
        findings = [f["rule"] for r in data["reports"] for f in r["findings"]]
        for rule in ["input.unsupported", "advisory.no-cache", "name.similar", "project.unpinned"]:
            self.assertIn(rule, findings)
        self.assertIn("adg audit go.sum", str(data))

    def test_direct_wheel_and_matching_manifest(self):
        wheel = make(self.wheels, "demohelper", ["openai/demo.py"])
        (self.root / "requirements.txt").write_text("demohelper==1.0")
        args = ["requirements.txt", "--wheelhouse", "wheels"]
        data = self.check(11, *args)
        self.assertEqual(data["decision"], "BLOCK")
        self.assertIn("import.reserved", str(self.check(11, wheel)))
        self.assertEqual(data["reports"], self.html(*args))
        self.assertIn("import.reserved", str(data["reports"]))
        self.check(2, ".", "--wheelhouse", "wheels")
        self.check(2, wheel, "--wheelhouse", "wheels")

    def test_near_match_only_once_and_exact_control(self):
        for name in ["openia", "openai"]:
            make(self.wheels, name, [name + ".py"])
        (self.root / "requirements.txt").write_text("openia==1.0\nopenai==1.0")
        r = self.check(12, "requirements.txt", "--wheelhouse", "wheels")["reports"][0]
        self.assertEqual([f["subject"] for f in r["findings"] if f["rule"] == "name.similar"], ["openia"])

    def test_skips_symlinks_without_losing_decision(self):
        self.assertEqual(self.check(12)["reports"], [])
        (self.root / "requirements.txt").symlink_to("missing")
        (self.root / "gradle.lockfile").write_text("org.test:a:1=compile")
        key = "advisories:Maven:org.test:a==1"
        evidence(self.cache, key, {})
        self.assertEqual(self.check(0, "gradle.lockfile", "--cache", self.cache)["decision"], "ALLOW")
        self.assertIn("input.unsupported", str(self.check(12, "--cache", self.cache)))
        evidence(self.cache, key, {"vulns":[{"id":"MAL-TEST","modified":"2026-01-01"}]})
        self.assertEqual(self.check(11, "--cache", self.cache)["decision"], "BLOCK")

    def test_rejects_public_queries_and_invalid_options(self):
        for args in [["--public"], ["--policy", "untrusted"], ["--rules", "rules"], ["missing"]]:
            self.check(2, *args)


if __name__ == "__main__":
    unittest.main()
