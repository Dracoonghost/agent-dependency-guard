"""Exercise the real CLI with synthetic data only. Run after cargo build."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples"))
from fixtures import demo, make

ADG = Path(os.environ.get("ADG", ROOT / "target/debug/adg")).resolve()
POLICY = ROOT / "examples/demo.toml"


class Scanner(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)
        demo(self.d)
        self.lock = self.d / "review.json"
        self.sdk = next(self.d.glob("demo_sdk*.whl"))

    def check(self, code, *cmd, policy=POLICY):
        args = [ADG, "--offline", "--json"]
        if policy:
            args += ["--policy", policy]
        result = subprocess.run([*args, *cmd], cwd=self.d, capture_output=True,
                                text=True, timeout=10)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertFalse(data["install_authorized"])
        if code != 2:
            self.assertEqual(data["decision"], {0:"ALLOW",10:"REVIEW",11:"BLOCK",12:"UNKNOWN"}[code])
        return data

    def test_shared_and_owner(self):
        self.check(0, "inspect", self.sdk, *self.d.glob("part*.whl"))

    def test_duplicate_provider(self):
        other = make(self.d, "other", ["demo_sdk/__init__.py"])
        result = self.check(11, "inspect", self.sdk, other)
        self.assertIn("file.collision", [f["rule"] for f in result["findings"]])

    def test_reserved_import_no_owner_present(self):
        w = make(self.d, "extra", ["extra-1.0.data/purelib/demo_sdk.py"])
        self.check(11, "inspect", w)

    def test_shared_root(self):
        self.check(11, "inspect", make(self.d, "extra", ["demo_shared/__init__.py"]))

    def test_name_confusion(self):
        self.check(10, "inspect", make(self.d, "demo-skd", ["other.py"]))

    def test_invalid_record(self):
        self.check(12, "inspect", make(self.d, "extra", ["extra.py"], corrupt=True))

    def test_metadata_disagreement(self):
        self.check(10, "inspect", make(self.d, "extra", ["extra.py"], metadata="Import-Name: elsewhere\n"))

    def test_unsupported_layouts(self):
        for i, paths in enumerate([["../outside"], ["x.pth"], ["x.so"], ["A.py","a.py"], ["/abs"]]):
            self.check(12, "inspect", make(self.d, f"extra{i}", paths))

    def test_truncated_archive(self):
        self.sdk.write_bytes(self.sdk.read_bytes()[:-1])
        self.check(12, "inspect", self.sdk)

    def test_advisories_required_by_default(self):
        self.check(12, "inspect", self.sdk, policy=None)

    def test_protected_owner_beats_unknown(self):
        w = make(self.d, "unexpected", ["openai.py"])
        self.check(11, "inspect", w, policy=None)

    def test_policy_is_explicit(self):
        policy = self.d / "adg.toml"
        policy.write_text(POLICY.read_text())
        self.check(12, "inspect", self.sdk, policy=None)
        policy.write_text("invalid")
        self.check(2, "inspect", self.sdk, policy=policy)

    def test_graph(self):
        result = self.check(11, "plan", self.lock)
        self.assertEqual(result["graph"]["edges"]["sample-app==1.0"], ["demo-helper==1.0"])
        self.assertEqual(result["findings"][0]["rule"], "import.reserved")
        payload = json.loads(self.lock.read_text())
        payload["wheels"].reverse()
        self.lock.write_text(json.dumps(payload))
        self.assertEqual(result["graph"], self.check(11, "plan", self.lock)["graph"])

    def test_missing_child(self):
        payload = json.loads(self.lock.read_text())
        payload["wheels"].pop()
        self.lock.write_text(json.dumps(payload))
        self.check(12, "plan", self.lock)

    def test_changed_artifact(self):
        next(self.d.glob("demo_helper*.whl")).write_bytes(b"changed")
        self.assertIn("lock.hash", [f["rule"] for f in self.check(11, "plan", self.lock)["findings"]])

    def test_redaction(self):
        w = make(self.d, "a", ["a.py"], metadata="Requires-Dist: x @ https://fake:dummy-secret@example.invalid\n")
        self.assertNotIn("dummy-secret", json.dumps(self.check(0, "inspect", w)))
        self.assertNotIn("dummy-secret", json.dumps(self.check(12, "scan", "https://dummy-secret")))

    def test_cached_public_scan(self):
        cache = self.d / "cache"
        cache.mkdir(mode=0o700)
        def save(key, obj):
            data = json.dumps(obj).encode()
            payload = dict(key=key, at=int(time.time()), bytes=list(data), sha256=hashlib.sha256(data).hexdigest())
            (cache / hashlib.sha256(key.encode()).hexdigest()).write_text(json.dumps(payload))
        digest = hashlib.sha256(self.sdk.read_bytes()).hexdigest()
        save("advisories:demo-sdk==1.0", {})
        save("pypi:demo-sdk", {"name":"demo-sdk","files":[{
            "filename":self.sdk.name, "hashes":{"sha256":digest}, "yanked":False,
            "url":"https://files.pythonhosted.org/packages/" + self.sdk.name}]})
        wheel = cache / ("wheel-" + digest)
        wheel.write_bytes(self.sdk.read_bytes())
        (self.d / "requirements.txt").write_text("demo-sdk==1.0\n")
        (self.d / "pyproject.toml").write_text('[project]\ndependencies=["demo-sdk==1.0"]\n')
        for args in [["demo_sdk==1.0"], ["--requirements","requirements.txt"], ["--project","."]]:
            self.check(0, "--cache", cache, "scan", *args, policy=None)
        wheel.write_bytes(b"modified")
        self.check(12, "--cache", cache, "scan", "demo-sdk==1.0", policy=None)
        save("advisories:demo-sdk==1.0", {"vulns":[{"id":"MAL-TEST","modified":"2026-01-01"}]})
        self.check(11, "--cache", cache, "scan", "demo-sdk==1.0", policy=None)


if __name__ == "__main__":
    unittest.main()
