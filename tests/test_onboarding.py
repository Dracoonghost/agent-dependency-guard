"""Offline onboarding and community policy regression checks."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ADG = Path(os.environ.get("ADG", ROOT / "target/debug/adg")).resolve()
sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make


class Onboarding(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        self.file = self.d / "entry.toml"
        self.template = (ROOT / "examples/identity.toml").read_text()

    def call(self, *args, code=0):
        proc = subprocess.run([ADG, "--json", *args], cwd=self.d,
                              env={**os.environ, "PATH":"", "TMPDIR":str(self.d)},
                              text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        return json.loads(proc.stdout)

    def test_real_demo_without_path_or_leftovers(self):
        data = self.call("demo")
        self.assertEqual([r["decision"] for r in data["cases"]], ["ALLOW","BLOCK","ALLOW"])
        block = data["cases"][1]
        self.assertEqual(block["graph"]["edges"]["sample-app==1.0"], ["demo-helper==1.0"])
        self.assertEqual(block["findings"][0]["rule"], "import.reserved")
        self.assertFalse(data["install_authorized"])
        self.assertFalse(list(self.d.iterdir()))

    def test_doctor(self):
        self.assertTrue(self.call("doctor")["self_test"])
        self.assertIsNone(self.call("status")["self_test"])
        self.assertEqual(self.call("doctor", "--cache", "missing",code=2)["cache"],"invalid")
        self.assertFalse((self.d / "missing").exists())

    def test_fixed_offline_only(self):
        for cmd in [("demo",),("status",),("doctor",),("contribute","init","x")]:
            self.call("--public",*cmd,code=2)
        self.assertFalse((self.d / "x").exists())

    def test_templates_and_no_overwrite(self):
        before = self.call("status")
        self.call("contribute","init",self.file)
        self.call("contribute","init","shared.toml","--shared")
        self.call("contribute","init",self.file,"--shared",code=2)
        self.assertEqual(self.file.read_text(),self.template)
        result = self.call("contribute","validate",".")
        self.assertEqual(result["fixtures"],4)
        self.assertFalse(result["activated"])
        self.assertFalse(result["evidence_verified"])
        self.assertEqual(before,self.call("status"))

    def test_invalid_examples(self):
        for old,new in [("pending","approved"),("demo-sdk","Demo.SDK"),
                        ("demo_sdk.client","unrelated.client"),("https://github.com","http://localhost"),
                        ("https://github.com","https://fake:dummy-secret@github.com"),
                        ("wheel_sha256","hash"),("schema_version = 1","schema_version = 2"),
                        ("demo_sdk","openai"),("demo_sdk","anthropic.child")]:
            with self.subTest(new=new):
                self.file.write_text(self.template.replace(old,new))
                r = self.call("contribute","validate",self.file,code=2)
                self.assertNotIn("dummy-secret",r["error"])
        self.file.write_text(self.template+'command = "dummy-secret"\n')
        self.assertNotIn("dummy-secret",self.call("contribute","validate",self.file,code=2)["error"])

    def test_conflicting_entries(self):
        self.file.write_text(self.template)
        for second in [self.template,self.template.replace("demo_sdk","demo_sdk.child"),
                       (ROOT/"examples/shared.toml").read_text().replace("demo_shared","demo_sdk")]:
            (self.d/"other.toml").write_text(second)
            self.call("contribute","validate",".",code=2)

    def test_shared_providers(self):
        shared = (ROOT/"examples/shared.toml").read_text()
        self.file.write_text(shared)
        (self.d/"second.toml").write_text(shared.replace("part-one","part-two").replace(".one",".two"))
        self.call("contribute","validate",".")
        (self.d/"second.toml").write_text(shared)
        self.call("contribute","validate",".",code=2)

    def test_local_evidence(self):
        wheel = make(self.d,"demo-sdk",["demo_sdk/client.py"])
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        self.file.write_text(self.template)
        cmd = ("contribute","validate",self.file,"--wheel",wheel)
        self.call(*cmd,code=2)
        matched = self.template.replace("0123456789abcdef"*4,digest)
        self.file.write_text(matched)
        self.assertTrue(self.call(*cmd)["local_wheel_matched"])
        self.file.write_text(matched.replace(".client",".missing"))
        self.call(*cmd,code=2)

    def test_untrusted_files(self):
        self.call("contribute","validate",".",code=2)
        self.file.symlink_to(ROOT/"examples/identity.toml")
        self.call("contribute","validate",self.file,code=2)
        self.file.unlink()
        self.file.write_bytes(b"x"*16385)
        self.call("contribute","validate",self.file,code=2)

    def test_protected_defaults(self):
        baseline = self.call("status")
        self.assertTrue(baseline["require_advisories"])
        for name in ("anthropic","openai"):
            wheel = make(self.d,"inert-test-"+name,[name+".py"])
            report = self.call("inspect",wheel,code=11)
            self.assertIn("import.reserved",[f["rule"] for f in report["findings"]])


if __name__ == "__main__":
    unittest.main()
