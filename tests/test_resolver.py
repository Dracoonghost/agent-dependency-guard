"""Opt-in local dry-run checks using a pinned pip tool and inert fixtures."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make

ADG = Path(os.environ.get("ADG", ROOT / "target/debug/adg")).resolve()
PIP = os.environ.get("ADG_TEST_PIP_WHEEL")


class Resolve(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.dir = Path(work.name)
        self.wheels = self.dir / "only-wheels"
        self.wheels.mkdir()
        self.pip = Path(PIP).resolve() if PIP else self.dir / "missing.whl"

    def check(self, status, root="sample>=1", use_policy=True):
        args = [ADG,"--offline","--json"]
        if use_policy:
            args += ["--policy",ROOT/"examples/demo.toml"]
        args += ["resolve",root,"--python",sys.executable,"--pip-wheel",self.pip,
                 "--wheelhouse",self.wheels]
        before = {f.name:f.read_bytes() for f in self.wheels.iterdir()}
        proc = subprocess.run(args,cwd=self.dir,timeout=35,capture_output=True,text=True,
                              env={**os.environ,"PIP_INDEX_URL":"https://example.invalid",
                                   "PIP_NO_INDEX":"0","PIP_CONFIG_FILE":"bad-config",
                                   "PYTHONPATH":str(self.wheels)})
        self.assertEqual(proc.returncode,status,proc.stdout + proc.stderr)
        self.assertEqual(before,{f.name:f.read_bytes() for f in self.wheels.iterdir()})
        report=json.loads(proc.stdout)
        self.assertFalse(report["install_authorized"])
        self.assertEqual(report["scope"],"local-resolution-only")
        return report

    def test_wrong_tool(self):
        self.pip = self.dir / "invalid.whl"
        self.pip.write_bytes(b"invalid")
        make(self.wheels,"sample",["sample.py"])
        self.assertEqual(self.check(12)["findings"][0]["rule"],"resolver.incomplete")

    @unittest.skipUnless(PIP,"use ADG_TEST_PIP_WHEEL for real pip")
    def test_numeric_selection(self):
        make(self.wheels,"sample",["sample.py"],metadata="Requires-Dist: child>=1,<2\n")
        for v in ["1.1","1.4","2.0"]:
            make(self.wheels,"child",["child.py"],version=v)
        result=self.check(0)
        self.assertEqual(result["graph"]["edges"]["sample==1.0"],["child==1.4"])
        self.assertEqual(result["checks"]["graph"],"traversed")
        self.check(12,use_policy=False)

    @unittest.skipUnless(PIP,"use ADG_TEST_PIP_WHEEL for real pip")
    def test_block_transitive(self):
        make(self.wheels,"sample",["sample.py"],metadata="Requires-Dist: child>=1\n")
        make(self.wheels,"child",["demo_sdk/mod.py"])
        self.assertIn("import.reserved",[f["rule"] for f in self.check(11)["findings"]])

    @unittest.skipUnless(PIP,"use ADG_TEST_PIP_WHEEL for real pip")
    def test_unsatisfiable(self):
        make(self.wheels,"sample",["sample.py"],metadata="Requires-Dist: child>=2\n")
        make(self.wheels,"child",["child.py"])
        self.check(12)

    @unittest.skipUnless(PIP,"use ADG_TEST_PIP_WHEEL for real pip")
    def test_reject_before_resolution(self):
        make(self.wheels,"sample",["sample.py"])
        self.check(12,root="https://example.invalid")
        bad = make(self.wheels,"unrelated",["site.pth"])
        self.check(12)
        bad.unlink()
        bad = make(self.wheels,"another",["another.py"],
                   metadata="Requires-Dist: x @ https://example.invalid/dummy-secret\n")
        self.assertNotIn("dummy-secret",json.dumps(self.check(12)))
        bad.unlink()
        (self.wheels/"source.tar.gz").write_bytes(b"placeholder")
        self.check(12)


if __name__ == "__main__":
    unittest.main()
