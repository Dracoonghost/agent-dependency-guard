"""Regression cases for numeric locks, rules, layouts and advisory pagination."""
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
ADG = Path(os.environ.get("ADG", ROOT / "target/debug/adg")).resolve()
sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make

RULES = ROOT / "rules/example.toml"
POLICY = ROOT / "examples/demo.toml"


class Review(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        self.now = int(time.time())

    def cli(self, code, *args):
        result = subprocess.run([ADG, "--json", "--offline", *args], cwd=self.d,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report.get("install_authorized"))
        return report

    def plan(self, req, code, other=False):
        app = make(self.d, "sample-app", ["app.py"], metadata=f"Requires-Dist: {req}\n")
        child = make(self.d, "dep", ["dep/mod.py"], version="1.12", universal=True)
        wheels = [app,child]
        if other:
            wheels.append(make(self.d, "other", ["other.py"]))
        lock = {"schema_version":1,"roots":["sample-app==1.0"],
                "wheels":[{"filename":p.name,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}
                          for p in wheels]}
        (self.d / "lock.json").write_text(json.dumps(lock))
        return self.cli(code, "--policy", POLICY, "plan", "lock.json")

    def test_numeric_graph(self):
        data = self.plan("dep>=1.9,<2,!=1.10.*",0)
        self.assertEqual(data["graph"]["edges"]["sample-app==1.0"],["dep==1.12"])

    def test_unsatisfied(self):
        data = self.plan("dep~=1.10.0",11)
        self.assertEqual(data["findings"][0]["rule"],"graph.constraint")

    def test_incomplete_never_invents_unreachable(self):
        data = self.plan("dep; python_version >= '3.9'",12)
        self.assertEqual(data["checks"]["graph"],"incomplete")
        self.assertFalse(any(f["rule"]=="graph.unreachable" for f in data["findings"]))

    def test_unreachable_still_blocks(self):
        data = self.plan("dep",11,other=True)
        self.assertEqual(data["findings"][0]["rule"],"graph.unreachable")

    def test_universal_tag_mismatch(self):
        path = make(self.d,"dep",["dep.py"])
        self.cli(12,"--policy",POLICY,"inspect",path.rename(self.d/"dep-1.0-py2.py3-none-any.whl"))

    def test_load_paths_still_unknown(self):
        path = make(self.d,"dep",["dep/example (file).txt","demo.pth"])
        report = self.cli(12,"--policy",POLICY,"inspect",path)
        self.assertEqual(report["wheels"][0]["concerns"],["unsupported-load-path"])

    def test_nested_dynamic_module_still_protected(self):
        path = make(self.d,"dep",["demo_sdk/sub-file.py"])
        self.cli(11,"--policy",POLICY,"inspect",path)

    def test_rules_opt_in(self):
        path = make(self.d,"demo-sdk",["demo_sdk/client.py"])
        (self.d / "rules.toml").write_bytes(RULES.read_bytes())
        clean = self.cli(0,"--policy",POLICY,"inspect",path)
        review = self.cli(10,"--rules",RULES,"--policy",POLICY,"inspect",path)
        self.assertIn("ADG-PY-001",review["findings"][0]["evidence"])
        self.assertNotEqual(clean["policy_sha256"],review["policy_sha256"])
        self.cli(12,"--rules",RULES,"inspect",path)

    def test_rules_do_not_weaken(self):
        path = make(self.d,"demo-helper",["demo_sdk/__init__.py","demo_shared/one.py"])
        data = self.cli(11,"--rules",RULES,"--policy",POLICY,"inspect",path)
        self.assertEqual(sum(f["rule"]=="community.match" for f in data["findings"]),3)

    def test_rules_reject_unexpected_inputs(self):
        self.assertEqual(self.cli(0,"rules","validate",RULES)["fixtures"],6)
        for a,b in [('ADG-PY-002','ADG-PY-001'),('import_prefix','arbitrary'),
                    ('demo_sdk_tools.client','demo_sdk.client'),('schema_version = 1','schema_version = 2'),
                    ('scope = "pypi"','action = "ALLOW"\nscope = "pypi"')]:
            file = self.d / "pack.toml"
            file.write_text(RULES.read_text().replace(a,b))
            self.cli(2,"rules","validate",file)
            self.cli(2,"--rules",file,"status")

    def save(self, response, token=None):
        key = "advisories:dep==1.0"
        if token:
            key += f":{self.now}:" + hashlib.sha256(token.encode()).hexdigest()
        data = json.dumps(response).encode()
        entry = dict(key=key,at=self.now,bytes=list(data),sha256=hashlib.sha256(data).hexdigest())
        (self.d / hashlib.sha256(key.encode()).hexdigest()).write_text(json.dumps(entry))

    def test_page_two_blocks(self):
        path = make(self.d,"dep",["dep.py"])
        self.save({"next_page_token":"next"})
        self.save({"vulns":[{"id":"MAL-TEST","modified":"2026-01-01"}]},"next")
        self.cli(11,"--cache",self.d,"inspect",path)

    def test_pagination(self):
        path = make(self.d,"dep",["dep.py"])
        self.save({"next_page_token":"next"})
        self.cli(12,"--cache",self.d,"inspect",path)
        self.save({"next_page_token":"next"},"next")
        self.cli(12,"--cache",self.d,"inspect",path)
        self.save({},"next")
        self.cli(0,"--cache",self.d,"inspect",path)
        self.save({"next_page_token":None})
        self.cli(12,"--cache",self.d,"inspect",path)

    def test_partial_block_survives(self):
        path = make(self.d,"dep",["dep.py"])
        self.save({"vulns":[{"id":"MAL-TEST","modified":"2026-01-01"}],"next_page_token":"next"})
        self.cli(11,"--cache",self.d,"inspect",path)


if __name__ == "__main__":
    unittest.main()
