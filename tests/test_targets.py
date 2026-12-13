"""Conditional lock review, activation order and unsupported syntax."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make

ADG = Path(os.environ.get("ADG", ROOT / "target/debug/adg")).resolve()
TARGET = {"sys_platform":"linux","python_full_version":"3.12.2"}


def review(packages, roots, target=TARGET):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        lock = {"schema_version":1, "roots":roots, "wheels":[]}
        if target is not None:
            lock["target"] = target
        for name, headers in packages.items():
            wheel = make(directory,name,[name+".py"],metadata=headers)
            lock["wheels"].append({"filename":wheel.name,
                 "sha256":hashlib.sha256(wheel.read_bytes()).hexdigest()})
        path = directory/"lock.json"
        path.write_text(json.dumps(lock))
        proc = subprocess.run([ADG, "--json", "--offline", "--policy", ROOT/"examples/demo.toml",
                               "plan", path], capture_output=True, text=True, timeout=5)
        result = json.loads(proc.stdout)
        assert not result["install_authorized"]
        assert proc.returncode == {"ALLOW":0,"REVIEW":10,"BLOCK":11,"UNKNOWN":12}[result["decision"]]
        return result


class Targets(unittest.TestCase):
    def test_conditional(self):
        packages = {"app":"Requires-Dist: dep; python_version >= '3.10' and sys_platform == 'linux'\n",
                    "dep":"Requires-Dist: absent; python_full_version < '3.12.2'\n"}
        data = review(packages,["app==1.0"])
        self.assertEqual(data["decision"],"ALLOW")
        self.assertEqual(data["graph"]["edges"]["app==1.0"],["dep==1.0"])
        self.assertEqual(data["graph"]["target"],TARGET)
        self.assertEqual(review(packages,["app==1.0"],None)["decision"],"UNKNOWN")

    def test_revisit_cycle(self):
        packages = {"app":"Provides-Extra: dev-tools\nRequires-Dist: b\nRequires-Dist: c; extra == 'dev-tools'\n",
                    "b":"Requires-Dist: app[dev_tools]>=1\n", "c":""}
        data = review(packages,["app==1.0"])
        self.assertEqual(data["decision"],"ALLOW")
        self.assertEqual(data["graph"]["active_extras"],{"app==1.0":["dev-tools"]})
        self.assertEqual(data["graph"]["edges"]["app==1.0"],["b==1.0","c==1.0"])

    def test_extras_keep_base(self):
        packages = {"app":"Provides-Extra: web\nRequires-Dist: base\nRequires-Dist: http; extra == 'web'\n","base":""}
        self.assertEqual(review(packages,["app==1.0"])["decision"],"ALLOW")
        self.assertEqual(review(packages,["app[web]==1.0"])["decision"],"UNKNOWN")
        packages["http"]=""
        self.assertEqual(review(packages,["app[web]==1.0"])["decision"],"ALLOW")
        self.assertEqual(review(packages,["app[unknown]==1.0"])["decision"],"UNKNOWN")

    def test_target_bound(self):
        packages={"app":"Requires-Python: >=3.12\n"}
        a=review(packages,["app==1.0"])
        b=review(packages,["app==1.0"],dict(TARGET,python_full_version="3.11.9"))
        self.assertNotEqual(a["graph"]["input_sha256"],b["graph"]["input_sha256"])
        self.assertEqual(b["decision"],"BLOCK")

    def test_unsupported(self):
        for marker in ["python_version > '4' and undefined == 'a'","extra in 'test'",
                       "sys_platform == 'linux' or unknown == 'z'","python_version < 3.9"]:
            data=review({"app":"Requires-Dist: dep; "+marker+"\n"},["app==1.0"])
            self.assertEqual(data["decision"],"UNKNOWN",marker)

    def test_marker_reference(self):
        try:
            from packaging.markers import Marker
        except ImportError:
            self.skipTest("Optional development comparison requires packaging")
        for variable, values in [("python_version",["3.9","3.12","3.13"]),
                                 ("python_full_version",["3.12.1","3.12.2","3.12.3"]),
                                 ("sys_platform",["linux","darwin"])]:
            for op in (["==","!="] if variable=="sys_platform" else ["==","!=",">",">=","<","<="]):
                for value in values:
                    expr=f"{variable} {op} '{value}'"
                    active=Marker(expr).evaluate(dict(TARGET,python_version="3.12"))
                    result=review({"app":"Requires-Dist: dep; "+expr+"\n"},["app==1.0"])
                    self.assertEqual(result["decision"],"UNKNOWN" if active else "ALLOW",expr)
                    if active:
                        self.assertEqual(result["findings"][0]["rule"],"graph.missing")


if __name__=="__main__":
    unittest.main()
