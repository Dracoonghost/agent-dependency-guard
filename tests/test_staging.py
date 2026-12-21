"""Only inert local inputs. Run with the staging feature enabled."""
import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from test_workspace import ADG, ROOT, evidence

sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make


@unittest.skipUnless("stage" in subprocess.check_output([ADG, "--help"], text=True), "build with staging")
class Staging(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        self.cache = self.d / "cache"
        self.cache.mkdir(mode=0o700)
        self.policy = self.d / "policy.toml"
        self.policy.write_bytes((ROOT / "examples/default.toml").read_bytes())
        self.key = "advisories:sample==1.0"
        evidence(self.cache, self.key, {})
        self.lock = self.d / "review.json"
        self.fixture(["sample/__init__.py"])

    def fixture(self, files):
        self.wheel = make(self.d, "sample", files)
        self.lock.write_text(json.dumps(dict(schema_version=1, roots=["sample==1.0"],
            target=dict(python_full_version="3.12.1",sys_platform="linux"),
            wheels=[dict(filename=self.wheel.name, sha256=hashlib.sha256(self.wheel.read_bytes()).hexdigest())])))

    def invoke(self, *args):
        return subprocess.run([ADG, "--json", "stage", "--vault", self.d, *args],
                              capture_output=True, text=True, timeout=45, env={"PATH":""})

    def cli(self, code, *args):
        result = self.invoke(*args)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def receipt(self):
        review = self.cli(0, "review")
        self.assertEqual(review["report"]["checks"]["staging-signature-self-test"], "passed")
        return self.cli(0, "approve", review["plan"])["receipt"]

    def test_concurrent_prepare(self):
        token = self.receipt()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.invoke("prepare",token).returncode, range(2)))
        self.assertEqual(sorted(results), [0,2])
        tree = self.d / token / "tree"
        self.assertEqual((tree / "sample/__init__.py").read_bytes(), b"# Inert ADG fixture\n")
        self.assertEqual(len([p for p in tree.rglob("*") if p.is_file()]), 4)
        self.cli(2, "prepare", token)

    def test_recheck_detects_extra_missing_and_rewritten_files(self):
        token=self.receipt()
        self.cli(2,"verify",token)
        self.cli(0,"prepare",token)
        self.assertEqual(self.cli(0,"verify",token)["outcome"],"rechecked-inactive")
        tree=self.d/token/"tree"
        extra=tree/"extra"
        extra.mkdir()
        self.cli(2,"verify",token)
        extra.rmdir()
        module=tree/"sample/__init__.py"
        module.chmod(0o600)
        self.cli(2,"verify",token)
        module.write_bytes(b"# different")
        module.chmod(0o400)
        self.cli(2,"verify",token)
        module.unlink()
        self.cli(2,"verify",token)

    def test_receipt_identity(self):
        token=self.receipt()
        path=self.d/token/"approval.json"
        record=json.loads(path.read_text())
        record["operator_uid"]+=1
        path.write_text(json.dumps(record))
        self.cli(2,"prepare",token)
        self.assertFalse((self.d/token/"tree").exists())

    def test_substitution(self):
        token = self.receipt()
        self.wheel.write_bytes(b"changed")
        self.cli(2, "prepare", token)
        self.assertFalse((self.d / token / "tree").exists())
        self.assertTrue((self.d / token / "failed").exists())

    def test_evidence(self):
        token = self.receipt()
        evidence(self.cache, self.key, {"vulns":[]})
        self.cli(2, "prepare", token)
        evidence(self.cache, self.key, {}, age=86401)
        self.cli(2, "review")

    def test_operator_rejects_and_revokes(self):
        plan = self.cli(0,"review")["plan"]
        receipt = self.cli(0,"approve",plan)["receipt"]
        self.assertEqual(self.cli(0,"reject",plan)["outcome"], "rejected")
        self.cli(2,"approve",plan)
        self.cli(2,"prepare",receipt)
        self.assertFalse((self.d/receipt/"tree").exists())
        self.cli(2,"reject","../untrusted")
        self.cli(2,"reject",plan)

    def test_veto_after_preparation(self):
        plan = self.cli(0,"review")["plan"]
        receipt = self.cli(0,"approve",plan)["receipt"]
        self.cli(0,"prepare",receipt)
        self.cli(0,"reject",plan)
        self.cli(2,"verify",receipt)

    def test_managed_binding_must_be_valid(self):
        (self.d/"managed.json").write_text("{}")
        self.cli(2,"review")

    def test_expired(self):
        token = self.receipt()
        record = self.d / token / "approval.json"
        obj = json.loads(record.read_text())
        obj["issued"] -= 901
        obj["expires"] -= 901
        record.write_text(json.dumps(obj))
        self.cli(2, "prepare", token)

    def test_policy_and_target(self):
        plan = self.cli(0, "review")["plan"]
        self.policy.write_text(self.policy.read_text().replace("86400","1800"))
        self.cli(2, "approve",plan)
        data = json.loads(self.lock.read_text())
        del data["target"]
        self.lock.write_text(json.dumps(data))
        self.cli(2, "review")

    def test_unsupported_layout(self):
        self.wheel.unlink()
        self.fixture(["sample.py","sample/data.bin"])
        self.cli(2, "review")
        for scheme in ("scripts", "data"):
            self.wheel.unlink()
            self.fixture(["sample.py", f"sample-1.0.data/{scheme}/extra"])
            self.cli(2, "review")
        self.wheel.unlink()
        self.fixture(["sample/{{folder}}/template.py"])
        self.cli(2, "review")

    def test_untrusted(self):
        self.cli(2, "prepare", "../escape")
        self.cli(2, "review", "--public")
        self.d.chmod(0o755)
        self.cli(2, "review")


if __name__ == "__main__":
    unittest.main()
