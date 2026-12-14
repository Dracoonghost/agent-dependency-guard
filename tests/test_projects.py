"""End-to-end project discovery, local inventory and offline diffs."""
from pathlib import Path
import hashlib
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
        self.uv.write_text(self.uv_text().replace("py3-none-any","cp313-cp313-linux_x86_64"))
        self.assertEqual(self.scan(code=12)["findings"][0]["rule"], "project.no-pure-wheel")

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
