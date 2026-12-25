"""Exercise the built-in HTML snapshot and fail-closed file handling."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from test_workspace import ADG, evidence


class BrowserReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "my review.html"

    def ui(self, *args, code=0):
        result = subprocess.run([ADG, "ui", *args, "--output", self.out],
                                text=True, capture_output=True, cwd=self.root,
                                env={"PATH": ""}, timeout=12)
        self.assertEqual(result.returncode, code, result.stderr)
        self.status = result.stdout
        if code:
            return None
        if os.name == "posix":
            self.assertEqual(self.out.stat().st_mode & 0o077,0)
        html = self.out.read_text()
        self.assertIn("connect-src 'none'",html)
        self.assertNotIn("innerHTML",html)
        self.assertNotIn("__ADG_DATA__",html)
        data = re.search(r'<script id="data"[^>]+>([^<]+)</script>',html).group(1)
        return json.loads(base64.b64decode(data,validate=True))

    def test_demo(self):
        data = self.ui("--demo")
        self.assertEqual([r["decision"] for r in data["demo"]],["ALLOW","BLOCK","ALLOW"])
        self.assertFalse(data["install_authorized"])
        self.assertIsNone(data['decision'])
        self.assertIn('No project was scanned', self.status)
        self.assertEqual(data["reports"],[])
        self.assertIn("demo-helper",str(data["demo"][1]["graph"]))

    def test_directory(self):
        (self.root/"requirements.txt").write_text("sample==1.0\n")
        (self.root/"go.sum").write_text("example.org/sample v1.0.0 h1:abc")
        (self.root/"Cargo.lock").write_text("invalid")
        (self.root/"package.json").write_text('{"scripts":{"start":"PRIVATE_STRING"},"dependencies":{"react":"*"}}')
        data=self.ui()
        self.assertNotIn("PRIVATE_STRING",str(data))
        self.assertIn("React",str(data["items"]))
        self.assertEqual(len(data["reports"]),4)
        self.assertEqual({r["decision"] for r in data["reports"]},{"ALLOW","UNKNOWN"})
        self.assertIn("sample",str(data["reports"][0]["versions"]))

    def test_cached_finding(self):
        cache=self.root/"cache"
        cache.mkdir(mode=0o700)
        (self.root/"gradle.lockfile").write_text("org.test:sample:1=compile")
        evidence(cache,"advisories:Maven:org.test:sample==1",{"vulns":[{"id":"MAL-TEST","modified":"2026-01-01"}]})
        data=self.ui("gradle.lockfile","--cache",cache)
        self.assertEqual(data["reports"][0]["decision"],"BLOCK")
        self.assertEqual(data["decision"],"BLOCK")
        self.assertIn("BLOCK", self.status)
        self.assertIn("adg check", self.status)

    def test_no_clobber(self):
        self.out.write_text("keep")
        self.ui(code=2)
        self.assertEqual(self.out.read_text(),"keep")
        self.out.unlink()
        self.out.symlink_to("missing")
        self.ui(code=2)
        self.assertFalse((self.root/"missing").exists())

    def test_offline_only(self):
        for arg in ["--public","--json","unknown"]:
            self.ui(arg,code=2)
        self.assertFalse(self.out.exists())

    def test_empty_project(self):
        data = self.ui()
        self.assertEqual(data["reports"],[])
        self.assertEqual(data["decision"], "UNKNOWN")
        self.assertIn("UNKNOWN", self.status)


if __name__ == "__main__":
    unittest.main()
