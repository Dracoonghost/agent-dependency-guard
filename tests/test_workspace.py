"""Offline discovery and cross-ecosystem evidence."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
ADG = Path(os.environ.get("ADG", ROOT / "target/debug/adg")).resolve()


def evidence(cache, key, obj, age=0):
    data = json.dumps(obj).encode()
    record = dict(key=key, at=int(time.time())-age, bytes=list(data),
                  sha256=hashlib.sha256(data).hexdigest())
    (cache / hashlib.sha256(key.encode()).hexdigest()).write_text(json.dumps(record))


class Workspace(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        self.cache = self.d / "cache"
        self.cache.mkdir(mode=0o700)

    def cli(self, code, *args):
        result = subprocess.run([ADG, "--json", *args], cwd=self.d, text=True,
                                capture_output=True, timeout=10, env={"PATH": ""})
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_init(self):
        for name in ["Cargo.lock", "requirements.txt", "Dockerfile", "manage.py"]:
            (self.d / name).write_text("unchanged")
        (self.d / "package-lock.json").symlink_to("Cargo.lock")
        before = list(sorted(self.d.iterdir()))
        result = self.cli(0, "init")
        self.assertEqual(result["commands_from_project_root"],
                         ["adg scan requirements.txt", "adg audit Cargo.lock"])
        self.assertEqual(before, list(sorted(self.d.iterdir())))
        self.assertEqual((self.d / "Cargo.lock").read_text(), "unchanged")
        self.assertFalse(result["network"])
        self.cli(2, "init", "--public")

    def test_first_run(self):
        (self.d / "package.json").write_text('{"scripts":{"postinstall":"secret"},"dependencies":{"react":"^19","firebase":"*"}}')
        out = subprocess.check_output([ADG], cwd=self.d, text=True, env={"PATH":""})
        self.assertIn("React", out)
        self.assertIn("Firebase", out)
        self.assertIn("adg check package.json", out)
        self.assertNotIn("secret", out)

    def test_large_cached_inventory(self):
        (self.d / "go.sum").write_text("".join(f"example.org/p{i} v1.0.0 h1:abc\n" for i in range(101)))
        for i in range(101):
            evidence(self.cache, f"advisories:Go:example.org/p{i}==v1.0.0", {})
        self.cli(0,"audit","go.sum","--cache",self.cache)

    def test_auto_selection_offline_only(self):
        self.cli(2,"audit")
        (self.d/"gradle.lockfile").write_text("org.test:demo:1=compile")
        self.assertEqual(self.cli(12,"audit")["manifest"],"gradle.lockfile")
        self.cli(2,"audit","--public")
        (self.d/"go.sum").write_text("example.org/module v1.0.0 h1:abc")
        self.cli(2,"audit")
        self.cli(12,"audit","go.sum")

    def test_empty(self):
        self.assertEqual(self.cli(0, "init")["commands_from_project_root"], ["adg demo"])

    def test_formats(self):
        for file, eco, name, version, raw in [
            ("gradle.lockfile","Maven","org.sample:app","2.1","# generated\norg.sample:app:2.1=runtimeClasspath\nempty="),
            ("dependency-tree.json","Maven","org.sample:app","2.1",'{"children":[{"groupId":"org.sample","artifactId":"app","version":"2.1","children":[]}]}'),
            ("Gemfile.lock","RubyGems","rack","3.0.1","GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.1)\n\nPLATFORMS\n  ruby\n"),
            ("pnpm-lock.yaml","npm","@test/pkg","1.2.3","lockfileVersion: '9.0'\npackages:\n  '@test/pkg@1.2.3':\n    resolution: {integrity: sha512-abc}\nsnapshots:\n  '@test/pkg@1.2.3': {}"),
            ("yarn.lock","npm","@test/a","1.2.3",'# yarn lockfile v1\n\n"@test/a@^1.0.0", "@test/a@^1.2.0":\n  version "1.2.3"\n  resolved "https://registry.yarnpkg.com/@test/a/-/a-1.2.3.tgz"'),
            ("Cargo.lock", "crates.io", "a", "1.0.0", 'version=4\n[[package]]\nname="a"\nversion="1.0.0"\nsource="registry+https://github.com/rust-lang/crates.io-index"'),
            ("package-lock.json", "npm", "@demo/a", "1.0.0", '{"lockfileVersion":3,"packages":{"":{},"node_modules/z/node_modules/@demo/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/@demo/a/-/a-1.0.0.tgz"}}}'),
            ("go.sum", "Go", "example.org/a", "v1.0.0", "example.org/a v1.0.0 h1:abc\nexample.org/a v1.0.0/go.mod h1:def"),
            ("packages.lock.json", "NuGet", "Example", "1.2", '{"version":1,"dependencies":{"net8.0":{"Example":{"type":"Direct","resolved":"1.2"}}}}'),
            ("composer.lock", "Packagist", "vendor/pkg", "1.2", '{"packages":[{"name":"vendor/pkg","version":"v1.2"}],"packages-dev":[]}'),
        ]:
            with self.subTest(file=file):
                (self.d / file).write_text(raw)
                result = self.cli(12, "audit", file)
                self.assertEqual(result["versions"], [[name, version]])
                self.assertEqual(result["ecosystem"], eco)
                self.assertFalse(result["install_authorized"])
                key = f"advisories:{eco}:{name}=={version}"
                evidence(self.cache, key, {})
                self.cli(0, "audit", file, "--cache", self.cache)
                evidence(self.cache, key, {"vulns":[{"id":"MAL-TEST","modified":"2026-01-01"}]})
                self.cli(11, "audit", file, "--cache", self.cache)

    def test_unresolved_inputs(self):
        for file, raw in [
            ("gradle.lockfile","a:b:1.0=compile\nc:d:latest=runtime"),
            ("dependency-tree.json",'{"children":[{"groupId":"org.example","artifactId":"a","version":"1","children":[{}]}]}'),
            ("Gemfile.lock","GEM\n  remote: https://rubygems.org/\n  specs:\n    test (1.0)\nPATH\n  remote: ."),
            ("yarn.lock",'# yarn lockfile v1\na@1:\n  version "1"\n  resolved "file:other"'),
            ("pnpm-lock.yaml","lockfileVersion: '9.0'\npackages:\n  test@1.0: {}\n  other@file:../local: {}"),
            ("pnpm-lock.yaml","lockfileVersion: '6.0'\npackages:\n  test@1.0: {}"),
        ]:
            with self.subTest(file=file):
                (self.d / file).write_text(raw)
                self.cli(2, "audit",file)

    def test_unsupported(self):
        for name, raw in [("package-lock.json",'{"lockfileVersion":2,"packages":{"node_modules/a":{"version":"1","link":true}}}'),
                          ("Cargo.lock",""), ("go.sum","private:secret xyz"),
                          ("composer.lock","{}"), ("packages.lock.json","[]")]:
            (self.d / name).write_text(raw)
            self.assertNotIn("secret", str(self.cli(2, "audit", name)))


if __name__ == "__main__":
    unittest.main()
