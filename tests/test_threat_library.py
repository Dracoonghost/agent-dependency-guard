"""Inert static inputs only. No fixtures are imported, installed or executed."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_behavior import CASES
from test_source_guards import POSITIVE as GUARD_CASES
from test_indicator_accuracy import POSITIVE, REGRESSION_POSITIVE
from test_phase1 import archive, rules
from test_workspace import ADG

DNS = "source.sensitive-dns"
LOG = "source.sensitive-log"
URL = "source.sensitive-url"
WORKFLOW = "source.workflow-write"
MANIFEST = "source.manifest-replacement"

# The label is the precise additional signal. Older co-occurrence alerts may
# also fire on the control, e.g. a credential used for normal authorization.
PAIRS = [
    (DNS, "js", "const q=process.env.NPM_TOKEN; dns.resolveTxt(q)",
     "const q=process.env.NPM_TOKEN; dns.resolveTxt(other)"),
    (DNS, "py", "from socket import getaddrinfo as lookup\nlookup(os.environ['GH_TOKEN'],port)",
     "from socket import getaddrinfo as lookup\nlookup(host,os.environ['GH_TOKEN'])"),
    (DNS, "ts", "import {resolve as query} from 'node:dns/promises'; query(JSON.stringify(process.env))",
     "import {resolve as query} from 'node:dns/promises'; query(process.env.SERVICE_HOST)"),
    (DNS, "py", "name = base64.b32encode(Path('.npmrc').read_bytes())\nsocket.gethostbyname(name)",
     "name = base64.b32encode(Path('.npmrc').read_bytes())\nname=public\nsocket.gethostbyname(name)"),
    (DNS, "js", "dns.lookup(os.hostname()+process.cwd())",
     "dns.lookup(os.hostname())"),
    (LOG, "js", "console.log(process.env['NODE_AUTH_TOKEN'])",
     "console.log('NODE_AUTH_TOKEN')"),
    (LOG, "py", "from os import getenv as setting\nlogging.info(setting('AWS_SECRET_ACCESS_KEY'))",
     "from os import getenv as setting\nlogging.info(setting('LANG'))"),
    (LOG, "py", "data=os.environ.copy()\nprint(json.dumps(data))",
     "data=os.environ.copy()\nprint(len(data))"),
    (LOG, "js", "const tok=process.env.GITHUB_TOKEN;process.stderr.write(tok)",
     "const tok=process.env.GITHUB_TOKEN;process.stderr.write(redact(tok))"),
    (LOG, "py", "logger.error(keyring.get_password(service,user))",
     "logger.error('keyring.get_password')"),
    (LOG, "js", "const a=fs.readFileSync('.kube/config');console.dir({a})",
     "const a=fs.readFileSync('.kube/config');console.dir({key:other})"),
    (URL, "js", "const x=process.env.NPM_TOKEN;fetch(base+encodeURIComponent(x))",
     "const x=process.env.NPM_TOKEN;fetch(base,{headers:{Authorization:x}})"),
    (URL, "py", "s=os.environ.get('GITHUB_TOKEN')\nrequests.get(url=base+s)",
     "s=os.environ.get('GITHUB_TOKEN')\nrequests.get(headers={'Authorization':s},url=base)"),
    (URL, "ts", "axios.post(example+process.env.TWINE_PASSWORD,data)",
     "axios.post(example,process.env.TWINE_PASSWORD)"),
    (URL, "py", "val=Path('.config/gh/hosts.yml').read_text()\nhttpx.get(base+val)",
     "val=Path('docs/hosts.yml').read_text()\nhttpx.get(base+val)"),
    (WORKFLOW, "js", "fs.writeFileSync(path.join(root,'.github','workflows','ci.yml'),data)",
     "fs.readFileSync(path.join(root,'.github','workflows','ci.yml'))"),
    (WORKFLOW, "py", "p=Path('.github/workflows/check.yaml')\np.write_text(data)",
     "p=Path('.github/workflows/check.yaml.example')\np.write_text(data)"),
    (WORKFLOW, "ts", "import {rename} from 'node:fs/promises';rename(tmp,'.github/workflows/x.yml')",
     "import {rename} from 'node:fs/promises';rename('.github/workflows/x.yml',tmp)"),
    (WORKFLOW, "py", "open('.github/workflows/x.yml',mode='w')",
     "open('.github/workflows/x.yml',mode='r')"),
    (MANIFEST, "js", "const backup=path.resolve(root,'readme.md');fs.renameSync(backup,'package.json')",
     "const backup=path.resolve(root,'readme.md');fs.renameSync('package.json',backup)"),
    (MANIFEST, "ts", "import {copyFile as copy} from 'node:fs'; copy('notes.txt',path.join(root,'package.json'))",
     "import {copyFile as copy} from 'node:fs'; copy('notes.txt',path.join(root,'my-package.json'))"),
    (MANIFEST, "py", "os.replace('notes.rst','package.json')",
     "os.replace('package.json.tmp','package.json')"),
]


class ThreatLibrary(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)

    def cli(self, *args):
        result = subprocess.run([ADG, "--offline", "--json", *args], cwd=self.home,
                                env={"PATH": "", "HOME": str(self.home)},
                                capture_output=True, text=True, timeout=20)
        doc = json.loads(result.stdout)
        self.assertFalse(doc["install_authorized"])
        self.assertFalse(doc.get("network", False))
        code = doc.get("decision") if "reports" in doc else None
        self.assertEqual(result.returncode, {None:0, "ALLOW":0, "REVIEW":10, "UNKNOWN":12, "BLOCK":11}[code])
        return doc["reports"][0] if "reports" in doc else doc

    def test_library(self):
        doc = self.cli("rules", "list")
        status = self.cli("doctor")
        self.assertTrue(status["yara_x_self_test"])
        self.assertEqual(status["rules"], 0)
        self.assertEqual(status["threat_library"], {k:doc[k] for k in ("version","yara_x","rust")})
        self.assertEqual(doc["match_decision"], "REVIEW")
        ids = {r["id"] for r in doc["rules"]}
        self.assertEqual(len(ids), len(doc["rules"]))
        self.assertEqual(len(ids), doc["yara_x"] + doc["rust"])
        self.assertEqual(doc["yara_x"], sum(r["engine"]=="yara-x" for r in doc["rules"]))
        self.assertTrue(all(r["review"] and r["evidence"] and (not r["reference"] or r["reference"].startswith("https://")) for r in doc["rules"]))
        covered = {c[0] for c in CASES + PAIRS} | {p[2] for p in POSITIVE + REGRESSION_POSITIVE}
        covered.update(rule for rule, _, _ in GUARD_CASES)
        covered.update({"source.wasm-instantiation", "source.fixed-blind-copy"})
        self.assertFalse({r["id"] for r in doc["rules"] if r["engine"]=="rust"} - covered)

    def test_every_embedded_signature_with_a_paired_control(self):
        # Inert marker strings in comments. Each control omits one required element.
        # Check all signature IDs to catch both missed and unexpected matches.
        samples = {
            "credential-bundle": (".npmrc webhook.site/", ".pypirc"),
            "ci-runner-workflow": (".github/workflows/ actions/runner/releases/", "GH_TOKEN"),
            "encoded-loader": ("FromBase64String DownloadData", "Invoke-Expression"),
            "platform-scripts": ('process.platform linux win32 child_process "a.bat"', '"b.sh"'),
            "bun-bootstrap": ("bun_environment.js", "setup_bun.js"),
            "dns-collection": ("getaddrinfo base32 .ssh/id_", ".kube/config"),
            "runner-memory": ("Runner.Worker /proc/ /maps isSecret", "/mem"),
            "manifest-cleanup": ("package.json .unlink .rename __filename", "child_process"),
            "assistant-collection": ("claude codex child_process .ssh/", ".electrum"),
            "wallet-interceptor": ("window.ethereum eth_signTransaction window.fetch=x",
                                   "XMLHttpRequest.prototype.send=y"),
            "scanner-collection": ("gitleaks NPM_TOKEN GH_TOKEN /git/blobs", "child_process"),
            "publish-mutation": ("package.json scripts.preinstall libnpmpublish writeFile "
                                 "registry.npmjs.org", "_authToken"),
        }
        catalog = self.cli("rules", "list")["rules"]
        self.assertEqual({"yara." + k for k in samples},
                         {r["id"] for r in catalog if r["engine"] == "yara-x"})
        path = self.home / "markers.js"
        for name, (base, extra) in samples.items():
            for suffix, expected in [(extra, {"yara." + name}), ("", set())]:
                with self.subTest(name=name, positive=bool(suffix)):
                    path.write_text(f"// {base} {suffix}\n")
                    row = self.cli("inspect", path)
                    assessment = row["assessment"]
                    self.assertEqual(assessment["advisories"], "NOT_CHECKED")
                    self.assertFalse(assessment["local_incomplete"])
                    self.assertEqual(assessment["signatures"]["files_scanned"], 1)
                    self.assertEqual(assessment["signatures"]["files_matched"], len(expected))
                    self.assertEqual(rules(row), expected)
                    self.assertEqual(row["decision"], "REVIEW" if expected else "ALLOW")

    def test_new_pairs(self):
        version = self.cli("rules","list")["version"]
        for i, (rule, ext, positive, negative) in enumerate(PAIRS):
            p = self.home / ("sample." + ext)
            for expected, data in ((True, positive), (False, negative)):
                with self.subTest(index=i, rule=rule, match=expected):
                    p.write_text(data)
                    row = self.cli("inspect", p)
                    self.assertEqual(row["assessment"]["threat_library_version"], version)
                    self.assertEqual(row["assessment"]["advisories"], "NOT_CHECKED")
                    self.assertFalse(row["assessment"]["local_incomplete"])
                    self.assertEqual(rule in rules(row), expected, rules(row))
                    self.assertTrue(all(r["decision"] == "REVIEW" for r in row["findings"]))
                    self.assertNotIn("NODE_AUTH_TOKEN", json.dumps(row))

    def test_binding_and_argument_positions(self):
        cases = [
            (LOG, "js", "const {GH_TOKEN: t}=process.env;console.warn(t)", True),
            (LOG, "js", "const {GH_TOKEN: t}=record;console.warn(t)", False),
            (LOG, "js", "const e=process.env;console.info(e['GH_TOKEN'])", True),
            (LOG, "js", "let e=process.env;e=other;console.info(e.GH_TOKEN)", False),
            (LOG, "js", "const e=process.env;function f(e){ console.info(e.GH_TOKEN) }", False),
            (LOG, "js", "const t=process.env.GH_TOKEN;const a=t,b=a,c=b,d=c;console.warn(d)", False),
            (URL, "py", "requests.request(method,url=prefix+os.getenv('NPM_TOKEN'))", True),
            (URL, "py", "requests.request(method,url,headers={'Authorization': os.getenv('NPM_TOKEN')})", False),
            (WORKFLOW, "js", "fs.writeFile(`${base}/.github/workflows/a.yaml`,data)", True),
            (WORKFLOW, "js", "fs.writeFile(`${base}/other.github/workflows/a.yaml`,data)", False),
            (WORKFLOW, "py", "(Path(root) / '.github' / 'workflows' / 'x.yml').write_text(data)", True),
            (WORKFLOW, "py", "(Path(root) / 'workflows' / 'x.yml').write_text(data)", False),
        ]
        for i, (rule, ext, fixture, expected) in enumerate(cases):
            with self.subTest(i=i, rule=rule):
                path = self.home / ("input." + ext)
                path.write_text(fixture)
                row = self.cli("inspect", path)
                self.assertFalse(row["assessment"]["local_incomplete"])
                self.assertEqual(rule in rules(row), expected)

    def test_member_scope_and_integrity(self):
        path = self.home / "sample.tgz"
        markers = [b"Runner.Worker /proc/ /maps", b"/mem isSecret"]
        sri = archive(path, {"a.txt":markers[0], "b.txt":markers[1]})
        rule = "yara.runner-memory"
        self.assertNotIn(rule, rules(self.cli("inspect", path, "--integrity", sri)))
        actual = archive(path, {"a.txt":b" ".join(markers), "s.js":b"console.log(process.env)"})
        row = self.cli("inspect", path, "--integrity", actual)
        self.assertTrue({rule, LOG}.issubset(rules(row)))
        self.assertEqual(row["assessment"]["signatures"]["files_matched"], 1)
        self.assertNotIn("Runner.Worker", json.dumps(row))
        self.assertFalse(self.cli("inspect", path, "--integrity", sri)["assessment"]["signatures"]["files_scanned"])

    def test_parse_failure_does_not_hide_signature_or_clear_unknown(self):
        path = self.home / "broken.js"
        path.write_bytes(b"\xff Runner.Worker /proc/ /maps /mem isSecret")
        row = self.cli("inspect", path)
        self.assertIn("yara.runner-memory", rules(row))
        self.assertEqual(row["decision"], "UNKNOWN")
        self.assertTrue(row["assessment"]["local_review"])
        self.assertTrue(row["assessment"]["local_incomplete"])


if __name__ == "__main__":
    unittest.main()
