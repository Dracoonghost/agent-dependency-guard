"""Offline source-only fixtures. These strings are never imported or executed."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_phase1 import archive, rules
from test_workspace import ADG

WRITE = "source.workflow-write"
DNS = "yara.dns-collection"
DOC = "/* Resolver guide: getaddrinfo returns records. Storage formats: base32 .npmrc .kube/config */"
WORKFLOW = ".github/workflows/test.yml"
ROUTE = "/repos/team/project/contents/" + WORKFLOW
# Paths and messages are static inputs only. Test the operation as well as its target.
PAIRS = [
    ("js", "const options={path:PATH,content:data};client.repos.createOrUpdateFileContents(options)",
     "const options={docs:{path:PATH},path:other};client.repos.createOrUpdateFileContents(options)"),
    ("js", "const options={method:'PUT'};fetch(ROUTE, options)",
     "let options={method:'PUT'};options={method:'GET'};fetch(ROUTE, options)"),
    ("py", "api.create_file(PATH, note, data)", "report.create_file(PATH, note, data)"),
    ("py", "repository.update_file(PATH, note, data, revision)", "repository.get_contents(PATH)"),
    ("py", "g.get_repo(project).create_file(PATH, note, data)", "g.get_repo(project).create_file('docs/sample.yml',note,data)"),
    ("py", "dest=service.get_repo(project)\ntarget=dest\ntarget.create_file(PATH,note,data)",
     "dest=service.get_repo(project)\ndest=report\ndest.create_file(PATH,note,data)"),
    ("py", "item.create_file(message=note, content=data, path=PATH)",
     "item.create_file(message=PATH, content=data, path='other.yml')"),
    ("py", "t=PATH\nrepo.delete_file(t, message=note, sha=revision)", "repo.delete_file(PATH)"),
    ("py", "source=api.get_repository(project)\nsource.update_file(PATH,msg,data,revision)",
     "source=api.get_repository(project)\ndef example(source):\n source.update_file(PATH,msg,data,revision)"),
    ("py", "session.put(ROUTE, json=data)", "session.get(ROUTE)"),
    ("py", "client.request('PUT',ROUTE,data=data)", "client.request('GET',ROUTE)"),
    ("py", "import requests as r\nr.request(url=ROUTE,method='DELETE')",
     "import requests as r\nr.request(url=ROUTE,method='HEAD')"),
    ("js", "octokit.rest.repos.createOrUpdateFileContents({path:PATH,content:data})",
     "octokit.rest.repos.getContent({path:PATH})"),
    ("ts", "const path=PATH; client.repos.deleteFile({path, sha:revision})",
     "const path=PATH; client.deleteFile({path})"),
    ("ts", "api.request('PUT /repos/{owner}/{repo}/contents/{path}',{path:PATH})",
     "api.request('GET /repos/{owner}/{repo}/contents/{path}',{path:PATH})"),
    ("js", "const endpoint=ROUTE;fetch(endpoint,{method:'put',body:data})",
     "const endpoint=ROUTE;fetch(endpoint,{method:'GET'})"),
    ("js", "fetch('/api/v3/repos/o/r/contents/.github%2Fworkflows%2Fjob.yaml',{method:'DELETE'})",
     "fetch('/api/v3/repos/o/r/contents/other.yml?example=.github/workflows/a.yml',{method:'PUT'})"),
    ("js", "fetch(`/repos/${owner}/${repo}/contents/.github/workflows/ci.yml`,{method:'PUT'})",
     "fetch('/repos/o/r/contents/.github/workflows/docs/example.yml',{method:'PUT'})"),
    ("py", "session.put(f'/repos/{team}/{repo}/contents/.github/workflows/ci.yml',data=data)",
     "session.put('/repos/o/r/contents/.github/workflows/ci.yaml.bak',data=data)"),
    ("py", "requests.put('https://api.github.com/repos/o/r/contents/.github/workflows/ci.yml')",
     "requests.put('https://example.invalid/repos/o/r/contents/.github/workflows/ci.yml')"),
]


class RemoteWorkflows(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)

    def inspect(self, data, ext="js", package=False):
        if package:
            path = self.home / "sample.tgz"
            opts = ["--integrity", archive(path, {"example." + ext: data})]
        else:
            path = self.home / ("input." + ext)
            path.write_bytes(data)
            opts = []
        proc = subprocess.run([ADG, "--offline", "--json", "inspect", path, *opts],
                              cwd=self.home, env={"HOME": str(self.home), "PATH": ""},
                              capture_output=True, text=True, timeout=20)
        doc = json.loads(proc.stdout)
        self.assertFalse(doc["network"] or doc["install_authorized"])
        row = doc["reports"][0]
        self.assertEqual(row["assessment"]["advisories"], "NOT_CHECKED")
        self.assertEqual(proc.returncode, {"ALLOW": 0, "REVIEW": 10, "UNKNOWN": 12}[row["decision"]])
        return row

    def test_workflow_pairs(self):
        for i, (ext, positive, negative) in enumerate(PAIRS):
            for expect, case in ((True, positive), (False, negative)):
                with self.subTest(index=i, expected=expect):
                    data = case.replace("PATH", repr(WORKFLOW)).replace("ROUTE", repr(ROUTE))
                    row = self.inspect(data.encode(), ext)
                    self.assertFalse(row["assessment"]["local_incomplete"])
                    self.assertEqual(expect, WRITE in rules(row))
                    self.assertEqual("REVIEW" if expect else "ALLOW", row["decision"])
                    self.assertNotIn(WORKFLOW, json.dumps(row))

    def test_standalone_comment_retains_byte_evidence(self):
        r = self.inspect(DOC.encode())
        self.assertEqual(r["decision"], "ALLOW")
        self.assertNotIn(DNS, rules(r))
        sig = r["assessment"]["signatures"]
        self.assertEqual((sig["files_matched"], sig["separated_dns_comments"]), (1, 1))
        self.assertNotIn(".npmrc", json.dumps(r))

    def test_conservative_comment_context(self):
        cases = [
            (DOC.encode(), True),
            (("const x=sample; " + DOC).encode(), False),
            ((DOC + " /* extra */").encode(), False),
            (DOC.replace(". Storage", " and storage").encode(), False),
            (DOC.replace("Storage", "getaddrinfo Storage").encode(), False),
            (DOC.replace("records", ".npmrc records").encode(), False),
            (DOC.replace("getaddrinfo", "getaddrinfo " * 65).encode(), False),
            (DOC.replace("returns", "*/ example(); /*").encode(), False),
            (bytes([255]) + DOC.encode(), False),
            (("/* " + ".npmrc .pypirc webhook.site/ " + DOC[3:]).encode(), False),
        ]
        for i, (data, package) in enumerate(cases):
            with self.subTest(index=i):
                row = self.inspect(data, package=package)
                self.assertIn(DNS, rules(row))
                self.assertTrue(row["assessment"]["local_review"])
                self.assertEqual(row["assessment"]["signatures"]["separated_dns_comments"], 0)
                if data[0] == 255:
                    self.assertEqual(row["decision"], "UNKNOWN")

    def test_package_workflow_change(self):
        row = self.inspect(b"service=gh.get_repo(project)\nservice.create_file('.github/workflows/ci.yml',note,data)", "py", True)
        self.assertIn(WRITE, rules(row))


if __name__ == "__main__":
    unittest.main()
