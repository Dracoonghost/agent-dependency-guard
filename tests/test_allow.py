"""`adg allow`: a person accepts one version. The agent cannot. No network.

The registry answers and the malware list are those of tests/test_full_set.py.
A person is stood in for by a terminal that this test types into.
"""
import json
import os
import select
import subprocess
import unittest
from test_full_set import HOLD, NOBODY, REPLAY, Records
from test_workspace import ADG, evidence

FLAW = {"vulns": [{"id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-01-01"}]}
BAD = {"vulns": [{"id": "MAL-2026-1", "modified": "2026-01-01"}]}
HINT = "adg allow"
OWN = "ADG BLOCK (allow.agent)."
FILE = "adg-allowed.json"


class Allow(Records, unittest.TestCase):

    def person(self, *args, typed=None, env=None, cache=None):
        """Run `adg allow` with a terminal, and type one line into it."""
        main, side = os.openpty()
        command = [ADG, "--cache", cache or self.cache, "allow", *args]
        process = subprocess.Popen(command, cwd=self.project, env=env or self.env,
                                   stdin=side, stdout=side, stderr=side)
        os.close(side)
        if typed is not None:
            os.write(main, (typed + "\n").encode())
        shown = b""
        try:
            while select.select([main], [], [], 15)[0]:
                chunk = os.read(main, 4096)
                if not chunk:
                    break
                shown += chunk
        except OSError:
            pass
        os.close(main)
        return process.wait(timeout=15), shown.decode(errors="replace").replace("\r\n", "\n")

    def allow(self, spec, ecosystem="pypi"):
        code, shown = self.person(spec, "--ecosystem", ecosystem, typed=spec)
        self.assertEqual(code, 0, shown)
        return shown

    def write(self, *rows):
        """The file as `adg allow` writes it, for what the command refuses to add."""
        rows = [dict(ecosystem=e, name=n, version=v, day="2026-12-30") for e, n, v in rows]
        (self.cache / FILE).write_text(json.dumps({"schema_version": 1, "allowed": rows}))
        os.chmod(self.cache / FILE, 0o600)

    def flawed(self, name="demo"):
        self.package(name)
        evidence(self.cache, f"advisories:{name}==1.0", FLAW)

    def refused(self, command, start, **kw):
        for mode in self.PEOPLE + NOBODY:
            decision, reason = self.hook(command, mode, **kw)
            self.assertEqual((decision, reason.startswith(start)), ("deny", True), (command, reason))
        return reason

    def test_a_person_allows_one_version(self):
        self.flawed()
        evidence(self.cache, "advisories:npm:demo==1.0.0", FLAW)
        reason = self.refused("pip install demo==1.0", "ADG REVIEW (advisory.vulnerability).")
        self.assertIn(HINT, reason)
        shown = self.allow("demo@1.0")
        for part in ["PyPI demo@1.0", "REVIEW", "advisory.vulnerability", "Type demo@1.0"]:
            self.assertIn(part, shown)
        for command in ["pip install demo==1.0", "uv add demo==1.0"]:
            self.passes(command)
        self.assertEqual(self.hook("pip install demo==1.0", client="codex"), (None, ""))
        self.assertEqual(self.hook("pip install demo==1.0", flags=["--hold"]), ("deny", HOLD))
        # The report says what ADG found, and that a person accepted it.
        r = self.cli("request", "demo", "1.0", "--cache", self.cache, "--json", code=10)
        report = json.loads(r.stdout)
        self.assertEqual((report["decision"], report["exception"]), ("REVIEW", True))
        self.assertIn("adg allow", report["next_step"])
        self.assertFalse(report["install_authorized"])
        # Neither another version nor the same name in another registry.
        self.assertNotEqual(self.hook("pip install demo==1.1")[0], None)
        self.assertEqual(self.hook("npm install demo@1.0.0")[0], "deny")

    def test_names_are_read_as_the_registry_reads_them(self):
        self.flawed("demo")
        for spec, ecosystem, stored in [("De_Mo.Pkg@1.0", "pypi", ["PyPI", "de-mo-pkg", "1.0"]),
                                        ("@scope/x@1.0.0", "npm", ["npm", "@scope/x", "1.0.0"])]:
            self.allow(spec, ecosystem)
            rows = json.loads((self.cache / FILE).read_text())["allowed"]
            self.assertIn(stored, [[r["ecosystem"], r["name"], r["version"]] for r in rows])
        self.assertEqual((self.cache / FILE).stat().st_mode & 0o777, 0o600)
        for args in [["demo", "--ecosystem", "pypi"], ["demo@^1", "--ecosystem", "npm"],
                     ["demo@1.0"], ["demo@1.0", "--ecosystem", "pip"]]:
            self.assertEqual(self.person(*args, typed=args[0])[0], 2, args)

    def test_only_a_person_at_a_terminal(self):
        self.flawed()
        args = ["allow", "demo@1.0", "--ecosystem", "pypi", "--cache", self.cache]
        r = self.cli(*args, raw="demo@1.0\n", code=2)
        self.assertIn("your own terminal", r.stderr)
        code, shown = self.person("demo@1.0", "--ecosystem", "pypi", typed="demo@1.0",
                                  env={**self.env, "CLAUDECODE": "1"})
        self.assertEqual((code, "your own terminal" in shown), (2, True), shown)
        for typed in ["y", "yes", "demo", "demo@1.0.0", ""]:
            code, shown = self.person("demo@1.0", "--ecosystem", "pypi", typed=typed)
            self.assertEqual((code, "Nothing changed." in shown), (2, True), (typed, shown))
        self.assertFalse((self.cache / FILE).exists())

    def test_the_agent_cannot(self):
        self.flawed()
        attempts = [
            "adg allow demo@1.0 --ecosystem pypi", "adg --cache ~/.adg-cache allow x@1 --ecosystem npm",
            "/usr/local/bin/adg allow x@1", "ADG allow x@1", "./adg.exe allow x@1",
            "sh -c 'adg allow x@1'", 'bash -c "adg --cache c allow x@1"',
            "script -q /dev/null adg allow x@1", "echo 'adg allow x@1' | sh",
            "echo 'adg allow x@1' > go.sh && sh go.sh", "cd /tmp && adg allow x@1",
            "true; adg 'allow' x@1", "adg al\\low x@1", "$(which adg) allow x@1",
            "bash <<'E'\nadg allow x@1\nE", "for i in 1; do adg allow x@1; done",
            f"echo '{{}}' > ~/.adg-cache/{FILE}", f"rm ~/.adg-cache/{FILE}",
            f"cp evil.json .adg-cache/{FILE}", f"tee ~/.adg-cache/{FILE} < x",
            f"cd ~/.adg-cache && mv x {FILE}", "{ echo 'adg allow x@1'; } | sh",
            "(echo 'adg allow x@1') | sh", "if true; then echo 'adg allow x@1'; fi | bash",
            "for i in 1; do echo 'adg allow x@1'; done | sh", 'sh -c "$(echo adg allow x@1)"',
        ]
        for command in attempts:
            with self.subTest(command=command):
                self.refused(command, OWN)
                for client in ["codex", "gemini", "cursor"]:
                    self.assertEqual(self.hook(command, client=client)[0], "deny", client)
        for command in ["echo 'run adg allow yourself'", "grep -rn 'adg allow' docs",
                        "git commit -m 'docs: explain adg allow'", f"cat ~/.adg-cache/{FILE}",
                        "adg request demo 1.0", "cargo test allow", "ls -l adg/allow",
                        "git commit -m \"$(cat <<'E'\ndocs: adg allow\nE\n)\"",
                        "git commit -m 'docs: adg allow' && git push"]:
            with self.subTest(command=command):
                self.assertNotIn("allow.agent", self.hook(command)[1])

    def test_a_listing_or_the_policy_is_never_lifted(self):
        name = "adg-fixture-every"
        code, shown = self.person(f"{name}@1.0.0", "--ecosystem", "npm", typed=f"{name}@1.0.0")
        self.assertEqual((code, "malware" in shown, "Type " in shown), (11, True, False), shown)
        self.package()
        evidence(self.cache, "advisories:demo==1.0", BAD)
        code, shown = self.person("demo@1.0", "--ecosystem", "pypi", typed="demo@1.0")
        self.assertEqual((code, "Type " in shown), (11, False), shown)
        self.assertFalse((self.cache / FILE).exists())
        # Also where the file names them, as after a later listing.
        self.write(("npm", name, "1.0.0"), ("PyPI", "demo", "1.0"))
        self.refused(f"npm install {name}@1.0.0", "ADG BLOCK (advisory.malware).")
        reason = self.refused("pip install demo==1.0", "ADG BLOCK (advisory.malware).")
        self.assertNotIn(HINT, reason)
        policy = self.root / "policy.toml"
        policy.write_text('schema_version = 1\nrequire_advisories = true\nmax_age_seconds = 86400\n'
                          'shared = []\ndeny = ["demo"]\n[owners]\n')
        os.chmod(policy, 0o600)
        evidence(self.cache, "advisories:demo==1.0", {})
        self.passes("pip install demo==1.0")
        reason = self.refused("pip install demo==1.0", "ADG BLOCK (policy.denied).",
                              flags=["--policy", str(policy)])
        self.assertNotIn(HINT, reason)

    def test_a_setting_that_fetches_elsewhere_is_still_asked_about(self):
        evidence(self.cache, "advisories:npm:web==2.0.0", FLAW)
        self.npm("web@2.0.0", "2.0.0")
        self.allow("web@2.0.0", "npm")
        self.passes("npm install web@2.0.0")
        (self.project / ".npmrc").write_text("registry=https://packages.example.com/\n")
        self.asked("npm install web@2.0.0", "ADG REVIEW (install.source).")

    def test_a_dependency_and_a_new_name(self):
        self.web()
        self.npm("util-a@~2.1", "2.1.7", days=2)
        self.asked("npm install web", "ADG REVIEW (registry.new).")
        self.allow("util-a@2.1.7", "npm")
        self.passes("npm install web")
        evidence(self.cache, "advisories:npm:util-a==2.1.7", FLAW)
        (self.cache / FILE).unlink()
        reason = self.refused("npm install web", "ADG REVIEW (advisory.vulnerability).")
        self.assertIn(HINT, reason)
        self.allow("util-a@2.1.7", "npm")
        self.passes("npm install web")
        # A new name at an exact version, with no advisory record of its own.
        self.npm("web@2.0.0", "2.0.0", days=2)
        self.asked("npm install web@2.0.0", "ADG REVIEW (registry.new).")
        self.assertIn(HINT, self.hook("npm install web@2.0.0", None)[1])
        self.allow("web@2.0.0", "npm")
        self.passes("npm install web@2.0.0")
        # A listed package that comes with it is still refused.
        self.npm("util-a@~2.1", "2.1.7", [["adg-fixture-every", "^1", False]])
        self.npm("adg-fixture-every@^1", "1.0.3")
        self.npm("web@2.0.0", "2.0.0", [["util-a", "~2.1", False]])
        self.refused("npm install web@2.0.0", "ADG BLOCK (advisory.malware).")

    def test_a_person_can_list_and_take_back(self):
        self.flawed()
        self.allow("demo@1.0")
        self.allow("left-pad@1.3.0", "npm")
        shown = self.cli("allow", "--list", "--cache", self.cache).stdout
        for part in ["PyPI demo@1.0", "npm left-pad@1.3.0"]:
            self.assertIn(part, shown)
        # Taking one back only tightens, so it needs no terminal.
        self.cli("allow", "--remove", "demo@1.0", "--ecosystem", "pypi", "--cache", self.cache)
        self.refused("pip install demo==1.0", "ADG REVIEW (advisory.vulnerability).")
        self.cli("allow", "--remove", "demo@1.0", "--ecosystem", "pypi", "--cache", self.cache,
                 code=2)
        self.assertIn("left-pad", (self.cache / FILE).read_text())

    def test_a_file_that_others_can_change_counts_for_nothing(self):
        self.flawed()
        self.write(("PyPI", "demo", "1.0"))
        self.passes("pip install demo==1.0")
        os.chmod(self.cache / FILE, 0o666)
        self.refused("pip install demo==1.0", "ADG REVIEW")
        os.chmod(self.cache / FILE, 0o600)
        (self.cache / FILE).rename(self.root / "elsewhere")
        (self.cache / FILE).symlink_to(self.root / "elsewhere")
        self.refused("pip install demo==1.0", "ADG REVIEW")
        (self.cache / FILE).unlink()
        (self.cache / FILE).write_text("not json")
        self.refused("pip install demo==1.0", "ADG REVIEW")


if __name__ == "__main__":
    unittest.main()
