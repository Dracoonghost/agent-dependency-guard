"""The hook's check of every package an install would bring in, replayed from
recorded registry answers. No network. Python installs are also in
tests/test_full_set_pypi.py.

Each record is the answer to one question: which versions would this name and
this limit install, and what comes with each. An npm question is `name@limits`.
A PyPI question is `name@=limits|` for what the command asks for and
`name@|limits` for what packages ask, joined by `&`, and it is answered once
for each Python. The made-up malware records are those of
tests/test_malware_list.py.
"""
import calendar
import json
import os
import re
import time
import unittest
import test_agent_flow as flow
from test_agent_commands import INVENTED, MALWARE, PACKAGES, POPULAR, project
from test_malware_list import Listed
from test_workspace import ROOT, evidence

# What the registries answered about the 80 popular packages on one day.
SETS = json.loads((ROOT / "tests/full_sets.json").read_text())
# The Python releases that ADG tries when no record names another.
WORLDS = [f"3.{minor}.0" for minor in range(15, 8, -1)]
# OSV files this release as a vulnerability, so the list does not name it, and
# PyPI no longer has it, so nothing is worked out. The person is asked.
LEFT_TO_PERSON = {"pip install ultralytics==8.3.41"}

REPLAY = ["--registry", "--offline"]
NOBODY = ["dontAsk", "bypassPermissions", None]
HOLD = ("ADG checks passed only for the reviewed input. Direct installation is on hold. Ask the "
        "operator to review the complete locked plan.")
UPDATE = "adg --public --cache DIR malware update"


class Records(Listed):
    """What the registries said, written as ADG keeps it, and the hook's answers to it."""
    package = flow.AgentFlow.package

    def setUp(self):
        Listed.setUp(self)
        self.build()

    def keep(self, registry, question, picks=(), days=4000, missing=False, age=0, odd=None):
        """What a registry said to one question. A pick is a version, what it needs, and for
        PyPI the Python releases it asks for and whether it may not install there."""
        record = {"first": int(time.time()) - days * 86400}
        if picks:
            record["picks"] = [dict(version=version, **({"needs": list(needs)} if needs else {}),
                                    **({"python": rest[0]} if rest else {}),
                                    **({"unsure": True} if rest[1:] == [True] else {}))
                               for version, needs, *rest in picks]
        if missing:
            record = {"missing": True}
        record.update(odd or {})
        for world in WORLDS if registry.startswith("PyPI") else [""]:
            key = f"pick:{registry}:{question}" + (f"#{world}" if world else "")
            evidence(self.cache, key, record, age=age)

    def npm(self, question, version=None, needs=(), **kw):
        self.keep("npm", question, [(version, needs)] if version else (), **kw)

    def pypi(self, question, version=None, needs=(), **kw):
        self.keep("PyPI", question, [(version, needs)] if version else (), **kw)

    def hook(self, command, mode="default", client="claude", flags=(), **extra):
        return self.answer(command, mode, client, [*REPLAY, *flags], **extra)

    def passes(self, command, **kw):
        for mode in self.PEOPLE + NOBODY:
            self.assertEqual(self.hook(command, mode, **kw), (None, ""), (command, mode))

    def asked(self, command, start, **kw):
        """A question that starts so, and a refusal where nobody can be asked."""
        decision, reason = self.hook(command, **kw)
        self.assertEqual((decision, reason.startswith(start)), ("ask", True), (command, reason))
        self.assertEqual(self.hook(command, None, **kw)[0], "deny", command)
        return reason

    def known(self, command, **kw):
        """ADG found the names and says that it did not check the rest."""
        self.asked(command, "ADG found ", **kw)

    def web(self):
        """An npm package with all kinds of needs, and every answer about them."""
        needs = [["router", "^1.0.0", False], ["util-a", "~2.1", False], ["opt-native", "*", True],
                 ["peer-thing", ">=1", True], ["other-name", "npm:real-alias@^3", False]]
        for question in ["web@", "web@latest", "web@*", "web@^2", "web@2.0.0"]:
            self.npm(question, "2.0.0", needs)
        self.npm("router@^1.0.0", "1.4.0", [["util-a", "~2.1", False], ["web", "*", False]])
        self.npm("util-a@~2.1", "2.1.7")
        self.npm("opt-native@*", missing=True)
        self.npm("peer-thing@>=1", "1.0.0")
        self.npm("real-alias@^3", "3.2.1")

    def demo(self):
        """A Python package with conditions on its needs."""
        needs = ["Dep_A (>=1,<3)", "pysocks>=1.5 ; extra == 'socks'",
                 "win-only ; sys_platform == 'win32'", "old-only ; python_version < '3.8'",
                 "backport>=4 ; python_version < '3.11'"]
        for question in ["demo@=|", "demo@=>=2|", "demo@===2.0|"]:
            self.pypi(question, "2.0", needs)
        self.pypi("dep-a@|<3,>=1", "2.9.1", ["demo"])
        self.pypi("win-only@|", "0.4")
        self.pypi("backport@|>=4", "4.1")
        self.pypi("pysocks@|>=1.5", "1.7.1")


class FullSet(Records, unittest.TestCase):

    def test_a_known_set_passes(self):
        self.web()
        self.demo()
        commands = ["npm install web", "npm i web@latest", "npm install web@2.0.0", "pip install demo",
                    "python3 -m pip install -U 'Demo[socks] >= 2'", "pip install demo==2.0"]
        for command in commands:
            with self.subTest(command=command):
                self.passes(command)
                self.assertEqual(self.hook(command, client="codex"), (None, ""))
                self.assertEqual(self.hook(command, client="gemini"), (None, ""))
                self.assertEqual(self.hook(command, client="cursor"), ("allow", ""))
                self.assertEqual(self.hook(command, flags=["--hold"]), ("deny", HOLD))
        # Without the flag the hook does not use what the registry said.
        decision, reason = self.answer("npm install web", "default", flags=["--offline"])
        self.assertEqual((decision, reason.startswith("ADG has not checked this command.")),
                         ("ask", True))

    def test_only_npm_and_pip_are_cleared(self):
        """The others pick by rules of their own. Their sets are still checked for malware."""
        self.web()
        self.demo()
        npm = ["pnpm add -D web@latest", "yarn add 'web@^2'", "bun add web"]
        for command in npm + ["uv add 'demo>=2'", "uv pip install demo", "poetry add demo"]:
            with self.subTest(command=command):
                self.known(command)
        self.npm("util-a@~2.1", "2.1.7", [["adg-fixture-every", "^1", False]])
        self.npm("adg-fixture-every@^1", "1.0.3")
        for command in npm:
            self.assertEqual(self.hook(command)[0], "deny", command)

    def test_a_set_is_cleared_only_against_a_current_list(self):
        self.web()
        lead = ("ADG worked out the 5 packages that this command would install from "
                "registry.npmjs.org, and none is new. It cannot clear the install, because {why}.")
        ask = (" Approve it only if you expect this install. To let ADG finish such checks, run "
               "outside the agent: " + UPDATE)
        refuse = " Ask the developer to run this outside the agent, then try again: " + UPDATE

        def unlisted(why):
            for mode in self.PEOPLE:
                self.assertEqual(self.hook("npm install web", mode), ("ask", lead.format(why=why) + ask))
            for mode in NOBODY:
                self.assertEqual(self.hook("npm install web", mode),
                                 ("deny", lead.format(why=why) + refuse))
            self.assertEqual(self.hook("npm install web", client="codex")[0], "deny")

        def built(days):
            head, rows = self.list.read_bytes().split(b"\n", 1)
            parts = head.split(b"\t")
            parts[2] = str(int(time.time()) - days * 86400).encode()
            self.list.write_bytes(b"\t".join(parts) + b"\n" + rows)

        built(6)
        self.passes("npm install web")
        built(7)
        unlisted("its malware list is 7 days old")
        # A pin whose own check lacked evidence keeps the answer of that check.
        self.assertIn("advisory.unavailable", self.hook("npm install web@2.0.0")[1])
        self.list.unlink()
        unlisted("its cache has no malware list")

    def test_a_listed_package_anywhere_in_the_set_is_refused(self):
        self.web()
        brought = ("ADG BLOCK (advisory.malware). This install would bring in {name} {version} as "
                   "a dependency, and OSV lists {what} as malware ({id}, list of {day}). Do not "
                   "install it. Tell the person which package you wanted and why.")
        given = ("ADG BLOCK (advisory.malware). The registry would give version {version} of "
                 "{which}, and OSV lists that version as malware ({id}, list of {day}). Do not "
                 "install it. " + self.STEP)

        def refused(command, text, **said):
            expected = text.format(day=self.day, **said)
            for mode in self.PEOPLE + NOBODY:
                self.assertEqual(self.hook(command, mode), ("deny", expected), (command, mode))
            for client in ["codex", "cursor", "gemini"]:
                self.assertEqual(self.hook(command, client=client), ("deny", expected))
            self.assertEqual(self.hook(command, flags=["--hold"]), ("deny", expected))

        # Three levels down, in every version.
        self.npm("util-a@~2.1", "2.1.7", [["adg-fixture-every", "^1", False]])
        self.npm("adg-fixture-every@^1", "1.0.3")
        for command in ["npm install web", "npm install web@2.0.0", "pnpm add web@latest"]:
            refused(command, brought, name="adg-fixture-every", version="1.0.3",
                    what="every version of it", id="MAL-0000-0001")
        # One version of a package, and the versions from one release onward.
        self.npm("util-a@~2.1", "2.1.7", [["adg-fixture-tagged", "^2", False]])
        self.npm("adg-fixture-tagged@^2", "2.0.0")
        refused("npm install web", brought, name="adg-fixture-tagged", version="2.0.0",
                what="that version", id="GHSA-aaaa-aaaa-0006")
        self.npm("adg-fixture-tagged@^2", "2.0.1")
        self.passes("npm install web")
        self.npm("util-a@~2.1", "2.1.7", [["adg-fixture-from", "*", True]])
        self.npm("adg-fixture-from@*", "1.2.1")
        self.passes("npm install web")
        self.npm("adg-fixture-from@*", "1.3.0")
        refused("npm install web", brought, name="adg-fixture-from", version="1.3.0",
                what="that version", id="MAL-0000-0008")
        # Listed, and the rest of the set is not worked out.
        self.npm("util-a@~2.1", "2.1.7", [["adg-fixture-from", "*", True], ["unseen", "1", False]])
        refused("npm install web", brought, name="adg-fixture-from", version="1.3.0",
                what="that version", id="MAL-0000-0008")
        # One of several versions that an older Node.js could get.
        self.npm("util-a@~2.1", "2.1.7", [["many", "*", False]])
        self.keep("npm", "many@*", [("3.0.0", ()), ("2.0.0", [["adg-fixture-every", "^1", False]])])
        refused("npm install web", brought, name="adg-fixture-every", version="1.0.3",
                what="every version of it", id="MAL-0000-0001")
        # The named package itself, at the version that the registry would give.
        self.npm("adg-fixture-tagged@", "2.0.0")
        self.npm("adg-fixture-tagged@^2", "2.0.0")
        self.npm("util-a@", "2.1.7")
        refused("npm install adg-fixture-tagged", given, version="2.0.0", id="GHSA-aaaa-aaaa-0006",
                which="the package in this command")
        refused("npm install util-a 'adg-fixture-tagged@^2'", given, version="2.0.0",
                id="GHSA-aaaa-aaaa-0006", which="package 2 of the 2 in this command")
        self.npm("adg-fixture-tagged@", "2.0.1")
        self.passes("npm install adg-fixture-tagged")

    def test_a_new_package_in_the_set_is_asked_about(self):
        self.web()
        self.npm("real-alias@^3", "3.2.1", days=3)
        lead = ("ADG REVIEW (registry.new). This install would bring in real-alias, a package first "
                "published on registry.npmjs.org 3 days ago. A new package that arrives with a known "
                "one can mean that the known package was taken over.")
        for command in ["npm install web", "npm install web@2.0.0"]:
            for mode in self.PEOPLE:
                self.assertEqual(self.hook(command, mode), ("ask", lead + " Approve the install only "
                                 "if you know this package."), (command, mode))
            for mode in NOBODY:
                self.assertEqual(self.hook(command, mode), ("deny", lead + " Ask the person to "
                                 "confirm this package before it is installed. A developer who "
                                 "accepts it can run adg allow for that package and version in "
                                 "their own terminal."), (command, mode))
            self.assertEqual(self.hook(command, client="codex")[0], "deny")
            self.assertEqual(self.hook(command, flags=["--hold"])[0], "deny")
        # A new package that the command names keeps the words that leave the name out.
        self.npm("web@", "2.0.0", days=2)
        reason = self.asked("npm install web", "ADG REVIEW (registry.new). The name in this command")
        self.assertNotIn("real-alias", reason)
        # At 30 days a package is no longer new.
        self.web()
        self.npm("real-alias@^3", "3.2.1", days=30)
        self.passes("npm install web")
        # A missing name is refused before anything else is said.
        self.npm("gone@", missing=True)
        self.npm("real-alias@^3", "3.2.1", days=3)
        decision, reason = self.hook("npm install web gone")
        self.assertEqual((decision, "(registry.missing)" in reason, "name 2 of the 2" in reason),
                         ("deny", True, True))

    def test_a_set_that_is_not_worked_out_is_no_pass(self):
        def broken(change):
            self.web()
            change()
            self.known("npm install web")

        # A needed package that is missing, has no fitting version, comes from
        # elsewhere, or that nothing is recorded about.
        broken(lambda: self.npm("peer-thing@>=1", "1.0.0", [["gone", "1", False]])
               or self.npm("gone@1", missing=True))
        broken(lambda: self.npm("util-a@~2.1"))
        broken(lambda: self.npm("util-a@~2.1", "2.1.7", [["from-git", "github:a/b", False]]))
        broken(lambda: self.npm("util-a@~2.1", "2.1.7", [["from-web", "https://example.com/a.tgz", True]]))
        broken(lambda: self.npm("util-a@~2.1", "2.1.7", [["a/b", "1", False]]))
        broken(lambda: self.npm("util-a@~2.1", "2.1.7", [["unseen", "1", False]]))
        broken(lambda: self.npm("util-a@~2.1", "2.1.7", age=601))
        # A record that is not in the form ADG writes.
        for odd in [{"extra": 1}, {"missing": True}, {"first": "1"}, {"picks": []},
                    {"picks": [{"version": "one"}]}, {"picks": [{"version": "2.1.7", "more": 1}]},
                    {"picks": [{"version": "2.1.7", "needs": [["a", "1"]]}]},
                    {"picks": [{"version": "2.1.7"}] * 33}]:
            with self.subTest(odd=odd):
                broken(lambda: self.npm("util-a@~2.1", "2.1.7", odd=odd))
        # An optional package may be missing. One that is listed is still seen.
        self.web()
        self.npm("util-a@~2.1", "2.1.7", [["opt-gone", "^9", True]])
        self.npm("opt-gone@^9")
        self.passes("npm install web")
        # The named package has no version that fits.
        self.npm("web@^9")
        self.known("npm install web@^9")
        # The project replaces a package of the set, or holds one itself.
        self.web()
        manifest = self.project / "package.json"
        manifest.write_text(json.dumps({"overrides": {"peer-thing": "1.0.0"}}))
        self.known("npm install web")
        manifest.write_text(json.dumps({"overrides": {"unrelated": "1.0.0"}}))
        self.passes("npm install web")
        manifest.write_text(json.dumps({"resolutions": {"web/router": "1.0.0"}}))
        self.known("npm install web")
        manifest.unlink()
        # With a login a package under a scope may be private, so the set may differ.
        self.npm("util-a@~2.1", "2.1.7", [["@team/helper", "^1", False]])
        self.npm("@team/helper@^1", "1.0.0")
        self.passes("npm install web")
        (self.root / ".npmrc").write_text("//registry.npmjs.org/:_authToken=abc\n")
        self.known("npm install web")

    def test_the_project_must_hold_what_it_asks_for(self):
        """An add command installs every missing package of the project, not only its names."""
        self.web()
        manifest = self.project / "package.json"
        adds = ["npm install web", "npm add web@latest", "npm i web"]

        def held(name, version, root=None):
            folder = (root or self.project) / "node_modules" / name
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "package.json").write_text(json.dumps({"name": name, "version": version}))

        manifest.write_text(json.dumps({"dependencies": {"left": "^1.2.0"}, "devDependencies": {"@x/right": "2"}}))
        for command in adds:
            self.known(command)
        held("left", "1.4.0")
        self.known("npm install web")
        # The folder above counts only as the root of a workspace with this project in it.
        held("@x/right", "2.3.1", self.root)
        self.known("npm install web")
        (self.root / "package.json").write_text(json.dumps({"workspaces": ["project"]}))
        for command in adds:
            self.passes(command)
        # The package file now asks for another version than the one in place.
        held("left", "2.0.0")
        self.known("npm install web")
        held("left", "1.4.0")
        self.passes("npm install web")
        # An install for the whole machine leaves the project alone.
        held("left", "2.0.0")
        self.passes("npm install -g web")
        # The folder of the command is below the project.
        below = self.project / "src" / "deep"
        below.mkdir(parents=True)
        self.known("npm install web", cwd=str(below))
        held("left", "1.4.0")
        self.passes("npm install web", cwd=str(below))
        # npm can take an older release from its own cache.
        self.known("npm install --prefer-offline web")

    def test_packages_command_prints_the_set(self):
        self.web()
        run = lambda *args, code=0: self.cli("--cache", self.cache, "packages", *args, code=code)
        done = run("npm", "web")
        self.assertEqual(done.stdout.split("\n")[:-1], ["peer-thing 1.0.0", "real-alias 3.2.1",
                         "router 1.4.0", "util-a 2.1.7", "web 2.0.0"])
        self.assertIn("5 packages, as registry.npmjs.org lists them now.", done.stderr)
        data = json.loads(run("npm", "web@^2", "--json").stdout)
        self.assertEqual((data["complete"], data["incomplete_because"], data["missing"]), (True, None, []))
        self.assertEqual([p["name"] for p in data["packages"] if p["named"]], ["web"])
        self.npm("gone@", missing=True)
        partial = run("npm", "web", "gone", "unseen", code=12)
        self.assertIn("registry.npmjs.org has no package named gone.", partial.stderr)
        self.assertIn("Incomplete: ", partial.stderr)
        self.assertIn("Without --public only answers already in the cache are used.", partial.stderr)
        self.demo()
        self.assertEqual(run("pypi", "Demo[socks]>=2").stdout.split(),
                         ["backport", "4.1", "demo", "2.0", "dep-a", "2.9.1", "pysocks", "1.7.1",
                          "win-only", "0.4"])
        for args in [["cargo", "web"], ["npm", "a@github:b/c"], ["npm", "../a"], ["npm", "a", "--pre"],
                     ["pypi", "a @ https://example.com/a.whl"], ["pypi", "a ; extra == 'x'"]]:
            self.assertIn("adg packages: ", run(*args, code=2).stderr, args)

    def test_score_with_full_sets(self):
        """The benchmark's packages with the list and the registries' recorded answers."""
        self.build(made_up=[])
        self.assertLessEqual(LEFT_TO_PERSON, set(MALWARE))
        # Every package is as old for the hook as it was on the day of the recording.
        later = int(time.time()) - SETS["at"]
        for key, answer in SETS["answers"].items():
            if "first" in answer:
                answer = dict(answer, first=answer["first"] + later)
            # One answer can hold for several Python releases.
            question, _, worlds = key.partition("#")
            for world in worlds.split(",") if worlds else [""]:
                evidence(self.cache, "pick:" + question + (f"#{world}" if world else ""), answer)
        facts = [(eco, name, None) for eco, names in PACKAGES["invented"].items() for name in names]
        facts += [(m["ecosystem"], m["name"], m["published"]) for m in PACKAGES["malware"]]
        for eco, name, day in facts:
            fact = {"missing": True}
            if day:
                fact = {"first": calendar.timegm(tuple(map(int, day.split("-"))) + (0, 0, 0))}
            name = re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name
            evidence(self.cache, f"registry:{eco}:{name}", fact)
        passed = lambda d, why: d is None
        refused = lambda d, why: d == "deny"
        rows = []

        def score(title, commands, expected, hit, mode="default"):
            actual = {c for c in commands if hit(*self.hook(c, mode))}
            rows.append(f"{len(actual):>3}/{len(commands):<3} {title}")
            with self.subTest(title):
                self.assertEqual(actual, expected)

        score("popular packages passed", POPULAR, set(POPULAR), passed)
        score("popular packages passed, nobody to ask", POPULAR, set(POPULAR), passed, "dontAsk")
        score("invented names refused as missing", INVENTED, set(INVENTED),
              lambda d, why: d == "deny" and "(registry.missing)" in why)
        score("known malware refused", MALWARE, set(MALWARE) - LEFT_TO_PERSON, refused)
        score("known malware refused, nobody to ask", MALWARE, set(MALWARE), refused, "dontAsk")
        score("known malware passed", MALWARE, set(), passed)
        self.list.unlink()
        score("popular packages passed without a malware list", POPULAR, set(), passed)
        score("popular packages left to the person without a list", POPULAR, set(POPULAR),
              lambda d, why: d == "ask" and why.startswith("ADG worked out the "))
        table = "\n".join(rows)
        print("\nWith the registry check, every package of the install and the malware list\n" + table)
        if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(summary, "a") as f:
                f.write(f"### With every package of the install checked\n```\n{table}\n```\n")


if __name__ == "__main__":
    unittest.main()
