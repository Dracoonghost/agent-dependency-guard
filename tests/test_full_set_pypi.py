"""The hook's check of a Python install's whole set, replayed from recorded
answers of pypi.org. No network. The records and the helpers are those of
tests/test_full_set.py.
"""
import time
import unittest
import unittest.mock
from test_full_set import REPLAY, WORLDS, Records
from test_workspace import evidence


class PythonSets(Records, unittest.TestCase):
    def test_python_needs_follow_extras_conditions_and_limits(self):
        self.demo()
        refused = lambda command: self.assertEqual(
            (self.hook(command)[0], "(advisory.malware)" in self.hook(command)[1]), ("deny", True), command)
        # A need of an extra counts only when the extra is asked for.
        self.pypi("pysocks@|>=1.5", "1.7.1", ["adg-fixture-py-versions==1.0"])
        self.pypi("adg-fixture-py-versions@|==1.0", "1.0")
        self.passes("pip install demo")
        refused("pip install 'demo[socks]'")
        refused("pip install 'demo[Other, SOCKS]'")
        # A need for another system or an older Python in use counts. One for a
        # Python that nobody runs does not.
        self.demo()
        self.pypi("win-only@|", "0.4", ["adg-fixture-py-versions==1.0"])
        refused("pip install demo")
        self.demo()
        self.pypi("backport@|>=4", "4.1", ["adg-fixture-py-versions==1.0"])
        refused("pip install demo")
        self.demo()
        self.pypi("old-only@|", "1.0", ["adg-fixture-py-versions==1.0"])
        self.passes("pip install demo")
        # Two packages limit a third. The answer is the one for both limits.
        self.pypi("top@=|", "1.0", ["left", "shared>=1"])
        self.pypi("left@|", "1.0", ["shared<2"])
        self.pypi("shared@|>=1", "2.5")
        self.known("pip install top")
        self.pypi("shared@|<2&>=1", "1.9")
        self.passes("pip install top")
        self.pypi("shared@|<2&>=1", "1.9", ["adg-fixture-py-versions==1.0"])
        refused("pip install top")
        # Limits that no version meets.
        self.pypi("shared@|<2&>=1")
        self.known("pip install top")
        # --pre is another question, and nothing is recorded for it yet.
        self.asked("pip install --pre top", "ADG has not checked this command.")
        for question in ["top@=|", "left@|"]:
            self.keep("PyPI+pre", question, [("1.0", ())])
        self.passes("pip install --pre top")
        # A need that is not a name with limits, or that comes from a web address.
        for line in ["dep-b @ https://example.com/dep_b.whl", "dep-b ^1.0", "-e .",
                     "dep-b @ https://example.com/b.whl ; extra == 'unasked'"]:
            self.pypi("top@=|", "1.0", [line])
            self.known("pip install top")
        # pip can pick an older release with a ready-made file.
        self.known("pip install --prefer-binary top")

    def test_each_python_gets_its_own_release(self):
        # 3.0 runs from Python 3.12 on, 2.0 before that. Each brings another package.
        self.keep("PyPI", "tool@=|", [("3.0", ["newer"], ">=3.12"), ("2.0", ["older<2"], ">=3.9")])
        self.pypi("newer@|", "1.0")
        self.known("pip install tool")
        self.pypi("older@|<2", "1.5")
        self.passes("pip install tool")
        self.pypi("older@|<2", "1.5", ["adg-fixture-py-versions==1.0"])
        self.pypi("adg-fixture-py-versions@|==1.0", "1.0")
        self.assertIn("would bring in adg-fixture-py-versions 1.0", self.hook("pip install tool")[1])
        # No release for an older Python: pip installs nothing there.
        self.keep("PyPI", "tool@=|", [("3.0", ["newer"], ">=3.12")])
        self.passes("pip install tool")
        # Nor for the newest ones.
        self.keep("PyPI", "tool@=|", [("3.0", ["newer"], ">=3.10,<3.14")])
        self.passes("pip install tool")
        self.pypi("newer@|", "1.0", ["adg-fixture-py-versions==1.0"])
        self.assertIn("would bring in adg-fixture-py-versions 1.0", self.hook("pip install tool")[1])
        self.pypi("newer@|", "1.0")
        # A package that comes with it has none: pip may step back to another version.
        self.keep("PyPI", "newer@|", [("1.0", (), ">=3.13")])
        self.known("pip install tool")
        # No release for any Python in use.
        self.keep("PyPI", "tool@=|", [("3.0", (), ">=3.99")])
        self.known("pip install tool")

    def test_a_pin_that_passes_its_own_check_is_still_checked_for_what_it_brings(self):
        self.package()
        self.assertEqual(self.hook("pip install demo==1.0"), (None, ""))
        self.pypi("demo@===1.0|", "1.0", ["helper>=1"])
        self.pypi("helper@|>=1", "1.2")
        self.passes("pip install demo==1.0")
        # What the registry says about the name itself does not undo that check.
        evidence(self.cache, "registry:PyPI:demo", {"missing": True})
        self.pypi("demo@===1.0|", "1.0", ["helper>=1"], days=1)
        self.passes("pip install demo==1.0")
        self.pypi("helper@|>=1", "1.2", days=2)
        self.asked("pip install demo==1.0", "ADG REVIEW (registry.new). This install would bring in helper,")
        self.pypi("helper@|>=1", "1.2", ["adg-fixture-py-versions==2.0rc1"])
        self.pypi("adg-fixture-py-versions@|==2.0rc1", "2.0rc1")
        decision, reason = self.hook("pip install demo==1.0", None)
        self.assertEqual((decision, "would bring in adg-fixture-py-versions 2.0rc1" in reason), ("deny", True))
        # An incomplete set leaves the pass of the pin's own check in place.
        self.pypi("helper@|>=1", "1.2", ["unseen"])
        self.passes("pip install demo==1.0")

    def test_what_pip_could_settle_on_is_all_in_the_set(self):
        """Each answer lists every version that pip could take. Each counts."""
        self.keep("PyPI", "top@=|", [("2.0", ["shared>=1"]), ("1.0", ["adg-fixture-py-versions==1.0"])])
        self.keep("PyPI", "shared@|>=1", [("1.0", ())])
        self.pypi("adg-fixture-py-versions@|==1.0", "1.0")
        # pip takes the first that installs: the second never does here.
        self.passes("pip install top")
        # The first may not install on every system, so pip may step down.
        self.keep("PyPI", "top@=|", [("2.0", ["shared>=1"], ">=3.9", True), ("1.0", ["adg-fixture-py-versions==1.0"])])
        self.assertIn("adg-fixture-py-versions 1.0", self.hook("pip install top")[1])

    def test_a_python_release_named_late_is_still_tried(self):
        def answer(question, python, needs=()):
            record = {"first": int(time.time()) - 4000 * 86400,
                      "picks": [{"version": "1.0", **({"needs": list(needs)} if needs else {})}]}
            evidence(self.cache, f"pick:PyPI:{question}#{python}", record)

        # 3.12.14 is named from the start. 3.12.12 is named only by what 3.12.14 brings in.
        for python in WORLDS + ["3.12.14", "3.12.15"]:
            answer("top@=|", python, ["a; python_full_version == '3.12.14'"])
        answer("a@|", "3.12.14", ["c; python_full_version == '3.12.12'"])
        answer("top@=|", "3.12.13")
        answer("top@=|", "3.12.12", ["adg-fixture-py-versions==1.0"])
        answer("adg-fixture-py-versions@|==1.0", "3.12.12")
        self.assertIn("would bring in adg-fixture-py-versions 1.0", self.hook("pip install top")[1])

    def test_an_extra_keeps_the_first_version_that_pip_meets(self):
        self.keep("PyPI", "top@=|", [("1.0", ["shared[x]", "other"])])
        self.pypi("other@|", "1.0", ["shared<2"])
        both = [("2.0", ()), ("1.0", ())]
        self.keep("PyPI", "shared@|", both)
        self.keep("PyPI", "shared@|&<2", both)
        # Two versions of a package asked for with an extra: pip can step back.
        self.known("pip install top")
        self.keep("PyPI", "shared@|", [("1.0", ())])
        self.keep("PyPI", "shared@|&<2", [("1.0", ())])
        self.passes("pip install top")

    def test_a_setting_that_can_change_what_pip_takes_stops_a_pass(self):
        self.demo()
        self.web()
        unseen = "ADG has not checked this command."
        public, other = "https://pypi.org/simple", "https://example.com/simple"

        def write(path, text):
            path = self.root / path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
            self.addCleanup(path.unlink)

        for name, value in [("PIP_DISABLE_PIP_VERSION_CHECK", "1"), ("PIP_ROOT_USER_ACTION", "ignore"),
                            ("PIP_PYPI_URL", public), ("PIP_EDITABLE", "")]:
            with self.subTest(passes=name), unittest.mock.patch.dict(self.env, {name: value}):
                self.passes("pip install demo")
        for name, value, start in [("PIP_PYPI_URL", other, unseen), ("PIP_EDITABLE", "./x", "ADG found "),
                                   ("PIP_GROUP", "dev", "ADG found "), ("PIP_PYTHON", "./x", "ADG found "),
                                   ("PIP_TRUSTED_HOST", "pypi.org", "ADG found ")]:
            with self.subTest(env=name), unittest.mock.patch.dict(self.env, {name: value}):
                self.asked("pip install demo", start)

        # pip reads the settings file of the Python it runs in, activated or not.
        write("tools/bin/python", "")
        script = "#!/bin/sh\n'''exec' \"%s/other/bin/python\" \"$0\" \"$@\"\n' '''\n"
        write("shim/pip", script % self.root)
        write("other/bin/python", "")
        for folder, where in [("tools/bin", "tools"), ("shim", "other")]:
            with self.subTest(beside=folder), unittest.mock.patch.dict(self.env, {"PATH": str(self.root / folder)}):
                self.passes("pip install demo")
                write(f"{where}/pip.conf", f"[global]\nindex-url = {other}\n")
                self.asked("pip install demo", unseen)
        write(".pyenv/versions/3.12.1/pip.conf", "[global]\rpre = true\r")
        self.asked("pip install demo", "ADG found ")

    def test_a_pinned_install_does_not_pass_when_settings_point_elsewhere(self):
        self.package()
        evidence(self.cache, "advisories:npm:demo==1.0.0", {})
        pip, npm = "pip install demo==1.0", "npm install demo@1.0.0"
        public, other = "https://pypi.org/simple", "https://example.com/simple"

        def stopped(command):
            # With and without the registry check: the hole was in the pin's own pass.
            for flags in [[], REPLAY]:
                decision, reason = self.answer(command, "default", flags=flags)
                self.assertEqual((decision, "(install.source)" in reason), ("ask", True), (command, reason))
                decision, reason = self.answer(command, None, flags=flags)
                self.assertEqual((decision, "(install.source)" in reason), ("deny", True), (command, reason))

        def passed(command):
            for flags in [[], REPLAY]:
                self.assertEqual(self.answer(command, "default", flags=flags), (None, ""), command)

        passed(pip)
        passed(npm)
        # These choose among versions, and the version is named.
        for name, value in [("PIP_INDEX_URL", public), ("PIP_PRE", "1"), ("PIP_ONLY_BINARY", ":all:"),
                            ("PIP_DISABLE_PIP_VERSION_CHECK", "1"), ("PIP_EDITABLE", "")]:
            with self.subTest(passes=name), unittest.mock.patch.dict(self.env, {name: value}):
                passed(pip)
        for name, value in [("PIP_INDEX_URL", other), ("PIP_PYPI_URL", other), ("PIP_FIND_LINKS", "/wheels"),
                            ("PIP_EDITABLE", "./x"), ("PIP_GROUP", "dev"), ("PIP_PYTHON", "./x"),
                            ("PIP_TRUSTED_HOST", "pypi.org")]:
            with self.subTest(env=name), unittest.mock.patch.dict(self.env, {name: value}):
                stopped(pip)
        for name, value in [("NPM_CONFIG_REGISTRY", other), ("NPM_CONFIG_STRICT_SSL", "false")]:
            with self.subTest(env=name), unittest.mock.patch.dict(self.env, {name: value}):
                stopped(npm)

        # Settings files: the project's and the person's own.
        for folder, name, text, command in [
            (self.project, ".npmrc", f"registry={other}\n", npm),
            (self.project, ".npmrc", "strict-ssl=false\n", npm),
            (self.project, ".npmrc", "cache=./cache\n", npm),
            (self.project, "pip.conf", f"[global]\nindex-url = {other}\n", pip),
            (self.root, ".npmrc", f"registry={other}\n", npm),
        ]:
            with self.subTest(file=folder / name, text=text):
                (folder / name).write_text(text)
                stopped(command)
                (folder / name).unlink()
        # A person's own cache folder is where they put it. A scope of their own is not this name's.
        (self.root / ".npmrc").write_text("cache=~/npm-cache\n@team:registry=https://example.com/\n")
        passed(npm)
        # The registry of a scope counts for a name under it.
        evidence(self.cache, "advisories:npm:@team/demo==1.0.0", {})
        stopped("npm install @team/demo@1.0.0")

    def test_a_pin_that_lacks_evidence_says_where_it_would_come_from(self):
        with unittest.mock.patch.dict(self.env, {"PIP_INDEX_URL": "https://example.com/simple"}):
            decision, reason = self.answer("pip install unseen==1.0", "default")
            self.assertEqual((decision, "(install.source)" in reason), ("ask", True), reason)

    def test_npm_settings_that_lead_elsewhere_are_not_read_as_public(self):
        self.web()
        project = self.project / ".npmrc"
        for text in ["userconfig=./x\n", "globalconfig=./x\n", 'regis${UNSET?}try=https://example.com/\n',
                     '"reg\\u0069stry"=https://example.com/\n', "prefix=./pre\n"]:
            with self.subTest(npmrc=text):
                project.write_text(text)
                if text.startswith("prefix"):
                    # Only the file that the folder holds names another registry.
                    self.passes("npm install web")
                    (self.project / "pre/etc").mkdir(parents=True)
                    (self.project / "pre/etc/npmrc").write_text("registry=https://example.com/\n")
                self.asked("npm install web", "ADG has not checked this command.")
        for text in ["cache=./cache\n", "strict-ssl=false\n"]:
            with self.subTest(npmrc=text):
                project.write_text(text)
                self.known("npm install web")


if __name__ == "__main__":
    unittest.main()
