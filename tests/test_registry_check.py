"""The hook's registry check, replayed from recorded answers. No network."""
import json
import time
import unittest
import test_agent_flow as flow
from test_workspace import evidence

payload = flow.payload


class RegistryCheck(unittest.TestCase):
    # The harness of the hook tests, without their cases.
    setUp = flow.AgentFlow.setUp
    cli = flow.AgentFlow.cli
    package = flow.AgentFlow.package
    answer = flow.AgentFlow.answer

    REPLAY = ["--registry", "--offline"]
    PEOPLE = ["default", "acceptEdits", "plan", "auto"]

    def recorded(self, registry, name, days=None, age=0):
        """What a registry said: first published `days` ago, or no such package."""
        first = int(time.time()) - (days or 0) * 86400
        fact = {"missing": True} if days is None else {"first": first}
        evidence(self.cache, f"registry:{registry}:{name}", fact, age=age)
        return first

    def registry(self, command, mode=None, client="claude", flags=REPLAY, **extra):
        extra.setdefault("cwd", str(self.project))
        return self.answer(command, mode, client, flags, **extra)

    def unchanged(self, command, **kw):
        """The hook answers as it does without the registry check."""
        decision, reason = self.registry(command, "default", **kw)
        self.assertEqual((decision, reason.startswith("ADG has not checked this command.")),
                         ("ask", True), reason)

    def facts(self):
        for name, days in [("known", 4000), ("@team/known", 400), ("fresh", 3), ("zzinvented", None),
                           ("@team/gone", None)]:
            self.recorded("npm", name, days)
        for name, days in [("known", 4000), ("fresh-one", 0), ("zz-invented", None), ("demo", 4000)]:
            self.recorded("PyPI", name, days)

    def test_registry_refuses_a_name_that_does_not_exist(self):
        self.facts()
        for cmd, host, which in [
            ("npm install zzinvented", "registry.npmjs.org", "the name in this command"),
            ("pnpm add -D zzinvented@latest", "registry.npmjs.org", "the name in this command"),
            ("npm install known zzinvented @team/known", "registry.npmjs.org", "name 2 of the 3"),
            ("pip install zz_invented", "pypi.org", "the name in this command"),
            ("uv add 'ZZ.Invented[extra]>=2' known", "pypi.org", "name 1 of the 2"),
            ("npm install zzinvented@1.0.0", "registry.npmjs.org", "the name in this command"),
            ("pip install zz-invented==1.0", "pypi.org", "the name in this command"),
        ]:
            for mode in self.PEOPLE + ["dontAsk", "bypassPermissions", None]:
                with self.subTest(cmd=cmd, mode=mode):
                    decision, reason = self.registry(cmd, mode)
                    self.assertEqual(decision, "deny")
                    self.assertIn(f"ADG BLOCK (registry.missing). {host} has no package with {which}", reason)
                    self.assertNotIn("nvented", reason.replace("may be invented", ""))
                    self.assertNotIn("Approve", reason)
            for client in ["codex", "cursor", "gemini"]:
                with self.subTest(cmd=cmd, client=client):
                    decision, reason = self.registry(cmd, "default", client)
                    self.assertEqual((decision, "(registry.missing)" in reason), ("deny", True))
        msg = dict(payload("kiro", "npm install zzinvented"), cwd=str(self.project))
        refused = self.cli("hook", "kiro", "--cache", self.cache, *self.REPLAY, raw=json.dumps(msg), code=2)
        self.assertIn("(registry.missing)", refused.stderr)
        self.assertEqual(self.registry("npm install zzinvented", "default", flags=self.REPLAY + ["--hold"])[0], "deny")

    def test_registry_warns_about_a_new_package(self):
        self.facts()
        for cmd, host, when in [("npm install fresh", "registry.npmjs.org", "3 days ago"),
                                ("pip install fresh-one known", "pypi.org", "less than a day ago"),
                                ("npm install fresh@2.0.0", "registry.npmjs.org", "3 days ago")]:
            for mode in self.PEOPLE:
                with self.subTest(cmd=cmd, mode=mode):
                    decision, reason = self.registry(cmd, mode)
                    self.assertEqual(decision, "ask")
                    self.assertTrue(reason.startswith("ADG REVIEW (registry.new). "), reason)
                    for part in [host, when, "Approve the install only if you know this package."]:
                        self.assertIn(part, reason)
                    self.assertNotIn("fresh", reason)
                    self.assertLess(len(reason), 400)
            for mode in ["dontAsk", "bypassPermissions", None]:
                with self.subTest(cmd=cmd, mode=mode):
                    decision, reason = self.registry(cmd, mode)
                    self.assertEqual((decision, "(registry.new)" in reason, when in reason), ("deny", True, True))
                    self.assertNotIn("Approve", reason)
            decision, reason = self.registry(cmd, "default", flags=self.REPLAY + ["--hold"])
            self.assertEqual((decision, "(registry.new)" in reason), ("deny", True))

    def test_registry_says_what_it_checked_for_a_known_package(self):
        self.facts()
        day = time.strftime("%Y-%m-%d", time.gmtime(self.recorded("npm", "known", 4000)))
        decision, reason = self.registry("npm install known", "default")
        self.assertEqual(decision, "ask")
        self.assertEqual(reason, f"ADG found the name in this command on registry.npmjs.org, first published "
                         f"{day}. It has not checked the version this command would install or the packages "
                         "that come with it. Approve it only if you expect this install.")
        decision, reason = self.registry("pip install -U known 'demo>=1'", "auto")
        self.assertEqual(decision, "ask")
        self.assertIn("ADG found both names in this command on pypi.org. The newest was first published", reason)
        # With nobody to ask, the refusal still names the form that ADG can check.
        decision, reason = self.registry("npm install known")
        self.assertEqual((decision, "ADG needs a single exact version" in reason), ("deny", True))
        # An exact version keeps the answer of its own check. One that passes is
        # never looked up, whatever the registry would say about the name.
        self.package()
        self.recorded("PyPI", "demo")
        self.assertEqual(self.registry("pip install demo==1.0", "default"), (None, ""))
        self.assertIn("advisory.unavailable", self.registry("npm install known@1.0.0", "default")[1])
        self.package("unexpected", "openai/other.py")
        self.recorded("PyPI", "unexpected")
        self.assertIn("BLOCK (import.reserved)", self.registry("pip install unexpected==1.0", "default")[1])

    def test_registry_is_asked_only_when_it_is_the_public_one(self):
        self.facts()
        unchanged = self.unchanged
        # Off unless the hook is started with the flag.
        unchanged("npm install zzinvented", flags=[])
        unchanged("npm install zzinvented", flags=["--offline"])
        self.assertEqual(self.registry("npm install zzinvented", "default", flags=["--registry", "--public"])[0], "deny")
        # Nothing recorded, an old record, or no project directory.
        unchanged("npm install unseen")
        unchanged("npm install known unseen")
        self.recorded("npm", "old", age=86401)
        unchanged("npm install old")
        for fact in [{}, {"first": 1, "missing": True}, {"missing": False}, {"first": "1"},
                     {"first": -1}, {"first": 1, "extra": 1}, [], "missing"]:
            with self.subTest(fact=fact):
                evidence(self.cache, "registry:npm:odd", fact)
                unchanged("npm install odd")
        evidence(self.cache, "registry:npm:other", {"missing": True})
        (self.cache / flow.hashlib.sha256(b"registry:npm:moved").hexdigest()).write_bytes(
            (self.cache / flow.hashlib.sha256(b"registry:npm:other").hexdigest()).read_bytes())
        unchanged("npm install moved")
        unchanged("npm install zzinvented", cwd=None)
        unchanged("npm install zzinvented", cwd="relative")
        # A cache folder that cannot be used leaves the answer as it was too.
        self.cache.chmod(0o755)
        unchanged("npm install zzinvented")
        self.cache.chmod(0o700)
        kept, self.cache = self.cache, self.root / "no such folder"
        unchanged("npm install zzinvented")
        self.cache = kept
        # Forms that can take the package from somewhere else.
        for cmd in ["npm install zzinvented --registry=https://example.com", "npm install ./zzinvented",
                    "npm install team/zzinvented", "npm install alias@npm:zzinvented@1", "npm install zzinvented.tgz",
                    "npm install zzinvented@zz-1.0.0.tgz", "npm install zzinvented@.", "npm install --force true zzinvented",
                    "npm install zzinvented | tee out.log", "cd web && npm install zzinvented", "npm install",
                    "npm install $NAME", "X=1 npm install zzinvented", "sudo npm install zzinvented",
                    "pip install zz-invented -i https://example.com/simple", "pip install -r requirements.txt",
                    "pip install 'zz-invented @ https://example.com/x.whl'", "pip install zz-invented.whl",
                    "pip install .", "pip install git+https://example.com/zz-invented",
                    "npm install " + " ".join(f"p{i}" for i in range(9))]:
            with self.subTest(cmd=cmd):
                unchanged(cmd)
        # Any sign of another registry, in the project, the home folder or the environment.
        npm, pypi = "npm install zzinvented", "pip install zz-invented"
        prefs = self.root / "Library/Preferences/pnpm"
        files = [(self.project / ".npmrc", "registry=https://npm.example.com/\n", npm),
                 (self.root / ".npmrc", '\ufeff"registry"=https://npm.example.com/\n', npm),
                 (self.root / ".npmrc", "a=b\rregistry=https://npm.example.com/\r", npm),
                 (self.project / ".yarnrc.yml", 'npmRegistryServer: "https://npm.example.com"\n', "yarn add zzinvented"),
                 (self.project / "bunfig.toml", '[install]\nregistry = "https://npm.example.com"\n', "bun add zzinvented"),
                 (self.root / ".config/.bunfig.toml", '[install]\nregistry = "https://npm.example.com"\n', "bun add zzinvented"),
                 (prefs / "auth.ini", "registry=https://npm.example.com/\n", "pnpm add zzinvented"),
                 (prefs / "config.yaml", "registry: https://npm.example.com/\n", "pnpm add zzinvented"),
                 (self.root / ".config/pnpm/rc", "registry=https://npm.example.com/\n", "pnpm add zzinvented"),
                 (self.project / "pyproject.toml", '[[tool.uv.index]]\nurl = "https://example.com/simple"\n', "uv add zz-invented"),
                 (self.project / "pyproject.toml", '[tool.uv]\n  index = [{ url = "https://example.com/simple" }]\n', "uv add zz-invented"),
                 (self.project / "pyproject.toml", '[tool]\nuv = { sources = { x = { path = "../x" } } }\n', "uv add zz-invented"),
                 (self.project / "pyproject.toml", '[tool.poetry]\nsource = [{ name = "x" }]\n', "poetry add zz-invented"),
                 (self.project / "pyproject.toml", "[tool.uv", "uv add zz-invented"),
                 (self.root / ".config/pip/pip.conf", "[global]\nindex-url = https://example.com/simple\n", pypi),
                 (self.root / ".pip/pip.conf", "[install]\nconstraint = /c.txt\n", pypi)]
        for path, text, cmd in files:
            with self.subTest(path=path.name, text=text, cmd=cmd):
                self.assertEqual(self.registry(cmd, "default")[0], "deny")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
                unchanged(cmd)
                path.unlink()
        # Words in a name are not settings, and the public registry may be named.
        for path, text, cmd in [(self.project / "pyproject.toml", '[project]\nname = "index-url-tools"\n', "uv add zz-invented"),
                                (self.project / ".npmrc", "registry=https://registry.npmjs.org/\nsave-exact=true\n", npm)]:
            path.write_text(text)
            self.assertEqual(self.registry(cmd, "default")[0], "deny", text)
            path.unlink()
        other = "https://example.com/"
        for name, value, cmd in [("NPM_CONFIG_REGISTRY", other, npm), ("npm_config_userconfig", other, npm),
                                 ("PNPM_CONFIG_HOME", "/x", npm), ("YARN_RC_FILENAME", ".rc", "yarn add zzinvented"),
                                 ("PIP_INDEX_URL", other, pypi), ("UV_DEFAULT_INDEX", other, "uv add zz-invented"),
                                 ("PIP_CONFIG_FILE", other, pypi), ("PIP_CONSTRAINT", "/c.txt", pypi),
                                 ("UV_OVERRIDE", "/o.txt", "uv add zz-invented"), ("POETRY_PYPI_MIRROR_URL", other, pypi)]:
            with self.subTest(env=name):
                self.env[name] = value
                unchanged(cmd)
                del self.env[name]
        for name, value, cmd in [("NPM_CONFIG_REGISTRY", "https://registry.npmjs.org/", npm),
                                 ("PIP_INDEX_URL", "https://pypi.org/simple/", pypi), ("COREPACK_NPM_REGISTRY", other, npm)]:
            with self.subTest(env=name):
                self.env[name] = value
                self.assertEqual(self.registry(cmd, "default")[0], "deny")
                del self.env[name]
        del self.env["HOME"]
        unchanged(npm)
        self.env["HOME"] = str(self.root)

    def test_a_scoped_name_is_not_asked_about_where_it_may_be_private(self):
        self.facts()
        scoped = ["npm install @team/gone", "pnpm add known @team/gone"]
        signs = [(self.root / ".npmrc", "//registry.npmjs.org/:_authToken=PRIVATE\nregistry=https://registry.npmjs.org/\n"),
                 (self.project / ".npmrc", "@team:registry=https://npm.example.com/\n"),
                 (self.project / ".npmrc", '"@other:registry"=https://npm.example.com/\n'),
                 (self.project / ".yarnrc.yml", 'npmScopes:\n  team:\n    npmRegistryServer: "https://npm.example.com"\n'),
                 (self.project / ".yarnrc.yml", "npmAuthToken: PRIVATE\n"),
                 (self.project / "bunfig.toml", '[install.scopes]\nteam = "https://npm.example.com"\n')]
        for path, text in signs:
            with self.subTest(path=path.name, text=text):
                for cmd in scoped:
                    self.assertEqual(self.registry(cmd, "default")[0], "deny", cmd)
                path.write_text(text)
                for cmd in scoped:
                    self.unchanged(cmd)
                # A name without a scope cannot be private, so it is still looked up.
                decision, reason = self.registry("npm install zzinvented", "default")
                self.assertEqual((decision, "PRIVATE" in reason), ("deny", False))
                self.assertIn("ADG found the name", self.registry("npm install known", "default")[1])
                path.unlink()
        for name in ["NPM_TOKEN", "NODE_AUTH_TOKEN", "npm_config_//registry.npmjs.org/:_authToken"]:
            with self.subTest(env=name):
                self.env[name] = "PRIVATE"
                self.unchanged(scoped[0])
                self.assertEqual(self.registry("npm install zzinvented", "default")[0], "deny")
                del self.env[name]

    def test_a_package_of_the_workspace_is_not_asked_about(self):
        self.facts()
        self.recorded("npm", "@team/ui")
        web, ui = self.project / "apps/web", self.project / "packages/group/ui"
        for folder, name in [(self.project, "root"), (web, "web"), (ui, "@team/ui")]:
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "package.json").write_text(json.dumps({"name": name, "version": "1.0.0"}))
        inside = {"cwd": str(web)}
        # No workspace is declared, so the name can only come from the registry.
        self.assertEqual(self.registry("yarn add @team/ui", "default", **inside)[0], "deny")
        root = self.project / "package.json"
        for name, text in [("package.json", '{"name":"root","workspaces":["apps/*","packages/**"]}'),
                           ("pnpm-workspace.yaml", "packages:\n  - apps/*\n  - packages/**\n")]:
            with self.subTest(name=name):
                (self.project / name).write_text(text)
                for cmd in ["yarn add @team/ui", "pnpm add @team/ui", "npm install known @team/ui",
                            "bun add web", "npm install @team/ui@1.0.0"]:
                    decision, reason = self.registry(cmd, "default", **inside)
                    self.assertEqual((decision, "registry." in reason), ("ask", False), cmd)
                # Every other name is still looked up.
                self.assertEqual(self.registry("yarn add zzinvented", "default", **inside)[0], "deny")
                self.assertEqual(self.registry("yarn add @team/ui", "default")[0], "ask")
                # A package file that cannot be read could hold any name.
                (ui / "package.json").write_text("{")
                self.unchanged("yarn add zzinvented", **inside)
                (ui / "package.json").write_text('{"name":"@team/ui"}')
                (self.project / name).unlink()
                root.write_text('{"name":"root"}')
        # A member as deep as the list of folders goes is found. One that the
        # list places outside the project or in a hidden folder is not searched for.
        deep = self.project / "libs/a/b/c/deep"
        deep.mkdir(parents=True)
        (deep / "package.json").write_text('{"name":"deep-lib"}')
        self.recorded("npm", "deep-lib")
        self.assertEqual(self.registry("npm install deep-lib", "default", **inside)[0], "deny")
        for text, found in [('{"workspaces":["apps/*","libs/a/b/c/*"]}', True), ('{"workspaces":["apps/*","libs/*"]}', False),
                            ('{"workspaces":{"packages":["libs/**"]}}', True), ('{"workspaces":["../shared/*"]}', True),
                            ('{"workspaces":["./apps/*",".hidden/*"]}', True), ('{"workspaces":"apps/*"}', True)]:
            with self.subTest(text=text):
                root.write_text(text)
                self.assertEqual(self.registry("npm install deep-lib", "default", **inside)[0], "ask" if found else "deny")
        root.write_text('{"name":"root"}')
        for text, found in [("packages:\n  - apps/*\n  - 'libs/a/b/c/*'\n", True), ("packages:\n  - apps/*\n", False),
                            ("overrides:\n  x: 1\n", True), ("packages: ['apps/*']\n", True),
                            ("packages:\n  - apps/*\noverrides:\n  deep-lib: link:../x\n", True)]:
            with self.subTest(text=text):
                (self.project / "pnpm-workspace.yaml").write_text(text)
                self.assertEqual(self.registry("pnpm add deep-lib", "default", **inside)[0], "ask" if found else "deny")
        (self.project / "pnpm-workspace.yaml").unlink()
        # A linked folder is not followed, and it could hold a package.
        root.write_text('{"workspaces":["apps/*"]}')
        self.assertEqual(self.registry("npm install deep-lib", "default", **inside)[0], "deny")
        (self.project / "apps/linked").symlink_to(deep, target_is_directory=True)
        self.unchanged("npm install deep-lib", **inside)
        (self.project / "apps/linked").unlink()
        root.write_text('{"name":"root"}')
        # uv adds a member of its workspace from the folder.
        (self.project / "pyproject.toml").write_text('[tool.uv.workspace]\nmembers = ["packages/*"]\n')
        self.unchanged("uv add zz-invented", **inside)

    def test_a_name_the_project_takes_from_elsewhere_is_not_asked_about(self):
        self.facts()
        self.recorded("npm", "ui-kit")
        manifest = self.project / "package.json"
        for text in ['{"dependencies":{"ui-kit":"^1.0.0","other":"file:../other"}}', '{"overrides":{"ui-kit-extra":"1"}}']:
            manifest.write_text(text)
            for cmd in ["npm install ui-kit", "pnpm add ui-kit@latest"]:
                self.assertEqual(self.registry(cmd, "default")[0], "deny", text)
        for text in ['{"dependencies":{"ui-kit":"file:../ui-kit"}}', '{"devDependencies":{"ui-kit":"github:team/ui-kit"}}',
                     '{"dependencies":{"ui-kit":"npm:@team/ui@^1"}}', '{"dependencies":{"ui-kit":"workspace:*"}}',
                     '{"overrides":{"ui-kit":"1.0.0"}}', '{"resolutions":{"**/ui-kit":"1.0.0"}}',
                     '{"pnpm":{"overrides":{"ui-kit":"link:../ui-kit"}}}', '{"dependencies":']:
            with self.subTest(text=text):
                manifest.write_text(text)
                for cmd in ["npm install ui-kit", "pnpm add ui-kit@latest", "yarn add known ui-kit"]:
                    self.unchanged(cmd)
                    self.unchanged(cmd, cwd=str(self.project / "src"))
        # The package file says nothing about any other name, or about PyPI.
        manifest.write_text('{"dependencies":{"ui-kit":"file:../ui-kit"}}')
        self.assertEqual(self.registry("npm install zzinvented", "default")[0], "deny")
        self.assertEqual(self.registry("pip install zz-invented", "default")[0], "deny")

    def test_setup_adds_the_check_only_on_request(self):
        plain = json.loads(self.cli("setup", "claude", "--json").stdout)
        self.assertFalse(plain["registry"])
        self.assertNotIn("--registry", json.dumps(plain["configuration"]))
        asked = json.loads(self.cli("setup", "claude", "--registry", "--apply", "--json").stdout)
        self.assertTrue(asked["registry"])
        hook = json.loads((self.project / ".claude/settings.local.json").read_text())
        command = hook["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertIn(" hook claude --registry --cache ", command)
        self.assertNotIn("--offline", command)
        # The MCP server keeps its own promise to stay offline.
        self.assertIn("--offline", json.dumps(asked["configuration"]))
        # The generated command runs, and needs no network for a harmless command.
        ran = flow.subprocess.run(["/bin/sh", "-c", command], cwd=self.project, env=self.env, text=True,
                                  input=json.dumps(payload("claude", "git status")), capture_output=True)
        self.assertEqual((ran.returncode, ran.stdout.strip()), (0, "{}"))
        same = json.loads(self.cli("setup", "claude", "--registry", "--verify", "--json").stdout)
        self.assertTrue(same["settings_verified"])
        other = json.loads(self.cli("setup", "claude", "--verify", "--json", code=2).stdout)
        self.assertFalse(other["settings_verified"])
        self.cli("setup", "--git-only", "--registry", code=2)
        self.cli("setup", "claude", "--registry", "--remove", "--apply")
        self.assertFalse(any(f.is_file() for f in self.project.rglob("*")))


if __name__ == "__main__":
    unittest.main()
