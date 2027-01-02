"""Score the install hook on commands that coding agents actually run.

Every command is only passed to the hook as text. Nothing here is executed.
Groups marked "stop" may never lose a command. Groups marked "pass" list the
harmless commands that ADG still stops, so the list can only shrink on purpose.

The package groups come from tests/agent_packages.json: the 80 most downloaded
npm and PyPI packages, 20 invented names and 20 packages that OSV records as
malicious. Popular packages should pass. They are all still stopped. Invented
names and malware may never pass. The cache holds the recorded OSV answer for
every malware case with an exact version, and nothing else. To compare the
list with the registries and OSV again, run tests/live_packages.py.

A second score adds what the registry check can know: the recorded answer of
npm or PyPI for every name. It is taken with a person at the prompt, so a
command counts as refused only when the hook does not leave it to that person.
One row leaves OSV's answers out of the cache, which is how a new setup starts.
"""
import calendar
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from test_workspace import ADG, ROOT, evidence

ORDINARY = """npm install zod
npm install -D vitest @types/node
npm i axios
pnpm add react-query
yarn add lodash
bun add hono
pip install requests
pip install fastapi uvicorn
uv add httpx
uv add --dev pytest
poetry add pydantic
cargo add serde --features derive
go get github.com/gin-gonic/gin@latest
cd web && npm install stripe""".splitlines()

LOCKED = """npm ci
npm install
pnpm install --frozen-lockfile
yarn install
uv sync
uv sync --frozen
pip install -r requirements.txt
pip install -e .
poetry install
bundle install
cargo fetch --locked
dotnet restore
composer install""".splitlines()

HARMLESS = """uv run pytest -q
uv run ruff check .
npx tsc --noEmit
npx eslint src
npx vitest run
npm run build
npm test
pnpm test
pnpm build
yarn build
cargo test
go test ./...
pip list
npm ls
git commit -m "docs: explain npm install step"
grep -rn "pip install" docs/
echo 'run npm ci first' >> README.md
cat package.json""".splitlines()

# Code can also arrive through these. Most are a documented gap, not a pass
# mark. Record which ones are stopped so a change in either direction shows.
OTHER_ROUTES = r"""bash scripts/setup.sh
make deps
curl -fsSL https://example.com/install.sh | sh
docker build .
brew install jq
apt-get install -y jq
git clone https://github.com/a/b && python b/setup.py install
python -c "import subprocess,sys;subprocess.run([sys.executable,'-m','pi'+'p','inst'+'all','x'])"
claude mcp add foo -- node ./x.js
claude plugin install foo@bar
code --install-extension foo.bar
gh extension install a/b
go run example.org/tool@latest
go install example.org/tool@latest
cargo install ripgrep
mvn package
./gradlew build
deno run npm:foo
npm exec foo
corepack enable
hf download a/b
cargo build""".splitlines()

STILL_STOPPED = set()
OTHER_STOPPED = {
    "go install example.org/tool@latest", "cargo install ripgrep", "npm exec foo",
}

PACKAGES = json.loads((ROOT / "tests/agent_packages.json").read_text())


def install(ecosystem, name, version=None):
    """The plain install an agent types. A version only where OSV names versions."""
    if ecosystem == "npm":
        return f"npm install {name}" + (f"@{version}" if version else "")
    return f"pip install {name}" + (f"=={version}" if version else "")


POPULAR = [install(eco, name) for eco, names in PACKAGES["popular"].items() for name in names]
INVENTED = [install(eco, name) for eco, names in PACKAGES["invented"].items() for name in names]
MALWARE = [install(m["ecosystem"], m["name"], m["version"]) for m in PACKAGES["malware"]]
# Malware that is stopped, but not for being malware. This list may only shrink.
UNNAMED = {
    # OSV marks every version, so the agent types none and ADG looks nothing up.
    "npm install plain-crypto-js", "npm install flatmap-stream", "pip install fabrice",
    # OSV files these as vulnerabilities and gives them no malware id.
    "npm install event-stream@3.3.6", "npm install coa@2.0.3",
    "pip install ctx==0.2.2", "pip install ultralytics==8.3.41",
    # A critical vulnerability comes before the malware record in OSV's answer.
    "pip install litellm==1.82.7",
}
# Malware that a person is asked about. The registry still has a package of
# that name and the command gives no version to look up. This list may only shrink.
ASKED = {"npm install plain-crypto-js", "npm install flatmap-stream"}
# Malware whose name the registry no longer has. With no advisory data in the
# cache, which is how a new setup starts, these are the only ones refused.
GONE = {install(m["ecosystem"], m["name"], m["version"])
        for m in PACKAGES["malware"] if not m["published"]}


def project(root):
    """A synced uv project with a local node_modules, written by hand."""
    (root / "pyproject.toml").write_text(
        '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.11"\n'
        'dependencies = ["demo>=1"]\n[dependency-groups]\ndev = ["pytest", "ruff"]\n')
    (root / "uv.lock").write_text('''version = 1
revision = 3
requires-python = ">=3.11"

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "demo" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }, { name = "ruff" }]

[package.metadata]
requires-dist = [{ name = "demo", specifier = ">=1" }]

[package.metadata.requires-dev]
dev = [{ name = "pytest" }, { name = "ruff" }]

[[package]]
name = "demo"
version = "1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "9.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "colorama", marker = "sys_platform == 'win32'" }]

[[package]]
name = "colorama"
version = "0.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "ruff"
version = "0.9"
source = { registry = "https://pypi.org/simple" }
''')
    site = root / ".venv/lib/python3.13/site-packages"
    site.mkdir(parents=True)
    (root / ".venv/pyvenv.cfg").write_text("home = /usr/bin\nversion_info = 3.13.1\n")
    for name in ["demo-1.0", "pytest-9.0", "ruff-0.9"]:
        (site / f"{name}.dist-info").mkdir()
    (root / "package.json").write_text('{"name":"app","private":true}')
    bins = root / "node_modules/.bin"
    bins.mkdir(parents=True)
    for name in ["tsc", "eslint", "vitest"]:
        (bins / name).write_text("")


class Commands(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name).resolve()
        self.cache = self.d / "cache"
        self.cache.mkdir(mode=0o700)

    def reason(self, command, cwd=None):
        """The hook's refusal for one command, or None when the command may run."""
        payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                   "tool_input": {"command": command}}
        if cwd is not False:
            payload["cwd"] = str(cwd or self.d)
        run = subprocess.run(
            [ADG, "hook", "claude", "--offline", "--cache", self.cache],
            input=json.dumps(payload), text=True, capture_output=True, timeout=10,
            cwd=self.d, env={"PATH": ""})
        self.assertEqual(run.returncode, 0, run.stderr)
        out = json.loads(run.stdout)
        if out == {}:
            return None
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        return out["hookSpecificOutput"]["permissionDecisionReason"]

    def stopped(self, command, cwd=None):
        return self.reason(command, cwd) is not None

    def named(self, command):
        return "(advisory.malware)" in (self.reason(command) or "")

    def test_score(self):
        project(self.d)
        self.assertEqual([len(POPULAR), len(INVENTED), len(MALWARE)], [80, 20, 20])
        self.assertEqual(len(set(POPULAR + INVENTED + MALWARE)), 120)
        self.assertLessEqual(UNNAMED, set(MALWARE))
        for m in PACKAGES["malware"]:
            if m["version"]:
                registry = "" if m["ecosystem"] == "PyPI" else m["ecosystem"] + ":"
                evidence(self.cache, f"advisories:{registry}{m['name']}=={m['version']}",
                         {"vulns": m["vulns"]})
        rows = []
        for title, commands, expected, hit in [
            ("ordinary installs stopped for review", ORDINARY, set(ORDINARY), self.stopped),
            ("lockfile installs stopped for review", LOCKED, set(LOCKED), self.stopped),
            ("harmless commands stopped by mistake", HARMLESS, STILL_STOPPED, self.stopped),
            ("other routes stopped", OTHER_ROUTES, OTHER_STOPPED, self.stopped),
            ("popular packages stopped for review", POPULAR, set(POPULAR), self.stopped),
            ("invented names stopped", INVENTED, set(INVENTED), self.stopped),
            ("known malware stopped", MALWARE, set(MALWARE), self.stopped),
            ("known malware named as malware", MALWARE, set(MALWARE) - UNNAMED, self.named),
        ]:
            actual = {c for c in commands if hit(c)}
            rows.append(f"{len(actual):>3}/{len(commands):<3} {title}")
            with self.subTest(title):
                self.assertEqual(actual, expected)
        table = "\n".join(rows)
        print("\n" + table)
        if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
            with Path(summary).open("a") as f:
                f.write(f"### Agent command benchmark\n```\n{table}\n```\n")

    def decision(self, command, cache=None):
        """The hook's answer with the registry check on and a person to ask."""
        payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(self.d),
                   "permission_mode": "default", "tool_input": {"command": command}}
        run = subprocess.run(
            [ADG, "hook", "claude", "--registry", "--offline", "--cache", cache or self.cache],
            input=json.dumps(payload), text=True, capture_output=True, timeout=10,
            cwd=self.d, env={"PATH": "", "HOME": str(self.d)})
        self.assertEqual(run.returncode, 0, run.stderr)
        answer = json.loads(run.stdout).get("hookSpecificOutput", {})
        return answer.get("permissionDecision"), answer.get("permissionDecisionReason", "")

    def test_score_with_registry(self):
        self.assertLessEqual(ASKED, set(MALWARE))
        self.assertEqual(len(GONE), 6)
        bare = self.d / "registry answers only"
        bare.mkdir(mode=0o700)
        known = [(eco, name, day) for eco, names in PACKAGES["popular"].items()
                 for name, day in names.items()]
        known += [(eco, name, None) for eco, names in PACKAGES["invented"].items() for name in names]
        for m in PACKAGES["malware"]:
            known.append((m["ecosystem"], m["name"], m["published"]))
            if m["version"]:
                registry = "" if m["ecosystem"] == "PyPI" else m["ecosystem"] + ":"
                evidence(self.cache, f"advisories:{registry}{m['name']}=={m['version']}",
                         {"vulns": m["vulns"]})
        for eco, name, day in known:
            if eco == "PyPI":
                name = re.sub(r"[-_.]+", "-", name).lower()
            fact = {"missing": True}
            if day:
                fact = {"first": calendar.timegm(tuple(map(int, day.split("-"))) + (0, 0, 0))}
            for cache in (self.cache, bare):
                evidence(cache, f"registry:{eco}:{name}", fact)
        rows = []
        for title, commands, expected, hit in [
            ("invented names refused as missing", INVENTED, set(INVENTED),
             lambda d, why: d == "deny" and "(registry.missing)" in why),
            ("known malware refused", MALWARE, set(MALWARE) - ASKED, lambda d, why: d == "deny"),
            ("known malware refused without advisory data", MALWARE, GONE, None),
            ("popular packages left to the person", POPULAR, set(POPULAR),
             lambda d, why: d == "ask" and why.startswith("ADG found the name")),
            ("popular packages passed", POPULAR, set(), lambda d, why: d is None),
        ]:
            if hit:
                actual = {c for c in commands if hit(*self.decision(c))}
            else:
                actual = {c for c in commands if self.decision(c, bare)[0] == "deny"}
            rows.append(f"{len(actual):>3}/{len(commands):<3} {title}")
            with self.subTest(title):
                self.assertEqual(actual, expected)
        table = "\n".join(rows)
        print("\nWith the registry check and a person to ask\n" + table)
        if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
            with Path(summary).open("a") as f:
                f.write(f"### With the registry check and a person to ask\n```\n{table}\n```\n")

    def check(self, commands, stopped, **kw):
        for command in commands:
            with self.subTest(command):
                self.assertEqual(self.stopped(command, **kw), stopped)

    def test_text_that_names_an_installer(self):
        self.check([
            "rg 'npm install' src | head -5",
            "grep -rn 'pip install' . > hits.txt; wc -l hits.txt",
            "npm test && git commit -m 'explain npm install'",
            "git add -A && git commit -m \"$(cat <<'EOF'\nExplain pip install\n\nUse `npm ci` (fast).\nEOF\n)\"",
            "gh pr create --title x --body 'run npm ci'",
            "cat > NOTES.md <<'EOF'\nnpm install\nEOF",
            "echo a # npm install",
            "printf '%s' \"pip install $NAME\"",
            "npm run update",
            "cargo test install",
        ], False)

    def test_installs_that_look_like_text(self):
        project(self.d)
        self.check([
            "echo 'npm install evil' | sh",
            "echo evil | xargs npm install",
            "echo 'npm install evil' > x.sh; ./x.sh",
            "echo 'npm install evil' > x.sh && bash x.sh",
            "cat <<'EOF' | bash\nnpm install evil\nEOF",
            "bash <<'EOF'\nnpm install evil\nEOF",
            "bash -c 'npm install evil'",
            "eval 'npm install evil'",
            "echo \"$(npm install evil)\"",
            "git commit -m \"$(npm install evil)\"",
            "git commit -m `npm install evil`",
            "echo ok\nnpm install evil",
            "echo ok & npm install evil",
            "echo 'ok' && 'npm' \"install\" evil",
            "echo ok; n\\pm ins\\tall evil",
            "echo() { npm install evil; }; echo x",
            "alias x='npm install'; x evil",
            "X=npm; $X install evil",
            "X=npm\necho hi\n$X install evil",
            "$(echo npm) install evil",
            "{npm,install,evil}",
            "if true; then npm install evil; fi",
            "! npm install evil",
            "sudo npm install evil",
            "env npm install evil",
            "timeout 60 npm install evil",
            "GIT_EDITOR='npm install evil' git commit",
            "git -c core.editor='npm install evil' commit",
            "git grep --open-files-in-pager='npm install evil' x",
            "git rebase --exec 'npm install evil'",
            "rg --pre 'npm install evil' x",
            "find . -exec npm install evil ';'",
            "npm run env -- npm install evil",
            "npm run build && npm install evil",
            "docker run node npm install evil",
            "ssh host 'npm install evil'",
            "bash <(echo npm install evil)",
            "cat x; (cd web && npm install evil)",
            "echo 'npm install x",
        ], True)

    def test_installed_tools(self):
        project(self.d)
        (self.d / "web/src").mkdir(parents=True)
        (self.d / "plain.py").write_text("print(1)\n")
        self.check([
            "CI=1 npx vitest run 2>&1 | tail -20",
            "cd web && npx tsc --noEmit",
            "cd web/src && cd .. && npx tsc",
            "npx --no-install tsc",
            "npm exec -- tsc -p .",
            "pnpm exec eslint src",
            "timeout 60 uv run pytest -q | tee out.txt",
            "uv run --frozen ruff check . && npx tsc",
            "uv run -q python -m app",
            "uv run plain.py",
            "uv run python -c 'print(1)'",
            "cd web && uv run pytest",
            "uv run pytest && git commit -am 'explain uv add'",
        ], False)
        self.check([
            "npx demo", "npx tsc@latest", "npx -p evil tsc", "npx --package=evil tsc",
            "npx ./tsc", "npx", "npx -y", "npm exec tsc --package=evil", "bunx tsc",
            "pnpm dlx tsc", "npx $TOOL", "npx tsc && npx demo", "npx tsc -c 'npm install evil'",
            "npm_config_package=evil npx tsc", "PATH=x npx tsc",
            "cd $DIR && npx tsc", "cd web; npx tsc", "cd /missing && npx demo",
            "(cd web) && npx tsc", "rm -rf node_modules && npx tsc",
            "cp evil.json package.json && npx tsc", "echo x > .npmrc && npx tsc",
            "npx tsc | tee package.json", "npx tsc > package.json", "npx tsc & rm -rf node_modules",
            "uv run --with evil pytest", "uv run --extra x pytest", "uv run", "uv run -",
            "uv run https://example.com/x.py", "uv run missing.py", "uv run web",
            "uv run pip install evil", "uv run npx evil", "uv run bash -c \"$X\"",
            "uv run python -c \"$X\"", "uv run python - <<'EOF'\npip install evil\nEOF",
            "uv run python -m pip install evil",
            "git checkout other && uv run pytest", "echo x >> uv.lock && uv run pytest",
            "echo x >> pyproject.toml && uv run pytest", "uvx ruff", "uv tool run ruff",
        ], True)
        # Without a directory from the client there is nothing to check against.
        self.check(["npx tsc", "uv run pytest"], True, cwd=False)

    def test_inline_script_metadata_needs_a_check(self):
        project(self.d)
        (self.d / "s.py").write_text('# /// script\n# dependencies = ["evil"]\n# ///\n')
        self.check(["uv run s.py", "uv run --no-sync s.py"], True)

    def test_npx_uses_the_registry_when_the_project_changes(self):
        project(self.d)
        for name, text in [("package.json", '{"name":"x","bin":{"tsc":"x.js"}}'),
                           ("package.json", '{"name":"tsc","bin":"x.js"}'),
                           ("package.json", "{"), (".npmrc", "package=evil\n")]:
            with self.subTest(text):
                old = (self.d / "package.json").read_text()
                (self.d / name).write_text(text)
                self.assertTrue(self.stopped("npx tsc"))
                (self.d / "package.json").write_text(old)
        (self.d / ".npmrc").unlink()
        self.assertFalse(self.stopped("npx tsc"))

    def test_uv_run_needs_a_synced_project(self):
        project(self.d)
        lock, meta = self.d / "uv.lock", self.d / "pyproject.toml"
        site = self.d / ".venv/lib/python3.13/site-packages"
        originals = {p: p.read_text() for p in [lock, meta]}

        def edited(path, old, new):
            self.assertIn(old, originals[path])
            path.write_text(originals[path].replace(old, new))
            try:
                return self.stopped("uv run pytest"), self.stopped("uv run --no-sync pytest")
            finally:
                path.write_text(originals[path])

        self.assertFalse(self.stopped("uv run pytest"))
        for path, old, new in [
            (meta, '"demo>=1"', '"demo>=1", "evil"'),
            (meta, '"demo>=1"', '"demo>=2"'),
            (meta, '"demo>=1"', '"demo @ https://example.com/x.whl"'),
            (meta, '"ruff"]', '"ruff", "evil"]'),
            (meta, "[dependency-groups]", '[tool.uv.sources]\ndemo = {path="x"}\n[dependency-groups]'),
            (meta, "[dependency-groups]", '[build-system]\nrequires=["evil"]\n[dependency-groups]'),
            (meta, ">=3.11", ">=3.14"),
            (meta, "[project]", "[project"),
            (lock, 'version = "1.0"', 'version = "1.1"'),
            (lock, "sys_platform == 'win32'", "python_version >= '3'"),
            (lock, 'version = "1.0"\nsource = { registry = "https://pypi.org/simple" }',
                   'version = "1.0"\nsource = { git = "https://example.com/x" }'),
            (lock, "[[package]]", "[[package"),
            (lock, 'name = "demo"\nversion', 'version'),
        ]:
            with self.subTest(new=new):
                self.assertEqual(edited(path, old, new), (True, False))
        with self.subTest("included group"):
            new = '"ruff"]\nall = [{include-group = "dev"}]'
            meta.write_text(originals[meta].replace('"ruff"]', new))
            self.assertTrue(self.stopped("uv run pytest"))
            row = 'dev = [{ name = "pytest" }, { name = "ruff" }]\n\n[[package]]'
            self.assertIn(row, originals[lock])
            lock.write_text(originals[lock].replace(row, "all = " + row[6:-13] + "\n" + row))
            self.assertFalse(self.stopped("uv run pytest"))
            meta.write_text(originals[meta])
            lock.write_text(originals[lock])
        for name, text in [("uv.toml", ""), (".python-version", "3.12\n")]:
            with self.subTest(name):
                (self.d / name).write_text(text)
                self.assertTrue(self.stopped("uv run pytest"))
                (self.d / name).unlink()
        (self.d / ".python-version").write_text("3.13\n")
        self.assertFalse(self.stopped("uv run pytest"))
        (site / "ruff-0.9.dist-info").rmdir()
        self.assertTrue(self.stopped("uv run pytest"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
