"""Score the install hook on commands that coding agents actually run.

Every command is only passed to the hook as text. Nothing here is executed.
Groups marked "stop" may never lose a command. Groups marked "pass" list the
harmless commands that ADG still stops, so the list can only shrink on purpose.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_workspace import ADG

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

STILL_STOPPED = {
    "uv run pytest -q", "uv run ruff check .", "npx tsc --noEmit", "npx eslint src",
    "npx vitest run", 'git commit -m "docs: explain npm install step"',
    'grep -rn "pip install" docs/', "echo 'run npm ci first' >> README.md",
}
OTHER_STOPPED = {
    "go install example.org/tool@latest", "cargo install ripgrep", "npm exec foo",
}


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

    def stopped(self, command, cwd=None):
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
            return False
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        return True

    def test_score(self):
        project(self.d)
        rows = []
        for title, commands, expected in [
            ("ordinary installs stopped for review", ORDINARY, set(ORDINARY)),
            ("lockfile installs stopped for review", LOCKED, set(LOCKED)),
            ("harmless commands stopped by mistake", HARMLESS, STILL_STOPPED),
            ("other routes stopped", OTHER_ROUTES, OTHER_STOPPED),
        ]:
            actual = {c for c in commands if self.stopped(c)}
            rows.append(f"{len(actual):>3}/{len(commands):<3} {title}")
            with self.subTest(title):
                self.assertEqual(actual, expected)
        table = "\n".join(rows)
        print("\n" + table)
        if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
            with Path(summary).open("a") as f:
                f.write(f"### Agent command benchmark\n```\n{table}\n```\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
