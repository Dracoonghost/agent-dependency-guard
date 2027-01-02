"""The Claude Code plugin: its files, and its script as Claude Code runs it. No network."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from test_workspace import ADG, ROOT, evidence

PLUGIN = ROOT / "plugin"
FLAW = {"vulns": [{"id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-01-01"}]}
# Places outside HOME where the script also looks.
SYSTEM = ["/opt/homebrew/bin/adg", "/usr/local/bin/adg"]


def read(path):
    return json.loads((ROOT / path).read_text())


class Manifests(unittest.TestCase):
    def test_the_plugin_and_the_marketplace(self):
        manifest = read("plugin/.claude-plugin/plugin.json")
        version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
        self.assertEqual((manifest["name"], manifest["version"]), ("adg", version))
        # Sending names to a registry is a choice that the person makes.
        option = manifest["userConfig"]["registry"]
        self.assertEqual((option["type"], option["default"]), ("boolean", False))
        self.assertTrue(option["title"] and option["description"])
        entry, = read(".claude-plugin/marketplace.json")["plugins"]
        self.assertEqual((entry["name"], entry["source"]), ("adg", "./plugin"))

    def test_what_claude_code_starts(self):
        group, = read("plugin/hooks/hooks.json")["hooks"]["PreToolUse"]
        hook, = group["hooks"]
        self.assertEqual(group["matcher"], "Bash")
        # A hook that fails or hangs must not let the command through. It gets no
        # shorter time than with adg setup, where a long check may finish.
        self.assertEqual((hook["type"], hook["onFailure"]), ("command", "block"))
        self.assertNotIn("timeout", hook)
        self.assertEqual(hook["command"], '"${CLAUDE_PLUGIN_ROOT}"/scripts/adg.sh hook')
        server = read("plugin/.mcp.json")["mcpServers"]["adg"]
        self.assertEqual(server["command"], "${CLAUDE_PLUGIN_ROOT}/scripts/adg.sh")
        self.assertEqual(server["args"], ["serve"])
        self.assertTrue(os.access(PLUGIN / "scripts/adg.sh", os.X_OK))
        # A bin folder would put the script on the agent's PATH.
        self.assertFalse((PLUGIN / "bin").exists())


class Script(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="adg plugin ")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.plugin = self.root / "the plugin"
        shutil.copytree(PLUGIN, self.plugin)
        self.home = self.root / "home"
        (self.home / ".local/bin").mkdir(parents=True)
        self.project = self.root / "project"
        self.project.mkdir()
        self.log = self.root / "arguments"

    def installed(self, body=None, place=".local/bin"):
        """The real adg, or a stand-in that runs `body`, in a folder of HOME."""
        path = self.home / place / "adg"
        path.parent.mkdir(parents=True, exist_ok=True)
        if body is None:
            path.symlink_to(ADG)
        else:
            path.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{self.log}"\n{body}\n')
            path.chmod(0o755)
        return path

    def run_script(self, command, stdin="", path="/usr/bin:/bin", **env):
        env = {"HOME": str(self.home), "PATH": path, "CLAUDE_PLUGIN_ROOT": str(self.plugin), **env}
        return subprocess.run(["/bin/sh", "-c", command], cwd=self.project, env=env,
                              input=stdin, text=True, capture_output=True, timeout=20)

    def hook(self, command, mode="default", cwd=None, **env):
        """As Claude Code does it: the command of hooks.json, with the event on stdin."""
        written = json.loads((self.plugin / "hooks/hooks.json").read_text())
        written = written["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "permission_mode": mode,
                 "cwd": cwd or str(self.project), "tool_input": {"command": command}}
        return self.run_script(written, json.dumps(event, separators=(",", ":")), **env)

    def decision(self, command, mode="default", **env):
        r = self.hook(command, mode, **env)
        self.assertEqual(r.returncode, 0, (command, r.stderr))
        answer = json.loads(r.stdout or "{}").get("hookSpecificOutput", {})
        return answer.get("permissionDecision"), answer.get("permissionDecisionReason", "")

    def test_with_adg_installed(self):
        self.installed()
        cache = self.home / ".adg-cache"
        self.assertEqual(self.decision("ls -la"), (None, ""))
        self.assertEqual(cache.stat().st_mode & 0o777, 0o700)
        evidence(cache, "advisories:npm:demo==1.0.0", FLAW)
        decision, reason = self.decision("npm install demo@1.0.0")
        self.assertEqual(decision, "deny")
        self.assertIn("advisory.vulnerability", reason)
        decision, reason = self.decision("adg allow demo@1.0.0 --ecosystem npm")
        self.assertEqual(decision, "deny")
        self.assertIn("allow.agent", reason)

    def test_what_adg_is_asked_to_do(self):
        self.installed("echo '{}'", place=".cargo/bin")
        cache = self.home / ".adg-cache"
        for option, reach in [({}, "--offline"), ({"CLAUDE_PLUGIN_OPTION_REGISTRY": "false"}, "--offline"),
                              ({"CLAUDE_PLUGIN_OPTION_REGISTRY": "true"}, "--registry")]:
            self.log.unlink(missing_ok=True)
            self.assertEqual(self.decision("npm install demo", **option), (None, ""))
            self.assertEqual(self.log.read_text(), f"hook claude {reach} --cache {cache}\n")
        self.log.unlink()
        self.assertEqual(self.run_script(f'"{self.plugin}"/scripts/adg.sh serve').returncode, 0)
        self.assertEqual(self.log.read_text(), f"serve --live --offline --cache {cache}\n")

    def test_an_adg_that_fails_stops_the_command(self):
        self.installed('[ "$2" = --help ] && exit 0; exit 1')
        r = self.hook("ls")
        self.assertEqual((r.returncode, r.stdout), (2, ""))
        self.assertIn("ADG could not run its check", r.stderr)

    def unchecked(self, **env):
        """Nothing can be checked: an install is a question, and other commands run."""
        for command in ["npm install demo", "pip install demo==1.0", "npx demo", "uv add demo",
                        "go get example.org/demo", "cd web && npm ci", "cd web\nnpm i demo",
                        "npm --prefix web install", "python3 -m pip install demo",
                        "/usr/bin/pip3 install demo", "yarn dlx demo"]:
            decision, reason = self.decision(command, **env)
            self.assertEqual((decision, "was not checked" in reason), ("ask", True), command)
        # The modes where adg hook asks too. Any other mode gets a refusal.
        for mode in ["acceptEdits", "plan", "auto"]:
            self.assertEqual(self.decision("npm ci", mode, **env)[0], "ask", mode)
        for mode in ["dontAsk", "bypassPermissions", "aNewMode"]:
            self.assertEqual(self.decision("npm ci", mode, **env)[0], "deny", mode)
        for command in ["ls -la", "git status", "cargo build", "git add .",
                        "npm run build && git add -A", "cat install.md"]:
            r = self.hook(command, **env)
            self.assertEqual((r.returncode, r.stdout), (0, ""), command)
        # A folder's name is not a command.
        r = self.hook("ls", cwd="/work/npx/get/npm install/add", **env)
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    @unittest.skipIf(any(Path(p).exists() for p in SYSTEM), "adg is installed system-wide")
    def test_without_adg(self):
        self.unchecked()
        r = self.run_script(f'"{self.plugin}"/scripts/adg.sh serve')
        self.assertEqual(r.returncode, 1)
        self.assertIn("ADG is not installed", r.stderr)
        # A project's own adg on PATH is never run.
        planted = self.project / "node_modules/.bin"
        planted.mkdir(parents=True)
        (planted / "adg").write_text(f'#!/bin/sh\necho ran >> "{self.log}"\necho "{{}}"\n')
        (planted / "adg").chmod(0o755)
        self.unchecked(path=f"{planted}:/usr/bin:/bin")
        self.assertFalse(self.log.exists())

    def test_an_adg_without_the_hook_counts_as_none(self):
        self.installed('echo "error: unrecognized subcommand" >&2; exit 2')
        self.unchecked()


if __name__ == "__main__":
    unittest.main()
