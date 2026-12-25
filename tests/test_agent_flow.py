"""Real stdio, real hook commands, local synthetic artifacts. No model or network."""
import hashlib
import json
import os
from pathlib import Path
import select
import shlex
import subprocess
import sys
import tempfile
import unittest
from test_workspace import ADG, ROOT, evidence

sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make

CLIENTS = ("claude", "codex", "kiro", "gemini", "cursor")


def payload(client, command):
    if client == "cursor":
        return {"command": command}
    event, tool = "PreToolUse", "Bash"
    if client == "gemini":
        event, tool = "BeforeTool", "run_shell_command"
    if client == "kiro":
        tool = "shell"
    return {"hook_event_name": event, "tool_name": tool, "tool_input": {"command": command}}


def call(stdio, ident, method, params):
    msg = dict(jsonrpc="2.0", method=method, params=params)
    if ident:
        msg["id"] = ident
    stdio.stdin.write(json.dumps(msg) + "\n")
    stdio.stdin.flush()
    if ident:
        if not select.select([stdio.stdout], [], [], 10)[0]:
            raise RuntimeError("server timeout")
        ans = json.loads(stdio.stdout.readline())
        assert ans["id"] == ident
        return ans


class AgentFlow(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="adg space ")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.project = self.root / "project"
        self.project.mkdir()
        self.cache = self.root / ".adg-cache"
        self.cache.mkdir(mode=0o700)
        self.env = {"HOME": str(self.root), "PATH": ""}

    def cli(self, *args, code=0, raw="", binary=ADG):
        r = subprocess.run([binary, *args], cwd=self.project, env=self.env, input=raw,
                           text=True, capture_output=True, timeout=15)
        self.assertEqual(code, r.returncode, (r.stdout, r.stderr))
        return r

    def request(self, name, version="1.0", ecosystem="PyPI", code=12):
        r = self.cli("request", name, version, "--ecosystem", ecosystem, "--cache", self.cache,
                     "--json", code=code)
        data = json.loads(r.stdout)
        self.assertFalse(data["install_authorized"])
        return data

    def package(self, name="demo", path="demo.py", metadata=""):
        wheel = make(self.root, name, [path], metadata=metadata)
        sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
        (self.cache / ("wheel-" + sha)).write_bytes(wheel.read_bytes())
        item = dict(filename=wheel.name, url="https://files.pythonhosted.org/packages/" + wheel.name,
                    hashes={"sha256": sha}, yanked=False)
        evidence(self.cache, f"pypi:{name}", {"name": name, "files": [item]})
        evidence(self.cache, f"advisories:{name}==1.0", {})
        return sha

    def test_advisory_guidance_distinguishes_missing_package_content(self):
        missing = self.request("demo", "1.0.0", "npm")
        self.assertIn("Package contents were not checked", missing["next_step"])
        self.assertIn("--cache DIR", missing["next_step"])
        evidence(self.cache, "advisories:npm:demo==1.0.0", {})
        present = self.request("demo", "1.0.0", "npm", code=0)
        self.assertIn("Package contents were not checked", present["next_step"])
        self.assertNotIn("--cache DIR", present["next_step"])

    def test_live_checks_new_coordinates_and_freshness(self):
        sha = self.package()
        self.package("unexpected", "openai/demo.py")
        p = subprocess.Popen([ADG, "serve", "--live", "--cache", self.cache],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             text=True, cwd=self.project, env=self.env)
        try:
            call(p, 1, "initialize", dict(protocolVersion="2025-06-18", capabilities={},
                                          clientInfo={"name":"adg-test","version":"1"}))
            call(p, None, "notifications/initialized", {})
            tools = call(p, 2, "tools/list", {})["result"]["tools"]
            self.assertEqual([x["name"] for x in tools], ["check_dependency"])
            def ask(i, **kw):
                args = dict(ecosystem="PyPI", name="demo", version="1.0")
                args.update(kw)
                response = call(p, i, "tools/call", dict(name="check_dependency", arguments=args))
                if "error" in response or response.get("result", {}).get("isError"):
                    return {"decision":"error"}
                data=json.loads(response["result"]["content"][0]["text"])
                self.assertFalse(data["install_authorized"])
                return data
            first = ask(3)
            self.assertEqual(first["decision"], "ALLOW")
            self.assertEqual(first["artifact_sha256"], sha)
            blocked = ask(4, name="unexpected")
            self.assertEqual(blocked["decision"], "BLOCK")
            self.assertEqual(blocked["owners_to_verify"], ["openai"])
            evidence(self.cache, "advisories:demo==1.0", {}, age=86401)
            self.assertEqual(ask(5)["decision"], "UNKNOWN")
            evidence(self.cache, "advisories:demo==1.0", {"vulns":[{"id":"MAL-TEST","modified":"2026-01-01"}]})
            self.assertEqual(ask(6)["decision"], "BLOCK")
            self.assertEqual(ask(7, path="/tmp")["decision"], "error")
            self.assertEqual(ask(8, public=True)["decision"], "error")
            self.assertEqual(ask(9, name="../PRIVATE")["decision"], "UNKNOWN")
            self.assertEqual(ask(10, name="openia")["owners_to_verify"], ["openai"])
            evidence(self.cache, "advisories:npm:@team/demo==1.0.0", {})
            self.assertEqual(ask(11, ecosystem="npm",name="@team/demo",version="1.0.0")["decision"], "ALLOW")
            for i in range(12, 114):
                last=ask(i,ecosystem="npm",name="@team/demo",version="1.0.0")
            self.assertEqual(last["decision"], "UNKNOWN")
            self.assertIn("session limit", last["error"])
        finally:
            p.stdin.close()
            if p.poll() is None:
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            p.stdout.close()

    def test_required_evidence_and_unresolved_children(self):
        self.package(metadata="Requires-Dist: child==1.0\n")
        self.assertIn("request.dependencies",str(self.request("demo")))
        self.assertIn("name.similar",str(self.request("openia")))
        self.cli("serve","--public","--live",code=2)
        self.cli("serve","--lock","review.json","--live",code=2)
        self.cli("serve","--live","--policy",ROOT/"examples/demo.toml",code=2)
        self.cli("setup","--public","--all","--apply",code=2)
        self.assertFalse(list(self.project.iterdir()))

    def test_registry_scopes_and_validation(self):
        for eco,n,v in [("npm","@org/name","1.2.3"),("crates.io","demo","1.0.2"),
                        ("Go","example.org/demo","v2.0.1"),("Maven","org.site:demo","1.0"),
                        ("NuGet","tools.demo","1.0.1"),("RubyGems","demo","1.1"),
                        ("Packagist","vendor/demo","1.2.1")]:
            evidence(self.cache, f"advisories:{eco}:{n}=={v}",{})
            self.assertEqual(self.request(n,v,eco,0)["scope"],"advisories-only")
        for eco,n,v in [("npm","https://private.example","1.0.0"),("npm","x","1.x"),
                        ("npm","demo","1"),("PyPI","../name","1.2"),("PyPI","a","1;arg"),
                        ("Go","../secret","v1.2.3"),("npm","@org/a/b","1.2.3")]:
            self.assertIn("error",self.request(n,v,eco,2))

    def test_setup_preview_reapply_remove(self):
        preview=json.loads(self.cli("setup","--all","--json").stdout)
        self.assertFalse(list(self.project.iterdir()))
        self.assertEqual(set(preview["clients"]),set(CLIENTS))
        first=json.loads(self.cli("setup","--all","--apply","--json").stdout)
        self.assertEqual(len(first["files"]),9)
        for name,content in first["configuration"].items():
            f=self.project/name
            self.assertEqual(f.read_text(),content)
            self.assertEqual(f.stat().st_mode & 0o077,0)
        repeat=json.loads(self.cli("setup","--all","--apply","--json").stdout)
        self.assertEqual(set(repeat["files"].values()),{"unchanged"})
        self.cli("setup","--all","--remove","--apply")
        self.assertFalse(any(p.is_file() for p in self.project.rglob("*")))

    def test_detection_conflict_and_symlinks(self):
        (self.project/".kiro").mkdir()
        result=json.loads(self.cli("setup","--json").stdout)
        self.assertIn("kiro",result["clients"])
        private=self.project/".mcp.json"
        private.write_text('{"existing":"PRIVATE"}')
        r=self.cli("setup","--all","--apply","--json",code=2)
        self.assertNotIn("PRIVATE",r.stdout+r.stderr)
        self.assertEqual(private.read_text(),'{"existing":"PRIVATE"}')
        self.assertFalse((self.project/".codex").exists())
        private.unlink()
        (self.project/".claude").symlink_to(self.cache,target_is_directory=True)
        self.cli("setup","claude","--apply",code=2)
        self.assertFalse(list(self.cache.iterdir()))
        self.cli("setup","codex","--cache",self.project/"cache","--apply",code=2)
        self.cli("setup","codex","--apply")
        (self.project/".codex/hooks.json").write_text("manual changes")
        self.cli("setup","codex","--remove","--apply",code=2)
        self.assertEqual((self.project/".codex/hooks.json").read_text(),"manual changes")
        self.assertTrue((self.project/".codex/config.toml").exists())

    def test_owner_policy_applies_to_both_interfaces(self):
        policy=self.root/"team policy.toml"
        policy.write_text((ROOT/"examples/default.toml").read_text()+'\npayments = "payments-sdk"\n')
        self.package("other","payments/adapter.py")
        self.cli("setup","claude","--policy",policy,"--apply")
        args=json.loads((self.project/".mcp.json").read_text())["mcpServers"]["adg"]["args"]
        self.assertEqual(args[-2:],["--policy",str(policy)])
        cfg=json.loads((self.project/".claude/settings.local.json").read_text())
        cmd=cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        exe,*args=shlex.split(cmd.split(" || ")[0])
        msg=json.dumps(payload("claude","pip install other==1.0"))
        result=self.cli(*args,raw=msg,binary=exe)
        self.assertIn("payments-sdk",result.stdout)
        self.assertIn("BLOCK",result.stdout)
        self.cli("setup","kiro","--policy",ROOT/"examples/demo.toml","--apply",code=2)
        inside=self.project/"policy.toml"
        inside.write_bytes(policy.read_bytes())
        self.cli("setup","kiro","--policy",inside,"--apply",code=2)
        self.assertFalse((self.project/".kiro").exists())

    def test_generated_hooks_as_processes(self):
        self.package()
        self.package("unexpected","openai/other.py")
        self.package("openia","other.py")
        self.cli("setup","--all","--apply")
        def read(f):
            return json.loads((self.project/f).read_text())
        commands = {
            "codex":read(".codex/hooks.json")["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            "claude":read(".claude/settings.local.json")["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            "kiro":read(".kiro/hooks/adg.json")["hooks"][0]["action"]["command"],
            "gemini":read(".gemini/settings.json")["hooks"]["BeforeTool"][0]["hooks"][0]["command"],
            "cursor":read(".cursor/hooks.json")["hooks"]["beforeShellExecution"][0]["command"]
        }
        for client,command in commands.items():
            exe,*args=shlex.split(command)
            self.assertEqual(Path(exe).resolve(),ADG.resolve())
            self.cli("-c",command.replace(str(ADG),str(self.root/"absent")),binary="/bin/sh",code=2,raw="{}")
            for cmd,deny in [("git status",False),("python3 -m pip install demo==1.0",False),
                             ("pip install 'demo==1.0'",False),
                             ("pip install unexpected==1.0",True),("pip install openia==1.0",True),
                             ("npm install PRIVATE",True), ("pip install demo==1.0 && echo PRIVATE",True)]:
                with self.subTest(client=client,cmd=cmd):
                    r=self.cli("-c",command,binary="/bin/sh",raw=json.dumps(payload(client,cmd)),
                               code=2 if client=="kiro" and deny else 0)
                    self.assertNotIn("PRIVATE",r.stdout+r.stderr)
                    if client=="kiro":
                        self.assertEqual(bool(r.stderr),deny)
                    else:
                        out=json.loads(r.stdout)
                        if client in ["codex","claude"]:
                            self.assertEqual(out.get("hookSpecificOutput",{}).get("permissionDecision"),"deny" if deny else None)
                        elif client=="cursor":
                            self.assertEqual(out["permission"],"deny" if deny else "allow")
                        else:
                            self.assertEqual(out.get("decision"),"deny" if deny else None)

    def test_indirect_install_forms_and_transport_validation(self):
        for cmd in ["npm exec demo","bunx demo","uv run --with demo python","uv tool run demo","pip2 install demo",
                    "pnpm install","cd service && yarn","npm install-test","pip\\\n install demo","bun x demo","yarn dlx demo","npm ci --offline"]:
            result=self.cli("hook","codex",raw=json.dumps(payload("codex",cmd)))
            self.assertIn('"deny"',result.stdout,cmd)
        for client in CLIENTS:
            bad=payload(client,"git status")
            bad["hook_event_name"]="unrelated"
            out=self.cli("hook",client,raw=json.dumps(bad),code=2 if client=="kiro" else 0)
            if client!="kiro":
                self.assertIn('"deny"',out.stdout)
        for command in ["npm --version","npm run test","uv --version","cargo test","python -m pip list","git status"]:
            self.assertEqual(json.loads(self.cli("hook","codex",raw=json.dumps(payload("codex",command))).stdout),{})

    def test_hook_denials(self):
        self.package()
        for cmd in ["pip install -r requirements.txt","uv sync","npm ci","pnpm add a@1.2.3",
                    "yarn add demo","cargo add sample","go get example.org/a@v1.0.0","gem install demo",
                    "composer require a/b","dotnet add package example","npx demo","pip3.12 install x",
                    "poetry add x","bun install","pip install a==1.0 b==2.0"]:
            r=self.cli("hook","codex",raw=json.dumps(payload("codex",cmd)))
            self.assertIn('"deny"',r.stdout,cmd)
        for body in ['{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pip install PRIVATE","command":"git status"}}',"{", '{"tool_input":{"command":"PRIVATE"}}', 'x'*65537]:
            r=self.cli("hook","claude",raw=body)
            self.assertIn('"deny"',r.stdout)
            self.assertNotIn("PRIVATE",r.stdout+r.stderr)
        for flags in [["--hold"],["--public"],["--policy", "missing"]]:
            got=self.cli("hook","codex","--cache",self.cache,*flags,
                         raw=json.dumps(payload("codex","pip install demo==1.0")))
            self.assertIn('"deny"',got.stdout)


if __name__ == "__main__":
    unittest.main()
