"""Render settings and launch the generated commands without a client account."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from test_workspace import ADG
from test_mcp import demo

@unittest.skipUnless("connect" in subprocess.check_output([ADG,"--help"],text=True), "MCP feature")
class Connect(unittest.TestCase):
    def config(self, client, *args):
        raw = subprocess.check_output([ADG,"connect",client,*args],text=True)
        if client == "codex":
            self.assertIn("[mcp_servers.adg]",raw)
            settings = json.loads(subprocess.check_output([ADG,"connect",client,*args,"--json"]))
            try:
                import tomllib
            except ImportError:
                pass
            else:
                self.assertEqual(tomllib.loads(raw),settings)
            return settings["mcp_servers"]["adg"]
        return json.loads(raw)["mcpServers"]["adg"]

    def test_generated_commands(self):
        with tempfile.TemporaryDirectory(prefix="adg test ") as d:
            path = Path(d)/"gradle.lockfile"
            path.write_text("org.test:a:1.0=runtime")
            for client in ["codex","claude","cursor","gemini","kiro"]:
                with self.subTest(client=client):
                    conf = self.config(client,"--audit",path)
                    self.assertEqual(Path(conf["command"]),ADG.resolve())
                    self.assertIn("--offline",conf["args"])
                    messages = [
                        (1,"initialize",dict(protocolVersion="2025-06-18", capabilities={},clientInfo=dict(name="test",version="1"))),
                        (None,"notifications/initialized",{}),
                        (2,"tools/call",dict(name="get_policy_decision",arguments={})),
                    ]
                    with subprocess.Popen([conf["command"],*conf["args"]],stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE,text=True,cwd=d) as proc:
                        try:
                            import select
                            for ident,method,params in messages:
                                msg = dict(jsonrpc="2.0",method=method,params=params)
                                if ident:
                                    msg["id"]=ident
                                proc.stdin.write(json.dumps(msg)+"\n")
                                proc.stdin.flush()
                                if ident:
                                    self.assertTrue(select.select([proc.stdout],[],[],5)[0])
                                    reply=json.loads(proc.stdout.readline())
                            data=json.loads(reply["result"]["content"][0]["text"])
                            self.assertEqual(data["versions"],[["org.test:a","1.0"]])
                            self.assertEqual(data["decision"],"UNKNOWN")
                            self.assertFalse(data["install_authorized"])
                            proc.stdin.close()
                            self.assertEqual(proc.wait(timeout=5),0)
                        finally:
                            if proc.poll() is None:
                                proc.kill()
            self.assertEqual(list(Path(d).iterdir()),[path])

    def test_python_and_rejections(self):
        with tempfile.TemporaryDirectory() as d:
            demo(Path(d))
            path = Path(d)/"review.json"
            self.assertIn("--lock",self.config("claude","--lock",path)["args"])
            for args in [[],["--lock",path,"--public"],["--audit",path,"--lock",path],["--audit",path]]:
                self.assertEqual(subprocess.run([ADG,"connect","cursor",*args],capture_output=True).returncode,2)


if __name__ == "__main__":
    unittest.main()
