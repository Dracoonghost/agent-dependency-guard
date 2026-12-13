"""Exercise a real stdio handshake without an agent account."""
import json
from pathlib import Path
import subprocess
import select
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples"))
from fixtures import demo


class Protocol(unittest.TestCase):
    def test_review(self):
        with tempfile.TemporaryDirectory() as d:
            demo(Path(d))
            args = [ROOT / "target/debug/adg", "--policy", ROOT / "examples/demo.toml"]
            lock = Path(d) / "review.json"
            cli = subprocess.run([*args, "--json", "plan", lock], capture_output=True, timeout=5)
            self.assertEqual(cli.returncode, 11)
            expected = json.loads(cli.stdout)
            messages = [
                (1, "initialize", {"protocolVersion":"2025-06-18", "capabilities":{},
                                   "clientInfo":{"name":"test","version":"1"}}),
                (None, "notifications/initialized", {}),
                (2, "tools/list", {}),
                (3, "tools/call", {"name":"get_policy_decision","arguments":{}}),
                (4, "tools/call", {"name":"get_policy_decision","arguments":{"path":"other"}}),
                (5, "tools/call", {"name":"install","arguments":{}}),
            ]
            replies = {}
            with subprocess.Popen([*args, "serve", "--lock", lock], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True) as proc:
                try:
                    for ident, method, params in messages:
                        msg = dict(jsonrpc="2.0", method=method, params=params)
                        if ident:
                            msg["id"] = ident
                        proc.stdin.write(json.dumps(msg) + "\n")
                        proc.stdin.flush()
                        if ident:
                            self.assertTrue(select.select([proc.stdout], [], [], 5)[0])
                            reply = json.loads(proc.stdout.readline())
                            self.assertEqual(reply["id"], ident)
                            replies[ident] = reply
                    proc.stdin.close()
                    self.assertEqual(proc.wait(timeout=5), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
            self.assertEqual([t["name"] for t in replies[2]["result"]["tools"]], ["get_policy_decision"])
            report = json.loads(replies[3]["result"]["content"][0]["text"])
            for field in ["decision","policy_sha256","findings","install_authorized"]:
                self.assertEqual(report[field],expected[field])
            for i in (4,5):
                self.assertTrue("error" in replies[i] or replies[i]["result"].get("isError"))


if __name__ == "__main__":
    unittest.main()
