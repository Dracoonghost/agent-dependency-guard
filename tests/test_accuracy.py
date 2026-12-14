"""Matched ownership controls. Measures one policy rule, not malware detection."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from test_cli import ADG, POLICY, make


class Ownership(unittest.TestCase):
    def test_matched_controls(self):
        errors = []
        total = 0
        with tempfile.TemporaryDirectory() as tmp:
            for i in range(25):
                for purelib in (True, False):
                    for owner in (True, False):
                        name = "demo-sdk" if owner else f"helper-{i}"
                        prefix = name.replace("-", "_") + "-1.0.data/purelib/" if purelib else ""
                        wheel = make(Path(tmp), name, [prefix + f"demo_sdk/module_{i}.py"])
                        proc = subprocess.run(
                            [ADG, "--offline", "--json", "--policy", POLICY, "inspect", wheel],
                            capture_output=True, timeout=10)
                        wheel.unlink()
                        data = json.loads(proc.stdout)
                        self.assertFalse(data["install_authorized"])
                        blocked = any(f["rule"] == "import.reserved" and f["decision"] == "BLOCK"
                                      for f in data["findings"])
                        total += 1
                        if blocked == owner or proc.returncode != (0 if owner else 11):
                            errors.append((name, purelib, i, data["decision"]))
        self.assertEqual(total, 100)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
