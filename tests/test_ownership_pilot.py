"""The default test path runs the scanner alone, never a package manager."""
import json
import tempfile
import unittest
from pathlib import Path

from ownership_pilot import ADG, CASES, compare, environment, fixture, invoke


class OwnershipPilot(unittest.TestCase):
    def test_matrix_and_controls(self):
        cases = compare(ADG)["cases"]
        self.assertEqual(set(cases), set(CASES))
        for case, item in cases.items():
            self.assertEqual(set(item["results"]), {"adg"})
            self.assertEqual(item["actual"] == item["locked"], case != "changed-bytes")
        for case in ("missing-evidence", "stale-evidence", "changed-bytes"):
            self.assertEqual(cases[case]["locked"], cases["owner"]["locked"])
        a, b = [cases["helper-" + k]["actual"] for k in ("inside", "outside")]
        self.assertEqual(set(a), set(b))
        self.assertEqual([n for n in a if a[n] != b[n]], ["pilot_helper-1.0-py3-none-any.whl"])

    def test_protection_depends_on_configured_policy(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            fixture(root, "helper-inside")
            env = environment(root / "home")
            for args, expected in (([], 0), (["--policy", "policy.toml"], 11)):
                proc, _ = invoke([ADG, "--json", "--offline", "--cache", "cache",
                                  *args, "plan", "wheels/review.json"], root, env)
                self.assertEqual(proc.returncode, expected, proc.stderr)
                data = json.loads(proc.stdout)
                self.assertFalse(data["install_authorized"])
                self.assertEqual(data["graph"]["edges"]["pilot-app==1.0"], ["pilot-helper==1.0"])
                helper = next(w for w in data["wheels"] if w["name"] == "pilot-helper")
                self.assertIn("pilot_sdk/fees.py", helper["files"])
                self.assertEqual(helper["declared"], [])
                if expected == 11:
                    reason = next(f for f in data["findings"] if f["rule"] == "import.reserved")
                    self.assertIn("pilot-sdk", reason["evidence"])
                    self.assertEqual(reason["subject"], "pilot-helper")

    def test_fixture_is_reproducible(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            self.assertEqual(fixture(Path(a), "helper-inside"), fixture(Path(b), "helper-inside"))


if __name__ == "__main__":
    unittest.main()
