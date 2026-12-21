"""Live contract test. Explicitly invoked, one fixed public package, no install."""
import json
from pathlib import Path
import subprocess
import tempfile

ADG = Path(__file__).resolve().parents[1] / "target/debug/adg"
PIN = "six==1.17.0"
DIGEST = "4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274"


def check(cache, mode):
    result = subprocess.run(
        [ADG, "--json", mode, "--cache", cache, "scan", PIN],
        cwd=cache, text=True, capture_output=True, timeout=90,
    )
    report = json.loads(result.stdout)
    print(mode, report.get("decision"), report.get("checks"),
          [f["rule"] for f in report.get("findings", [])], flush=True)
    assert result.returncode in (0, 10), "Public evidence incomplete or blocked"
    assert report["install_authorized"] is False
    assert report["checks"]["advisories:" + PIN].startswith("OSV retrieved")
    assert report["checks"]["pypi:six"].startswith("retrieved")
    assert len(report["wheels"]) == 1
    assert report["wheels"][0]["sha256"] == DIGEST
    return report


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        live = check(directory, "--public")
        replay = check(directory, "--offline")
        for field in ("wheels", "checks", "findings", "decision"):
            assert live[field] == replay[field], field

        result = subprocess.run([ADG, "--offline", "--json", "--cache", directory,
                                 "request", "six", "1.17.0"], capture_output=True, text=True, timeout=15)
        one = json.loads(result.stdout)
        assert one["decision"] == live["decision"]
        assert one["artifact_sha256"] == DIGEST and not one["install_authorized"]

        # Validate the project adapter against the same live evidence without
        # disclosing any local project inputs or making another network request.
        Path(directory, "requirements.txt").write_text(f"{PIN} --hash=sha256:{DIGEST}\n")
        review = subprocess.run([ADG, "--json", "--offline", "--cache", directory, "scan", "."],
                                cwd=directory, capture_output=True, text=True, timeout=15)
        project = json.loads(review.stdout)
        assert project["decision"] == live["decision"]
        assert project["wheels"] == live["wheels"]
        assert project["project"]["packages"]["six"]["hashes"] == [DIGEST]
