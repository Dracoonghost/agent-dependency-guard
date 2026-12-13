"""Measure ADG inventory compatibility against a pinned, local-only corpus."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
ADG = Path(os.environ.get("ADG", ROOT / "target/debug/adg")).resolve()
MANIFEST = ROOT / "tests/corpus.sha256"


def main(directory):
    counts = {"complete": 0, "partial": 0, "unparsed": 0}
    for line in MANIFEST.read_text().splitlines():
        expected, name = line.split()
        file = directory / name
        if not file.is_file() or file.is_symlink() or file.stat().st_size > 10*1024*1024:
            raise SystemExit(f"Missing or invalid local fixture: {name}")
        if hashlib.sha256(file.read_bytes()).hexdigest() != expected:
            raise SystemExit(f"Digest mismatch: {name}")
        result = subprocess.run([ADG, "--offline", "--json", "inspect", file],
                                capture_output=True, timeout=20)
        report = json.loads(result.stdout)
        if result.returncode != 12 or report["install_authorized"]:
            raise SystemExit(f"Unexpected decision for {name}")
        gaps = [f["rule"] for f in report["findings"] if f["rule"] != "advisory.missing"]
        status = "unparsed" if not report["wheels"] else "partial" if gaps else "complete"
        counts[status] += 1
        print(name, status, *gaps)
    print(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
