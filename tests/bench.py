"""End-to-end offline latency including process launch, no network or install."""
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "examples"))
from fixtures import demo

with tempfile.TemporaryDirectory() as work:
    demo(Path(work))
    args = [root / "target/release/adg", "--json", "--offline", "--policy",
            root / "examples/demo.toml", "plan", Path(work) / "review.json"]
    samples = []
    fingerprints = set()
    for i in range(51):
        start = time.perf_counter_ns()
        run = subprocess.run(args, capture_output=True, timeout=10)
        ms = (time.perf_counter_ns() - start) / 1e6
        result = json.loads(run.stdout)
        assert run.returncode == 11 and result["decision"] == "BLOCK"
        fingerprints.add(result["graph"]["input_sha256"])
        if i:
            samples.append(ms)
    assert len(fingerprints) == 1
    samples.sort()
    print(platform.system(), platform.release(), platform.machine(), os.cpu_count(), "logical CPUs")
    print("50 warm runs after 1 warm-up")
    for p in (50, 95):
        print(f"p{p} {samples[math.ceil(len(samples)*p/100)-1]:.2f} ms")
