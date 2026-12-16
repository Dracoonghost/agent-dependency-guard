"""Local, synthetic comparison. External package managers are opt-in.

Only generates comment-only wheels. Never accepts user wheels, URLs, projects
or policies. The temporary install targets never enter Python's import path.
"""
import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from zipfile import ZipFile

from test_workspace import ADG, ROOT, evidence

sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make

POLICY = """schema_version = 1
require_advisories = true
max_age_seconds = 86400
shared = ["pilot_shared"]
[owners]
pilot_sdk = "pilot-sdk"
"""
# Expected scanner results are set before invoking any tool. Both helper
# scenarios start from the same dependency graph. Only the provided path changes.
CASES = {
    "owner": ("ALLOW", None),
    "helper-outside": ("ALLOW", None),
    "helper-inside": ("BLOCK", "import.reserved"),
    "shared": ("ALLOW", None),
    "missing-evidence": ("UNKNOWN", "advisory.unavailable"),
    "stale-evidence": ("UNKNOWN", "advisory.stale"),
    "changed-bytes": ("BLOCK", "lock.hash"),
    "review": ("REVIEW", "import.declaration"),
}
CODES = {"ALLOW": 0, "REVIEW": 10, "BLOCK": 11, "UNKNOWN": 12}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fixture(folder, case):
    """Create a frozen lock and an equivalent fully pinned requirements file."""
    if case not in CASES:
        raise ValueError(case)
    wheels = folder / "wheels"
    wheels.mkdir()
    cache = folder / "cache"
    cache.mkdir(mode=0o700)
    (folder / "policy.toml").write_text(POLICY)
    roots = []
    locked = []
    pins = []

    def add(name, path, metadata="", direct=True):
        wheel = make(wheels, name, [path], metadata=metadata, stored=True)
        pin = name + "==1.0"
        digest = sha(wheel.read_bytes())
        if direct:
            roots.append(pin)
        locked.append(dict(filename=wheel.name, sha256=digest))
        pins.append(f"{pin} --hash=sha256:{digest}")
        if case != "missing-evidence":
            evidence(cache, "advisories:" + pin, {"vulns": []},
                     age=86401 if case == "stale-evidence" else 0)
        return wheel

    if case.startswith("helper-"):
        add("pilot-app", "pilot_app.py", "Requires-Dist: pilot-helper==1.0\n")
        path = "pilot_sdk/fees.py" if case == "helper-inside" else "pilot_helper/fees.py"
        add("pilot-helper", path, direct=False)
    elif case == "shared":
        for part in ("one", "two"):
            add("pilot-" + part, f"pilot_shared/{part}.py", "Import-Namespace: pilot_shared\n")
    else:
        claim = "something_else" if case == "review" else "pilot_sdk"
        wheel = add("pilot-sdk", "pilot_sdk/fees.py", f"Import-Name: {claim}\n")
        if case == "changed-bytes":
            wheel.unlink()
            make(wheels, "pilot-sdk", ["pilot_sdk/updated.py"], metadata="Import-Name: pilot_sdk\n", stored=True)

    lock = dict(schema_version=1, roots=roots, wheels=locked,
                target=dict(python_full_version=platform.python_version(), sys_platform=sys.platform))
    (wheels / "review.json").write_text(json.dumps(lock, sort_keys=True))
    (folder / "requirements.txt").write_text("\n".join(pins) + "\n")
    payload = {}
    actual = {}
    for file in sorted(wheels.glob("*.whl")):
        actual[file.name] = sha(file.read_bytes())
        with ZipFile(file) as archive:
            for entry in archive.namelist():
                if entry.endswith(".py"):
                    data = archive.read(entry)
                    if data != b"# Inert ADG fixture\n" or entry in payload:
                        raise ValueError("Unexpected fixture contents")
                    payload[entry] = data
    return dict(locked={a["filename"]: a["sha256"] for a in locked}, actual=actual), payload


def environment(home):
    home.mkdir()
    return dict(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
                TMPDIR=str(home), PATH="/usr/bin:/bin", PIP_CONFIG_FILE=os.devnull,
                PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INDEX="1",
                UV_OFFLINE="1", UV_PYTHON_DOWNLOADS="never",
                PMG_DISABLE_TELEMETRY="true", PMG_DISABLE_UPDATE_CHECK="true",
                LANG="C", LC_ALL="C")


def invoke(cmd, folder, env):
    start = time.perf_counter()
    result = subprocess.run(cmd, cwd=folder, env=env, text=True, capture_output=True,
                            timeout=40, stdin=subprocess.DEVNULL)
    return result, round((time.perf_counter() - start) * 1000, 2)


def scan(folder, case, executable):
    cmd = [executable, "--offline", "--json", "--policy", "policy.toml",
           "--cache", "cache", "plan", "wheels/review.json"]
    env = environment(folder / "adg-home")
    env["PATH"] = ""
    result, ms = invoke(cmd, folder, env)
    data = json.loads(result.stdout)
    rules = [finding["rule"] for finding in data["findings"]]
    decision, rule = CASES[case]
    if (result.returncode != CODES[decision] or data.get("decision") != decision
            or data.get("install_authorized") is not False or (rule and rule not in rules)
            or (decision == "ALLOW" and data["checks"]["graph"] != "traversed")):
        raise RuntimeError(f"{case}: unexpected scanner outcome {result.returncode}, {rules}")
    if {w["filename"]: w["sha256"] for w in data["wheels"]} != (
            {} if case == "changed-bytes" else {
                p.name: sha(p.read_bytes()) for p in (folder / "wheels").glob("*.whl")
            }):
        raise RuntimeError(f"{case}: unexpected wheel inventory")
    return dict(outcome=decision, rules=rules, elapsed_ms=ms, exit=result.returncode,
                install_authorized=False, target_files=None)


def manager(folder, name, binary, pip, payload):
    home = folder / (name + "-home")
    env = environment(home)
    target = home / "target"
    target.mkdir()
    args = ["--no-index", "--find-links", str(folder / "wheels"),
            "--only-binary=:all:", "--require-hashes", "--target", str(target),
            "-r", str(folder / "requirements.txt")]
    if name == "uv":
        cmd = [binary, "--offline", "--no-cache", "--no-config", "--no-python-downloads",
               "pip", "install", "--python", sys.executable, *args]
    else:
        cmd = [pip]
        if name == "pmg":
            env["PATH"] = str(pip.parent) + os.pathsep + env["PATH"]
            # Never install shims or change shell configuration. Refuse a PMG
            # setup where either background network feature is still enabled.
            config = home / ("Library/Application Support" if sys.platform == "darwin" else ".config") / "safedep/pmg"
            config.mkdir(parents=True)
            (config / "config.yml").write_text("disable_telemetry: true\ndisable_update_check: true\n")
            del env["PMG_DISABLE_TELEMETRY"], env["PMG_DISABLE_UPDATE_CHECK"]
            for key in ("disable_telemetry", "disable_update_check"):
                check, _ = invoke([binary, "config", "get", key], folder, env)
                if check.returncode or check.stdout.strip() != "true":
                    return dict(outcome="UNTESTED", reason="PMG configuration unavailable")
            cmd = [binary, "pip3"]
        cmd += ["install", "--disable-pip-version-check", "--no-cache-dir", "--no-compile",
                "--ignore-installed", *args]
    result, ms = invoke(cmd, folder, env)
    files = [p for p in target.rglob("*") if p.is_file()]
    installed = {p.relative_to(target).as_posix(): p.read_bytes()
                 for p in files if p.suffix == ".py"}
    log = (result.stderr + result.stdout).lower()
    if result.returncode == 0 and installed == payload:
        outcome = "WROTE"
    elif any(p != target / ".lock" for p in files):
        outcome = "UNEXPECTED_WRITE"
    elif result.returncode and any(s in log for s in (
            "do not match the hashes", "hash mismatch", "does not match the hash")):
        outcome = "HASH_REJECTED"
    elif "operation not permitted" in log or "permission denied" in log:
        outcome = "ENVIRONMENT_ERROR"
    else:
        outcome = "INCONCLUSIVE"
    return dict(outcome=outcome, exit=result.returncode, elapsed_ms=ms, target_files=len(files),
                modules=sorted(installed), lock_marker=(target / ".lock").exists())


def fingerprints(folder):
    return {str(p.relative_to(folder)): sha(p.read_bytes()) for p in folder.rglob("*")
            if p.is_file() and not p.relative_to(folder).parts[0].endswith("-home")}


def compare(adg, pip=None, uv=None, pmg=None):
    tools = {"adg": adg, "pip": pip, "uv": uv, "pmg": pmg}
    if pmg and (not pip or pip.name != "pip3"):
        raise ValueError("PMG requires --pip pointing to a trusted pip3 executable")
    with tempfile.TemporaryDirectory(prefix="adg-pilot-") as root:
        folder = Path(root).resolve()
        versions = {}
        for name, exe in tools.items():
            if not exe:
                continue
            env = environment(folder / (name + "-version"))
            proc, _ = invoke([exe, "version" if name == "pmg" else "--version"], folder, env)
            proc.check_returncode()
            version = proc.stdout.split("Version: ")[1].splitlines()[0] if name == "pmg" else proc.stdout.split()[1]
            versions[name] = version
        result = dict(versions=versions, platform=sys.platform, architecture=platform.machine(),
                      python=platform.python_version(), policy_sha256=sha(POLICY.encode()), cases={})
        for case in CASES:
            trial = folder / case
            trial.mkdir()
            inputs, payload = fixture(trial, case)
            original = fingerprints(trial)
            inputs["results"] = {"adg": scan(trial, case, adg)}
            if fingerprints(trial) != original:
                raise RuntimeError("ADG changed an input")
            for name in ("pip", "uv", "pmg"):
                if tools[name]:
                    inputs["results"][name] = manager(trial, name, tools[name], pip, payload)
                    if fingerprints(trial) != original:
                        raise RuntimeError("A comparison tool changed a fixture")
            result["cases"][case] = inputs
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adg", type=Path, default=ADG)
    for tool in ("pip", "uv", "pmg"):
        parser.add_argument("--" + tool, type=Path, help="Absolute path to trusted " + tool)
    opts = parser.parse_args()
    if any(exe and not exe.is_absolute() for exe in vars(opts).values()):
        parser.error("Use absolute executable paths")
    print(json.dumps(compare(**vars(opts)), indent=2))
