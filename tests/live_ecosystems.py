"""Opt-in OSV API contract checks. Only these fixed public coordinates are sent."""
import json
from pathlib import Path
import subprocess
import tempfile

ADG = Path(__file__).resolve().parents[1] / "target/debug/adg"
CASES = {
    "gradle.lockfile": ("Maven", "org.apache.commons:commons-lang3:3.12.0=compileClasspath"),
    "Gemfile.lock": ("RubyGems", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n"),
    "pnpm-lock.yaml": ("npm", "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.20: {}"),
    "Cargo.lock": ("crates.io", 'version=4\n[[package]]\nname="serde"\nversion="1.0.228"\nsource="registry+https://github.com/rust-lang/crates.io-index"'),
    "go.sum": ("Go","golang.org/x/text v0.3.7/go.mod h1:placeholder"),
    "composer.lock": ("Packagist",'{"packages":[{"name":"monolog/monolog","version":"3.5.0"}],"packages-dev":[]}'),
    "packages.lock.json": ("NuGet",'{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3"}}}}'),
}

with tempfile.TemporaryDirectory() as d:
    for file,(ecosystem,data) in CASES.items():
        Path(d,file).write_text(data)
        def review(mode):
            proc = subprocess.run([ADG,"audit",file,mode,"--cache",d,"--json"],cwd=d,
                                  capture_output=True,timeout=70)
            result = json.loads(proc.stdout)
            print(ecosystem,mode,result.get("decision"),flush=True)
            assert proc.returncode in (0,10,11) and result["ecosystem"]==ecosystem
            assert any(v.startswith("OSV retrieved ") for v in result["checks"].values())
            if ecosystem=="npm":
                assert result["findings"], "Expected advisory metadata for the historical lodash version"
            return result
        online = review("--public")
        replay = review("--offline")
        for key in ["checks","decision","findings","versions"]:
            assert online[key]==replay[key]
