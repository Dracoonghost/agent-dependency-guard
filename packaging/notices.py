"""Collect notice files from the exact registry archives used for a local CLI build."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import json
import sys
import tarfile
import tomllib


# Archive identities reviewed for this release. An upstream revision by
# itself never transfers copyright text between unrelated distributions.
WASM = "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"
WASM_REV = "76927bf4bdbddf4b15f835c5eddfffbdfe3bdbd5"
YARA_REV = "ae2d36586f36726d268d634437ec23c701d941f2"
REVIEWED = {
    "wasm-encoder 0.245.1": (WASM, WASM_REV, "3f9dca005e69bf015e45577e415b9af8c67e8ee3c0e38b5b0add5aa92581ed5c"),
    "wasmparser 0.245.1": (WASM, WASM_REV, "4f08c9adee0428b7bddf3890fc27e015ac4b761cc608c822667102b8bfd6995e"),
    "ascii_tree 0.1.1": ("MIT", None, "ca6c635b3aa665c649ad1415f1573c85957dfa47690ec27aebe7ec17efe3c643"),
    "tree-sitter-typescript 0.23.2": ("MIT", "f975a621f4e7f532fe322e13c4f79495e0a7b2e7",
                                    "6c5f76ed8d947a75cc446d5fccd8b602ebf0cde64ccf2ffa434d873d7a575eff"),
    "yara-x 1.25.0": ("BSD-3-Clause", YARA_REV, "d30e5eb248d64f2aa48286bfdcfeca2510d090c57ee9a874c80165cbce9289a6"),
    "yara-x-macros 1.25.0": ("BSD-3-Clause", YARA_REV, "f2bbe5ddd052a7ce3e7a0bac5a1c9a3c8beaa04ba9baeedba6386fc2e54a4306"),
    "yara-x-parser 1.25.0": ("BSD-3-Clause", YARA_REV, "39705c70c5ceb95672f2da41666d6b47bce5b774ac93f67aa105ce6ac3ca2ce7"),
}

# Whole-file digests for the upstream texts. The three repositories with
# revision metadata use the root license at that exact registry revision.
LICENSES = Path(__file__).resolve().parent / "licenses"
SOURCES = {
    WASM: ("wasm-tools-Apache-2.0.txt",
           "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2",
           "https://github.com/bytecodealliance/wasm-tools/blob/{rev}/LICENSE-APACHE"),
    "BSD-3-Clause": ("yara-x-BSD-3-Clause.txt",
                     "fdf05444c9178e662fa28810d94a1fa6ec32d7be798241c98094213317265880",
                     "https://github.com/VirusTotal/yara-x/blob/{rev}/LICENSE"),
    "tree-sitter-typescript": ("tree-sitter-typescript-MIT.txt",
                               "49bf33cf78ef5897e4e161ce1517df7de1ae5042a65b6bcfd44401e0fc606559",
                               "https://github.com/tree-sitter/tree-sitter-typescript/blob/{rev}/LICENSE"),
    "ascii_tree": ("SPDX-MIT.txt",
                   "b05785f9f18e6716bab63424b11454513b9943a222595b70411009202fc592b5",
                   "https://github.com/spdx/license-list-data/blob/v3.27.0/text/MIT.txt"),
}


def supplement(pkg, revision, checksum, sections, refs):
    label = pkg["name"] + " " + pkg["version"]
    expression = pkg["license"]
    if REVIEWED.get(label) != (expression, revision, checksum):
        return False
    filename, digest, url = SOURCES[pkg["name"] if expression == "MIT" else expression]
    path = LICENSES / filename
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 100_000:
        raise ValueError("Missing or invalid upstream terms for " + label)
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Changed upstream terms for " + label)
    data = raw.decode("utf-8")
    if pkg["name"] == "ascii_tree":
        # No separate notice in the published crate or its archived Git
        # tree. Preserve the manifest's credit without inventing a copyright
        # year or claiming that SPDX's template was supplied by the author.
        if pkg["authors"] != ["d.maetzke@bpressure.net"]:
            raise ValueError("Unexpected manifest author for " + label)
        data = data.replace("Copyright (c) <year> <copyright holders>",
                            "ascii_tree 0.1.1\nAuthor as listed in Cargo.toml: " + pkg["authors"][0])
        refs.append("MIT declared in https://crates.io/crates/ascii_tree/0.1.1")
        refs.append("Matching source https://archive.softwareheritage.org/swh:1:rev:"
                    "5e6a75f58115267d3d664fef92c3f992d2299b82")
        refs.append("Manifest credit with standard MIT terms from SPDX")
    elif expression == WASM:
        refs.append("Apache-2.0 option selected")
    number = sections.setdefault(data, len(sections) + 1)
    refs.append(url.format(rev=revision) + f" [{number}]")
    return True


def output(*args):
    return subprocess.check_output(args, text=True)


def metadata():
    compiler = output("rustc", "-vV")
    host = next(line.split()[1] for line in compiler.splitlines() if line.startswith("host:"))
    graph = json.loads(output("cargo", "metadata", "--offline", "--locked",
                              "--format-version", "1", "--features", "mcp",
                              "--filter-platform", host))
    return host, sorted(graph["packages"], key=lambda p: (p["name"], p["version"]))


def collect(pkg, checksum):
    # Use the compressed archive named by Cargo, not a recursive search of the workspace.
    root = Path(pkg["manifest_path"]).parent
    expected = pkg["name"] + "-" + pkg["version"]
    if root.name != expected or root.parent.parent.name != "src":
        raise ValueError("Unexpected registry layout for " + expected)
    path = root.parents[2] / "cache" / root.parent.name / (expected + ".crate")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != checksum:
            raise ValueError("Registry archive checksum mismatch for " + expected)
        stream.seek(0)
        manifest_seen = False
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            for member in archive:
                path = Path(member.name)
                if path.is_absolute() or not path.parts or path.parts[0] != expected or ".." in path.parts:
                    raise ValueError("Invalid archive path in " + expected)
                if not member.isfile():
                    continue
                if path.parts[1:] == ("Cargo.toml",):
                    if manifest_seen or member.size > 2_000_000:
                        raise ValueError("Invalid registry manifest for " + expected)
                    manifest = tomllib.loads(archive.extractfile(member).read().decode("utf-8"))["package"]
                    for key in ("name", "version", "license", "repository", "authors"):
                        if manifest.get(key, [] if key == "authors" else None) != pkg[key]:
                            raise ValueError("Unverified registry metadata for " + expected)
                    manifest_seen = True
                    continue
                if path.name == ".cargo_vcs_info.json" and len(path.parts) == 2 and member.size < 4096:
                    revision = json.load(archive.extractfile(member)).get("git", {}).get("sha1")
                    if revision and re.fullmatch(r"[0-9a-f]{40}", revision):
                        yield None, revision
                    continue
                if not re.fullmatch(r"(LICENSE|LICENCE|COPYRIGHT|COPYING|NOTICES?|UNLICENSE)([-_.][\w.-]+)?",
                                    path.name, re.IGNORECASE) or path.suffix == ".rs":
                    continue
                if member.size > 2_000_000:
                    raise ValueError("Oversized notice in " + expected)
                data = archive.extractfile(member).read().decode("utf-8-sig")
                if not data.strip() or "\x00" in data:
                    raise ValueError("Unreadable notice in " + expected)
                yield path.relative_to(expected), data
        if not manifest_seen:
            raise ValueError("Missing registry manifest for " + expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local-review", action="store_true",
                        help="Emit an incomplete inventory for local testing only")
    args = parser.parse_args()
    host, packages = metadata()
    locked = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))
    sums = {(p["name"], p["version"]): p["checksum"] for p in locked["package"] if "checksum" in p}
    sections = {}
    inventory = []
    missing = []
    same_revision = {}
    pending = []
    for pkg in packages:
        if pkg["source"] is None and pkg["name"] == "agent-dependency-guard":
            continue
        if pkg["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError("Unexpected dependency source")
        name, version = pkg["name"], pkg["version"]
        label = f"{name} {version}"
        expression = pkg["license"] or "See package license file"
        refs = []
        top_level = False
        revision = None
        for path, data in collect(pkg, sums[name, version]):
            if path is None:
                revision = data
                continue
            if len(path.parts) == 1:
                top_level |= bool(re.match(r"(LICEN[CS]E|COPYING|UNLICENSE)\b", path.name, re.I))
            number = sections.setdefault(data, len(sections) + 1)
            refs.append(f"{path} [{number}]")
        if revision and top_level and name in {"wasmtime", "cranelift-codegen"}:
            same_revision[revision, expression] = (label, refs)
        pending.append((pkg, label, expression, top_level, revision, refs))
    for pkg, label, expression, top_level, revision, refs in pending:
        if not top_level:
            shared = same_revision.get((revision, expression))
            if shared:
                owner, notices = shared
                refs.extend([f"Same upstream revision and license as {owner}", *notices])
            elif not supplement(pkg, revision, sums[pkg["name"], pkg["version"]], sections, refs):
                missing.append(label + " · " + expression)
        inventory.append(f"{label} · {expression} · " + ", ".join(refs or ["See upstream package"]))
    if missing:
        print("LOCAL REVIEW ONLY · INCOMPLETE ATTRIBUTIONS · DO NOT DISTRIBUTE")
    print("Agent Dependency Guard · Third-party notices")
    print(f"Target {host} · CLI with MCP · {len(inventory)} locked registry packages")
    print("Includes build dependencies and nested notices. Identical texts share a section.")
    print("See Cargo.lock for archive digests and LICENSE for the project terms.\n")
    print("\n".join(inventory))
    if missing:
        print("\nOriginal notices still required for these packages.")
        print("Check their upstream attributions before distribution.\n")
        print("\n".join(missing))
        print(f"Attribution review required for {len(missing)} packages.", file=sys.stderr)
        for item in missing:
            print("  " + item, file=sys.stderr)
    for data, number in sections.items():
        print(f"\n\n[{number}]\n")
        print(data)
    if missing and not args.local_review:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
