"""Generate inert wheels for offline inventory tests. No package is installed."""
import base64
import hashlib
import json
import sys
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED, ZIP_STORED


def make(directory, name, paths, *, version="1.0", metadata="", contents=None, stored=False, corrupt=False, universal=False, platform=None, wheel_tags=None):
    dist = name.replace("-", "_")
    stem = f"{dist}-{version}"
    info = stem + ".dist-info"
    tag = "py2.py3" if universal else "py3"
    # `platform` is a full tag of a wheel with compiled files, as python-abi-platform.
    output = Path(directory) / (f"{stem}-{platform}.whl" if platform else f"{stem}-{tag}-none-any.whl")
    files = {path: b"# Inert ADG fixture\n" for path in paths}
    if contents:
        files.update(contents)
    files[info + "/METADATA"] = (
        f"Metadata-Version: 2.5\nName: {name}\nVersion: {version}\n{metadata}\n"
    ).encode()
    files[info + "/WHEEL"] = b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    if universal:
        files[info + "/WHEEL"] += b"Tag: py2-none-any\n"
    if platform:
        pythons, abis, systems = (part.split(".") for part in platform.split("-"))
        files[info + "/WHEEL"] = b"Wheel-Version: 1.0\nRoot-Is-Purelib: false\n" + "".join(
            f"Tag: {tag}\n" for tag in wheel_tags or (f"{p}-{a}-{s}" for p in pythons for a in abis for s in systems)).encode()
    rows = []
    for path, data in files.items():
        if path.endswith("/"):
            continue
        digest = hashlib.sha256(data).digest()
        value = base64.urlsafe_b64encode(digest).decode().rstrip("=")
        rows.append(f"{path},sha256={value},{len(data)}\n")
    files[info + "/RECORD"] = ("".join(rows) + info + "/RECORD,,\n").encode()
    if corrupt:
        files[next(iter(files))] = b"# Changed after recording\n"
    with ZipFile(output, "x") as archive:
        for path, data in files.items():
            member = ZipInfo(path)
            member.compress_type = ZIP_STORED if stored else ZIP_DEFLATED
            member.external_attr = 0o40755 << 16 | 0x10 if path.endswith("/") else 0o100644 << 16
            archive.writestr(member, data)
    return output


def demo(directory, *, stored=False):
    directory.mkdir(exist_ok=True)
    make(directory, "demo-sdk", ["demo_sdk/__init__.py"], stored=stored, metadata="Import-Name: demo_sdk\n")
    helper = make(directory, "demo-helper", ["demo_sdk/helper.py"], stored=stored)
    app = make(directory, "sample-app", ["sample_app.py"], stored=stored, metadata="Requires-Dist: demo-helper==1.0\n")
    lock = {"schema_version": 1, "roots": ["sample-app==1.0"], "wheels": [
        {"filename": f.name, "sha256": hashlib.sha256(f.read_bytes()).hexdigest()}
        for f in (app, helper)
    ]}
    with (directory / "review.json").open("x") as output:
        json.dump(lock, output, indent=2)
    make(directory, "part-one", ["demo_shared/one.py"], stored=True)
    make(directory, "part-two", ["demo_shared/two.py"], stored=stored)


if __name__ == "__main__":
    demo(Path(sys.argv[1]))
