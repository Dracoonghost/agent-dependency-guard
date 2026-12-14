"""Disposable GitHub Linux runner only. No third-party dependency is installed."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile
from test_workspace import ADG, ROOT, evidence

sys.path.insert(0, str(ROOT / "examples"))
from fixtures import make

# Run this fixed probe as a separate, unprivileged user. It only touches test paths.
PROBE = r"""
from pathlib import Path
import os, socket, sys
from importlib.machinery import PathFinder
vault, receipt, tree, workspace = map(Path,sys.argv[1:])
assert os.getuid()!=0
assert {name for _,name in socket.if_nameindex()} <= {"lo"}
for path in [vault / "policy.toml", receipt / "approval.json",vault / "review.json"]:
    try:
        path.read_bytes()
    except PermissionError:
        pass
    else:
        raise AssertionError("private authority readable")
for path in [vault / "policy.toml", receipt / "approval.json",vault / "new",
             tree / "sample.py",tree / "extra.py"]:
    try:
        with path.open("ab"):
            pass
    except PermissionError:
        pass
    else:
        raise AssertionError("protected path writable")
assert PathFinder.find_spec("sample",[str(tree)]).origin==str(tree / "sample.py")
assert (tree / "sample.py").read_bytes()==b"# Inert ADG fixture\n"
(workspace / "hello.py").write_text("# normal development works")
"""

def isolated(uid,gid,*cmd):
    # Only system tools create the namespace and drop privileges. No project code as root.
    return subprocess.check_output([
        "sudo","-n","/usr/bin/unshare","--net","--",
        "/usr/bin/setpriv",f"--reuid={uid}",f"--regid={gid}","--clear-groups",
        "--no-new-privs","--bounding-set=-all","/usr/bin/env","-i","PATH=/usr/bin:/bin",*cmd
    ],timeout=30,cwd="/tmp",text=True)

def verify():
    if sys.platform!="linux" or os.geteuid()==0 or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("For an ephemeral Linux Actions worker only")
    guest=pwd.getpwnam("nobody")
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        root=Path(d)
        vault=root/"vault"
        vault.mkdir(mode=0o700)
        cache=vault/"cache"
        cache.mkdir(mode=0o700)
        (vault/"policy.toml").write_bytes((ROOT/"examples/default.toml").read_bytes())
        wheel=make(vault,"sample",["sample.py"])
        evidence(cache,"advisories:sample==1.0",{})
        lock=dict(schema_version=1,roots=["sample==1.0"],
                  target=dict(python_full_version=".".join(map(str,sys.version_info[:3])),sys_platform="linux"),
                  wheels=[dict(filename=wheel.name,sha256=hashlib.sha256(wheel.read_bytes()).hexdigest())])
        (vault/"review.json").write_text(json.dumps(lock))
        def operator(*args):
            return json.loads(isolated(os.getuid(),os.getgid(),ADG,"stage","--vault",vault,*args))
        review=operator("review")
        # Independent fixture expectations, never automatically approve real inputs.
        with ZipFile(wheel) as z:
            expected={n:hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist()}
        assert review["files"]==expected and review["report"]["decision"]=="ALLOW"
        token=operator("approve",review["plan"])["receipt"]
        receipt=vault/token
        assert operator("prepare",token)["outcome"]=="verified-inactive"
        assert operator("verify",token)["outcome"]=="rechecked-inactive"
        tree=root/"site-packages"
        shutil.copytree(receipt/"tree",tree)
        assert {str(p.relative_to(tree)):hashlib.sha256(p.read_bytes()).hexdigest()
                for p in tree.rglob("*") if p.is_file()}==expected
        for p in tree.rglob("*"):
            p.chmod(0o555 if p.is_dir() else 0o444)
        tree.chmod(0o555)
        workspace=root/"workspace"
        workspace.mkdir()
        # The guest owns only the throwaway project. The runner owns its parent.
        subprocess.run(["sudo","-n","/usr/bin/chown",f"{guest.pw_uid}:{guest.pw_gid}",workspace],check=True)
        root.chmod(0o711)
        try:
            isolated(guest.pw_uid,guest.pw_gid,"/usr/bin/python3","-I","-B","-S","-c",
                     PROBE,vault,receipt,tree,workspace)
            assert (workspace/"hello.py").exists()
            print("PASS: independent file inventory, isolated guest, private vault, read-only tree and writable project")
        finally:
            subprocess.run(["sudo","-n","/usr/bin/chown",f"{os.getuid()}:{os.getgid()}",workspace],check=True)
            tree.chmod(0o700)
            for p in tree.rglob("*"):
                if p.is_dir():
                    p.chmod(0o700)

if __name__=="__main__":
    verify()
