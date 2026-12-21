"""Offline tests for notice inventory and release gating. No Cargo cache required."""
from contextlib import redirect_stdout, redirect_stderr
import hashlib
from io import BytesIO, StringIO
import importlib.util
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "packaging" / "notices.py"
spec = importlib.util.spec_from_file_location("notices", SCRIPT)
notices = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notices)


class NoticeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.archive = base / "cache/index/sample-1.crate"
        self.archive.parent.mkdir(parents=True)
        self.pkg = dict(name="sample", version="1", authors=[], license="MIT", repository=None,
                        source="registry+https://github.com/rust-lang/crates.io-index",
                        manifest_path=str(base / "src/index/sample-1/Cargo.toml"))

    def make(self, *files):
        with tarfile.open(self.archive, "w:gz") as archive:
            for name in ("Cargo.toml", *files):
                raw = (b'[package]\nname="sample"\nversion="1"\nlicense="MIT"\n'
                       if name == "Cargo.toml" else b"Local notice fixture\n")
                member = tarfile.TarInfo("sample-1/" + name)
                member.size = len(raw)
                archive.addfile(member, BytesIO(raw))
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def inventory(self, checksum, local=False):
        lock = f'[[package]]\nname="sample"\nversion="1"\nchecksum="{checksum}"'
        argv = ["notices.py"] + (["--local-review"] if local else [])
        with patch.object(notices, "metadata", return_value=("demo", [self.pkg])), \
             patch.object(Path, "read_text", return_value=lock), patch.object(sys, "argv", argv), \
             redirect_stdout(StringIO()) as result, redirect_stderr(StringIO()):
            notices.main()
            return result.getvalue()

    def test_nested_or_notice_alone_cannot_clear_release_gate(self):
        checksum = self.make("parts/LICENSE", "NOTICE")
        with self.assertRaises(SystemExit) as error:
            self.inventory(checksum)
        self.assertEqual(error.exception.code, 2)
        review = self.inventory(checksum, local=True)
        self.assertIn("DO NOT DISTRIBUTE", review)
        self.assertIn("parts/LICENSE", review)
        self.assertIn("NOTICE [", review)

    def test_license_and_integrity(self):
        checksum = self.make("LICENSE-MIT")
        self.assertNotIn("INCOMPLETE", self.inventory(checksum))
        with self.assertRaises(ValueError):
            self.inventory("0" * 64, local=True)
        self.pkg["license"] = "BSD-3-Clause"
        with self.assertRaises(ValueError):
            self.inventory(checksum, local=True)

    def test_supplement_binds_archive_and_terms(self):
        pkg = dict(self.pkg, name="wasmparser", version="0.245.1", license=notices.WASM)
        _, revision, digest = notices.REVIEWED["wasmparser 0.245.1"]
        for rev, code in [(revision, "0" * 64), (None, digest)]:
            self.assertFalse(notices.supplement(pkg, rev, code, {}, []))
        self.assertFalse(notices.supplement(dict(pkg, license="MIT"), revision, digest, {}, []))
        self.assertFalse(notices.supplement(dict(pkg, version="0.245.2"), revision, digest, {}, []))

    def test_missing_changed_or_linked_license_stops_packaging(self):
        root = Path(self.tmp.name)
        with patch.object(notices, "LICENSES", root):
            for label, (expression, rev, digest) in notices.REVIEWED.items():
                name, version = label.split()
                key = name if expression == "MIT" else expression
                path = root / notices.SOURCES[key][0]
                pkg = dict(self.pkg, name=name, version=version, license=expression)
                with self.subTest(label=label):
                    with self.assertRaises(ValueError):
                        notices.supplement(pkg, rev, digest, {}, [])
                    path.write_bytes(b"modified")
                    with self.assertRaises(ValueError):
                        notices.supplement(pkg, rev, digest, {}, [])
                    path.unlink()
                    path.symlink_to(SCRIPT)
                    with self.assertRaises(ValueError):
                        notices.supplement(pkg, rev, digest, {}, [])
                    path.unlink()

    def test_exact_license_sources_and_shared_text(self):
        sections = {}
        for label, (expression, rev, digest) in notices.REVIEWED.items():
            name, version = label.split()
            pkg = dict(self.pkg, name=name, version=version, license=expression)
            refs = []
            if name == "ascii_tree":
                with self.assertRaises(ValueError):
                    notices.supplement(pkg, rev, digest, sections, refs)
                pkg["authors"] = ["d.maetzke@bpressure.net"]
            self.assertTrue(notices.supplement(pkg, rev, digest, sections, refs))
            if rev:
                self.assertIn(rev, refs[-1])
        self.assertEqual(len(sections), 4)
        text = "\n".join(sections)
        self.assertIn("Copyright (c) 2017 Max Brunsfeld", text)
        self.assertIn("Copyright (c) 2024. The YARA-X Authors.", text)
        self.assertIn("Author as listed in Cargo.toml: d.maetzke@bpressure.net", text)
        self.assertNotIn("<copyright holders>", text)

    def test_reject_parent_member(self):
        with self.assertRaises(ValueError):
            self.inventory(self.make("../LICENSE"), local=True)


if __name__ == "__main__":
    unittest.main()
