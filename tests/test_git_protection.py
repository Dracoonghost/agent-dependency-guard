"""End-to-end hooks. Only file transport to a temporary bare Git repository."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_workspace import ADG, ROOT, evidence
from test_detection import integrity, registry, lock

GIT = "/usr/bin/git"


class GitProtection(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory(prefix="adg git ")
        self.addCleanup(home.cleanup)
        self.root = Path(home.name).resolve()
        self.project = self.root / "checked out"
        self.project.mkdir(mode=0o700)
        self.origin = self.root / "local.git"
        self.cache = self.root / ".adg-cache"
        self.hook = self.project / ".git/hooks/pre-push"
        self.env = dict(
            HOME=str(self.root),
            PATH="/usr/bin:/bin",
            LC_ALL="C",
            GIT_CONFIG_GLOBAL="/dev/null",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_ALLOW_PROTOCOL="file",
            GIT_TERMINAL_PROMPT="0",
        )
        self.git("init", "-q", "-b", "main")
        self.git("init", "-q", "--bare", self.origin)
        self.write("package.json", "{}")
        self.initial = self.commit()

    def invoke(self, *args, ok=True, raw=""):
        r = subprocess.run(
            args,
            cwd=self.project,
            env=self.env,
            text=True,
            input=raw,
            capture_output=True,
            timeout=25,
        )
        self.assertEqual(r.returncode == 0, ok, (args, r.stdout, r.stderr))
        return r

    def git(self, *args):
        return self.invoke(GIT, *args).stdout.strip()

    def commit(self):
        self.git("add", "--all", "--", ".")
        self.git(
            "-c",
            "user.name=ADG",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-q",
            "-m",
            "inert",
        )
        return self.git("rev-parse", "HEAD")

    def write(self, path, data):
        path = self.project / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    def remote(self):
        return self.git(
            "--git-dir=" + str(self.origin),
            "for-each-ref",
            "--format=%(refname) %(objectname)",
        )

    def push(self, *refs, ok=True):
        old = self.remote()
        result = self.invoke(GIT, "push", "-q", self.origin, *refs, ok=ok)
        if not ok:
            self.assertEqual(old, self.remote(), "denied push modified receiving refs")
        return result.stderr

    def sync(self, *args, ok=True):
        return self.invoke(ADG, "sync", "--git-only", *args, ok=ok)

    def test_real_push_multiple_refs_dirty_tree_force_delete(self):
        self.sync("--strict", "--apply")
        self.push("HEAD:refs/heads/main", "HEAD:refs/heads/remove")
        self.assertIn(self.initial, self.remote())
        path = "apps/space and\nnewline/package.json"
        script = '{"scripts":{"postinstall":"echo PRIVATE_VALUE"}}'
        self.write(path, script)
        denied = self.commit()
        self.write(path, "{}")
        out = self.push("HEAD:refs/heads/main", ok=False)
        self.assertIn("npm.lifecycle", out)
        self.assertIn(r"and\nnewline", out)
        self.assertNotIn("PRIVATE_VALUE", out)
        self.git("branch", "bad", denied)
        self.git("branch", "good", self.initial)
        out = self.push("good", "bad", ok=False)
        self.assertIn("npm.lifecycle", out)
        self.assertIn("full-tip-only", out)
        clean = self.commit()
        self.write(path, script)
        self.push("HEAD:refs/heads/main")
        self.assertIn(clean, self.remote())
        self.assertIn("npm.lifecycle", self.push("+bad:refs/heads/main", ok=False))
        self.push(":refs/heads/remove")
        self.assertNotIn("refs/heads/remove", self.remote())

    def test_first_run_explains_preview_verification_and_undo(self):
        cmd = [ADG, "sync", "codex", "--strict", "--hold"]
        preview = self.invoke(*cmd).stdout
        self.assertIn("stop BLOCK, REVIEW and UNKNOWN", preview)
        self.assertIn("even ALLOW", preview)
        self.assertIn("creates the private cache", preview)
        self.assertFalse(self.cache.exists())
        self.assertFalse(self.hook.exists())
        self.assertIn("--remove --apply", self.invoke(*cmd, "--apply").stdout)
        self.assertIn("already match", self.invoke(*cmd).stdout)
        self.invoke(*cmd, "--remove", "--apply")
        self.assertFalse(self.hook.exists())
        self.assertTrue(self.cache.is_dir())
        self.assertIn("No matching files", self.invoke(*cmd, "--remove").stdout)

    def test_verify_is_read_only_and_fails_on_drift(self):
        cmd = [ADG, "sync", "codex", "--strict"]
        def verify(ok):
            p = self.invoke(*cmd, "--verify", "--json", ok=ok)
            self.assertEqual(p.returncode, 0 if ok else 2)
            report = json.loads(p.stdout)
            self.assertEqual(report["settings_verified"], ok)
            for key in ("network", "applied", "install_authorized"):
                self.assertFalse(report[key])
            return report
        self.assertEqual(set(verify(False)["files"].values()), {"missing"})
        for flag in ("--apply", "--remove"):
            self.invoke(*cmd, "--verify", flag, ok=False)
        self.assertFalse(self.hook.exists())
        self.assertFalse(self.cache.exists())
        self.invoke(*cmd, "--apply")
        self.assertEqual(set(verify(True)["files"].values()), {"matches"})
        self.invoke(ADG, "setup", "codex", "--verify")
        self.invoke(ADG, "sync", "codex", "--verify", ok=False)
        self.hook.chmod(0o600)
        self.assertTrue(verify(False)["conflict"])
        self.hook.chmod(0o700)
        self.cache.rmdir()
        self.assertFalse(verify(False)["cache_present"])
        self.assertFalse(self.cache.exists())
        self.cache.mkdir(mode=0o700)
        config = self.project / ".codex/hooks.json"
        config.write_text("user changes")
        self.assertTrue(verify(False)["conflict"])
        self.assertEqual(config.read_text(), "user changes")
        config.unlink()
        config.symlink_to(self.hook)
        self.assertTrue(verify(False)["conflict"])
        self.assertTrue(config.is_symlink())

    def test_setup_auto_preview_idempotent_modes_conflicts_and_removal(self):
        (self.project / ".codex").mkdir()
        plan = json.loads(self.invoke(ADG, "sync", "--json").stdout)
        self.assertTrue(plan["git"])
        self.assertIn("codex", plan["clients"])
        self.assertFalse(self.hook.exists())
        self.assertFalse(self.cache.exists())
        self.invoke(ADG, "setup", "--git", "--all", "--apply")
        self.assertEqual(self.hook.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.cache.stat().st_mode & 0o777, 0o700)
        result = json.loads(
            self.invoke(ADG, "sync", "--all", "--json", "--apply").stdout
        )
        self.assertEqual(len(result["files"]), 10)
        self.assertEqual(set(result["files"].values()), {"unchanged"})
        self.sync("--strict", "--apply", ok=False)
        self.hook.chmod(0o600)
        self.invoke(ADG, "sync", "--all", "--remove", "--apply", ok=False)
        self.assertTrue((self.project / ".codex/hooks.json").is_file())
        self.hook.chmod(0o700)
        self.invoke(ADG, "sync", "--all", "--remove", "--apply")
        self.assertFalse(self.hook.exists())
        self.assertFalse((self.project / ".codex/hooks.json").exists())
        self.hook.write_text("# leave this alone")
        self.invoke(ADG, "sync", "claude", "--apply", ok=False)
        self.assertEqual(self.hook.read_text(), "# leave this alone")
        self.assertFalse((self.project / ".mcp.json").exists())

    def test_unsafe_or_shared_hook_locations(self):
        self.git("config", "core.hooksPath", ".custom")
        self.sync("--apply", ok=False)
        self.git("config", "--unset", "core.hooksPath")
        self.hook.symlink_to(self.root / "nonexistent")
        self.sync("--apply", ok=False)
        self.hook.unlink()
        self.hook.parent.rename(self.project / ".git/oldhooks")
        self.hook.parent.symlink_to(self.root, target_is_directory=True)
        self.sync("--apply", ok=False)
        self.assertFalse((self.root / "pre-push").exists())
        self.hook.parent.unlink()
        self.hook.parent.mkdir()
        (self.project / ".git").rename(self.root / "external")
        self.write(".git", f"gitdir: {self.root}/external\n")
        self.sync("--apply", ok=False)

    def test_rollback_on_late_write_failure(self):
        # Make just the last destination read-only after preflight.
        folder = self.project / ".kiro/settings"
        folder.mkdir(parents=True)
        folder.chmod(0o500)
        try:
            self.invoke(ADG, "sync", "--all", "--apply", ok=False)
            self.assertFalse(self.hook.exists())
            self.assertFalse((self.project / ".codex/hooks.json").exists())
            self.assertFalse((self.project / ".kiro/hooks/adg.json").exists())
        finally:
            folder.chmod(0o700)

    def test_patch_release_runtime_dependency_comparison(self):
        def manifest(name, version, **extras):
            self.write("package.json", json.dumps(dict(name=name,version=version,**extras)))
            return self.commit()
        parent=manifest("demo","1.0.0",dependencies={"known":"1.0.0"})
        for name, version, field, dep, signal in [
            ("demo","1.0.1","dependencies","new",True),
            ("demo","1.0.2","optionalDependencies","new",True),
            ("demo","1.0.3","devDependencies","new",False),
            ("demo","1.0.4","dependencies","known",False),
            ("other","1.0.1","dependencies","new",False),
            ("demo","1.1.0","dependencies","new",False),
            ("demo","1.0.1-beta","dependencies","new",False),
        ]:
            tip=manifest(name,version,**{field:{dep:"2.0.0"}})
            line=f"HEAD {tip} refs/heads/compare {parent}\n"
            report=self.invoke(ADG,"pre-push","--strict","--json",raw=line,ok=False).stdout
            self.assertEqual("npm.patch-added-runtime-dependency" in report,signal)
            self.assertIn("npm.lock-unavailable",report)

    def test_strict_push_keeps_unbound_archive_closed(self):
        from test_phase1 import archive
        from test_source_guards import BLOB, HEADER, PATH_GUARD, UPDATE
        self.sync("--strict", "--apply")
        self.push("HEAD:refs/heads/main")
        archive(self.project / "example.tgz", {"one.js": UPDATE.encode(), "two.js": BLOB.encode()})
        self.commit()
        output = self.push("HEAD:refs/heads/main", ok=False)
        self.assertIn("npm.no-trusted-tarball-binding", output)
        self.assertNotIn(HEADER, output)
        self.assertNotIn(PATH_GUARD, output)

    def test_strict_push_holds_remote_workflow_writes(self):
        self.sync("--strict", "--apply")
        self.push("HEAD:refs/heads/main")
        self.write("setup.py", "dest=client.get_repo(project)\ndest.create_file('.github/workflows/example.yml', note, data)")
        self.commit()
        output = self.push("HEAD:refs/heads/main", ok=False)
        self.assertIn("source.workflow-write", output)
        self.assertNotIn("example.yml", output)

    def test_strict_push_reports_new_library_version(self):
        self.sync("--strict", "--apply")
        self.push("HEAD:refs/heads/main")
        marker = "Runner.Worker /proc/ /mem /maps isSecret"
        self.write("package.json", json.dumps(dict(description=marker)))
        tip = self.commit()
        raw = f"HEAD {tip} refs/heads/main {self.initial}\n"
        out = self.invoke(ADG, "pre-push", "--strict", "--json", raw=raw, ok=False)
        result = json.loads(out.stdout)
        self.assertEqual(result["decision"], "REVIEW")
        version = json.loads(self.invoke(ADG, "--json", "rules", "list").stdout)["version"]
        self.assertEqual(result["inputs"][0]["assessment"]["threat_library_version"], version)
        self.assertIn("yara.runner-memory", self.push("HEAD:refs/heads/main", ok=False))
        self.assertNotIn("Runner.Worker", out.stdout)

    def test_strict_push_is_held_for_embedded_signature(self):
        self.sync("--strict", "--apply")
        self.push("HEAD:refs/heads/main")
        self.write("package.json", json.dumps(dict(description=".npmrc .pypirc webhook.site/")))
        commit = self.commit()
        raw = f"HEAD {commit} refs/heads/main {self.initial}\n"
        out = self.invoke(ADG, "pre-push", "--strict", "--json", raw=raw, ok=False)
        report = json.loads(out.stdout)
        self.assertEqual(report["decision"], "REVIEW")
        self.assertEqual(report["inputs"][0]["assessment"]["signatures"]["files_matched"], 1)
        self.assertIn("yara.credential-bundle", self.push("HEAD:refs/heads/main", ok=False))
        self.assertNotIn("webhook.site", out.stdout)

    def test_evidence_and_versions(self):
        self.sync("--apply")
        self.write("nested/go.sum", "example.org/demo v1.0.0 h1:abc\n")
        head = self.commit()
        key = "advisories:Go:example.org/demo==v1.0.0"
        self.assertIn("advisory.unavailable", self.push("HEAD:refs/heads/main"))
        evidence(
            self.cache, key, {"vulns": [{"id": "MAL-TEST", "modified": "2026-01-01"}]}
        )
        self.assertIn("advisory.malware", self.push("HEAD:refs/heads/bad", ok=False))
        self.sync("--remove", "--apply")
        self.sync("--strict", "--apply")
        evidence(self.cache, key, {}, age=86401)
        self.assertIn("advisory.stale", self.push("HEAD:refs/heads/stale", ok=False))
        evidence(self.cache, key, {})
        self.push("HEAD:refs/heads/clean")
        self.write("nested/go.sum", "example.org/demo v1.0.1 h1:abc\n")
        new = self.commit()
        raw = f"HEAD {new} refs/heads/main {head}\n"
        report = json.loads(self.invoke(ADG, "pre-push", "--json", raw=raw).stdout)
        row = next(r for r in report["inputs"] if r["file"].endswith("go.sum"))
        self.assertEqual(row["introduced"], [["example.org/demo", "v1.0.1"]])
        self.assertEqual(row["removed"], [["example.org/demo", "v1.0.0"]])
        self.assertFalse(report["network"] or report["install_authorized"])

    def test_missing_base_bad_stream_symlinks_and_removal(self):
        self.sync("--strict", "--apply")
        base = "1" * 40
        raw = f"HEAD {self.initial} refs/heads/main {base}\n"
        r = self.invoke(ADG, "pre-push", "--strict", "--json", raw=raw, ok=False)
        self.assertIn("git.base-unavailable", r.stdout)
        self.assertEqual(len(json.loads(r.stdout)["inputs"]), 1)
        for bad in [
            "\n",
            raw * 25,
            raw.replace(base, "x"),
            raw.replace(base, "1" * 64),
            "x" * 65537,
        ]:
            self.invoke(ADG, "pre-push", raw=bad, ok=False)
        self.push("HEAD:refs/heads/main")
        (self.project / "package.json").unlink()
        self.commit()
        self.assertIn(
            "git.removed-dependency-input", self.push("HEAD:refs/heads/main", ok=False)
        )
        (self.project / "package.json").symlink_to("/does/not/exist")
        self.commit()
        self.assertIn(
            "git.symlink-or-submodule", self.push("HEAD:refs/heads/main", ok=False)
        )

    def test_flag_digest_and_unlocked_manifest(self):
        self.sync("--strict", "--apply")
        evidence(self.cache, "advisories:npm:demo==1.0.0", {})
        self.write("package.json", '{"dependencies":{"demo":"1.0.0"}}')
        self.commit()
        self.assertIn(
            "npm.lock-unavailable", self.push("HEAD:refs/heads/main", ok=False)
        )

        def paired(entry):
            doc = json.loads(lock(entry))
            doc["packages"][""] = {"dependencies": {"demo": "1.0.0"}}
            return json.dumps(doc)

        self.write("package-lock.json", paired(registry() | {"version": "2.0.0"}))
        self.commit()
        self.assertIn(
            "npm.root-unverified", self.push("HEAD:refs/heads/main", ok=False)
        )
        self.write("package-lock.json", paired(registry()))
        self.commit()
        self.push("HEAD:refs/heads/main")
        self.write(
            "package-lock.json",
            paired(
                registry() | {"integrity": integrity(b"new"), "hasInstallScript": True}
            ),
        )
        self.commit()
        err = self.push("HEAD:refs/heads/main", ok=False)
        self.assertIn("npm.integrity-change", err)
        self.assertIn("npm.install-flag", err)

    def test_mode_and_real_submodule(self):
        self.sync("--apply")
        self.write("package.json", '{"scripts":{"install":"echo PRIVATE"}}')
        self.commit()
        self.assertIn("npm.lifecycle", self.push("HEAD:refs/heads/main"))
        self.sync("--remove", "--apply")
        self.sync("--strict", "--apply")
        self.git(
            "update-index", "--add", "--cacheinfo", f"160000,{self.initial},nested"
        )
        self.git(
            "-c",
            "user.name=ADG",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-q",
            "-m",
            "gitlink",
        )
        self.assertIn(
            "git.symlink-or-submodule", self.push("HEAD:refs/heads/main", ok=False)
        )

    def test_mixed_requirements_still_block_a_known_pin(self):
        self.sync("--apply")
        self.write("requirements.txt", "demo==1.0\nloose>=2\n")
        evidence(
            self.cache,
            "advisories:demo==1.0",
            {"vulns": [{"id": "MAL-TEST", "modified": "2026-01-01"}]},
        )
        self.commit()
        self.assertIn("advisory.malware", self.push("HEAD:refs/heads/mixed", ok=False))

    def test_unverified_root_inputs_stop_strict_push(self):
        self.sync("--strict", "--apply")
        evidence(self.cache, "advisories:npm:demo==1.0.0", {})
        self.write("package.json", '{"optionalDependencies":{"demo":"2.0.0"}}')
        doc = json.loads(lock(registry()))
        doc["packages"][""] = {"optionalDependencies": {"demo": "2.0.0"}}
        self.write("package-lock.json", json.dumps(doc))
        self.commit()
        self.assertIn(
            "npm.root-unverified", self.push("HEAD:refs/heads/mismatch", ok=False)
        )
        self.write("package.json", "{}")
        self.commit()
        self.assertIn(
            "npm.root-unverified", self.push("HEAD:refs/heads/oldroot", ok=False)
        )

    def test_incomplete_ref_records_fail_before_gate(self):
        zero = "0" * 40
        for line in [
            f"HEAD {zero} refs/heads/a {self.initial}\n",
            f"(delete) {self.initial} refs/heads/a {zero}\n",
            f"HEAD {self.initial} refs/heads/a {zero}",
            f"HEAD {self.initial} refs/heads/a..b {zero}\n",
            f"HEAD {self.initial} refs/heads/a {zero}\n" * 2,
        ]:
            self.invoke(ADG, "pre-push", raw=line, ok=False)

    def test_unsafe_client_parent_prevents_all_writes(self):
        parent = self.project / ".codex"
        parent.mkdir()
        parent.chmod(0o777)
        self.invoke(ADG, "sync", "codex", "--apply", ok=False)
        self.assertFalse(self.hook.exists())
        self.assertFalse(list(parent.iterdir()))

    def test_case_variant_manifest_and_resource_limits(self):
        self.sync("--strict", "--apply")
        self.write("nested/Package.json", '{"scripts":{"install":"echo PRIVATE"}}')
        self.commit()
        self.assertIn("git.ambiguous-path", self.push("HEAD:refs/heads/case", ok=False))
        self.sync("--strict", "--remove", "--apply")
        self.sync("--apply")
        for i in range(130):
            self.write(f"{i}/package.json", "{}")
        self.commit()
        self.assertIn("git.file-limit", self.push("HEAD:refs/heads/budget", ok=False))

    def test_policy_trust_is_rechecked_when_pushing(self):
        policy = self.root / "team.toml"
        policy.write_bytes((ROOT / "examples/default.toml").read_bytes())
        policy.chmod(0o600)
        self.sync("--apply", "--policy", policy)
        policy.chmod(0o666)
        self.push("HEAD:refs/heads/check", ok=False)

    def test_git_setup_refuses_hard_linked_hook_on_removal(self):
        self.sync("--apply")
        linked = self.root / "second"
        linked.hardlink_to(self.hook)
        self.sync("--remove", "--apply", ok=False)
        self.assertTrue(self.hook.samefile(linked))

    def test_missing_and_stale_alternate_lock_evidence(self):
        self.sync("--strict", "--apply")
        self.write("package.json", '{"dependencies":{"demo":"1.0.0"}}')
        self.write("go.sum", "example.org/demo v1.0.0 h1:abc\n")
        self.write(
            "pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  other@1.0.0: {}\n"
        )
        evidence(self.cache, "advisories:npm:other==1.0.0", {})
        evidence(self.cache, "advisories:Go:example.org/demo==v1.0.0", {})
        self.commit()
        self.assertIn(
            "npm.root-unverified", self.push("HEAD:refs/heads/check", ok=False)
        )

    def test_missing_scanner(self):
        tool = self.root / "private scanner"
        shutil.copy2(ADG, tool)
        self.invoke(tool, "sync", "--git-only", "--apply")
        tool.unlink()
        self.push("HEAD:refs/heads/missing", ok=False)

    def test_policy_and_invalid_archive(self):
        self.sync("--strict", "--apply", "--policy", ROOT / "examples/default.toml")
        self.write("inner/bad-1.0-py3-none-any.whl", "not a wheel")
        self.commit()
        self.assertIn(
            "git.unreadable-or-unsupported", self.push("HEAD:refs/heads/main", ok=False)
        )
        self.write("requirements.txt", "openia==1.0\n")
        self.commit()
        self.assertIn("name.similar", self.push("HEAD:refs/heads/main", ok=False))


if __name__ == "__main__":
    unittest.main()
