//! Opt-in Linux handoff for a fresh disposable target. Always invoked by the operator.
//! The guest is provisioned separately. This code does not launch it or run Python.
use super::{Inventory, approval, inspect, now, receipt_dir, recheck, serial, verify, write_new};
use crate::{Report, bounded, digest};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    guest_uid: u32,
    python_full_version: String,
    interpreter_sha256: String,
}

fn destination(root: &Path) -> Result<PathBuf> {
    let parent = root.parent().context("runner directory")?;
    let uid = root.metadata()?.uid();
    ensure!(
        root == root.canonicalize()?
            && uid != 0
            && parent.metadata()?.uid() == uid
            && parent.metadata()?.mode() & 0o777 == 0o711,
        "private runner parent"
    );
    for ancestor in parent.ancestors() {
        let meta = ancestor.symlink_metadata()?;
        ensure!(
            meta.is_dir()
                && (meta.uid() == 0 || meta.uid() == uid)
                && (meta.mode() & 0o022 == 0 || (meta.uid() == 0 && meta.mode() & 0o1000 != 0)),
            "untrusted parent"
        );
    }
    Ok(parent.join("site-packages"))
}

pub(super) fn bind(root: &Path, report: &mut Report) -> Result<()> {
    let config = root.join("managed.json");
    if config
        .symlink_metadata()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(());
    }
    ensure!(cfg!(target_os = "linux"), "Linux worker required");
    let data = bounded(&config, 4096)?;
    let binding: Target = serde_json::from_slice(&data)?;
    let target = report
        .graph
        .as_ref()
        .and_then(|g| g.target.as_ref())
        .context("target")?;
    ensure!(
        target.sys_platform == "linux"
            && target.python_full_version == binding.python_full_version
            && binding.guest_uid != 0
            && binding.guest_uid != root.metadata()?.uid(),
        "target mismatch"
    );
    let python = Path::new("/usr/bin/python3").canonicalize()?;
    ensure!(
        python.metadata()?.uid() == 0
            && python.metadata()?.mode() & 0o022 == 0
            && digest(&bounded(&python, 128 * 1024 * 1024)?) == binding.interpreter_sha256,
        "runtime mismatch"
    );
    // Namespace setup and withdrawal of privileges remain the runner's job.
    let network = fs::read_to_string("/proc/net/dev")?;
    let interfaces = network
        .lines()
        .skip(2)
        .filter_map(|l| l.split_once(':').map(|(s, _)| s.trim()))
        .collect::<Vec<_>>();
    ensure!(interfaces == ["lo"], "isolated runner required");
    let dest = destination(root)?;
    report
        .checks
        .insert("managed-binding".into(), digest(&data));
    report
        .checks
        .insert("guest-uid".into(), binding.guest_uid.to_string());
    report
        .checks
        .insert("runtime-sha256".into(), binding.interpreter_sha256);
    report.checks.insert(
        "managed-target".into(),
        digest(dest.as_os_str().as_encoded_bytes()),
    );
    Ok(())
}

fn freeze_children(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            freeze_children(&entry.path())?;
            fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o555))?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn expose(tree: tempfile::TempDir, dest: &Path) -> Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};

    // Moving a directory between parents updates its ".." entry. Linux
    // requires write access to the directory for that operation. Only the
    // operator can traverse it until the final permission change succeeds.
    let directory = fs::File::open(tree.path())?;
    directory.set_permissions(fs::Permissions::from_mode(0o700))?;
    renameat_with(CWD, tree.path(), CWD, dest, RenameFlags::NOREPLACE)?;
    let _ = tree.keep();
    // Use the original handle. Failure leaves a private, unusable target.
    directory.set_permissions(fs::Permissions::from_mode(0o555))?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn expose(_tree: tempfile::TempDir, _dest: &Path) -> Result<()> {
    anyhow::bail!("Linux worker required")
}

fn handoff(root: &Path, dir: &Path, receipt: &str) -> Result<Value> {
    let dest = destination(root)?;
    ensure!(
        dest.symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "fresh destination"
    );
    let record = approval(root, dir, receipt)?;
    let expires = record["expires"].as_u64().context("expiry")?;
    ensure!(now()? < expires, "expired receipt");
    let (review, files, id) = inspect(root)?;
    ensure!(
        review.checks.contains_key("managed-binding") && record["plan"] == id,
        "managed plan required"
    );
    recheck(root, receipt)?;
    // Keep the completed candidate inside the private vault until the final rename.
    let temp = tempfile::tempdir_in(dir)?;
    for (name, sha) in &files {
        let data = bounded(&dir.join("tree").join(name), 25 * 1024 * 1024)?;
        ensure!(digest(&data) == *sha, "changed staged file");
        let file = temp.path().join(name);
        fs::create_dir_all(file.parent().context("parent")?)?;
        write_new(&file, &data)?;
        fs::set_permissions(file, fs::Permissions::from_mode(0o444))?;
    }
    let mut expected: Inventory = files;
    verify(temp.path(), temp.path(), &mut expected, 0o444)?;
    ensure!(expected.is_empty(), "incomplete candidate");
    freeze_children(temp.path())?;
    let outcome = json!({"plan":id,"receipt":receipt,"outcome":"published-read-only","install_authorized":false});
    // An intent file alone is never evidence of successful publication.
    write_new(
        &dir.join("publish-intent.json"),
        &serde_json::to_vec(&outcome)?,
    )?;
    ensure!(
        inspect(root)?.2 == id
            && approval(root, dir, receipt)? == record
            && now()? < expires
            && dest
                .symlink_metadata()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "changed inputs"
    );
    expose(temp, &dest)?;
    Ok(outcome)
}

pub fn publish(root: &Path, receipt: &str) -> Result<Value> {
    let _guard = serial(root)?;
    let dir = receipt_dir(root, receipt)?;
    write_new(&dir.join("publish-attempt"), now()?.to_string().as_bytes())?;
    let result = handoff(root, &dir, receipt);
    if result.is_err() {
        write_new(&dir.join("publish-failed"), now()?.to_string().as_bytes())?
    }
    result
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn handoff_between_parents_is_read_only_and_never_replaces() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let vault = tempfile::tempdir_in(parent.path())?;
        let dest = parent.path().join("site-packages");
        fs::create_dir(&dest)?;
        let occupied = fs::metadata(&dest)?.ino();
        assert!(expose(tempfile::tempdir_in(vault.path())?, &dest).is_err());
        assert_eq!(fs::metadata(&dest)?.ino(), occupied);
        fs::remove_dir(&dest)?;

        let tree = tempfile::tempdir_in(vault.path())?;
        fs::create_dir(tree.path().join("nested"))?;
        freeze_children(tree.path())?;
        expose(tree, &dest)?;
        for path in [&dest, &dest.join("nested")] {
            assert_eq!(fs::metadata(path)?.mode() & 0o7777, 0o555);
        }
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
}
