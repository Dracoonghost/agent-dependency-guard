//! Experimental offline staging. The operator supplies a trusted private vault.
//! No activation, interpreter, installer subprocess, or writes into a project.
use crate::{Decision, Policy, Report, archive, bounded, digest, lock, sources::Sources, wheel};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(feature = "managed")]
#[path = "managed.rs"]
mod managed;
#[cfg(feature = "managed")]
pub use managed::publish;

fn serial(root: &Path) -> Result<fs::File> {
    check_vault(root)?;
    let lock = fs::File::open(root)?;
    lock.lock()?;
    Ok(lock)
}
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn check_vault(root: &Path) -> Result<()> {
    let m = root.symlink_metadata()?;
    ensure!(
        root.is_absolute() && m.is_dir() && m.mode() & 0o777 == 0o700,
        "private vault"
    );
    let probe = tempfile::NamedTempFile::new_in(root)?;
    ensure!(probe.as_file().metadata()?.uid() == m.uid(), "vault owner");
    Ok(())
}

type Inventory = BTreeMap<String, String>;
fn allowed(path: &str) -> bool {
    if let Some((dir, name)) = path.split_once('/')
        && dir.ends_with(".dist-info")
    {
        return matches!(name, "METADATA" | "WHEEL" | "RECORD");
    }
    path.strip_suffix(".py").is_some_and(|stem| {
        stem.split('/').count() <= 32
            && stem.split('/').all(wheel::identifier)
            && !matches!(
                stem.split('/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .as_str(),
                "sitecustomize" | "usercustomize"
            )
    })
}
fn inspect(root: &Path) -> Result<(Report, Inventory, String)> {
    check_vault(root)?;
    let policy = Policy::parse(std::str::from_utf8(&bounded(
        &root.join("policy.toml"),
        262144,
    )?)?)?;
    ensure!(policy.require_advisories, "required evidence");
    // Compile and exercise the trusted, built-in rules before starting any
    // wheel's archive deadline. Never issue a plan with a broken scanner.
    ensure!(
        crate::signals::signature_self_test(),
        "signature self-test failed"
    );
    let mut report = Report::new(&policy, now()?);
    report
        .checks
        .insert("staging-signature-self-test".into(), "passed".into());
    let wheels = lock::review(&root.join("review.json"), &mut report)?;
    ensure!(
        report
            .graph
            .as_ref()
            .and_then(|g| g.target.as_ref())
            .is_some(),
        "explicit target"
    );
    let sources = Sources::new(false, Some(root.join("cache")))?;
    for w in &wheels {
        sources.advisory(&w.name, &w.version, &policy, &mut report);
    }
    report.evaluate(&policy, wheels);
    ensure!(
        report.decision == Decision::Allow
            && report.checks.get("graph").is_some_and(|v| v == "traversed"),
        "incomplete review"
    );
    let mut inventory = Inventory::new();
    let mut size = 0;
    for w in &report.wheels {
        let data = bounded(&root.join(&w.filename), archive::MAX)?;
        ensure!(digest(&data) == w.sha256, "changed wheel");
        for (path, entry) in archive::read(&data)? {
            size += entry.size;
            ensure!(
                size <= 200 * 1024 * 1024
                    && inventory.len() < 10000
                    && allowed(&path)
                    && inventory.insert(path, entry.hash).is_none(),
                "unsupported layout"
            );
        }
    }
    report.checks.insert(
        "staging-executable-sha256".into(),
        digest(&bounded(&std::env::current_exe()?, 128 * 1024 * 1024)?),
    );
    #[cfg(feature = "managed")]
    managed::bind(root, &mut report)?;
    #[cfg(not(feature = "managed"))]
    ensure!(
        root.join("managed.json")
            .symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "managed build required"
    );
    let id = digest(&serde_json::to_vec(&(
        "inactive-tree-v2",
        root.canonicalize()?,
        report.scanner,
        &report.graph,
        &report.policy_sha256,
        &report.checks,
        &inventory,
    ))?);
    Ok((report, inventory, id))
}

pub fn review(root: &Path) -> Result<Value> {
    let (report, files, id) = inspect(root)?;
    Ok(json!({"plan":id,"report":report,"files":files,"install_authorized":false}))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = fs::File::create_new(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn not_rejected(root: &Path, id: &str) -> Result<()> {
    ensure!(
        id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "plan digest"
    );
    ensure!(
        root.join(format!("rejected-{id}"))
            .symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "plan rejected"
    );
    Ok(())
}

pub fn reject(root: &Path, id: &str) -> Result<Value> {
    let _guard = serial(root)?;
    not_rejected(root, id)?;
    let decision = json!({"plan":id,"operator_uid":root.metadata()?.uid(),"rejected_at":now()?,"outcome":"rejected","install_authorized":false});
    write_new(
        &root.join(format!("rejected-{id}")),
        &serde_json::to_vec(&decision)?,
    )?;
    Ok(decision)
}

pub fn approve(root: &Path, id: &str) -> Result<Value> {
    let _guard = serial(root)?;
    not_rejected(root, id)?;
    let (_, _, current) = inspect(root)?;
    ensure!(current == id, "plan changed");
    let dir = tempfile::Builder::new()
        .prefix("approval-")
        .rand_bytes(24)
        .tempdir_in(root)?;
    let receipt = dir
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .context("receipt")?
        .to_owned();
    let issued = now()?;
    let record = json!({"plan":id,"receipt":receipt,"issued":issued,"expires":issued+900,"operator_uid":root.metadata()?.uid(),"install_authorized":false});
    write_new(
        &dir.path().join("approval.json"),
        &serde_json::to_vec(&record)?,
    )?;
    let _ = dir.keep();
    Ok(record)
}

fn verify(base: &Path, dir: &Path, expected: &mut Inventory, mode: u32) -> Result<()> {
    ensure!(
        dir.symlink_metadata()?.is_dir() && dir.strip_prefix(base)?.components().count() <= 32,
        "tree directory"
    );
    let mut nonempty = false;
    for item in fs::read_dir(dir)? {
        nonempty = true;
        let item = item?;
        let path = item.path();
        if item.file_type()?.is_dir() {
            verify(base, &path, expected, mode)?
        } else {
            let name = path.strip_prefix(base)?.to_str().context("member")?;
            ensure!(
                item.file_type()?.is_file()
                    && item.metadata()?.nlink() == 1
                    && item.metadata()?.mode() & 0o7777 == mode
                    && expected.remove(name).context("unexpected file")?
                        == digest(&bounded(&path, 25 * 1024 * 1024)?),
                "inventory mismatch"
            );
        }
    }
    ensure!(nonempty, "empty directory");
    Ok(())
}

fn approval(root: &Path, dir: &Path, receipt: &str) -> Result<Value> {
    let record: Value = serde_json::from_slice(&bounded(&dir.join("approval.json"), 4096)?)?;
    let issued = record["issued"].as_u64().context("timestamp")?;
    ensure!(
        record["receipt"] == receipt
            && record["operator_uid"] == root.metadata()?.uid()
            && record["expires"].as_u64() == Some(issued.checked_add(900).context("expiry")?)
            && record["install_authorized"] == false,
        "receipt mismatch"
    );
    not_rejected(root, record["plan"].as_str().context("plan")?)?;
    Ok(record)
}

fn build(root: &Path, dir: &Path, receipt: &str) -> Result<Value> {
    let record = approval(root, dir, receipt)?;
    let issued = record["issued"].as_u64().context("timestamp")?;
    let valid = || now().is_ok_and(|t| t >= issued && t - issued < 900);
    ensure!(record["receipt"] == receipt && valid(), "expired");
    let (report, mut expected, id) = inspect(root)?;
    ensure!(record["plan"] == id, "changed plan");
    let temp = tempfile::tempdir_in(dir)?;
    for w in &report.wheels {
        let data = bounded(&root.join(&w.filename), archive::MAX)?;
        ensure!(digest(&data) == w.sha256, "artifact changed");
        archive::visit(&data, |name, bytes| {
            ensure!(
                expected.get(name) == Some(&digest(bytes)) && allowed(name),
                "unapproved content"
            );
            let dest = temp.path().join(name);
            fs::create_dir_all(dest.parent().context("parent")?)?;
            write_new(&dest, bytes)?;
            fs::set_permissions(dest, fs::Permissions::from_mode(0o400))?;
            Ok(())
        })?;
    }
    verify(temp.path(), temp.path(), &mut expected, 0o400)?;
    ensure!(
        expected.is_empty() && inspect(root)?.2 == id && valid(),
        "final verification"
    );
    let target = dir.join("tree");
    ensure!(!target.try_exists()?, "existing tree");
    let result = json!({"plan":id,"receipt":receipt,"outcome":"verified-inactive","install_authorized":false,"at":now()?});
    write_new(&dir.join("verified.json"), &serde_json::to_vec(&result)?)?;
    fs::rename(temp.path(), target)?;
    Ok(result)
}

fn receipt_dir(root: &Path, receipt: &str) -> Result<std::path::PathBuf> {
    check_vault(root)?;
    ensure!(
        receipt
            .strip_prefix("approval-")
            .is_some_and(|s| s.len() == 24 && s.bytes().all(|b| b.is_ascii_alphanumeric())),
        "receipt"
    );
    let dir = root.join(receipt);
    ensure!(dir.symlink_metadata()?.is_dir(), "receipt directory");
    Ok(dir)
}

pub fn recheck(root: &Path, receipt: &str) -> Result<Value> {
    let dir = receipt_dir(root, receipt)?;
    let record = approval(root, &dir, receipt)?;
    let result: Value = serde_json::from_slice(&bounded(&dir.join("verified.json"), 4096)?)?;
    let consumed = std::str::from_utf8(&bounded(&dir.join("consumed"), 32)?)?.parse::<u64>()?;
    let at = result["at"].as_u64().context("verified time")?;
    ensure!(
        !dir.join("failed").try_exists()?
            && result["receipt"] == receipt
            && result["outcome"] == "verified-inactive"
            && result["install_authorized"] == false
            && record["issued"].as_u64().context("issue")? <= consumed
            && consumed <= at
            && at <= now()?
            && at < record["expires"].as_u64().context("expiry")?,
        "receipt state"
    );
    let (_, mut expected, id) = inspect(root)?;
    ensure!(record["plan"] == id && result["plan"] == id, "changed plan");
    let tree = dir.join("tree");
    verify(&tree, &tree, &mut expected, 0o400)?;
    ensure!(expected.is_empty(), "missing entries");
    Ok(
        json!({"receipt":receipt,"plan":id,"outcome":"rechecked-inactive","install_authorized":false}),
    )
}

pub fn prepare(root: &Path, receipt: &str) -> Result<Value> {
    let _guard = serial(root)?;
    let dir = receipt_dir(root, receipt)?;
    write_new(&dir.join("consumed"), now()?.to_string().as_bytes())?;
    let result = build(root, &dir, receipt);
    if result.is_err() {
        write_new(&dir.join("failed"), now()?.to_string().as_bytes())?
    }
    result
}
