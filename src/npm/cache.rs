//! Explicit operator import only. Neither MCP nor a hook accepts paths, URLs, or rule text.
use super::{MAX, Scan, npm_name, package, release};
use adg::{
    Decision, Report, bounded, digest,
    sources::{Sources, cache_file},
};
use anyhow::{Context, Result, ensure};
use std::{
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

fn location(dir: &Path, name: &str, version: &str) -> PathBuf {
    dir.join(format!(
        "npm-{}",
        digest(format!("npm:{name}@{version}").as_bytes())
    ))
}

pub fn insert(
    dir: &Path,
    name: &str,
    version: &str,
    archive: &Path,
    integrity: &str,
) -> Result<()> {
    ensure!(
        npm_name(name) && release(version),
        "invalid exact npm identity"
    );
    let bytes = bounded(archive, MAX)?;
    let mut scan = Scan::default();
    let (n, v) = package(&mut scan, &bytes, Some(integrity))
        .context("trusted digest and readable tarball required")?;
    ensure!(n == name && v == version, "npm identity mismatch");
    Sources::new(false, Some(dir.to_path_buf()))?;
    let path = location(dir, name, version);
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    writeln!(file, "{integrity}")?;
    file.write_all(&bytes)?;
    // A second import cannot replace evidence for a pin.
    file.persist_noclobber(path)
        .context("could not add npm evidence (pin may already exist)")?;
    Ok(())
}

fn read(path: &Path) -> Result<(String, Vec<u8>)> {
    let mut record = cache_file(path, MAX + 101)?;
    let split = record
        .iter()
        .take(101)
        .position(|v| *v == b'\n')
        .context("invalid binding")?;
    let bytes = record.split_off(split + 1);
    ensure!(bytes.len() <= MAX, "size limit");
    record.pop();
    let integrity = String::from_utf8(record)?;
    ensure!(super::sri(&integrity).is_some(), "invalid binding");
    Ok((integrity, bytes))
}

pub fn inspect(dir: &Path, name: &str, version: &str, r: &mut Report) -> Option<String> {
    let path = location(dir, name, version);
    if path
        .symlink_metadata()
        .is_err_and(|e| e.kind() == ErrorKind::NotFound)
    {
        return None;
    }
    r.scope = "npm-archive-and-advisories";
    let Ok((integrity, bytes)) = read(&path) else {
        r.incomplete("npm.invalid-cache-binding", name);
        return None;
    };
    let mut scan = Scan::default();
    let identity = package(&mut scan, &bytes, Some(&integrity));
    r.assessment.scanned(scan.signatures);
    for f in scan.findings {
        r.finding(f.decision, f.rule, &f.subject, &f.evidence, f.remedy);
    }
    match identity {
        Some((n, v)) if n == name && v == version => Some(digest(&bytes)),
        Some(_) => {
            r.finding(
                Decision::Block,
                "npm.artifact-identity",
                name,
                "The cached archive declares a different name or version.",
                "Verify the pin and its digest independently.",
            );
            None
        }
        None => {
            r.incomplete("npm.invalid-cache-binding", name);
            None
        }
    }
}
