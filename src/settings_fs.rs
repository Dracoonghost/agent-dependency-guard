//! Unix project settings. Resolve each fixed relative name beneath an open
//! directory, and never follow a symlink or overwrite an existing file.
use crate::git::HOOK;
use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags},
    io::Errno,
    process::geteuid,
};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
fn owned(dir: &File) -> Result<()> {
    let m = dir.metadata()?;
    ensure!(
        m.is_dir() && m.uid() == geteuid().as_raw() && m.mode() & 0o022 == 0,
        "unsafe settings directory"
    );
    Ok(())
}

fn parent<'a>(root: &Path, name: &'a str, create: bool) -> Result<Option<(File, &'a str)>> {
    let flags = READ | OFlags::DIRECTORY;
    let mut dir = File::from(fs::open(root, flags, Mode::empty())?);
    owned(&dir)?;
    let mut parts = name.split('/').peekable();
    while let Some(part) = parts.next() {
        ensure!(!matches!(part, "" | "." | ".."), "invalid name");
        if parts.peek().is_none() {
            return Ok(Some((dir, part)));
        }
        let next = match fs::openat(&dir, part, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(Errno::NOENT) if name != HOOK => {
                fs::mkdirat(&dir, part, Mode::from_raw_mode(0o700))?;
                fs::openat(&dir, part, flags, Mode::empty())?
            }
            Err(e) => return Err(e.into()),
        };
        dir = File::from(next);
        owned(&dir)?;
    }
    anyhow::bail!("missing settings path")
}

fn mode(name: &str) -> u32 {
    if name == HOOK { 0o700 } else { 0o600 }
}

fn status(dir: &File, leaf: &str, name: &str, expected: &str) -> Result<&'static str> {
    let stat = match fs::statat(dir, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => return Ok("missing"),
        other => other?,
    };
    if !matches!(FileType::from_raw_mode(stat.st_mode), FileType::RegularFile) {
        return Ok("conflict");
    }
    let file = File::from(fs::openat(dir, leaf, READ, Mode::empty())?);
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != geteuid().as_raw()
        || m.mode() & 0o7777 != mode(name)
        || m.len() != expected.len() as u64
    {
        return Ok("conflict");
    }
    let mut data = Vec::new();
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut data)?;
    Ok(if data == expected.as_bytes() {
        "matches"
    } else {
        "conflict"
    })
}

pub fn state(root: &Path, name: &str, expected: &str) -> Result<&'static str> {
    match parent(root, name, false) {
        Ok(None) if name != HOOK => Ok("missing"),
        Ok(Some((dir, leaf))) => status(&dir, leaf, name, expected),
        _ => Ok("conflict"),
    }
}

pub fn create(root: &Path, name: &str, content: &str) -> Result<()> {
    let (dir, leaf) = parent(root, name, true)?.context("missing directory")?;
    // Exclusive staging plus an atomic no-replace link. A stale staging name
    // is an error, never a reason to reopen a file supplied by the project.
    let temp = format!(".adg-{}.tmp", std::process::id());
    let mut file = File::from(fs::openat(
        &dir,
        temp.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?);
    let result = (|| -> Result<()> {
        file.write_all(content.as_bytes())?;
        file.set_permissions(std::fs::Permissions::from_mode(mode(name)))?;
        file.sync_all()?;
        fs::linkat(&dir, temp.as_str(), &dir, leaf, AtFlags::empty())?;
        Ok(())
    })();
    if let Err(e) = fs::unlinkat(&dir, temp.as_str(), AtFlags::empty()) {
        eprintln!(
            "Could not remove temporary settings file {temp}. Inspect {name} before retrying."
        );
        return Err(e.into());
    }
    result
}

pub fn remove(root: &Path, name: &str, content: &str) -> Result<()> {
    let (dir, leaf) = parent(root, name, false)?.context("missing directory")?;
    ensure!(
        status(&dir, leaf, name, content)? == "matches",
        "changed settings"
    );
    fs::unlinkat(&dir, leaf, AtFlags::empty())?;
    Ok(())
}
