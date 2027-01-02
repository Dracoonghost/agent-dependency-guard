//! The wheel to read for a release that a project names, compiled ones
//! included, and the check that the project's files are PyPI's own.
use super::{File, Index, Sources};
use crate::{Decision, Report, canonical, wheel};
use anyhow::{Context, Result, ensure};

/// A file that a project names: its name, empty when the project gives only a
/// hash, and its SHA-256.
pub(crate) type Named = (String, String);

/// True when a file on PyPI's list belongs to this release of this project.
fn of_release(filename: &str, n: &str, v: &str) -> bool {
    let owner = |name: &str| canonical(name).is_ok_and(|name| name == n);
    if let Some(file) = wheel::file_name(filename) {
        return file
            .prefix
            .split_once('-')
            .is_some_and(|(name, version)| owner(name) && version == v);
    }
    [".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".tar"]
        .iter()
        .find_map(|end| filename.strip_suffix(end))
        .and_then(|stem| stem.strip_suffix(v))
        .and_then(|stem| stem.strip_suffix('-'))
        .is_some_and(owner)
}

impl Sources {
    /// Read the wheel of a release for a project, and give its size. Every
    /// file in `named` must be one that PyPI lists for the release with that
    /// hash, whichever system it is for.
    pub(crate) fn locked(
        &self,
        n: &str,
        v: &str,
        named: &[Named],
        r: &mut Report,
    ) -> Result<(wheel::Wheel, usize)> {
        ensure!(canonical(n)? == n && wheel::release_version(v), "pin");
        let idx: Index = serde_json::from_slice(&self.index(n, r)?)?;
        ensure!(canonical(&idx.name)? == n, "registry mismatch");
        let release: Vec<File> = idx
            .files
            .into_iter()
            .filter(|f| of_release(&f.filename, n, v))
            .collect();
        let listed = |(name, sha256): &Named| {
            release.iter().any(|f| {
                (name.is_empty() || f.filename == *name)
                    && f.hashes.sha256.eq_ignore_ascii_case(sha256)
            })
        };
        if !release.is_empty() && !named.iter().all(listed) {
            r.finding(
                Decision::Block,
                "project.hash",
                n,
                "the project names a file that PyPI does not list for this release",
                "Check where the lock came from before installing from it.",
            );
        }
        let file = release
            .into_iter()
            .filter_map(|f| Some((wheel::preference(&f.filename)?, f)))
            .min_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.filename.cmp(&b.1.filename)))
            .map(|(_, f)| f)
            .context("wheel unavailable")?;
        ensure!(
            file.hashes.sha256.len() == 64
                && file.hashes.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "artifact selection"
        );
        self.wheel(n, file, r)
    }
}

#[cfg(test)]
mod tests {
    use super::of_release;

    #[test]
    fn a_file_belongs_to_one_release_of_one_project() {
        for name in [
            "typing_extensions-4.1.0-py3-none-any.whl",
            "typing_extensions-4.1.0-1-py3-none-any.whl",
            "typing_extensions-4.1.0-cp312-cp312-win_amd64.whl",
            "typing-extensions-4.1.0.tar.gz",
            "Typing.Extensions-4.1.0.zip",
        ] {
            assert!(of_release(name, "typing-extensions", "4.1.0"), "{name}");
        }
        for name in [
            "typing_extensions-4.1.1-py3-none-any.whl",
            "typing_extensions-14.1.0.tar.gz",
            "typing-4.1.0.tar.gz",
            "other-4.1.0-cp312-cp312-win_amd64.whl",
            "typing_extensions-4.1.0.exe",
        ] {
            assert!(!of_release(name, "typing-extensions", "4.1.0"), "{name}");
        }
    }
}
