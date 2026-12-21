//! Static project discovery. No Python, build hooks, repository policies or URL fetches.
use crate::{bounded, canonical, digest, lock::pin, requirements::Requirement, wheel};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const FILES: [&str; 4] = [
    "uv.lock",
    "poetry.lock",
    "requirements.txt",
    "pyproject.toml",
];
const LIMIT: usize = 4 * 1024 * 1024;
#[derive(Debug, Serialize, Eq, PartialEq)]
pub struct Item {
    pub requirement: String,
    pub version: Option<String>,
    pub hashes: BTreeSet<String>,
}
#[derive(Debug, Serialize)]
pub struct Inventory {
    pub manifest: String,
    pub sha256: String,
    pub packages: BTreeMap<String, Item>,
}
fn hash(raw: &str) -> Result<String> {
    let value = raw.strip_prefix("sha256:").context("algorithm")?;
    ensure!(
        value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit()),
        "hash"
    );
    Ok(value.to_ascii_lowercase())
}
fn kind(path: &Path) -> Result<&'static str> {
    FILES
        .into_iter()
        .find(|n| path.file_name().is_some_and(|s| s == *n))
        .context("unsupported manifest")
}
pub fn discover(path: &Path) -> Result<PathBuf> {
    let meta = path.symlink_metadata()?;
    if meta.is_file() {
        kind(path)?;
        return Ok(path.to_owned());
    }
    ensure!(meta.is_dir(), "expected directory");
    let mut found = vec![];
    for name in FILES {
        let f = path.join(name);
        match f.symlink_metadata() {
            Ok(m) => {
                ensure!(m.is_file(), "nonregular input");
                found.push(f);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    ensure!(!found.is_empty(), "no manifest");
    if found.len() > 1 {
        ensure!(
            found.len() == 2
                && kind(&found[1])? == "pyproject.toml"
                && kind(&found[0])?.ends_with(".lock"),
            "select a manifest explicitly"
        );
    }
    Ok(found.remove(0))
}
impl Inventory {
    pub fn load(path: &Path) -> Result<Self> {
        let file = discover(path)?;
        Self::parse(kind(&file)?, &bounded(&file, LIMIT)?)
    }
    fn add(&mut self, s: &str, hashes: BTreeSet<String>) -> Result<()> {
        let req = Requirement::parse(s)?;
        let version = pin(s).ok().map(|(_, v)| v);
        let raw = s.trim();
        let offset = raw
            .find(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c))
            .unwrap_or(raw.len());
        let constraint = raw[offset..].split_whitespace().collect::<String>();
        ensure!(
            self.packages.len() < 1000
                && self
                    .packages
                    .insert(
                        req.name,
                        Item {
                            requirement: constraint,
                            version,
                            hashes
                        }
                    )
                    .is_none(),
            "duplicate or oversized"
        );
        Ok(())
    }
    pub fn parse(name: &str, bytes: &[u8]) -> Result<Self> {
        ensure!(
            FILES.contains(&name) && bytes.len() <= LIMIT,
            "unsupported project input"
        );
        let text = std::str::from_utf8(bytes)?;
        let mut inv = Self {
            manifest: name.into(),
            sha256: digest(bytes),
            packages: BTreeMap::new(),
        };
        if name == "requirements.txt" {
            let mut line = String::new();
            for raw in text.lines() {
                let part = raw.trim();
                if part.is_empty() || part.starts_with('#') {
                    continue;
                }
                if let Some(chunk) = part.strip_suffix('\\') {
                    line.push_str(chunk);
                    line.push(' ');
                    continue;
                }
                line.push_str(part);
                let mut chunks = line.split("--hash=");
                let raw_dep = chunks.next().context("pin")?;
                ensure!(
                    !line.contains("--hash=") || raw_dep.ends_with(char::is_whitespace),
                    "invalid hash separator"
                );
                let dep = raw_dep.trim();
                let hashes = chunks.map(|s| hash(s.trim())).collect::<Result<_>>()?;
                inv.add(dep, hashes)?;
                line.clear();
            }
            ensure!(line.is_empty(), "unfinished continuation");
            return Ok(inv);
        }
        let doc: toml::Table = toml::from_str(text)?;
        if name == "pyproject.toml" {
            let project = doc.get("project").context("project")?;
            ensure!(
                project
                    .get("dynamic")
                    .and_then(|d| d.as_array())
                    .is_none_or(|a| !a.iter().any(|k| k.as_str() == Some("dependencies"))),
                "dynamic dependencies"
            );
            ensure!(
                doc.get("tool")
                    .and_then(|t| t.get("uv"))
                    .is_none_or(|v| v.get("sources").is_none() && v.get("index").is_none()),
                "custom index"
            );
            for dep in project
                .get("dependencies")
                .and_then(|d| d.as_array())
                .context("dependencies")?
            {
                inv.add(dep.as_str().context("dependency")?, BTreeSet::new())?;
            }
            return Ok(inv);
        }
        let uv = name == "uv.lock";
        if uv {
            ensure!(
                doc.get("version").and_then(|v| v.as_integer()) == Some(1),
                "uv lock version"
            );
        } else {
            ensure!(
                doc.get("metadata")
                    .and_then(|v| v.get("lock-version"))
                    .and_then(|v| v.as_str())
                    .is_some_and(|v| matches!(v, "2.0" | "2.1")),
                "poetry lock version"
            );
        }
        for pkg in doc
            .get("package")
            .and_then(|v| v.as_array())
            .context("packages")?
        {
            let name = canonical(pkg.get("name").and_then(|v| v.as_str()).context("name")?)?;
            let source = pkg.get("source");
            if uv {
                let src = source.and_then(|v| v.as_table()).context("registry")?;
                ensure!(src.len() == 1, "ambiguous source");
                if ["editable", "virtual"]
                    .iter()
                    .any(|k| src.get(*k).and_then(|s| s.as_str()) == Some("."))
                {
                    continue;
                }
                ensure!(
                    matches!(
                        src.get("registry").and_then(|v| v.as_str()),
                        Some("https://pypi.org/simple" | "https://pypi.org/simple/")
                    ),
                    "unsupported origin"
                );
            } else {
                ensure!(source.is_none(), "custom Poetry source");
            }
            let v = pkg
                .get("version")
                .and_then(|v| v.as_str())
                .context("release")?;
            ensure!(wheel::valid_version(v), "unsupported release");
            let mut hashes = BTreeSet::new();
            let artifacts = pkg
                .get(if uv { "wheels" } else { "files" })
                .and_then(|v| v.as_array())
                .context("locked artifacts")?;
            for f in artifacts {
                let file = if uv {
                    let url =
                        reqwest::Url::parse(f.get("url").and_then(|v| v.as_str()).context("url")?)?;
                    ensure!(
                        url.scheme() == "https"
                            && url.host_str() == Some("files.pythonhosted.org")
                            && url.username().is_empty()
                            && url.password().is_none()
                            && url.query().is_none()
                            && url.fragment().is_none()
                            && url.port().is_none(),
                        "origin"
                    );
                    url.path().rsplit('/').next().context("file")?.to_owned()
                } else {
                    f.get("file")
                        .and_then(|v| v.as_str())
                        .context("file")?
                        .to_owned()
                };
                if let Some(stem) = wheel::pure_prefix(&file) {
                    let (dist, ver) = stem.split_once('-').context("wheel")?;
                    ensure!(canonical(dist)? == name && ver == v, "identity mismatch");
                    hashes.insert(hash(
                        f.get("hash").and_then(|v| v.as_str()).context("hash")?,
                    )?);
                }
            }

            inv.add(&format!("{name}=={v}"), hashes)?;
        }
        Ok(inv)
    }
}

// Read a fixed blob from HEAD without checking out files or invoking filters.
fn head(path: &Path) -> Result<Inventory> {
    let dir = if path.is_dir() {
        path
    } else {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    };
    let file = if path.is_dir() {
        None
    } else {
        Some(kind(path)?)
    };
    let mut found = vec![];
    for name in FILES {
        if file.is_some_and(|f| f != name) {
            continue;
        }
        let mut child = Command::new("/usr/bin/git")
            .current_dir(dir)
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .args([
                "--no-pager",
                "--no-replace-objects",
                "cat-file",
                "blob",
                &format!("HEAD:./{name}"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut buf = vec![];
        let read = child
            .stdout
            .take()
            .context("git stdout")?
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut buf);
        let status = child.wait()?;
        read?;
        ensure!(buf.len() <= LIMIT, "input limit");
        if status.success() {
            found.push((name, buf));
        }
    }
    ensure!(
        found.len() == 1
            || found.len() == 2 && found[0].0.ends_with(".lock") && found[1].0 == "pyproject.toml",
        "select an explicit baseline"
    );
    Inventory::parse(found[0].0, &found[0].1)
}

pub fn diff(before: Option<&Path>, after: &Path, json: bool) -> Result<u8> {
    let old = if let Some(b) = before {
        Inventory::load(b)?
    } else {
        head(after)?
    };
    let new = Inventory::load(after)?;
    if old.manifest != new.manifest && before.is_none() {
        bail!("select comparable inputs");
    }
    let names = old
        .packages
        .keys()
        .chain(new.packages.keys())
        .collect::<BTreeSet<_>>();
    let mut changes = vec![];
    for n in names {
        let a = old.packages.get(n);
        let b = new.packages.get(n);
        if a == b {
            continue;
        }
        let kind = match (a, b) {
            (None, _) => "added",
            (_, None) => "removed",
            (Some(x), Some(y)) if x.requirement != y.requirement => "changed",
            _ => "hashes_changed",
        };
        changes.push(serde_json::json!({"name":n,"kind":kind,"before":a,"after":b}));
        if !json {
            println!(
                "{kind:15} {n}  {} -> {}",
                a.map_or("-", |x| x.requirement.as_str()),
                b.map_or("-", |x| x.requirement.as_str())
            );
        }
    }
    if json {
        println!(
            "{}",
            serde_json::json!({"schema_version":1,"scope":"declaration-diff","install_authorized":false,"before":old.manifest,"after":new.manifest,"before_sha256":old.sha256,"after_sha256":new.sha256,"changes":changes,"before_count":old.packages.len(),"after_count":new.packages.len()})
        );
    } else {
        println!(
            "{} to {} packages · {} changes · declaration comparison only",
            old.packages.len(),
            new.packages.len(),
            changes.len()
        );
    }
    Ok(0)
}

/// Scan a flat lock inventory without executing a resolver or following lock URLs.
pub fn scan(
    path: &Path,
    wheelhouse: Option<&Path>,
    sources: &crate::sources::Sources,
    lookup: bool,
    p: &crate::Policy,
    r: &mut crate::Report,
) -> Result<Vec<wheel::Wheel>> {
    scan_inventory(Inventory::load(path)?, wheelhouse, sources, lookup, p, r)
}

/// Review an already parsed manifest, including one read directly from a Git blob.
pub fn scan_inventory(
    inv: Inventory,
    wheelhouse: Option<&Path>,
    sources: &crate::sources::Sources,
    lookup: bool,
    p: &crate::Policy,
    r: &mut crate::Report,
) -> Result<Vec<wheel::Wheel>> {
    use crate::Decision;
    r.scope = "project-inventory-only";
    r.checks.insert(
        "manifest".into(),
        format!("{} · {} declarations", inv.manifest, inv.packages.len()),
    );
    r.checks.insert(
        "resolution".into(),
        "not performed; selected manifest only".into(),
    );
    let mut local = BTreeMap::new();
    if let Some(dir) = wheelhouse {
        ensure!(dir.symlink_metadata()?.is_dir(), "wheel directory");
        for (i, entry) in std::fs::read_dir(dir)?.enumerate() {
            ensure!(i < 1000, "directory limit");
            let file = entry?.path();
            let Some(stem) = file
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(wheel::pure_prefix)
            else {
                continue;
            };
            let Some((dist, ver)) = stem.split_once('-') else {
                continue;
            };
            let key = (canonical(dist)?, ver.to_owned());
            ensure!(local.insert(key, file).is_none(), "ambiguous wheels");
        }
    }
    let mut result = vec![];
    let mut bytes = 0u64;
    let max = if wheelhouse.is_some() { 100 } else { 10 };
    let unresolved = inv.packages.values().any(|i| i.version.is_none());
    for (n, item) in &inv.packages {
        if p.deny.contains(n) {
            r.finding(
                Decision::Block,
                "policy.denied",
                n,
                "denied distribution",
                "Remove the dependency.",
            );
            continue;
        }
        // A manifest alone is enough to review spelling, never import ownership.
        r.review_spelling(n, p);
        // Inventory limits or an unpinned sibling must not suppress a known
        // cached advisory. Keep the public lookup boundary unchanged.
        if lookup
            && sources.offline()
            && let Some(version) = &item.version
        {
            sources.advisory(n, version, p, r);
        }
        if item.version.is_none() {
            r.finding(
                Decision::Unknown,
                "project.unpinned",
                n,
                &item.requirement,
                "Supply a lockfile with exact numeric releases.",
            );
        }
    }
    if inv.packages.len() > max {
        r.finding(
            Decision::Unknown,
            "project.limit",
            "inventory",
            &format!("{} packages, limit {max}", inv.packages.len()),
            "Use a smaller input or supply a local wheelhouse for up to 100 pins.",
        );
    } else if (!unresolved || sources.offline()) && r.decision != Decision::Block {
        for (n, item) in &inv.packages {
            let Some(v) = item.version.as_deref() else {
                continue;
            };
            if inv.manifest.ends_with(".lock") && item.hashes.is_empty() {
                r.finding(Decision::Unknown,"project.no-pure-wheel",n,v,"No supported pure wheel was listed in the lock. Review the native or source artifact separately.");
                continue;
            }
            if lookup && !sources.offline() {
                sources.advisory(n, v, p, r);
            }
            if r.decision == Decision::Block {
                break;
            }
            let candidate = if wheelhouse.is_some() {
                if let Some(file) = local.get(&(n.clone(), v.to_owned())) {
                    bytes = bytes.saturating_add(file.symlink_metadata()?.len());
                    ensure!(bytes <= 500 * 1024 * 1024, "aggregate");
                    crate::local(file)
                } else {
                    Err(anyhow::anyhow!("wheel missing"))
                }
            } else {
                sources.public(n, v, r)
            };
            let Ok(w) = candidate else {
                r.finding(
                    Decision::Unknown,
                    "project.artifact-unavailable",
                    n,
                    v,
                    "Check the pinned pure wheel, supply --wheelhouse or populate a trusted cache.",
                );
                continue;
            };
            if !item.hashes.is_empty() && !item.hashes.contains(&w.sha256) {
                r.finding(
                    Decision::Block,
                    "project.hash",
                    n,
                    "wheel differs from the manifest hashes",
                    "Check the selected index, release and artifact before changing the lock.",
                );
            }
            crate::add_wheel(&mut result, w)?;
        }
    }
    r.project = Some(inv);
    Ok(result)
}
