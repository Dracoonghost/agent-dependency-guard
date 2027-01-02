//! Check every package of a project's inventory: its advisories, then the
//! wheel of each version. Nothing is installed or run.
use super::{Inventory, Item};
use crate::{Decision, Policy, Report, Wheel, canonical, sources::Sources, wheel};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// The most wheel data one run reads. A lock file is not trusted to be small.
const TOTAL: usize = 2 << 30;
const FOLDER: usize = 4000;

/// Scan a flat lock inventory without executing a resolver or following lock URLs.
pub fn scan(
    path: &Path,
    wheelhouse: Option<&Path>,
    sources: &Sources,
    lookup: bool,
    p: &Policy,
    r: &mut Report,
) -> Result<Vec<Wheel>> {
    scan_inventory(Inventory::load(path)?, wheelhouse, sources, lookup, p, r)
}

type Rank = (u8, bool, std::cmp::Reverse<u32>);

/// The wheel to read for each release in a wheel folder. It can hold one
/// release built for several systems.
fn folder(dir: &Path) -> Result<BTreeMap<(String, String), PathBuf>> {
    ensure!(dir.symlink_metadata()?.is_dir(), "wheel directory");
    let mut found: BTreeMap<(String, String), (Rank, PathBuf)> = BTreeMap::new();
    for (i, entry) in std::fs::read_dir(dir)?.enumerate() {
        ensure!(i < FOLDER, "directory limit");
        let file = entry?.path();
        let Some(name) = file.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let (Some(rank), Some((dist, ver))) = (wheel::preference(name), wheel::release_of(name))
        else {
            continue;
        };
        let key = (canonical(dist)?, ver.to_owned());
        match found.get(&key) {
            // Two wheels for every system say different things about one release.
            Some((held, _)) if held.0 == 0 && rank.0 == 0 => anyhow::bail!("ambiguous wheels"),
            Some((held, _)) if *held <= rank => (),
            _ => {
                found.insert(key, (rank, file));
            }
        }
    }
    Ok(found
        .into_iter()
        .map(|(key, (_, file))| (key, file))
        .collect())
}

/// Read one version of a package, and give the size of what was read.
fn read(
    local: Option<&BTreeMap<(String, String), PathBuf>>,
    sources: &Sources,
    n: &str,
    v: &str,
    item: &Item,
    r: &mut Report,
) -> Result<(Wheel, usize)> {
    let Some(local) = local else {
        let named: Vec<_> = item
            .files
            .iter()
            .filter(|(version, ..)| version == v)
            .map(|(_, file, hash)| (file.clone(), hash.clone()))
            .collect();
        return sources.locked(n, v, &named, r);
    };
    let file = local
        .get(&(n.to_owned(), v.to_owned()))
        .context("wheel missing")?;
    let size = file.symlink_metadata()?.len();
    Ok((crate::local(file)?, usize::try_from(size)?))
}

/// True when something already stops this package, so nothing more is fetched.
fn stopped(r: &Report, n: &str) -> bool {
    r.findings
        .iter()
        .any(|f| f.decision == Decision::Block && f.subject == n)
}

/// Review an already parsed manifest, including one read directly from a Git blob.
pub fn scan_inventory(
    inv: Inventory,
    wheelhouse: Option<&Path>,
    sources: &Sources,
    lookup: bool,
    p: &Policy,
    r: &mut Report,
) -> Result<Vec<Wheel>> {
    r.scope = "project-inventory-only";
    r.checks.insert(
        "manifest".into(),
        format!("{} · {} declarations", inv.manifest, inv.packages.len()),
    );
    r.checks.insert(
        "resolution".into(),
        "not performed; selected manifest only".into(),
    );
    let local = wheelhouse.map(folder).transpose()?;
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
        // An unpinned sibling must not suppress a known cached advisory. Keep
        // the public lookup boundary unchanged.
        if lookup && sources.offline() {
            for (v, _) in item.versions() {
                sources.advisory(n, v, p, r);
            }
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
    let mut result = vec![];
    // An unpinned manifest sends no names to a public service.
    if !unresolved || sources.offline() {
        let mut bytes = 0;
        'packages: for (n, item) in &inv.packages {
            if p.deny.contains(n) {
                continue;
            }
            for (v, hashes) in item.versions() {
                if lookup && !sources.offline() {
                    sources.advisory(n, v, p, r);
                }
                if stopped(r, n) {
                    r.checks
                        .insert(format!("artifact:{n}"), "skipped after block".into());
                    continue 'packages;
                }
                let wheeled = item
                    .files
                    .iter()
                    .any(|(version, file, _)| version == v && file.ends_with(".whl"));
                if inv.manifest.ends_with(".lock") && !wheeled {
                    r.finding(Decision::Unknown, "project.no-wheel", n, v, "The lock lists no wheel for this release. Review the source archive separately.");
                    continue;
                }
                if bytes >= TOTAL {
                    r.finding(
                        Decision::Unknown,
                        "project.limit",
                        "inventory",
                        "more than 2 GiB of wheels",
                        "Check the remaining packages in a smaller input.",
                    );
                    break 'packages;
                }
                let Ok((mut w, size)) = read(local.as_ref(), sources, n, v, item, r) else {
                    r.finding(
                        Decision::Unknown,
                        "project.artifact-unavailable",
                        n,
                        v,
                        "Check the pinned wheel, supply --wheelhouse or populate a trusted cache.",
                    );
                    continue;
                };
                bytes += size;
                if !hashes.is_empty() && !hashes.contains(&w.sha256) {
                    r.finding(
                        Decision::Block,
                        "project.hash",
                        n,
                        "wheel differs from the manifest hashes",
                        "Check the selected index, release and artifact before changing the lock.",
                    );
                }
                w.fork = result.iter().any(|seen: &Wheel| seen.name == w.name);
                crate::add_wheel(&mut result, w)?;
            }
        }
    }
    r.project = Some(inv);
    Ok(result)
}
