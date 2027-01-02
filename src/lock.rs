//! Local lock review for a bounded subset of conditional dependencies only.
//! A digest binds a review to its inputs. It is not a signature or approval.
use crate::markers::{self, Target};
use crate::requirements::Requirement;
use crate::{Decision, Report, Wheel, bounded, canonical, digest, wheel};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    filename: String,
    sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock {
    schema_version: u8,
    roots: BTreeSet<String>,
    wheels: Vec<Artifact>,
    target: Option<Target>,
}
#[derive(Debug, Serialize)]
pub struct Graph {
    pub roots: BTreeSet<String>,
    pub edges: BTreeMap<String, BTreeSet<String>>,
    pub input_sha256: String,
    pub target: Option<Target>,
    pub active_extras: BTreeMap<String, BTreeSet<String>>,
}
pub fn pin(input: &str) -> Result<(String, String)> {
    let (n, v) = input.split_once("==").context("exact pin")?;
    ensure!(wheel::valid_version(v.trim()), "version");
    Ok((canonical(n.trim())?, v.trim().into()))
}
fn exact(input: &str) -> Result<String> {
    let (n, v) = pin(input)?;
    Ok(format!("{n}=={v}"))
}
pub fn review(path: &Path, r: &mut Report) -> Result<Vec<Wheel>> {
    let mut lock: Lock = serde_json::from_slice(&bounded(path, 256 * 1024)?)?;
    ensure!(
        lock.schema_version == 1
            && (1..=100).contains(&lock.wheels.len())
            && (1..=100).contains(&lock.roots.len()),
        "lock bounds"
    );
    if let Some(t) = &lock.target {
        t.validate()?;
    }
    let mut roots = BTreeSet::new();
    let mut pending = BTreeSet::new();
    for root in &lock.roots {
        let (base, extras) = markers::split_extras(root)?;
        let node = exact(&base)?;
        roots.insert(node.clone());
        pending.insert((node.clone(), String::new()));
        for extra in extras {
            pending.insert((node.clone(), extra));
        }
    }
    lock.wheels.sort_by(|a, b| a.filename.cmp(&b.filename));
    let mut edges = BTreeMap::new();
    let mut wheels = Vec::new();
    let mut size = 0;
    for record in &lock.wheels {
        let f = &record.filename;
        ensure!(
            f.len() <= 256
                && wheel::pure_prefix(f).is_some()
                && f.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && record.sha256.len() == 64
                && record.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "lock artifact"
        );
        let local = path.parent().context("directory")?.join(f);
        let bytes = bounded(&local, crate::archive::MAX)?;
        size += bytes.len();
        ensure!(size <= 500 * 1024 * 1024, "aggregate size");
        if digest(&bytes) != record.sha256 {
            r.finding(
                Decision::Block,
                "lock.hash",
                f,
                "wheel differs from lock",
                "Recover the trusted artifact and review again.",
            );
            continue;
        }
        let parsed = wheel::parse(f, &bytes).ok();
        let Some(w) = parsed.filter(|w| wheel::valid_version(&w.version)) else {
            r.incomplete("wheel.invalid-or-unsupported", f);
            continue;
        };
        crate::add_wheel(&mut wheels, w)?;
    }
    let selected: BTreeMap<_, _> = wheels
        .iter()
        .map(|w| (w.name.as_str(), w.version.as_str()))
        .collect();
    let mut complete = wheels.len() == lock.wheels.len() && selected.len() == wheels.len();
    let index: BTreeMap<_, _> = wheels
        .iter()
        .map(|w| (format!("{}=={}", w.name, w.version), w))
        .collect();
    let mut active_extras = BTreeMap::<String, BTreeSet<String>>::new();
    let mut visited = BTreeSet::new();
    let mut processed = BTreeSet::new();
    let mut activated = BTreeSet::new();
    let mut work = 0;
    while let Some((node, extra)) = pending.pop_first() {
        if !processed.insert((node.clone(), extra.clone())) {
            continue;
        }
        let Some(w) = index.get(&node) else {
            complete = false;
            r.incomplete("graph.missing", &node);
            continue;
        };
        if visited.insert(node.clone()) {
            edges.insert(node.clone(), BTreeSet::new());
            if let (Some(target), Some(spec)) = (&lock.target, &w.requires_python) {
                match Requirement::parse(&format!("python{spec}")) {
                    Ok(req)
                        if !spec.is_empty()
                            && spec
                                .trim_start()
                                .starts_with(['=', '!', '<', '>', '~', '('])
                            && req.name == "python" =>
                    {
                        if !req.matches(&target.python_full_version) {
                            r.finding(
                                Decision::Block,
                                "graph.python-version",
                                &node,
                                "Requires-Python excludes the lock target",
                                "Choose a compatible release or correct the target.",
                            );
                        }
                    }
                    _ => {
                        complete = false;
                        r.incomplete("graph.unsupported-python", &node);
                    }
                }
            }
        }
        if !extra.is_empty() {
            if !w.extras.contains(&extra) {
                complete = false;
                r.incomplete("graph.undeclared-extra", &node);
                continue;
            }
            active_extras
                .entry(node.clone())
                .or_default()
                .insert(extra.clone());
        }
        work += w.requires.len();
        if work > 50000 || pending.len() > 4096 || processed.len() > 4096 {
            complete = false;
            r.incomplete("graph.limit", "request");
            break;
        }
        for (i, text) in w.requires.iter().enumerate() {
            let key = (&w.name, i);
            if activated.contains(&key) {
                continue;
            }
            let base = if let Some((base, condition)) = text.split_once(';') {
                match markers::active(condition, lock.target.as_ref(), &extra) {
                    Ok(false) => continue,
                    Ok(true) => base.trim(),
                    Err(_) => {
                        complete = false;
                        activated.insert(key);
                        r.finding(
                            Decision::Unknown,
                            "graph.unsupported-marker",
                            &node,
                            "Marker is unsupported or lacks target information",
                            "Supply an explicit lock target and check marker coverage.",
                        );
                        continue;
                    }
                }
            } else {
                text
            };
            activated.insert(key);
            let Ok((base, extras)) = markers::split_extras(base) else {
                complete = false;
                r.incomplete("graph.unsupported-extra", &node);
                continue;
            };
            let Ok(req) = Requirement::parse(&base) else {
                complete = false;
                r.incomplete("graph.unsupported-requirement", &node);
                continue;
            };
            let Some(version) = selected.get(req.name.as_str()) else {
                complete = false;
                r.finding(
                    Decision::Unknown,
                    "graph.missing",
                    &node,
                    &req.name,
                    "Supply the missing wheel and its SHA-256 in the lock.",
                );
                continue;
            };
            let child = format!("{}=={version}", req.name);
            if !req.matches(version) {
                r.finding(
                    Decision::Block,
                    "graph.constraint",
                    &node,
                    &format!("{child} does not satisfy {base}"),
                    "Select a compatible version and regenerate the lock.",
                );
            }
            edges.entry(node.clone()).or_default().insert(child.clone());
            pending.insert((child.clone(), String::new()));
            for e in extras {
                pending.insert((child.clone(), e));
            }
        }
    }
    if let Some(t) = &lock.target {
        r.checks.insert(
            "lock-target".into(),
            format!(
                "Python {} on {} (lock declaration only)",
                t.python_full_version, t.sys_platform
            ),
        );
    }
    for node in index.keys() {
        if complete && !visited.contains(node) {
            r.finding(
                Decision::Block,
                "graph.unreachable",
                node,
                "not required by any root",
                "Remove unexplained wheels from the lock.",
            );
        }
    }
    r.checks.insert(
        "graph".into(),
        if complete { "traversed" } else { "incomplete" }.into(),
    );
    let input_sha256 = digest(&serde_json::to_vec(&(
        "adg-review-v1",
        r.scanner,
        &r.policy_sha256,
        &lock,
        &edges,
    ))?);
    r.scope = "local-lock-inventory-only";
    r.graph = Some(Graph {
        roots,
        edges,
        input_sha256,
        target: lock.target,
        active_extras,
    });
    Ok(wheels)
}
