//! Offline, per-input reviews shared by the terminal and HTML snapshot.
use crate::workspace;
use adg::{Decision, Policy, Report, project, sources::Sources};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Serialize)]
pub struct Summary {
    schema_version: u8,
    scope: &'static str,
    decision: Decision,
    network: bool,
    install_authorized: bool,
    pub items: Vec<Value>,
    pub reports: Vec<Value>,
}

pub fn python(label: &str, r: Report) -> Value {
    let versions = match &r.project {
        Some(inv) => inv
            .packages
            .iter()
            .map(|(name, item)| json!([name, item.requirement]))
            .collect::<Vec<_>>(),
        None => r
            .wheels
            .iter()
            .map(|w| json!([w.name, w.version]))
            .collect(),
    };
    json!({"manifest":label,"ecosystem":"Python","decision":r.decision,"assessment":r.assessment,"versions":versions,
        "install_authorized":false,"scope":r.scope,"findings":r.findings,"graph":r.graph,"wheels":r.wheels.len()})
}

pub fn extra(name: &str) -> bool {
    matches!(name, "package.json" | "binding.gyp")
        || adg::signals::source(name)
        || name.ends_with(".tgz")
        || crate::npm::LOCKS.contains(&name)
}

pub fn selected(name: &str) -> bool {
    project::FILES.contains(&name)
        || workspace::LOCKS.iter().any(|(f, _)| *f == name)
        || matches!(
            name,
            "package.json" | "binding.gyp" | "setup.py" | "sitecustomize.py" | "usercustomize.py"
        )
        || name.ends_with(".pth")
        || name.ends_with(".whl")
        || name.ends_with(".tgz")
}

/// Read the same immutable input for metadata, static checks and policy evaluation.
/// No path from a Git tree is ever opened or joined to a filesystem path.
pub struct Offline<'a> {
    pub policy: &'a Policy,
    pub cache: Option<PathBuf>,
    pub now: u64,
}
impl Offline<'_> {
    pub fn review(
        &self,
        name: &str,
        data: &[u8],
        base: Option<&[u8]>,
        integrity: Option<&str>,
    ) -> Result<(Decision, Value)> {
        let mut scan = adg::signals::Scan::default();
        let label = name
            .chars()
            .flat_map(char::escape_default)
            .collect::<String>();
        let mut r = Report::new(self.policy, self.now);
        let mut versions = json!([]);
        let mut stack = "npm";
        r.scope = "static-indicators-only";
        ensure!(
            integrity.is_none() || name.ends_with(".tgz"),
            "expected npm tarball"
        );
        if project::FILES.contains(&name) || name.ends_with(".whl") {
            let sources = Sources::new(false, self.cache.clone())?;
            let wheels = if name.ends_with(".whl") {
                let w = adg::wheel::parse(name, data)?;
                if self.cache.is_some() {
                    sources.advisory(&w.name, &w.version, self.policy, &mut r)
                }
                vec![w]
            } else {
                project::scan_inventory(
                    project::Inventory::parse(name, data)?,
                    None,
                    &sources,
                    self.cache.is_some(),
                    self.policy,
                    &mut r,
                )?
            };
            r.evaluate(self.policy, wheels);
            return Ok((r.decision, python(name, r)));
        }
        if name == "package.json" || name == "binding.gyp" || crate::npm::LOCKS.contains(&name) {
            scan.signature(&label, data);
        }
        if name == "package.json" || crate::npm::LOCKS.contains(&name) {
            crate::npm::metadata(&mut scan, name, data, base);
            if name == "package.json" {
                match crate::npm::declarations(data) {
                    Ok(entries) => versions = json!(entries),
                    Err(_) => scan.gap(name, "npm.inventory-incomplete"),
                }
            }
        }
        if workspace::LOCKS.iter().any(|(f, _)| *f == name) {
            match workspace::review_data(name, data, false, self.cache.clone(), self.policy) {
                Ok((report, mut value)) => {
                    if !crate::npm::LOCKS.contains(&name) {
                        value.as_object_mut().context("report")?.remove("checks");
                        return Ok((report.decision, value));
                    }
                    r = report;
                    r.scope = "npm-metadata-and-advisories";
                    versions = value["versions"].take();
                }
                Err(_) if crate::npm::LOCKS.contains(&name) => {
                    scan.gap(name, "npm.inventory-incomplete")
                }
                Err(e) => return Err(e),
            }
        } else if name.ends_with(".tgz") {
            let identity = crate::npm::package(&mut scan, data, integrity);
            if let Some(dir) = &self.cache {
                r.scope = "npm-archive-and-advisories";
                if let Some((n, v)) = identity {
                    versions = json!([[n, v]]);
                    Sources::new(false, Some(dir.clone()))?.lookup(
                        "npm",
                        &n,
                        &v,
                        self.policy,
                        &mut r,
                    );
                } else {
                    r.incomplete("advisory.missing", "npm tarball");
                }
            }
        } else if name == "binding.gyp" {
            crate::npm::native(&mut scan, name);
        } else if adg::signals::source(name) {
            stack = "Source";
            scan.inspect_standalone(&label, data);
        } else {
            ensure!(name == "package.json", "unsupported input");
        }
        r.assessment.scanned(scan.signatures);
        for f in scan.findings {
            r.finding(f.decision, f.rule, &f.subject, &f.evidence, f.remedy);
        }
        Ok((
            r.decision,
            json!({"manifest":label,"ecosystem":stack,"decision":r.decision,"assessment":r.assessment,"versions":versions,
            "scope":r.scope,"findings":r.findings,"input_sha256":adg::digest(data),"install_authorized":false}),
        ))
    }
}

fn read(
    path: &Path,
    wheelhouse: Option<&Path>,
    cache: Option<PathBuf>,
    now: u64,
    integrity: Option<&str>,
) -> Result<(Decision, Value)> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("filename")?;
    ensure!(
        wheelhouse.is_none() || project::FILES.contains(&name),
        "select a Python manifest"
    );
    let policy = Policy::parse(adg::DEFAULT_POLICY)?;
    ensure!(
        integrity.is_none() || name.ends_with(".tgz"),
        "expected npm tarball"
    );
    if extra(name) || workspace::LOCKS.iter().any(|(f, _)| *f == name) {
        return Offline {
            policy: &policy,
            cache,
            now,
        }
        .review(name, &adg::bounded(path, 8 * 1024 * 1024)?, None, integrity);
    }
    let mut r = Report::new(&policy, now);
    let lookup = cache.is_some();
    let sources = Sources::new(false, cache)?;
    let (label, wheels) = if project::FILES.contains(&name) {
        (
            name,
            project::scan(path, wheelhouse, &sources, lookup, &policy, &mut r)?,
        )
    } else {
        let (label, ws) = if name.ends_with(".whl") {
            ("Python wheel", vec![adg::local(path)?])
        } else {
            ensure!(
                name.ends_with(".json") && name != "package.json",
                "unsupported input"
            );
            ("ADG lock", adg::lock::review(path, &mut r)?)
        };
        if lookup {
            for w in &ws {
                sources.advisory(&w.name, &w.version, &policy, &mut r)
            }
        }
        (label, ws)
    };
    r.evaluate(&policy, wheels);
    Ok((r.decision, python(label, r)))
}

pub fn display_assessment(row: &Value) {
    let a = &row["assessment"];
    if let Some(availability) = a["advisories"].as_str() {
        let local = a["local"].as_str().unwrap_or("NOT_CHECKED");
        let sig = &a["signatures"];
        let result = a["advisory_decision"]
            .as_str()
            .map(|v| format!(" ({v})"))
            .unwrap_or_default();
        println!(
            "  Local checks {local} · Advisory evidence {availability}{result} · YARA-X {} files, {} matched{}",
            sig["files_scanned"],
            sig["files_matched"],
            if sig["incomplete"] == true {
                " (incomplete)"
            } else if sig["separated_dns_comments"].as_u64().unwrap_or(0) > 0 {
                " (DNS markers in separate comment sentences only)"
            } else {
                ""
            }
        );
    }
}

fn next_step(row: &Value) -> String {
    let file = row["manifest"].as_str().unwrap_or("");
    match (row["decision"].as_str(), row["scope"].as_str()) {
        (Some("BLOCK"), _) => "Stop and resolve the blocking finding before continuing.".into(),
        (_, Some("unsupported input")) => "Use a regular file with a supported format. Check the lock version, sources and permissions.".into(),
        (Some("UNKNOWN"), Some("advisories-only")) => format!("Check cached OSV evidence with adg audit {file} --cache DIR. Use --public only after verifying every name and version is public."),
        (_, Some("static-indicators-only")) => "Review the indicated code paths. Check locked versions and advisory evidence separately.".into(),
        (_, Some("npm-metadata-and-advisories")) => "Verify registry, integrity and actual lifecycle commands. Refresh missing advisory evidence from a trusted source.".into(),
        (_, Some("advisories-only")) => "Only listed versions were checked against advisory data. Review the actual packages separately.".into(),
        _ if project::FILES.contains(&file) && row["wheels"] == 0 => format!("Use exact pins and run adg check {file} --wheelhouse DIR with matching local pure wheels to check import ownership."),
        (Some("UNKNOWN"), _) => "Check the findings and supply fresh evidence from a private cache with --cache DIR.".into(),
        _ => "Review the reported scope before continuing. A scan cannot authorize installation.".into(),
    }
}

pub fn collect(
    path: &Path,
    wheelhouse: Option<&Path>,
    cache: Option<PathBuf>,
    now: u64,
    integrity: Option<&str>,
) -> Result<Summary> {
    let mut summary = Summary {
        schema_version: 1,
        scope: "offline-review",
        decision: Decision::Allow,
        network: false,
        install_authorized: false,
        items: vec![],
        reports: vec![],
    };
    if let Some(ref dir) = cache {
        Sources::new(false, Some(dir.clone()))?;
    }
    if path.symlink_metadata()?.is_dir() {
        ensure!(integrity.is_none(), "expected a single file");
        ensure!(wheelhouse.is_none(), "select one Python manifest");
        (summary.items, _) = workspace::discover(path)?;
        for item in &summary.items {
            let file = item["file"].as_str().context("file")?;
            // Never omit a recognized but unreadable lock from the overall decision.
            if !selected(file) || item["scope"] == "declared only" {
                continue;
            }
            let result = if item["scope"] == "skipped non-regular file" {
                None
            } else {
                read(&path.join(file), None, cache.clone(), now, None).ok()
            };
            let (decision, value) = result.unwrap_or_else(|| {
                let unsupported = json!({
                    "manifest":file, "ecosystem":item["stack"], "decision":"UNKNOWN",
                    "scope":"unsupported input", "install_authorized":false, "versions":[],
                    "findings":[{
                        "rule":"input.unsupported", "decision":"UNKNOWN", "subject":file,
                        "evidence":"Could not read all required entries.",
                        "remedy":"Check the lock format and file permissions. Symlinks are skipped."
                    }]
                });
                (Decision::Unknown, unsupported)
            });
            summary.decision = summary.decision.max(decision);
            summary.reports.push(value);
        }
    } else {
        let (decision, value) = read(path, wheelhouse, cache, now, integrity)?;
        summary.decision = decision;
        summary.reports.push(value);
    }
    if summary.reports.is_empty() {
        summary.decision = Decision::Unknown
    }
    for row in &mut summary.reports {
        row["next_step"] = next_step(row).into();
    }
    Ok(summary)
}

pub fn run(
    path: &Path,
    wheelhouse: Option<&Path>,
    cache: Option<PathBuf>,
    json_output: bool,
    integrity: Option<&str>,
) -> Result<u8> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let Ok(result) = collect(path, wheelhouse, cache, now, integrity) else {
        if json_output {
            println!(
                "{}",
                json!({"error":"invalid review input","install_authorized":false})
            )
        }
        eprintln!(
            "Choose a supported directory, manifest, ADG lock, source file, npm tarball or pure wheel. Use --wheelhouse with one Python manifest only."
        );
        return Ok(2);
    };
    if json_output {
        println!("{}", serde_json::to_string(&result)?);
    } else {
        println!(
            "{} · Inputs reviewed {} · offline only · no installation",
            format!("{:?}", result.decision).to_uppercase(),
            result.reports.len()
        );
        if result.reports.is_empty() {
            println!(
                "No supported inputs in this directory. Use adg init for discovery or specify a lockfile or wheel."
            );
        }
        for r in &result.reports {
            let field = |k: &str| r[k].as_str().unwrap_or("");
            let count = r["versions"].as_array().context("inventory")?.len();
            println!(
                "\n{}  {} · {} · {count} entries",
                field("decision"),
                field("manifest"),
                field("scope")
            );
            display_assessment(r);
            let mut fs = r["findings"]
                .as_array()
                .context("findings")?
                .iter()
                .collect::<Vec<_>>();
            fs.sort_by_key(|f| match f["decision"].as_str() {
                Some("BLOCK") => 0,
                Some("REVIEW") => 1,
                _ => 2,
            });
            for f in fs.iter().take(6) {
                let get = |k: &str| f[k].as_str().unwrap_or("");
                println!(
                    "  {} [{}] {} — {}",
                    get("decision"),
                    get("rule"),
                    get("subject"),
                    get("evidence")
                );
                println!("    {}", get("remedy"));
            }
            if fs.len() > 6 {
                println!(
                    "  {} more findings. Use --json or adg ui for details.",
                    fs.len() - 6
                );
            }
            println!("  {}", field("next_step"));
        }
    }
    Ok(result.decision.code())
}
