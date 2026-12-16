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
    json!({"manifest":label,"ecosystem":"Python","decision":r.decision,"versions":versions,
        "install_authorized":false,"scope":r.scope,"findings":r.findings,"graph":r.graph,"wheels":r.wheels.len()})
}

fn read(
    path: &Path,
    wheelhouse: Option<&Path>,
    cache: Option<PathBuf>,
    now: u64,
) -> Result<(Decision, Value)> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("filename")?;
    ensure!(
        wheelhouse.is_none() || project::FILES.contains(&name),
        "select a Python manifest"
    );
    if workspace::LOCKS.iter().any(|(f, _)| *f == name) {
        let (r, mut value) = workspace::review(path, false, cache)?;
        value.as_object_mut().context("report")?.remove("checks");
        return Ok((r.decision, value));
    }
    let policy = Policy::parse(adg::DEFAULT_POLICY)?;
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

fn next_step(row: &Value) -> String {
    let file = row["manifest"].as_str().unwrap_or("");
    match (row["decision"].as_str(), row["scope"].as_str()) {
        (Some("BLOCK"), _) => "Stop and resolve the blocking finding before continuing.".into(),
        (_, Some("unsupported input")) => "Use a regular file with a supported format. Check the lock version, sources and permissions.".into(),
        (Some("UNKNOWN"), Some("advisories-only")) => format!("Check cached OSV evidence with adg audit {file} --cache DIR. Use --public only after verifying every name and version is public."),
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
        ensure!(wheelhouse.is_none(), "select one Python manifest");
        (summary.items, _) = workspace::discover(path)?;
        for item in &summary.items {
            let file = item["file"].as_str().context("file")?;
            // Never omit a recognized but unreadable lock from the overall decision.
            if !project::FILES.contains(&file) && !workspace::LOCKS.iter().any(|(f, _)| *f == file)
            {
                continue;
            }
            let result = if item["scope"] == "skipped non-regular file" {
                None
            } else {
                read(&path.join(file), None, cache.clone(), now).ok()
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
        let (decision, value) = read(path, wheelhouse, cache, now)?;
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
) -> Result<u8> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let Ok(result) = collect(path, wheelhouse, cache, now) else {
        if json_output {
            println!(
                "{}",
                json!({"error":"invalid review input","install_authorized":false})
            )
        }
        eprintln!(
            "Choose a supported directory, manifest, ADG lock or pure wheel. Use --wheelhouse with one Python manifest only."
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
