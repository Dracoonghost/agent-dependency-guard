//! Offline HTML snapshot. No listener, remote assets or execution of project scripts.
use crate::{demo, workspace};
use adg::{Policy, Report, project, sources::Sources};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

fn python(label: &str, r: Report) -> Value {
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
        "scope":r.scope,"findings":r.findings,"graph":r.graph,"wheels":r.wheels.len()})
}

fn read(path: &Path, cache: Option<PathBuf>, now: u64) -> Result<Value> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("filename")?;
    if workspace::LOCKS.iter().any(|(f, _)| *f == name) {
        let (_, mut value) = workspace::review(path, false, cache)?;
        value.as_object_mut().context("report")?.remove("checks");
        return Ok(value);
    }
    let policy = Policy::parse(adg::DEFAULT_POLICY)?;
    let mut report = Report::new(&policy, now);
    let lookup = cache.is_some();
    let sources = Sources::new(false, cache)?;
    let (label, wheels) = if project::FILES.contains(&name) {
        (
            name,
            project::scan(path, None, &sources, lookup, &policy, &mut report)?,
        )
    } else {
        ensure!(name.ends_with(".json"), "input");
        let ws = adg::lock::review(path, &mut report)?;
        if lookup {
            for w in &ws {
                sources.advisory(&w.name, &w.version, &policy, &mut report)
            }
        }
        ("ADG lock", ws)
    };
    report.evaluate(&policy, wheels);
    Ok(python(label, report))
}

fn report(path: &Path, demo_only: bool, cache: Option<PathBuf>) -> Result<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut items = vec![];
    let mut reports = vec![];
    if !demo_only {
        if let Some(ref dir) = cache {
            Sources::new(false, Some(dir.clone()))?;
        }
        if path.symlink_metadata()?.is_dir() {
            (items, _) = workspace::discover(path)?;
            for item in &items {
                let file = item["file"].as_str().context("file")?;
                if matches!(item["scope"].as_str(), Some("declarations" | "advisories")) {
                    reports.push(read(&path.join(file),cache.clone(),now).unwrap_or_else(|_|json!({
                        "manifest":file,"ecosystem":item["stack"],"decision":"UNKNOWN","scope":"unsupported input",
                        "versions":[],"findings":[{"rule":"input.unsupported","decision":"UNKNOWN","subject":file,
                        "evidence":"Could not read all required entries.","remedy":"Check the lock format and file permissions."}]})))
                }
            }
        } else {
            reports.push(read(path, cache.clone(), now)?);
        }
    }
    let demo: Vec<_> = demo::cases()?
        .into_iter()
        .zip(["Expected owner", "Unexpected provider", "Shared namespace"])
        .map(|(r, name)| python(name, r))
        .collect();
    let data = serde_json::to_vec(
        &json!({"reports":reports,"items":items,"demo":demo,"demoOnly":demo_only,
        "at":now,"version":env!("CARGO_PKG_VERSION"),"cache":cache.is_some(),"install_authorized":false}),
    )?;
    ensure!(data.len() <= 16 * 1024 * 1024, "report too large");
    // Encode all input as data and render using textContent only.
    Ok(include_str!("ui.html").replace("__ADG_DATA__", &STANDARD.encode(data)))
}

fn save(html: &str, output: Option<PathBuf>) -> Result<PathBuf> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("adg-review-").suffix(".html");
    let mut f = if let Some(ref path) = output {
        ensure!(path.extension().is_some_and(|s| s == "html"), "extension");
        builder.tempfile_in(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
    } else {
        builder.tempfile()?
    };
    f.write_all(html.as_bytes())?;
    f.as_file().sync_all()?;
    if let Some(path) = output {
        f.persist_noclobber(&path)?;
        Ok(path)
    } else {
        Ok(f.keep()?.1)
    }
}

pub fn run(
    path: Option<PathBuf>,
    demo: bool,
    output: Option<PathBuf>,
    cache: Option<PathBuf>,
) -> Result<u8> {
    let Ok(html) = report(path.as_deref().unwrap_or(Path::new(".")), demo, cache) else {
        eprintln!(
            "Could not read this input. Try adg ui --demo, a supported project directory, or one lock file with a private cache."
        );
        return Ok(2);
    };
    let open = output.is_none();
    let Ok(file) = save(&html, output) else {
        eprintln!("Choose a new writable .html path. Existing files are never replaced.");
        return Ok(2);
    };
    println!(
        "Offline snapshot saved to {file:?}. Delete it after use if it contains private names."
    );
    if open {
        let opener = if cfg!(target_os = "macos") {
            "/usr/bin/open"
        } else {
            "/usr/bin/xdg-open"
        };
        if !std::process::Command::new(opener)
            .arg(&file)
            .status()
            .is_ok_and(|s| s.success())
        {
            eprintln!(
                "Open the saved HTML file in your browser. For headless use, pass --output report.html."
            );
        }
    }
    Ok(0)
}
