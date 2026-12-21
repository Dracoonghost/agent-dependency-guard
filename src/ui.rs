//! Offline HTML snapshot. No listener, remote assets or execution of project scripts.
use crate::{check, demo};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

fn report(
    path: &Path,
    demo_only: bool,
    cache: Option<PathBuf>,
    wheelhouse: Option<&Path>,
) -> Result<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut items = vec![];
    let mut reports = vec![];
    if !demo_only {
        let result = check::collect(path, wheelhouse, cache.clone(), now, None)?;
        items = result.items;
        reports = result.reports;
    }
    let demo: Vec<_> = demo::cases()?
        .into_iter()
        .zip(["Expected owner", "Unexpected provider", "Shared namespace"])
        .map(|(r, name)| check::python(name, r))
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
    wheelhouse: Option<PathBuf>,
) -> Result<u8> {
    let Ok(html) = report(
        path.as_deref().unwrap_or(Path::new(".")),
        demo,
        cache,
        wheelhouse.as_deref(),
    ) else {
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
