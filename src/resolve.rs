//! Local-only resolver preview. A trusted interpreter runs a digest-pinned pip
//! in a fresh directory. Candidate wheels are data, never interpreter paths.
use crate::{Report, Wheel, archive, bounded, digest, lock, requirements::Requirement, wheel};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
const PIP_SHA256: &str = "71138adf1f4ca900cdb7d289c21b7494329f2332b6d85f0e1c42108c0384ed3e";
const DRIVER: &str = r#"
import runpy, sys
def offline(event, args):
    if event in ('socket.connect', 'socket.getaddrinfo', 'subprocess.Popen', 'os.system'):
        # Platform probes handle an unavailable external command as an OS error.
        # Preserve denial while letting those probes fall back to local metadata.
        raise PermissionError("ADG denied " + event)
sys.addaudithook(offline)
sys.path.insert(0, 'resolver.whl')
runpy.run_module('pip', run_name='__main__')
"#;

fn run(python: &Path, dir: &Path, root: &str) -> Result<()> {
    ensure!(
        python.is_absolute() && python.is_file(),
        "trusted absolute Python path required"
    );
    let diagnostics = tempfile::tempfile_in(dir)?;
    let mut child = Command::new(python)
        .current_dir(dir)
        .env_clear()
        .env("PIP_CONFIG_FILE", "/dev/null")
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .args([
            "-I",
            "-S",
            "-B",
            "-c",
            DRIVER,
            "--isolated",
            "--no-cache-dir",
            "--disable-pip-version-check",
            "--no-input",
            "install",
            "--dry-run",
            "--ignore-installed",
            "--no-index",
            "--only-binary=:all:",
            "--find-links",
            "candidates",
            "--report",
            "selection.json",
            root,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(diagnostics.try_clone()?)
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                use std::io::{Read, Seek};
                let mut log = diagnostics;
                log.rewind()?;
                let mut buf = vec![];
                log.take(32768).read_to_end(&mut buf)?;
                let log = String::from_utf8_lossy(&buf);
                for (needle, reason) in [
                    ("ADG denied subprocess", "external process denied"),
                    ("ADG denied socket", "network denied"),
                    ("No matching distribution", "no compatible wheel"),
                    ("ResolutionImpossible", "conflicting constraints"),
                    ("ModuleNotFoundError", "missing runtime module"),
                    ("PermissionError", "interpreter permission"),
                    ("ImportError", "interpreter import"),
                    ("FileNotFoundError", "missing runtime file"),
                    ("not a supported wheel", "unsupported wheel"),
                ] {
                    if log.contains(needle) {
                        bail!(reason);
                    }
                }
                bail!("pip dry run failed");
            }
            return Ok(());
        }
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("timeout");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
pub fn review(
    root: &str,
    dir: &Path,
    python: &Path,
    pip: &Path,
    report: &mut Report,
) -> Result<Vec<Wheel>> {
    report
        .checks
        .insert("resolver".into(), "input verification incomplete".into());
    let req = Requirement::parse(root)?;
    ensure!(
        root == root.trim() && !root.contains(['\n', '\r']) && dir.symlink_metadata()?.is_dir(),
        "root"
    );
    let tmp = tempfile::tempdir()?;
    let stage = tmp.path().canonicalize()?;
    let tool = bounded(pip, 4 * 1024 * 1024)?;
    ensure!(digest(&tool) == PIP_SHA256, "unverified tool");
    fs::write(stage.join("resolver.whl"), tool)?;
    let candidates = stage.join("candidates");
    fs::create_dir(&candidates)?;
    let mut allowed = BTreeMap::new();
    let mut size = 0;
    for (i, file) in fs::read_dir(dir)?.enumerate() {
        ensure!(i < 100, "candidate limit");
        let path = file?.path();
        let filename = path.file_name().and_then(|f| f.to_str()).context("name")?;
        ensure!(wheel::pure_prefix(filename).is_some(), "only wheel files");
        let bytes = bounded(&path, archive::MAX)?;
        size += bytes.len();
        ensure!(size <= 500 * 1024 * 1024, "aggregate");
        let w = wheel::parse(filename, &bytes)?;
        ensure!(wheel::valid_version(&w.version), "numeric releases only");
        ensure!(w.concerns.is_empty(), "unsupported layout");
        // No URL, path, marker, editable or build requirements enter the resolver.
        for edge in &w.requires {
            Requirement::parse(edge)?;
        }
        let staged = candidates.join(filename);
        fs::write(&staged, &bytes)?;
        allowed.insert(staged, (w.name, w.version, w.sha256));
    }
    ensure!(!allowed.is_empty(), "empty wheelhouse");
    report
        .checks
        .insert("resolver".into(), "interpreter unavailable".into());
    if let Err(error) = run(python, &stage, root) {
        if let Some(reason) = error.downcast_ref::<&'static str>() {
            report.checks.insert("resolver".into(), reason.to_string());
        }
        return Err(error);
    }
    report.checks.insert(
        "resolver".into(),
        "selection verification incomplete".into(),
    );
    let answer: Value =
        serde_json::from_slice(&bounded(&stage.join("selection.json"), 4 * 1024 * 1024)?)?;
    ensure!(
        answer["version"] == "1" && answer["pip_version"] == "26.2.1",
        "unexpected tool report"
    );
    let selected = answer["install"].as_array().context("selection")?;
    ensure!((1..=100).contains(&selected.len()), "selection limit");
    let mut roots = vec![];
    let mut wheels = vec![];
    for row in selected {
        ensure!(
            row["is_direct"] == false && row["is_yanked"] == false,
            "unsupported origin"
        );
        let src = &row["download_info"];
        let url = reqwest::Url::parse(src["url"].as_str().context("url")?)?;
        ensure!(
            url.scheme() == "file"
                && url.host_str().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "non-local result"
        );
        let local = url.to_file_path().map_err(|_| anyhow::anyhow!("file"))?;
        let (name, version, sha) = allowed.remove(&local).context("unapproved wheel")?;
        ensure!(
            src["archive_info"]["hashes"]["sha256"] == sha
                && row["metadata"]["version"] == version
                && crate::canonical(row["metadata"]["name"].as_str().context("identity")?)? == name,
            "identity"
        );
        if row["requested"] == true {
            ensure!(name == req.name && req.matches(&version), "root mismatch");
            roots.push(format!("{name}=={version}"));
        }
        wheels.push(json!({"filename":local.file_name().and_then(|f|f.to_str()).context("filename")?,"sha256":sha}));
    }
    ensure!(roots.len() == 1, "root");
    let env = &answer["environment"];
    let manifest = json!({"schema_version":1,"target":{"sys_platform":env["sys_platform"],"python_full_version":env["python_full_version"]},"roots":roots,"wheels":wheels});
    let lockfile = candidates.join("review.json");
    fs::write(&lockfile, serde_json::to_vec(&manifest)?)?;
    report
        .checks
        .insert("resolver".into(), "graph verification incomplete".into());
    let artifacts = lock::review(&lockfile, report)?;
    report.scope = "local-resolution-only";
    report
        .checks
        .insert("resolver".into(), "pip 26.2.1 · offline dry run".into());
    Ok(artifacts)
}
