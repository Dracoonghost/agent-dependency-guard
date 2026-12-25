use crate::{archive, canonical, digest};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Serialize)]
pub struct Wheel {
    pub name: String,
    pub version: String,
    pub filename: String,
    pub sha256: String,
    pub imports: BTreeSet<String>,
    pub declared: BTreeSet<String>,
    pub shared: BTreeSet<String>,
    pub files: BTreeSet<String>,
    #[serde(skip)]
    pub requires: Vec<String>,
    pub extras: BTreeSet<String>,
    #[serde(skip)]
    pub requires_python: Option<String>,
    #[serde(skip)]
    pub signals: crate::signals::Scan,
    pub concerns: BTreeSet<String>,
}

pub fn valid_version(s: &str) -> bool {
    s.len() <= 64
        && s.split('.').all(|v| {
            !v.is_empty()
                && (v.len() == 1 || !v.starts_with('0'))
                && v.bytes().all(|b| b.is_ascii_digit())
        })
}
pub fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_alphabetic() || b == b'_' || (i > 0 && b.is_ascii_digit()))
}
fn headers<'a>(s: &'a str, key: &str) -> Vec<&'a str> {
    s.lines()
        .take_while(|l| !l.is_empty())
        .filter_map(|line| line.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.trim())
        .collect()
}
fn one<'a>(s: &'a str, k: &str) -> Result<&'a str> {
    let values = headers(s, k);
    ensure!(values.len() == 1, "missing or duplicate field");
    Ok(values[0])
}
pub fn pure_prefix(filename: &str) -> Option<&str> {
    filename
        .strip_suffix("-py3-none-any.whl")
        .or_else(|| filename.strip_suffix("-py2.py3-none-any.whl"))
}
pub fn parse(filename: &str, data: &[u8]) -> Result<Wheel> {
    let prefix = pure_prefix(filename).context("unsupported tag")?;
    let (dist, ver) = prefix.split_once('-').context("wheel name")?;
    let name = canonical(dist)?;
    ensure!(
        dist.split('.').all(|part| canonical(part).is_ok()) && valid_version(ver),
        "unsupported filename"
    );
    let dir = format!("{prefix}.dist-info");
    let aux = format!("{prefix}.data/");
    let mut signals = crate::signals::Scan::default();
    let entries = archive::inspect(data, |path, bytes| {
        signals.signature(path, bytes);
        if crate::signals::source(path) {
            signals.inspect_wheel(path, bytes);
        }
        Ok(())
    })?;
    let get = |field: &str| {
        entries
            .get(&format!("{dir}/{field}"))
            .and_then(|e| e.text.as_deref())
            .context("missing metadata")
    };
    let meta = get("METADATA")?;
    let wheel = get("WHEEL")?;
    for (s, metadata) in [(meta, true), (wheel, false)] {
        let mut license = false;
        for line in s.lines().take_while(|l| !l.is_empty()) {
            ensure!(
                line.len() <= 8192 && !line.chars().any(char::is_control),
                "unsupported headers"
            );
            // Only this ignored free-text field may span space-indented lines.
            // headers() compares the exact key and never trims leading spaces.
            if license && line.starts_with(' ') {
                continue;
            }
            let (key, _) = line.split_once(':').context("unsupported headers")?;
            ensure!(
                !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "unsupported headers"
            );
            license = metadata && key.eq_ignore_ascii_case("License");
        }
    }
    ensure!(
        canonical(one(meta, "Name")?)? == name
            && one(meta, "Version")? == ver
            && matches!(
                one(meta, "Metadata-Version")?,
                "1.0" | "1.1" | "1.2" | "2.0" | "2.1" | "2.2" | "2.3" | "2.4" | "2.5"
            ),
        "metadata mismatch"
    );
    let mut tags = headers(wheel, "Tag");
    tags.sort_unstable();
    let universal = filename.ends_with("-py2.py3-none-any.whl");
    let tag_match = if universal {
        tags == ["py2-none-any", "py3-none-any"]
    } else {
        tags == ["py3-none-any"]
    };
    ensure!(
        one(wheel, "Wheel-Version")? == "1.0"
            && one(wheel, "Root-Is-Purelib")?.eq_ignore_ascii_case("true")
            && tag_match,
        "wheel mismatch"
    );
    let mut recorded = BTreeSet::new();
    for row in get("RECORD")?.lines() {
        let mut parts = row.split(',');
        let path = parts.next().context("record")?;
        let hash = parts.next().context("record")?;
        let size = parts.next().context("record")?;
        let entry = entries.get(path).context("unknown member")?;
        ensure!(
            parts.next().is_none() && recorded.insert(path),
            "duplicate record"
        );
        if path == format!("{dir}/RECORD") {
            ensure!(hash.is_empty() && size.is_empty(), "self record");
        } else {
            let decoded =
                URL_SAFE_NO_PAD.decode(hash.strip_prefix("sha256=").context("hash algorithm")?)?;
            ensure!(
                decoded.len() == 32
                    && crate::hex_bytes(&decoded) == entry.hash
                    && size == entry.size.to_string(),
                "record mismatch"
            );
        }
    }
    ensure!(recorded.len() == entries.len(), "missing record");
    let declarations = |key: &str| -> Result<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        for item in headers(meta, key) {
            if item.is_empty() && key == "Import-Name" {
                continue;
            }
            let v = item.strip_suffix("; private").unwrap_or(item).trim();
            ensure!(
                v.len() <= 512 && v.split('.').all(identifier),
                "bad import metadata"
            );
            names.insert(v.to_string());
        }
        Ok(names)
    };
    let python = headers(meta, "Requires-Python");
    ensure!(python.len() <= 1, "conflicting Python requirements");
    let mut extras = BTreeSet::new();
    for extra in headers(meta, "Provides-Extra") {
        ensure!(
            extras.insert(canonical(extra)?) && extras.len() <= 128,
            "invalid or duplicate extra"
        );
    }
    let mut w = Wheel {
        signals,
        extras,
        requires_python: python.first().map(|s| s.to_string()),
        name,
        version: ver.into(),
        filename: filename.into(),
        sha256: digest(data),
        imports: BTreeSet::new(),
        declared: declarations("Import-Name")?,
        shared: declarations("Import-Namespace")?,
        files: BTreeSet::new(),
        requires: headers(meta, "Requires-Dist")
            .into_iter()
            .map(str::to_string)
            .collect(),
        concerns: BTreeSet::new(),
    };
    ensure!(
        w.requires.iter().map(String::len).sum::<usize>() <= 65536
            && w.requires.len() <= 256
            && w.shared.len() + w.declared.len() <= 256,
        "header count"
    );
    // Preserve the verified inventory without widening the layouts that
    // can be approved by the resolver or staging code.
    if dist.contains('.') {
        w.concerns.insert("dotted-distribution".into());
    }
    let mut folded = BTreeSet::new();
    for key in entries.keys() {
        if key.contains('{') {
            w.concerns.insert("literal-template-directory".into());
        }
        if key.starts_with(&format!("{dir}/")) {
            continue;
        }
        let path = if let Some(rest) = key.strip_prefix(&aux) {
            // These destinations are outside the import inventory. Retain the
            // RECORD-verified source evidence, but never clear this layout.
            if rest.starts_with("data/") || rest.starts_with("scripts/") {
                w.concerns.insert("unsupported-relocation".into());
                continue;
            }
            rest.strip_prefix("purelib/")
                .or_else(|| rest.strip_prefix("platlib/"))
                .context("unsupported relocation")?
        } else {
            key.as_str()
        };
        let root = path.split('/').next().unwrap_or_default();
        ensure!(
            !root.to_ascii_lowercase().ends_with(".dist-info")
                && !root.to_ascii_lowercase().ends_with(".data")
                && folded.insert(path.to_ascii_lowercase()),
            "conflicting layout"
        );
        w.files.insert(path.to_owned());
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".py") && !path.ends_with(".py") {
            w.concerns.insert("ambiguous-case".into());
        }
        if [
            ".pth", ".so", ".pyd", ".pyc", ".dll", ".dylib", ".node", ".wasm", ".exe",
        ]
        .iter()
        .any(|e| lower.ends_with(e))
            || matches!(lower.as_str(), "sitecustomize.py" | "usercustomize.py")
        {
            w.concerns.insert("unsupported-load-path".into());
        }
        if let Some(module) = path.strip_suffix(".py") {
            let module = module.strip_suffix("/__init__").unwrap_or(module);
            // Nested hyphenated files can be loaded dynamically. Keep their exact
            // names so the enclosing package still participates in ownership checks.
            if identifier(root)
                && module.split('/').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                })
                || module.split('/').all(identifier)
            {
                w.imports.insert(module.replace('/', "."));
            } else {
                w.concerns.insert("ambiguous-module".into());
            }
        } else if path.contains('/') && identifier(root) {
            w.imports.insert(root.into());
        }
    }
    for path in &folded {
        ensure!(
            !path
                .match_indices('/')
                .any(|(i, _)| folded.contains(&path[..i])),
            "file/directory conflict"
        );
    }
    if !headers(meta, "Import-Name").is_empty() && w.declared.is_empty() && !w.imports.is_empty() {
        w.concerns.insert("empty-import-claim".into());
    }
    Ok(w)
}
