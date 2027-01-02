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
    /// Compiled files, which get a signature scan and no review of their code.
    #[serde(skip_serializing_if = "is_zero")]
    pub compiled_files: usize,
    /// Another version of this name that a lock holds for other systems. It
    /// is never installed beside the first.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fork: bool,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

pub fn valid_version(s: &str) -> bool {
    s.len() <= 64
        && s.split('.').all(|v| {
            !v.is_empty()
                && (v.len() == 1 || !v.starts_with('0'))
                && v.bytes().all(|b| b.is_ascii_digit())
        })
}
/// A version as PyPI writes a release, pre-releases and post-releases
/// included. A local label, as in `1.0+cpu`, is never on PyPI.
pub fn release_version(s: &str) -> bool {
    s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'.')
        && crate::malware::version::key(false, s).is_some()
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
/// What a wheel's file name says: `name-version-python-abi-platform.whl`,
/// with an optional build number after the version.
pub struct FileName<'a> {
    /// `name-version`, which also names its metadata folder.
    pub prefix: &'a str,
    python: &'a str,
    abi: &'a str,
    platform: &'a str,
}
impl FileName<'_> {
    /// Built for some systems only, with compiled files.
    pub fn compiled(&self) -> bool {
        self.platform != "any"
    }
}

/// Every tag that `python-abi-platform` stands for, each part of which can
/// list several with dots.
fn tags(python: &str, abi: &str, platform: &str) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    for python in python.split('.') {
        for abi in abi.split('.') {
            for platform in platform.split('.') {
                all.insert(format!("{python}-{abi}-{platform}"));
            }
        }
    }
    all
}

/// The distribution and version that any wheel's file name gives.
pub fn release_of(filename: &str) -> Option<(&str, &str)> {
    let parts: Vec<_> = filename.strip_suffix(".whl")?.split('-').collect();
    matches!(parts.len(), 5 | 6).then(|| (parts[0], parts[1]))
}

/// A wheel for every system is read only when it is for Python 3.
pub fn file_name(filename: &str) -> Option<FileName<'_>> {
    let parts: Vec<_> = filename.strip_suffix(".whl")?.split('-').collect();
    let tags = match parts.len() {
        5 => 2,
        6 if parts[2].starts_with(|c: char| c.is_ascii_digit()) => 3,
        _ => return None,
    };
    let (python, abi, platform) = (parts[tags], parts[tags + 1], parts[tags + 2]);
    let plain = [python, abi, platform].iter().all(|tag| {
        !tag.is_empty()
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.".contains(&b))
    });
    if filename.len() > 256 || !plain || platform == "any" && pure_prefix(filename).is_none() {
        return None;
    }
    Some(FileName {
        prefix: &filename[..parts[0].len() + 1 + parts[1].len()],
        python,
        abi,
        platform,
    })
}

/// Whether a system of `platform` tags is the one ADG runs on.
fn here(platform: &str) -> bool {
    let arch = std::env::consts::ARCH;
    match std::env::consts::OS {
        "linux" => {
            (platform.starts_with("manylinux") || platform.starts_with("linux_"))
                && platform.ends_with(arch)
        }
        "macos" => {
            platform.starts_with("macosx_")
                && (platform.ends_with("universal2")
                    || platform.ends_with(if arch == "aarch64" { "arm64" } else { arch }))
        }
        "windows" => {
            platform
                == if arch == "aarch64" {
                    "win_arm64"
                } else {
                    "win_amd64"
                }
        }
        _ => false,
    }
}

/// Which of a release's wheels to read, the lowest first: one for every
/// system, then one for this system, then one for Linux, and in each case
/// the one for the newest CPython.
pub(crate) fn preference(filename: &str) -> Option<(u8, bool, std::cmp::Reverse<u32>)> {
    let file = file_name(filename)?;
    let any = |test: fn(&str) -> bool| file.platform.split('.').any(test);
    let system = if !file.compiled() {
        0
    } else if any(here) {
        1
    } else if any(|p| p.starts_with("manylinux") && p.ends_with("x86_64")) {
        2
    } else {
        3
    };
    let minor = file
        .python
        .split('.')
        .filter_map(|tag| tag.strip_prefix("cp3")?.parse().ok())
        .max();
    // A build without the global lock, or for another Python, is the rarer one.
    let rare = file.compiled() && (file.abi.ends_with('t') || minor.is_none());
    Some((system, rare, std::cmp::Reverse(minor.unwrap_or(0))))
}

/// The largest file ADG reads under this name.
pub(crate) fn max_bytes(filename: &str) -> usize {
    match file_name(filename) {
        Some(file) if file.compiled() => archive::COMPILED.archive,
        _ => archive::MAX,
    }
}

/// Whether a file starts as a compiled program or library does.
fn program(bytes: &[u8]) -> bool {
    [
        &b"\x7fELF"[..],
        b"MZ",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    ]
    .iter()
    .any(|start| bytes.starts_with(start))
}

pub fn parse(filename: &str, data: &[u8]) -> Result<Wheel> {
    let file = file_name(filename).context("unsupported tag")?;
    let (prefix, compiled) = (file.prefix, file.compiled());
    let (dist, ver) = prefix.split_once('-').context("wheel name")?;
    let name = canonical(dist)?;
    ensure!(
        dist.split('.').all(|part| canonical(part).is_ok()) && release_version(ver),
        "unsupported filename"
    );
    let dir = format!("{prefix}.dist-info");
    let aux = format!("{prefix}.data/");
    let mut signals = crate::signals::Scan::default();
    if compiled {
        signals.large_package();
    }
    let mut programs = BTreeSet::new();
    let limits = if compiled {
        archive::COMPILED
    } else {
        archive::PLAIN
    };
    let entries = archive::inspect(data, limits, |path, bytes| {
        if compiled && program(bytes) {
            programs.insert(path.to_owned());
            signals.signature_program(path, bytes);
        } else {
            signals.signature(path, bytes);
        }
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
            // Only this ignored free-text field may span space-indented lines,
            // and hold tabs in them. headers() compares the exact key and
            // never trims leading spaces.
            let continued = license && line.starts_with(' ');
            ensure!(
                line.len() <= 8192
                    && !line
                        .chars()
                        .any(|c| c.is_control() && !(continued && c == '\t')),
                "unsupported headers"
            );
            if continued {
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
    let mut written = headers(wheel, "Tag");
    written.sort_unstable();
    let universal = filename.ends_with("-py2.py3-none-any.whl");
    let tag_match = if compiled {
        // A tool that repairs a wheel can add a name to the file name without
        // adding its tag here, so each tag here must be one of the names.
        // Some tools write several on one line, as the file name does.
        let named = tags(file.python, file.abi, file.platform);
        !written.is_empty()
            && written.iter().all(|tag| {
                let parts: Vec<_> = tag.split('-').collect();
                matches!(parts[..], [python, abi, platform]
                    if tags(python, abi, platform).is_subset(&named))
            })
    } else if universal {
        written == ["py2-none-any", "py3-none-any"]
    } else {
        written == ["py3-none-any"]
    };
    let pure = one(wheel, "Root-Is-Purelib")?;
    ensure!(
        one(wheel, "Wheel-Version")? == "1.0"
            && (pure.eq_ignore_ascii_case("true")
                || compiled && pure.eq_ignore_ascii_case("false"))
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
        compiled_files: programs.len(),
        fork: false,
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
            // A compiled wheel often puts a program of its own beside Python's,
            // or C headers. Neither is imported.
            if compiled
                && (rest.starts_with("headers/")
                    || rest.starts_with("scripts/") && programs.contains(key))
            {
                continue;
            }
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
        // What a compiled wheel is for. The name alone does not make a file one.
        let library = programs.contains(key)
            && [".so", ".pyd", ".dll", ".dylib", ".exe"]
                .iter()
                .any(|e| lower.ends_with(e));
        if !library
            && [
                ".pth", ".so", ".pyd", ".pyc", ".dll", ".dylib", ".node", ".wasm", ".exe",
            ]
            .iter()
            .any(|e| lower.ends_with(e))
            || matches!(lower.as_str(), "sitecustomize.py" | "usercustomize.py")
        {
            w.concerns.insert("unsupported-load-path".into());
        }
        // `pkg/_speed.cpython-312-darwin.so` is imported as `pkg._speed`.
        if library && (lower.ends_with(".so") || lower.ends_with(".pyd")) {
            let start = path.rfind('/').map_or(0, |at| at + 1);
            let end = path[start..].find('.').map_or(path.len(), |at| start + at);
            if path[..end].split('/').all(identifier) {
                w.imports.insert(path[..end].replace('/', "."));
            }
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
