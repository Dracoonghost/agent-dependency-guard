//! Offline npm metadata. Script bodies and source strings never enter a report.
pub mod cache;
mod documents;
mod icon;
mod members;
mod native;
mod payload;
mod schema;
use crate::request::{npm_name, release};
use adg::{Decision, signals::Scan};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{
    collections::BTreeSet,
    io::Read,
    time::{Duration, Instant},
};

pub const LOCKS: [&str; 2] = ["package-lock.json", "npm-shrinkwrap.json"];
const REVIEW: &str = "Verify the source, exact bytes and install behavior with the maintainer.";
const MAX: usize = 8 * 1024 * 1024;

// Reject duplicate keys (including JSON escape equivalents) before serde_json
// can collapse them. Let serde validate all grammar, numbers and Unicode.
pub fn object(bytes: &[u8]) -> Result<Value> {
    ensure!(bytes.len() <= MAX, "JSON size");
    let mut stack = Vec::<BTreeSet<String>>::new();
    let mut fields = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                ensure!(stack.len() < 64, "nesting");
                stack.push(BTreeSet::new());
            }
            b'}' | b']' => {
                stack.pop().context("JSON scope")?;
            }
            b',' => {
                fields += 1;
                ensure!(fields <= 150000, "JSON entries");
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                ensure!(i < bytes.len(), "unclosed string");
                if bytes[i + 1..].iter().find(|c| !c.is_ascii_whitespace()) == Some(&b':') {
                    let key = serde_json::from_slice(&bytes[start..=i])?;
                    ensure!(
                        stack.last_mut().context("object")?.insert(key),
                        "duplicate key"
                    );
                }
            }
            _ => {}
        }
        i += 1;
    }
    let value: Value = serde_json::from_slice(bytes)?;
    ensure!(value.is_object(), "object required");
    Ok(value)
}

fn sri(s: &str) -> Option<(&str, Vec<u8>)> {
    if s.len() > 100 {
        return None;
    }
    let (kind, hash) = s.split_once('-')?;
    let len = match kind {
        "sha256" => 32,
        "sha384" => 48,
        "sha512" => 64,
        _ => return None,
    };
    let data = STANDARD.decode(hash).ok()?;
    (data.len() == len).then_some((kind, data))
}

pub fn registry(url: &str) -> bool {
    url.strip_prefix("https://registry.npmjs.org/")
        .is_some_and(|rest| {
            !rest.is_empty()
                && !rest.contains(['?', '#', '\\'])
                && !rest.chars().any(|c| c.is_whitespace() || c.is_control())
                && rest.split('/').all(|p| !matches!(p, "" | "." | ".."))
        })
}

// A lock location is a sequence of actual node_modules segments, not
// an arbitrary path containing that substring.
pub fn installed_name(path: &str) -> Option<&str> {
    let mut last = None;
    for name in path.strip_prefix("node_modules/")?.split("/node_modules/") {
        if !npm_name(name) {
            return None;
        }
        last = Some(name);
    }
    last
}

pub fn artifact_matches(url: &str, name: &str, version: &str) -> bool {
    if !npm_name(name) || !release(version) {
        return false;
    }
    let basename = name.rsplit('/').next().unwrap_or_default();
    url == format!("https://registry.npmjs.org/{name}/-/{basename}-{version}.tgz")
}

pub fn native(scan: &mut Scan, path: &str) {
    scan.add(
        Decision::Review,
        "npm.native-build",
        path,
        "A binding.gyp file can trigger an implicit native build.",
        REVIEW,
    );
}

// Summarize only inert, bounded registry constraints. Never echo a URI or alias target.
pub fn declarations(bytes: &[u8]) -> Result<BTreeSet<(String, String)>> {
    let doc = object(bytes)?;
    let mut pins = BTreeSet::new();
    for key in [
        "dependencies",
        "optionalDependencies",
        "devDependencies",
        "peerDependencies",
    ] {
        let Some(deps) = doc.get(key) else { continue };
        for (name, spec) in deps.as_object().context("dependencies")? {
            ensure!(npm_name(name), "npm declaration");
            let spec = spec.as_str().context("spec")?;
            let safe = if spec.len() <= 128
                && spec
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b". *^~<>|=x-".contains(&b))
            {
                spec
            } else {
                "unresolved"
            };
            ensure!(pins.len() < 5000, "manifest size");
            pins.insert((label(name).to_string(), safe.to_string()));
        }
    }
    Ok(pins)
}

// Check both sides of the root declaration, including optional and peer
// dependencies. A missing peer may be valid on some targets, but is not
// evidence of an inspected package.
pub fn matches_root(manifest: &[u8], lock: &[u8]) -> Result<bool> {
    let doc = object(manifest)?;
    let inventory = object(lock)?;
    let packages = inventory["packages"].as_object().context("packages")?;
    let root = packages
        .get("")
        .and_then(Value::as_object)
        .context("missing root")?;
    for key in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        if doc.get(key) != root.get(key) {
            return Ok(false);
        }
        let Some(deps) = doc.get(key) else { continue };
        for (name, spec) in deps.as_object().context("declarations")? {
            let spec = spec.as_str().context("dependency")?;
            let Some(entry) = packages.get(&format!("node_modules/{name}")) else {
                return Ok(false);
            };
            if !entry.is_object()
                || (release(spec)
                    && (entry["version"] != spec
                        || entry.get("name").is_some_and(|alias| alias != name)))
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

// Recognize only an explicit command at a shell boundary. Do not interpret
// quoting, resolve expansions or treat the rest of a command as a program.
fn install_command(scan: &mut Scan, label: &str, body: &str) {
    let mut quoted = None;
    let mut escaped = false;
    for section in body.split(|ch| {
        if escaped {
            escaped = false;
            return false;
        }
        if ch == '\\' && quoted != Some('\'') {
            escaped = true;
            return false;
        }
        if let Some(delimiter) = quoted {
            if delimiter == ch {
                quoted = None;
            }
            return false;
        }
        if matches!(ch, '\'' | '"' | '\x60') {
            quoted = Some(ch);
        }
        matches!(ch, '&' | '|' | ';' | '\n')
    }) {
        let mut parts = section.split_ascii_whitespace();
        let Some(raw) = parts.next() else { continue };
        let cmd = raw
            .trim_matches(['\'', '"'])
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let name = cmd.strip_suffix(".exe").unwrap_or(&cmd);
        let Some(option) = parts.next() else { continue };
        let inline = match name {
            "node" | "nodejs" | "bun" => {
                matches!(option, "-e" | "--eval" | "-p" | "--print")
                    || option.starts_with("--eval=")
            }
            "python" | "python3" | "sh" | "bash" | "zsh" => option == "-c",
            "powershell" | "pwsh" => matches!(
                option.to_ascii_lowercase().as_str(),
                "-command" | "-encodedcommand" | "-enc"
            ),
            _ => false,
        };
        if inline {
            scan.add(
                Decision::Review,
                "npm.install-inline-code",
                label,
                "A lifecycle command specifies inline code for an interpreter.",
                REVIEW,
            );
            break;
        }
    }
}

// Only compare two actual versions of the same package. A new runtime
// dependency in a patch is review evidence, never a claim about its intent.
fn patch_update(old: &Value, current: &Value) -> bool {
    fn patch(doc: &Value) -> Option<(&str, &str, u64)> {
        let name = doc["name"].as_str().filter(|n| npm_name(n))?;
        let v = doc["version"]
            .as_str()
            .filter(|v| release(v) && !v.contains(['-', '+']))?;
        let (series, number) = v.rsplit_once('.')?;
        Some((name, series, number.parse().ok()?))
    }
    if ["dependencies", "optionalDependencies"]
        .iter()
        .any(|key| old.get(key).is_some_and(|deps| !deps.is_object()))
    {
        return false;
    }
    matches!((patch(old),patch(current)),(Some((a,b,x)),Some((c,d,y))) if a==c && b==d && y>x)
}

fn manifest(scan: &mut Scan, path: &str, doc: &Value, old: &Value) -> Result<()> {
    if let Some(scripts) = doc.get("scripts") {
        let scripts = scripts.as_object().context("scripts")?;
        for hook in [
            "preinstall",
            "install",
            "postinstall",
            "prepare",
            "prepublish",
            "preprepare",
            "postprepare",
            "prepublishOnly",
        ] {
            let Some(value) = scripts.get(hook) else {
                continue;
            };
            let body = value.as_str().context("script")?;
            ensure!(body.len() <= 65536 && !body.contains('\0'), "script limit");
            if body.trim().is_empty() {
                continue;
            }
            let label = format!("{path} [{hook}]");
            if old["scripts"][hook] != *value {
                scan.add(
                    Decision::Review,
                    "npm.lifecycle",
                    &label,
                    "New or changed lifecycle command.",
                    REVIEW,
                );
            }
            scan.script(&label, body);
            install_command(scan, &label, body);
            let words: BTreeSet<_> = body
                .split(|ch: char| ch.is_ascii_whitespace() || "|&;()'\"".contains(ch))
                .filter(|word| !word.is_empty() && !word.contains("://"))
                .map(|word| {
                    let command = word
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    command.strip_suffix(".exe").unwrap_or(&command).to_owned()
                })
                .collect();
            if ["curl", "wget", "invoke-webrequest", "iwr"]
                .iter()
                .any(|w| words.contains(*w))
                && [
                    "sh",
                    "bash",
                    "powershell",
                    "pwsh",
                    "node",
                    "python",
                    "python3",
                    "cmd",
                    "iex",
                ]
                .iter()
                .any(|w| words.contains(*w))
            {
                scan.add(
                    Decision::Review,
                    "npm.install-download-interpreter",
                    &label,
                    "Install command mentions a downloader and an interpreter.",
                    REVIEW,
                );
            }
        }
    }
    let compare_patch = patch_update(old, doc);
    for field in [
        "dependencies",
        "optionalDependencies",
        "devDependencies",
        "peerDependencies",
    ] {
        let Some(deps) = doc.get(field) else { continue };
        for (name, spec) in deps.as_object().context("dependencies")? {
            ensure!(npm_name(name), "dependency name");
            let raw = spec.as_str().context("spec")?.trim();
            if compare_patch
                && matches!(field, "dependencies" | "optionalDependencies")
                && old["dependencies"].get(name).is_none()
                && old["optionalDependencies"].get(name).is_none()
                && !(field == "dependencies" && doc["optionalDependencies"].get(name).is_some())
            {
                scan.add(Decision::Review,"npm.patch-added-runtime-dependency",label(name),
                    "A patch release introduces a runtime dependency. Verify its purpose and exact artifact.", REVIEW);
            }
            ensure!(!raw.chars().any(char::is_control), "dependency spec");
            if (raw.contains([':', '/', '\\']) || raw.starts_with('.')) && old[field][name] != *spec
            {
                scan.add(
                    Decision::Review,
                    "npm.nonstandard-source",
                    label(name),
                    &format!("Check the changed {field} source or alias."),
                    REVIEW,
                );
            }
        }
    }
    Ok(())
}

fn label(s: &str) -> &str {
    if !s.is_empty()
        && s.len() <= 214
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._@/".contains(&c))
    {
        s
    } else {
        "dependency"
    }
}

fn lock(scan: &mut Scan, doc: &Value, old: &Value) -> Result<()> {
    ensure!(
        matches!(doc["lockfileVersion"].as_u64(), Some(2 | 3)),
        "lock version"
    );
    let packages = doc["packages"].as_object().context("packages")?;
    ensure!(packages.len() <= 10001, "lock size");
    for (path, item) in packages {
        ensure!(item.is_object(), "entry");
        if path.is_empty() {
            if item["hasInstallScript"] == true && old["packages"][""]["hasInstallScript"] != true {
                scan.add(
                    Decision::Review,
                    "npm.install-flag",
                    "root",
                    "Root package advertises an install script.",
                    REVIEW,
                );
            }
            continue;
        }
        let prev = &old["packages"][path];
        let name = label(path);
        for flag in ["hasInstallScript", "link"] {
            if let Some(v) = item.get(flag) {
                ensure!(v.is_boolean(), "flag");
            }
        }
        let mut review = |rule, msg| scan.add(Decision::Review, rule, name, msg, REVIEW);
        if item["hasInstallScript"] == true
            && (prev["hasInstallScript"] != true || prev["version"] != item["version"])
        {
            review(
                "npm.install-flag",
                "The lock flags install scripts. Their commands are unavailable here.",
            );
        } else if prev["hasInstallScript"] == true && item["hasInstallScript"] != true {
            review("npm.install-flag", "The install script flag was removed.");
        }
        if !prev.is_null() && prev["version"] == item["version"] {
            if item["integrity"] != prev["integrity"] {
                review(
                    "npm.integrity-change",
                    "Integrity changed at the same version.",
                );
            }
            if item["resolved"] != prev["resolved"] {
                review("npm.source-change", "Source changed at the same version.");
            }
        }
        if item["link"] == true || !item["resolved"].as_str().is_some_and(registry) {
            review(
                "npm.source-review",
                "Linked, missing or nonstandard registry source.",
            );
        }
        if item["integrity"].as_str().and_then(sri).is_none() {
            review(
                "npm.integrity-missing-or-weak",
                "Missing, malformed or weak artifact integrity.",
            );
        }
        if let Some(alias) = item.get("name")
            && Some(alias.as_str().context("alias")?) != installed_name(path)
        {
            review("npm.alias", "Installed name and package identity differ.");
        }
        let actual = item
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| installed_name(path));
        if let Some(url) = item["resolved"].as_str().filter(|u| registry(u))
            && !actual.is_some_and(|n| {
                item["version"]
                    .as_str()
                    .is_some_and(|v| artifact_matches(url, n, v))
            })
        {
            scan.add(
                Decision::Unknown,
                "npm.artifact-identity",
                name,
                "The registry path does not establish the listed package and version.",
                REVIEW,
            );
        }
    }
    Ok(())
}

pub fn metadata(scan: &mut Scan, file: &str, bytes: &[u8], prior: Option<&[u8]>) {
    let old = match prior.map(object).transpose() {
        Ok(Some(v))
            if !LOCKS.contains(&file)
                || v["packages"].is_object()
                    && matches!(v["lockfileVersion"].as_u64(), Some(2 | 3)) =>
        {
            v
        }
        Ok(None) => Value::Null,
        _ => {
            scan.gap(file, "npm.baseline-invalid");
            Value::Null
        }
    };
    if object(bytes)
        .and_then(|doc| {
            if file == "package.json" {
                manifest(scan, file, &doc, &old)
            } else {
                lock(scan, &doc, &old)
            }
        })
        .is_err()
    {
        scan.gap(file, "npm.invalid-or-unsupported");
    }
}

pub fn package(scan: &mut Scan, bytes: &[u8], integrity: Option<&str>) -> Option<(String, String)> {
    let Some((algo, expected)) = integrity.and_then(sri) else {
        scan.add(
            Decision::Unknown,
            "npm.no-trusted-tarball-binding",
            "npm tarball",
            "Archive left unopened.",
            "Supply an independently trusted sha256, sha384 or sha512 SRI with --integrity.",
        );
        return None;
    };
    let actual = match algo {
        "sha256" => Sha256::digest(bytes).to_vec(),
        "sha384" => Sha384::digest(bytes).to_vec(),
        _ => Sha512::digest(bytes).to_vec(),
    };
    if actual != expected {
        scan.add(
            Decision::Block,
            "npm.integrity-mismatch",
            "npm tarball",
            "Compressed bytes differ from the supplied digest. Archive left unopened.",
            REVIEW,
        );
        return None;
    }
    match tarball(scan, bytes) {
        Ok(identity) => identity,
        Err(error) => {
            // Never expose a parser error, entry name or package-supplied text.
            let reason = match error.downcast_ref::<&'static str>().copied() {
                Some("expanded size") => "Archive exceeds the 16 MiB expansion limit.",
                Some("package limit") => "Archive member count or inspection time limit.",
                Some("dependency name") => "Manifest contains an unsupported dependency name.",
                Some("entry type" | "unexpected link or privileged mode") => {
                    "Unsupported archive entry type, link or privileged mode."
                }
                Some(
                    "package path"
                    | "mixed roots"
                    | "package root"
                    | "ambiguous package root"
                    | "file/directory conflict",
                ) => "Unsupported archive path, root or destination collision.",
                Some("unsupported type package member" | "type package name") => {
                    "Unsupported type package layout, permissions or identity."
                }
                Some("expansion" | "nonzero tar padding" | "incomplete tar") => {
                    "Incomplete archive, missing manifest or invalid stream boundaries."
                }
                _ => "Archive or package metadata could not be fully inspected.",
            };
            scan.add(
                Decision::Unknown,
                "package.unsupported-or-limit",
                "npm tarball",
                reason,
                "Check the archive structure, limits and package metadata independently.",
            );
            None
        }
    }
}

// Read one gzip stream and a narrow tar subset. No extraction, links, sparse
// files, extension headers, trailing streams or filesystem path resolution.
fn tarball(scan: &mut Scan, bytes: &[u8]) -> Result<Option<(String, String)>> {
    let start = Instant::now();
    let mut gzip = flate2::bufread::GzDecoder::new(bytes);
    let mut plain = Vec::new();
    let max = 16 * 1024 * 1024;
    gzip.by_ref().take(max + 1).read_to_end(&mut plain)?;
    // A complete manifest in a bounded prefix is still useful evidence. Never
    // treat this prefix as a verified full stream or extend the expansion cap.
    let oversized = plain.len() > max as usize;
    if oversized {
        plain.truncate(max as usize);
    } else {
        ensure!(
            plain.len().is_multiple_of(512) && gzip.into_inner().is_empty(),
            "expansion"
        );
    }
    // Collect evidence from the bounded prefix even if it ends mid-entry.
    let mut sources = Vec::new();
    let result = read_tar(scan, &plain, oversized, start, &mut sources);
    // Spend only the remaining archive budget on *complete* prefix sources.
    // Running this last keeps manifest and signature evidence first. No
    // partial member, partial identity or successful decision can escape.
    for (path, data) in sources {
        if start.elapsed() >= Duration::from_secs(10) {
            break;
        }
        if !payload::inspect(scan, &path, data) {
            payload::source(scan, &path, data);
        }
    }
    ensure!(!oversized, "expanded size");
    result
}

fn read_tar<'a>(
    scan: &mut Scan,
    plain: &'a [u8],
    oversized: bool,
    start: Instant,
    sources: &mut Vec<(String, &'a [u8])>,
) -> Result<Option<(String, String)>> {
    let mut identity = None;
    let mut bun_setup = false;
    let mut archive = tar::Archive::new(plain);
    let mut seen = BTreeSet::new();
    let mut files = BTreeSet::new();
    let mut root = false;
    let mut prefix: Option<String> = None;
    let mut icon_budget = 4 * 1024 * 1024;
    let mut end = 0;
    for (i, row) in archive.entries()?.raw(true).enumerate() {
        ensure!(
            i < 4096 && start.elapsed() < Duration::from_secs(10),
            "package limit"
        );
        let entry = row?;
        let ty = entry.header().entry_type();
        ensure!(
            ty.is_file() || ty.is_dir() && entry.size() == 0,
            "entry type"
        );
        ensure!(
            entry.header().link_name_bytes().is_none() && entry.header().mode()? & 0o7000 == 0,
            "unexpected link or privileged mode"
        );
        let raw = entry.path_bytes();
        let path = std::str::from_utf8(&raw)?;
        ensure!(path.len() <= 512, "package path");
        // A redundant component still leaves the archive incomplete. Use
        // its canonical key to detect collisions and retain source evidence.
        let normalized;
        let redundant = path.strip_prefix("package/./");
        let path = if let Some(rest) = redundant {
            ensure!(ty.is_file() && rest.contains('/'), "ambiguous package root");
            normalized = format!("package/{rest}");
            normalized.as_str()
        } else {
            path
        };
        let path = if ty.is_dir() {
            path.strip_suffix('/').unwrap_or(path)
        } else {
            path
        };
        // Older @types archives use the unscoped component as a single
        // directory. Bind it to the root manifest before accepting the archive.
        let (top, member) = path.split_once('/').unwrap_or((path, ""));
        ensure!(
            !top.is_empty() && (ty.is_dir() || !member.is_empty()),
            "package root"
        );
        ensure!(
            prefix.get_or_insert_with(|| top.to_owned()) == top,
            "mixed roots"
        );
        let legacy = top != "package";
        let (type_name, series) = match top.split_once(" v") {
            Some((name, version)) => {
                ensure!(
                    name.len() <= 214 - "@types/".len()
                        && !name.ends_with('.')
                        && version.split('.').count() == 2
                        && adg::wheel::valid_version(version),
                    "package root"
                );
                (name, Some(version))
            }
            None => (top, None),
        };
        ensure!(npm_name(type_name), "package root");
        ensure!(
            !path.is_empty()
                && !path.contains(['\\', ':'])
                && path.bytes().all(|c| c.is_ascii_graphic() || c == b' ')
                && path
                    .split('/')
                    .all(|p| !p.is_empty() && !p.ends_with('.') && p.trim() == p)
                && seen.insert(path.to_ascii_lowercase()),
            "package path"
        );
        let offset = entry.raw_file_position() as usize;
        ensure!(entry.size() <= plain.len() as u64, "member size");
        let finish = offset + entry.size() as usize;
        end = finish.next_multiple_of(512);
        let data = plain.get(offset..finish).context("member")?;
        ensure!(
            plain
                .get(finish..end)
                .is_some_and(|pad| pad.iter().all(|c| *c == 0)),
            "nonzero tar padding"
        );
        if ty.is_dir() {
            continue;
        }
        files.insert(path.to_ascii_lowercase());
        let leaf = path.rsplit('/').next().unwrap_or("");
        let executable = entry.header().mode()? & 0o111 != 0;
        let dollar_source = !legacy
            && !executable
            && !data.starts_with(b"#!")
            && members::dollar_source(path, leaf);
        if !dollar_source
            && !path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-+ /@()".contains(&c))
        {
            scan.signature("npm tarball", data);
            // Byte signatures need no filename interpretation. Never echo this name.
            if oversized || !payload::inspect(scan, "npm tarball", data) {
                scan.gap("npm tarball", "package.uninspected-members");
            }
            continue;
        }
        // All path and collision checks above use the actual name. A dollar
        // sign is never echoed by any branch, even for a binary signature.
        let alias;
        let path = if dollar_source {
            alias = format!("member-{}.js", &adg::digest(path.as_bytes())[..16]);
            alias.as_str()
        } else {
            path
        };
        scan.signature(path, data);
        if redundant.is_some() {
            scan.add(
                Decision::Unknown,
                "package.unsupported-or-limit",
                path,
                "Noncanonical directory component after the package root.",
                "Check for duplicate destinations and review the canonical package archive.",
            );
        }
        if legacy {
            ensure!(
                !executable
                    && (matches!(
                        member,
                        "package.json" | "README.md" | "LICENSE" | "types-metadata.json"
                    ) || [".d.ts", ".d.mts", ".d.cts"]
                        .iter()
                        .any(|suffix| member.ends_with(suffix))),
                "unsupported type package member"
            );
            if member == "types-metadata.json" {
                object(data)?;
            }
            if member == "README.md" {
                ensure!(
                    !data.starts_with(b"#!")
                        && !data.contains(&0)
                        && std::str::from_utf8(data).is_ok(),
                    "readme"
                );
            }
        }
        if leaf == "package.json" {
            ensure!(data.len() <= 512 * 1024, "manifest size");
            let doc = object(data)?;
            if legacy {
                ensure!(
                    doc["name"] == format!("@types/{type_name}")
                        && doc["version"].as_str().is_some_and(|v| release(v)
                            && series.is_none_or(|s| adg::wheel::valid_version(v)
                                && v.rsplit_once('.').is_some_and(|(prefix, _)| prefix == s))),
                    "type package name"
                );
            }
            manifest(scan, path, &doc, &Value::Null)?;
            if series.is_some() {
                scan.add(Decision::Review, "npm.versioned-type-root", path,
                    "Versioned type declaration directory matches the manifest name and major.minor version.",
                    "Verify the upstream type declarations and the package version they describe.");
            }
            if member == "package.json" {
                root = true;
                if let (Some(n), Some(v)) = (doc["name"].as_str(), doc["version"].as_str())
                    && npm_name(n)
                    && release(v)
                {
                    identity = Some((n.to_owned(), v.to_owned()));
                }
                bun_setup = doc["scripts"]["preinstall"].as_str().is_some_and(|s| {
                    s.split_ascii_whitespace()
                        .any(|item| item.trim_start_matches("./") == "setup_bun.js")
                });
            }
        } else if leaf == "binding.gyp" {
            native(scan, path);
            if !oversized {
                payload::inspect(scan, path, data);
            }
        } else if oversized {
            if adg::signals::source(path) {
                sources.push((path.to_owned(), data));
            }
        } else if payload::inspect(scan, path, data) {
            continue;
        } else if dollar_source {
            scan.add(
                Decision::Review,
                "npm.unusual-source-name",
                path,
                "JavaScript filename contains a literal dollar sign. Location identified by the path digest.",
                REVIEW,
            );
            payload::source(scan, path, data);
        } else if adg::signals::source(path) {
            payload::source(scan, path, data);
        } else if data.starts_with(b"#!") {
            // Parse an extensionless Node CLI as JavaScript. A launch line
            // for another interpreter, even on a data file, remains a gap.
            let line = data.split(|b| *b == b'\n').next().unwrap_or_default();
            if !leaf.contains('.')
                && matches!(
                    line.strip_suffix(b"\r").unwrap_or(line),
                    b"#!/usr/bin/env node" | b"#!/usr/bin/node"
                )
            {
                scan.add(
                    Decision::Review,
                    "npm.node-entry",
                    path,
                    "Extensionless Node.js entry point.",
                    REVIEW,
                );
                scan.inspect(path, data);
            } else {
                if let Some(script) = members::shell_text(data) {
                    scan.script(path, script);
                }
                members::incomplete(scan, path, leaf, data, executable);
            }
        } else if executable
            && leaf.eq_ignore_ascii_case("LICENSE")
            && documents::executable_mit(data)
        {
            scan.add(
                Decision::Review,
                "npm.executable-document",
                path,
                "Executable mode on a document matching the standard MIT grant and disclaimer.",
                "Verify the file and remove unexpected execute permissions before use.",
            );
        } else if !executable
            && leaf.ends_with(".ico")
            && icon::inspect(data, &mut icon_budget).is_some()
        {
            continue;
        } else if !executable && leaf.ends_with(".js.flow") {
            // Analyze the shared syntax only. Flow-specific constructs
            // rejected by the grammar remain incomplete.
            scan.add(
                Decision::Review,
                "npm.flow-source",
                path,
                "Flow source inspected using the TypeScript grammar.",
                "Verify the declarations against the runtime files.",
            );
            scan.inspect(path, data);
        } else if matches!(
            leaf.to_ascii_lowercase().as_str(),
            "license"
                | "licence"
                | "notice"
                | "authors"
                | "copying"
                | "license-mit"
                | "readme.markdown"
        ) && !executable
            && !data.contains(&0)
            && std::str::from_utf8(data).is_ok()
        {
            continue;
        } else if !matches!(
            leaf.rsplit('.').next(),
            Some(
                "md" | "txt"
                    | "rst"
                    | "json"
                    | "map"
                    | "toml"
                    | "css"
                    | "html"
                    | "svg"
                    | "png"
                    | "jpg"
                    | "jpeg"
                    | "gif"
                    | "yml"
                    | "yaml"
                    | "csv"
                    | "pyi"
                    | "typed"
            )
        ) {
            if leaf == "yarn.lock" {
                members::yarn(scan, path, data);
            } else if executable && leaf.ends_with(".plist") {
                // Preserve entitlement evidence, but do not clear an executable configuration.
                members::project_metadata(scan, path, leaf, data);
            } else if !executable && members::project_metadata(scan, path, leaf, data) {
                continue;
            }
            members::incomplete(scan, path, leaf, data, executable);
        }
    }
    for path in &seen {
        ensure!(
            !path
                .match_indices('/')
                .any(|(i, _)| files.contains(&path[..i])),
            "file/directory conflict"
        );
    }
    ensure!(
        root && end + 1024 <= plain.len() && plain[end..].iter().all(|b| *b == 0),
        "incomplete tar"
    );
    if bun_setup
        && files.contains("package/setup_bun.js")
        && files.contains("package/bun_environment.js")
    {
        scan.add(
            Decision::Review,
            "npm.install-bootstrap-pair",
            "package/package.json",
            "Preinstall references a bootstrap with a matching companion payload name.",
            REVIEW,
        );
    }
    Ok(identity)
}
