//! Read-only checks that a runner such as `uv run` or `npx` has nothing to
//! install. Return false whenever the project uses something not modelled here.
use adg::{bounded, canonical, markers};
use anyhow::{Context, Result, ensure};
use serde_json::Value as Json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use toml::Value;

const MAX: usize = 8 * 1024 * 1024;

/// npx uses the nearest `node_modules/.bin` entry before it asks the registry.
pub fn node_tool(cwd: &Path, tool: &str) -> bool {
    let plain = !tool.starts_with(['.', '-'])
        && tool
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !plain
        || std::env::var_os("npm_config_package").is_some()
        || std::env::var_os("npm_config_call").is_some()
    {
        return false;
    }
    for dir in cwd.ancestors() {
        // A package that declares the tool itself is installed before it runs.
        if !matches!(own_command(dir, tool), Ok(false)) {
            return false;
        }
        if fs::metadata(dir.join("node_modules/.bin").join(tool)).is_ok_and(|m| m.is_file()) {
            return true;
        }
    }
    false
}

fn read(path: &Path) -> Result<Option<String>> {
    if fs::symlink_metadata(path).is_err() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8(bounded(path, MAX)?)?))
}

fn own_command(dir: &Path, tool: &str) -> Result<bool> {
    if let Some(rc) = read(&dir.join(".npmrc"))? {
        // npm would add these packages to every npx call.
        let sets = |line: &str| {
            let key = line.split(['=', '[']).next().unwrap_or_default().trim();
            matches!(key, "package" | "call")
        };
        if rc.lines().any(sets) {
            return Ok(true);
        }
    }
    let Some(text) = read(&dir.join("package.json"))? else {
        return Ok(false);
    };
    let package: Json = serde_json::from_str(&text)?;
    Ok(match &package["bin"] {
        Json::Null => package.pointer("/directories/bin").is_some(),
        Json::Object(bin) => bin.contains_key(tool),
        _ => package["name"]
            .as_str()
            .is_none_or(|n| n.rsplit('/').next() == Some(tool)),
    })
}

/// `uv run file.py` installs the packages listed inside the file.
pub fn not_a_script(cwd: &Path, target: &str) -> bool {
    if target == "-" || target.contains("://") {
        return false;
    }
    let path = cwd.join(target);
    let lower = target.to_ascii_lowercase();
    if [".py", ".pyw", ".pyc", ".pyz"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        return bounded(&path, MAX).is_ok_and(|b| !String::from_utf8_lossy(&b).contains("///"));
    }
    // A directory or archive with `__main__.py` is also a target.
    !target.contains('/') && !path.exists()
}

pub fn python_synced(cwd: &Path) -> bool {
    synced(cwd).unwrap_or(false)
}

/// True when the project environment already holds everything `uv run` would
/// sync: the lock still matches pyproject.toml and is installed as locked.
fn synced(cwd: &Path) -> Result<bool> {
    // These uv variables cannot select another project, index or package.
    let inert = [
        "UV_CACHE_DIR",
        "UV_LINK_MODE",
        "UV_NATIVE_TLS",
        "UV_SYSTEM_CERTS",
        "UV_NO_PROGRESS",
        "UV_OFFLINE",
        "UV_FROZEN",
        "UV_LOCKED",
        "UV_NO_SYNC",
    ];
    ensure!(
        std::env::vars_os().all(|(k, _)| {
            let k = k.to_string_lossy();
            !k.starts_with("UV_") || inert.contains(&&*k)
        }),
        "uv settings"
    );
    let root = cwd
        .ancestors()
        .find(|d| d.join("pyproject.toml").exists())
        .context("project")?;
    for dir in root.ancestors() {
        ensure!(!dir.join("uv.toml").exists(), "uv settings");
        // A project above this one can be a uv workspace.
        ensure!(
            dir == root || !dir.join("pyproject.toml").exists(),
            "possible workspace"
        );
    }
    let load = |name: &str| -> Result<Value> {
        let text = read(&root.join(name))?.context("missing file")?;
        Ok(toml::from_str::<toml::Table>(&text)?.into())
    };
    let (project, lock) = (load("pyproject.toml")?, load("uv.lock")?);
    let meta = project.get("project").context("project table")?;
    let own = canonical(text(meta, "name").context("name")?)?;
    ensure!(supported(&project, meta)?, "project settings");

    let python = environment(cwd, root)?;
    ensure!(
        strip(meta.get("requires-python")) == strip(lock.get("requires-python")),
        "python range"
    );

    let mut packages: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for p in lock
        .get("package")
        .and_then(Value::as_array)
        .context("packages")?
    {
        let name = canonical(text(p, "name").context("name")?)?;
        packages.entry(name).or_default().push(p);
    }
    let [app] = packages.get(&own).context("root")?.as_slice() else {
        anyhow::bail!("root")
    };
    let source = app
        .get("source")
        .and_then(Value::as_table)
        .context("source")?;
    let editable = source.get("editable").and_then(Value::as_str) == Some(".");
    ensure!(
        editable || source.get("virtual").and_then(Value::as_str) == Some("."),
        "root source"
    );
    ensure!(declared(&project, meta)? == locked(app)?, "stale lock");

    let have = distributions(root, &python)?;
    ensure!(!editable || have.contains_key(&own), "root install");
    let mut queue = edges(app.get("dependencies"))?;
    queue.extend(edges(
        app.get("dev-dependencies").and_then(|d| d.get("dev")),
    )?);
    let mut seen = BTreeSet::new();
    while let Some(edge) = queue.pop() {
        if edge.name == own {
            // Extras of the project itself.
            anyhow::bail!("self reference")
        }
        let versions = packages.get(&edge.name).context("locked package")?;
        let entry = versions
            .iter()
            .find(|p| have.get(&edge.name).map(String::as_str) == text(p, "version"));
        let Some(entry) = entry else {
            let target = markers::Target {
                python_full_version: python.clone(),
                sys_platform: match std::env::consts::OS {
                    "macos" => "darwin",
                    "windows" => "win32",
                    other => other,
                }
                .into(),
            };
            let marker = edge.marker.context("missing package")?;
            ensure!(
                !markers::active(&marker, Some(&target), "")?,
                "missing package"
            );
            continue;
        };
        ensure!(
            entry
                .get("source")
                .is_some_and(|s| s.get("registry").is_some()),
            "package source"
        );
        if seen.insert((edge.name.clone(), None)) {
            queue.extend(edges(entry.get("dependencies"))?);
        }
        for extra in edge.extras {
            if seen.insert((edge.name.clone(), Some(extra.clone()))) {
                let list = entry
                    .get("optional-dependencies")
                    .and_then(|o| o.get(&extra));
                queue.extend(edges(list)?);
            }
        }
    }
    Ok(true)
}

fn strip(v: Option<&Value>) -> Option<String> {
    Some(v?.as_str()?.split_whitespace().collect())
}

/// Reject settings that change what uv resolves or builds.
fn supported(project: &Value, meta: &Value) -> Result<bool> {
    let dynamic = meta.get("dynamic").and_then(Value::as_array);
    if dynamic.is_some_and(|d| d.iter().any(|v| v.as_str() != Some("version"))) {
        return Ok(false);
    }
    let uv = project.get("tool").and_then(|t| t.get("uv"));
    if let Some(uv) = uv {
        let table = uv.as_table().context("uv table")?;
        if table
            .keys()
            .any(|k| !matches!(k.as_str(), "package" | "required-version"))
        {
            return Ok(false);
        }
    }
    // Build hooks can name packages to download when the project is rebuilt.
    let hatch = project.get("tool").and_then(|t| t.get("hatch"));
    if hatch
        .and_then(|h| h.get("build"))
        .is_some_and(|b| b.to_string().contains("dependencies"))
    {
        return Ok(false);
    }
    let Some(build) = project.get("build-system") else {
        return Ok(true);
    };
    let requires = build
        .get("requires")
        .and_then(Value::as_array)
        .context("build")?;
    for r in requires {
        let (name, _, _) = requirement(r.as_str().context("build")?)?;
        if !matches!(
            name.as_str(),
            "hatchling"
                | "hatch-vcs"
                | "setuptools"
                | "setuptools-scm"
                | "wheel"
                | "uv-build"
                | "flit-core"
                | "poetry-core"
                | "pdm-backend"
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Return the environment's Python version if uv would keep using it.
fn environment(cwd: &Path, root: &Path) -> Result<String> {
    let text = read(&root.join(".venv/pyvenv.cfg"))?.context("environment")?;
    let version = text
        .lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| matches!(k.trim(), "version_info" | "version"))
        .context("python version")?
        .1
        .trim()
        .to_owned();
    for dir in cwd.ancestors() {
        if let Some(pin) = read(&dir.join(".python-version"))? {
            let pin = pin.trim();
            ensure!(
                version == pin || version.starts_with(&format!("{pin}.")),
                "python pin"
            );
        }
        if dir == root {
            break;
        }
    }
    Ok(version)
}

fn distributions(root: &Path, python: &str) -> Result<BTreeMap<String, String>> {
    let mut parts = python.split('.');
    let (major, minor) = (
        parts.next().context("major")?,
        parts.next().context("minor")?,
    );
    let site = if cfg!(windows) {
        root.join(".venv/Lib/site-packages")
    } else {
        root.join(format!(".venv/lib/python{major}.{minor}/site-packages"))
    };
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(site)?.take(20_000) {
        let file = entry?.file_name();
        let Some((name, version)) = file
            .to_str()
            .and_then(|f| f.strip_suffix(".dist-info"))
            .and_then(|f| f.rsplit_once('-'))
        else {
            continue;
        };
        ensure!(
            found.insert(canonical(name)?, version.to_owned()).is_none(),
            "duplicate install"
        );
    }
    Ok(found)
}

struct Edge {
    name: String,
    extras: Vec<String>,
    marker: Option<String>,
}

fn edges(list: Option<&Value>) -> Result<Vec<Edge>> {
    let Some(list) = list else {
        return Ok(Vec::new());
    };
    list.as_array()
        .context("dependencies")?
        .iter()
        .map(|d| {
            Ok(Edge {
                name: canonical(text(d, "name").context("name")?)?,
                extras: strings(d.get("extra"))?,
                marker: d.get("marker").and_then(Value::as_str).map(str::to_owned),
            })
        })
        .collect()
}

/// toml's index operator panics on a missing key.
fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?.as_str()
}

fn strings(v: Option<&Value>) -> Result<Vec<String>> {
    let Some(v) = v else { return Ok(Vec::new()) };
    v.as_array()
        .context("list")?
        .iter()
        .map(|s| canonical(s.as_str().context("text")?))
        .collect()
}

/// Group, name, extras, version range.
type Row = (String, String, Vec<String>, Vec<String>);

fn ranges(text: &str) -> Vec<String> {
    let compact: String = text.split_whitespace().collect();
    let mut parts: Vec<_> = compact
        .split(',')
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    parts.sort();
    parts
}

fn requirement(text: &str) -> Result<(String, Vec<String>, Vec<String>)> {
    // Markers are not compared. A changed marker is caught when the package it
    // guards is missing, or when the locked graph no longer matches.
    let spec = text.split(';').next().unwrap_or_default().trim();
    ensure!(!spec.contains('@'), "direct reference");
    let (spec, extras) = markers::split_extras(spec)?;
    let end = spec
        .find(['=', '!', '<', '>', '~', '(', ' '])
        .unwrap_or(spec.len());
    let range = spec[end..]
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')');
    Ok((
        canonical(spec[..end].trim())?,
        extras.into_iter().collect(),
        ranges(range),
    ))
}

fn declared(project: &Value, meta: &Value) -> Result<BTreeSet<Row>> {
    let mut rows = BTreeSet::new();
    let none = toml::Table::new();
    let groups = match project.get("dependency-groups") {
        Some(g) => g.as_table().context("groups")?,
        None => &none,
    };
    if let Some(list) = meta.get("dependencies") {
        add_group("", list, &none, 0, &mut rows)?;
    }
    if let Some(extras) = meta.get("optional-dependencies") {
        for (_, list) in extras.as_table().context("extras")? {
            add_group("", list, &none, 0, &mut rows)?;
        }
    }
    for (group, list) in groups {
        add_group(&canonical(group)?, list, groups, 0, &mut rows)?;
    }
    Ok(rows)
}

fn add_group(
    group: &str,
    list: &Value,
    groups: &toml::Table,
    depth: usize,
    rows: &mut BTreeSet<Row>,
) -> Result<()> {
    ensure!(depth < 8, "group nesting");
    for item in list.as_array().context("list")? {
        if let Some(other) = text(item, "include-group") {
            let other = groups.get(other).context("group")?;
            add_group(group, other, groups, depth + 1, rows)?;
            continue;
        }
        let (name, extras, range) = requirement(item.as_str().context("requirement")?)?;
        rows.insert((group.to_owned(), name, extras, range));
    }
    Ok(())
}

fn locked(app: &Value) -> Result<BTreeSet<Row>> {
    let mut rows = BTreeSet::new();
    let Some(meta) = app.get("metadata") else {
        return Ok(rows);
    };
    let mut add = |group: &str, list: &Value| -> Result<()> {
        for item in list.as_array().context("list")? {
            let table = item.as_table().context("requirement")?;
            // A URL, path or named index comes from a source this check skips.
            ensure!(
                table
                    .keys()
                    .all(|k| matches!(k.as_str(), "name" | "extras" | "marker" | "specifier")),
                "requirement source"
            );
            let mut extras = strings(item.get("extras"))?;
            extras.sort();
            let range = item.get("specifier").and_then(Value::as_str).unwrap_or("");
            let name = canonical(text(item, "name").context("name")?)?;
            rows.insert((group.to_owned(), name, extras, ranges(range)));
        }
        Ok(())
    };
    if let Some(list) = meta.get("requires-dist") {
        add("", list)?;
    }
    if let Some(groups) = meta.get("requires-dev") {
        for (group, list) in groups.as_table().context("groups")? {
            add(&canonical(group)?, list)?;
        }
    }
    Ok(rows)
}
