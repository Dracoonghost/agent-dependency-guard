//! Narrow readers for exact registry coordinates. No resolver, XML or YAML evaluation.
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

fn unquote(s: &str) -> &str {
    for c in ['\'', '"'] {
        if let Some(inner) = s.strip_prefix(c).and_then(|v| v.strip_suffix(c)) {
            return inner;
        }
    }
    s
}

fn npm_name(s: &str) -> Result<&str> {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c))
    };
    if let Some(scoped) = s.strip_prefix('@') {
        let (scope, name) = scoped.split_once('/').context("scope")?;
        ensure!(part(scope) && part(name), "scoped package");
    } else {
        ensure!(part(s), "package")
    }
    Ok(s)
}

pub fn parse(
    file: &str,
    bytes: &[u8],
    mut add: impl FnMut(&str, &str) -> Result<()>,
) -> Result<()> {
    let input = std::str::from_utf8(bytes)?;
    match file {
        "gradle.lockfile" => {
            for line in input
                .lines()
                .map(str::trim)
                .filter(|v| !v.is_empty() && !v.starts_with('#'))
            {
                let (key, config) = line.split_once('=').context("configuration")?;
                if key == "empty" {
                    continue;
                }
                ensure!(!config.is_empty(), "configuration");
                let (name, version) = key.rsplit_once(':').context("version")?;
                add(name, version)?;
            }
        }
        "dependency-tree.json" => {
            // Maven dependency:tree -DoutputType=json. The root is the application.
            let root: Value = serde_json::from_slice(bytes)?;
            let mut pending = root["children"]
                .as_array()
                .context("tree")?
                .iter()
                .collect::<Vec<_>>();
            while let Some(node) = pending.pop() {
                let get = |k: &str| node[k].as_str().context("coordinate");
                add(
                    &format!("{}:{}", get("groupId")?, get("artifactId")?),
                    get("version")?,
                )?;
                if let Some(children) = node.get("children") {
                    pending.extend(children.as_array().context("children")?)
                }
            }
        }
        "Gemfile.lock" => {
            let mut section = "";
            let mut registry = false;
            let mut specs = false;
            for line in input.lines().filter(|line| !line.trim().is_empty()) {
                if !line.starts_with(' ') {
                    ensure!(
                        matches!(
                            line,
                            "GEM"
                                | "PLATFORMS"
                                | "DEPENDENCIES"
                                | "BUNDLED WITH"
                                | "CHECKSUMS"
                                | "RUBY VERSION"
                        ),
                        "unsupported source"
                    );
                    section = line;
                    continue;
                }
                if section != "GEM" {
                    continue;
                }
                if line == "  remote: https://rubygems.org/" {
                    ensure!(!registry, "multiple sources");
                    registry = true;
                    continue;
                }
                if line == "  specs:" {
                    ensure!(registry && !specs, "missing source");
                    specs = true;
                    continue;
                }
                ensure!(specs && line.starts_with("    "), "gem entry");
                if line.starts_with("      ") {
                    continue;
                }
                let (name, version) = line[4..]
                    .strip_suffix(')')
                    .and_then(|s| s.split_once(" ("))
                    .context("gem version")?;
                ensure!(!version.contains('-'), "platform-specific gem");
                add(name, version)?;
            }
        }
        "pnpm-lock.yaml" => {
            let mut version = false;
            let mut packages = false;
            let mut inside = false;
            for line in input
                .lines()
                .filter(|s| !s.trim().is_empty() && !s.trim_start().starts_with('#'))
            {
                ensure!(
                    !line.contains('\t') && !line.starts_with("---") && !line.starts_with("..."),
                    "unsupported YAML"
                );
                if !line.starts_with(' ') {
                    inside = false;
                    if let Some(v) = line.strip_prefix("lockfileVersion:") {
                        ensure!(!version && unquote(v.trim()) == "9.0", "pnpm v9 required");
                        version = true;
                    } else if line.starts_with("packages:") {
                        ensure!(!packages && line == "packages:", "packages map");
                        packages = true;
                        inside = true;
                    } else {
                        ensure!(
                            line.split_once(':')
                                .is_some_and(|(k, _)| k.bytes().all(|b| b.is_ascii_alphanumeric())),
                            "top-level key"
                        )
                    }
                } else if inside {
                    if line.starts_with("    ") {
                        continue;
                    }
                    let key = line
                        .strip_prefix("  ")
                        .and_then(|s| s.strip_suffix(": {}").or_else(|| s.strip_suffix(':')))
                        .context("package key")?;
                    let (name, v) = unquote(key).rsplit_once('@').context("version")?;
                    add(npm_name(name)?, v)?;
                }
            }
            ensure!(version && packages, "pnpm format");
        }
        "yarn.lock" => {
            ensure!(
                input.lines().any(|s| s == "# yarn lockfile v1"),
                "Yarn Classic only"
            );
            let mut current = None;
            let mut version = None;
            let mut resolved = false;
            let finish = |name: Option<&str>,
                          v: Option<&str>,
                          registry: bool,
                          add: &mut dyn FnMut(&str, &str) -> Result<()>|
             -> Result<()> {
                if let Some(n) = name {
                    ensure!(registry, "non-registry");
                    add(n, v.context("missing version")?)?
                }
                Ok(())
            };
            for line in input
                .lines()
                .filter(|s| !s.trim().is_empty() && !s.starts_with('#'))
            {
                if !line.starts_with(' ') {
                    finish(current, version, resolved, &mut add)?;
                    current = None;
                    version = None;
                    resolved = false;
                    for selector in line.strip_suffix(':').context("selector")?.split(", ") {
                        let (name, spec) = unquote(selector).rsplit_once('@').context("package")?;
                        ensure!(
                            !spec.is_empty()
                                && !spec.contains([':', '/'])
                                && current.is_none_or(|n| n == name),
                            "unsupported selector"
                        );
                        current = Some(npm_name(name)?);
                    }
                } else if let Some(v) = line.strip_prefix("  version ") {
                    ensure!(version.is_none(), "duplicate version");
                    version = Some(unquote(v));
                } else if let Some(v) = line.strip_prefix("  resolved ") {
                    let url = unquote(v);
                    ensure!(
                        !resolved
                            && (url.starts_with("https://registry.yarnpkg.com/")
                                || url.starts_with("https://registry.npmjs.org/")),
                        "registry"
                    );
                    resolved = true;
                } else {
                    ensure!(
                        line.starts_with("    ")
                            || line.starts_with("  integrity ")
                            || matches!(line, "  dependencies:" | "  optionalDependencies:"),
                        "unsupported entry"
                    )
                }
            }
            finish(current, version, resolved, &mut add)?;
        }
        _ => bail!("unsupported input"),
    }
    Ok(())
}
