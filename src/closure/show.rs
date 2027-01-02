//! The `adg packages` command: print every package that a plain install of
//! the named packages would bring in, as the public registry lists them now.
use super::{Closure, Gap, Root, Want, npm, resolve, spec};
use crate::{registry::Registry, sources::Sources};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Time for all registry answers together. A person can wait longer than a hook.
const WAIT: Duration = Duration::from_secs(60);

/// A package as an install command names it: `name@^1.2` for npm, and
/// `name[extra]>=2,<3` for PyPI.
fn want(registry: Registry, text: &str) -> Result<Want> {
    match registry {
        Registry::Npm => {
            let (name, spec) = match text.char_indices().skip(1).find(|(_, c)| *c == '@') {
                Some((at, _)) => (&text[..at], &text[at + 1..]),
                None => (text, ""),
            };
            ensure!(
                npm::name_ok(name) && !name.starts_with('-') && npm::from_registry(spec),
                "not a package name with a version, range or tag"
            );
            Ok(Want {
                name: name.to_owned(),
                spec: spec.to_owned(),
                extras: Vec::new(),
            })
        }
        Registry::PyPI => {
            let read = spec::requirement(text).context("not a requirement that ADG reads")?;
            ensure!(
                !read.elsewhere && read.marker.is_none(),
                "only a name, extras and version limits"
            );
            Ok(Want {
                name: read.name,
                spec: read.spec.text,
                extras: read.extras,
            })
        }
    }
}

fn why(gap: Gap) -> &'static str {
    match gap {
        Gap::Unanswered => "the registry gave no usable answer in time, or the cache holds none",
        Gap::Limit => "the set has too many packages",
        Gap::Unresolved => {
            "a package asks for something that the registry does not provide or that ADG does not read"
        }
        Gap::Elsewhere => "a package comes from a repository, a file or a web address",
    }
}

fn show(registry: Registry, wants: &[Want], set: &Closure, json: bool) -> Result<()> {
    let missing = |at: usize| set.roots.get(at) == Some(&Root::Missing);
    if json {
        let packages: Vec<_> = set
            .members
            .iter()
            .map(|m| json!({"name": m.name, "version": m.version, "first_published": m.first, "named": m.root.is_some()}))
            .collect();
        let missing: Vec<_> = (0..wants.len())
            .filter(|at| missing(*at))
            .map(|at| wants[at].name.as_str())
            .collect();
        let out = json!({
            "schema_version": 1,
            "registry": registry.host(),
            "complete": set.gap.is_none(),
            "incomplete_because": set.gap.map(why),
            "missing": missing,
            "packages": packages,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    for member in &set.members {
        println!("{} {}", member.name, member.version);
    }
    for (at, want) in wants.iter().enumerate() {
        if missing(at) {
            eprintln!("{} has no package named {}.", registry.host(), want.name);
        }
    }
    match set.gap {
        None => eprintln!(
            "{} packages, as {} lists them now. Nothing was installed or downloaded.",
            set.members.len(),
            registry.host()
        ),
        Some(gap) => eprintln!(
            "Incomplete: {}. {} packages found so far.",
            why(gap),
            set.members.len()
        ),
    }
    Ok(())
}

/// Returns the exit code: 0 for a complete set, 12 for an incomplete one and
/// 2 for input that ADG does not read.
pub fn run(
    registry: &str,
    specs: &[String],
    pre: bool,
    cache: Option<&Path>,
    public: bool,
    json: bool,
) -> u8 {
    let done = (|| -> Result<bool> {
        let registry = match registry.to_ascii_lowercase().as_str() {
            "npm" => Registry::Npm,
            "pypi" => Registry::PyPI,
            _ => bail!("name the registry: npm or pypi"),
        };
        ensure!((1..=64).contains(&specs.len()), "name 1 to 64 packages");
        ensure!(!pre || registry == Registry::PyPI, "--pre is for pypi");
        let wants = specs
            .iter()
            .map(|spec| want(registry, spec).with_context(|| spec.clone()))
            .collect::<Result<Vec<_>>>()?;
        let sources = Sources::new(public, cache.map(Path::to_owned))
            .context("the cache folder must exist and be private to you")?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let set = resolve(&sources, registry, &wants, pre, now, Instant::now() + WAIT);
        show(registry, &wants, &set, json)?;
        if set.gap.is_some() && !public {
            eprintln!("Without --public only answers already in the cache are used.");
        }
        Ok(set.gap.is_none())
    })();
    match done {
        Ok(true) => 0,
        Ok(false) => 12,
        Err(error) => {
            eprintln!("adg packages: {error:#}");
            2
        }
    }
}
