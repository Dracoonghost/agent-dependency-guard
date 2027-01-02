//! Pick the version of an npm package that npm would install for what a
//! command or another package asks for, from the registry's own document.
use super::{Answer, NODE, NPM, Need, PICKS, Pick, range};
use crate::malware::version::{Key, key};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashMap},
    io::Read,
    ops::RangeInclusive,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// What the registry holds about one package. Only the parts a pick needs.
#[derive(Deserialize)]
pub struct Doc {
    name: String,
    #[serde(rename = "dist-tags", default)]
    tags: HashMap<String, String>,
    #[serde(default)]
    versions: HashMap<String, Manifest>,
    #[serde(default)]
    time: HashMap<String, Value>,
    /// Versions that a registry holds back. The public registry has none.
    #[serde(default, rename = "stagedVersions")]
    staged: Value,
    #[serde(default, rename = "policyRestrictions")]
    restricted: Value,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    name: Value,
    #[serde(default)]
    version: Value,
    #[serde(default)]
    dependencies: Value,
    #[serde(default, rename = "optionalDependencies")]
    optional: Value,
    #[serde(default, rename = "peerDependencies")]
    peers: Value,
    #[serde(default, rename = "peerDependenciesMeta")]
    peer_notes: Value,
    #[serde(default, deserialize_with = "given", rename = "bundleDependencies")]
    bundle: Option<Value>,
    #[serde(default, rename = "bundledDependencies")]
    bundled: Value,
    #[serde(default, rename = "_hasShrinkwrap")]
    shrinkwrap: Value,
    #[serde(default)]
    deprecated: Value,
    #[serde(default)]
    engines: Value,
}

/// A key that is there, even when it holds nothing.
fn given<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(from).map(Some)
}

/// A package name as the registry has it, old names with capitals included.
/// Safe to place in a URL path.
pub fn name_ok(name: &str) -> bool {
    let part = |text: &str| {
        !text.is_empty()
            && !text.starts_with(['.', '_'])
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    };
    name.len() <= 214
        && match name.strip_prefix('@') {
            Some(scoped) => scoped
                .split_once('/')
                .is_some_and(|(scope, name)| part(scope) && part(name)),
            None => part(name),
        }
}

pub fn url(name: &str) -> String {
    format!("https://registry.npmjs.org/{}", name.replace('/', "%2f"))
}

/// Read the registry's document for `name` as it arrives.
pub fn read(name: &str, body: impl Read) -> Result<Doc> {
    let doc: Doc = serde_json::from_reader(body)?;
    ensure!(doc.name == name, "name");
    Ok(doc)
}

/// What a package asks for, as its own package file wrote it.
enum Wanted {
    /// No limit, written as nothing or `*`.
    Any,
    Tag(String),
    Version(Key),
    Range(range::Range),
}

/// Another package under this name, as `npm:other@^1` writes it.
pub fn alias(spec: &str) -> Option<(&str, &str)> {
    let rest = spec.strip_prefix("npm:")?;
    Some(match rest.char_indices().skip(1).find(|(_, c)| *c == '@') {
        Some((at, _)) => (&rest[..at], &rest[at + 1..]),
        None => (rest, ""),
    })
}

/// Nothing for a path, a repository, a web address or anything else that does
/// not come from the registry, and for words that npm may read in a way that
/// ADG does not.
fn wanted(spec: &str) -> Option<Wanted> {
    // Only these two take a pre-release that `latest` names.
    if matches!(spec, "" | "*") {
        return Some(Wanted::Any);
    }
    let spec = spec.trim();
    let exact = spec.trim_start_matches('=').trim_start_matches('v');
    if let Some(key) = key(true, exact) {
        return Some(Wanted::Version(key));
    }
    if let Some(range) = range::parse(spec) {
        return Some(Wanted::Range(range));
    }
    // npm takes a word for a tag only when it cannot read it as a range, and
    // it reads more words as ranges than are read here. A range starts with a
    // number or an `x`, after any number of `v`.
    let word = (1..=64).contains(&spec.len())
        && spec
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
    let ranged = match spec.trim_start_matches('v').as_bytes() {
        [] => true,
        [b'x' | b'X'] | [b'x' | b'X', b'.', ..] => true,
        [first, ..] => !first.is_ascii_alphabetic(),
    };
    let lower = spec.to_ascii_lowercase();
    let file = [".tgz", ".tar.gz", ".tar"]
        .iter()
        .any(|end| lower.ends_with(end));
    (word && !ranged && !file).then(|| Wanted::Tag(spec.to_owned()))
}

/// True when the registry is where this would come from, and ADG reads it.
pub fn from_registry(spec: &str) -> bool {
    wanted(spec).is_some()
}

/// True for words that name a place other than the registry: a repository, a
/// file or a web address.
pub fn elsewhere(spec: &str) -> bool {
    spec.contains([':', '/'])
}

/// What a release says about the Node.js or the npm that it runs under.
#[derive(Clone, Copy)]
enum Says<'a> {
    Nothing,
    Range(&'a str),
    /// Not text. npm reads that as a range that nothing fits.
    Never,
}

/// A version, whether it is deprecated, and what it runs under.
#[derive(Clone, Copy)]
struct Entry<'a> {
    version: &'a str,
    old: bool,
    node: Says<'a>,
    npm: Says<'a>,
}

/// The releases of a runtime to try: the first of its oldest line, each
/// release that a limit names, and the one after that. What a range takes
/// changes nowhere else.
fn samples<'a>(
    lines: &RangeInclusive<u64>,
    ranges: impl Iterator<Item = &'a range::Range>,
) -> Result<Vec<Key>> {
    let mut points = BTreeSet::from([(*lines.start(), 0, 0)]);
    for bound in ranges.flat_map(range::Range::bounds) {
        if let [major, minor, patch] = *bound.release()
            && lines.contains(&major)
        {
            points.extend([(major, minor, patch), (major, minor, patch + 1)]);
        }
    }
    ensure!(points.len() <= 256, "too many");
    let version = |(major, minor, patch): &(u64, u64, u64)| {
        key(true, &format!("{major}.{minor}.{patch}")).context("version")
    };
    points.iter().rev().map(version).collect()
}

impl Doc {
    /// When the oldest release still on the registry was published.
    fn first(&self) -> Result<u64> {
        let stamps = self
            .versions
            .keys()
            .filter_map(|version| self.time.get(version)?.as_str())
            .map(|text| {
                Ok(u64::try_from(
                    OffsetDateTime::parse(text, &Rfc3339)?.unix_timestamp(),
                )?)
            })
            .collect::<Result<Vec<_>>>()?;
        stamps.into_iter().min().context("no date")
    }

    /// The versions an install could take: what npm picks for each Node.js
    /// and each npm it may run under, the pick of the newest first, then what
    /// pnpm, Yarn and Bun pick where their rules differ. npm prefers a
    /// release that says it supports the running Node.js and npm, so an older
    /// one can get an older release.
    fn picks(&self, wanted: &Wanted) -> Result<Vec<&str>> {
        self.all_picks(wanted, true)
    }

    /// With `others` false only what npm picks.
    fn all_picks(&self, wanted: &Wanted, others: bool) -> Result<Vec<&str>> {
        let held = |version: &str| self.versions.get_key_value(version);
        let range = match wanted {
            Wanted::Tag(tag) => {
                let named = self.tags.get(tag).and_then(|v| held(v));
                return Ok(named.map(|(v, _)| v.as_str()).into_iter().collect());
            }
            Wanted::Version(exact) => {
                let same = |v: &&String| key(true, v).as_ref() == Some(exact);
                let named = self.versions.keys().find(same);
                return Ok(named.map(String::as_str).into_iter().collect());
            }
            Wanted::Any => None,
            Wanted::Range(range) => Some(range),
        };
        // `latest` wins while it fits, is not deprecated and runs. A search
        // for anything takes it as a pre-release too.
        let latest = self
            .tags
            .get("latest")
            .and_then(|v| held(v))
            .filter(|(v, _)| range.is_none_or(|r| key(true, v).is_some_and(|k| r.admits(&k))))
            .map(|(v, m)| entry(v, m));
        let any = range::parse("*");
        let range = range.or(any.as_ref());
        let fitting: Vec<_> = self
            .versions
            .iter()
            .filter_map(|(version, manifest)| Some((key(true, version)?, version, manifest)))
            .filter(|(key, ..)| range.is_some_and(|r| r.admits(key)))
            .map(|(key, version, manifest)| (key, entry(version, manifest)))
            .collect();
        // Each way of asking for a Node.js or an npm, read once, as two lists.
        let all = || fitting.iter().map(|(_, e)| e).chain(latest.as_ref());
        let mut asked: HashMap<&str, Option<range::Range>> = HashMap::new();
        let mut texts = [Vec::new(), Vec::new()];
        for entry in all() {
            for (at, says) in [entry.node, entry.npm].into_iter().enumerate() {
                if let Says::Range(text) = says {
                    asked.entry(text).or_insert_with(|| range::parse(text));
                    texts[at].push(text);
                }
            }
        }
        let read = |at: usize| texts[at].iter().filter_map(|text| asked[text].as_ref());
        let (nodes, npms) = (samples(&NODE, read(0))?, samples(&NPM, read(1))?);
        // npm reads these words more strictly than a range in a package
        // file. Words that are not read here may or may not fit.
        let unread = |says: Says| matches!(says, Says::Range(text) if asked[text].is_none());
        let open = |entry: &Entry| unread(entry.node) || unread(entry.npm);
        let fits = |says: Says, at: &Key| match says {
            Says::Nothing => true,
            Says::Range(text) => asked[text].as_ref().is_some_and(|r| r.admits(at)),
            Says::Never => false,
        };
        let mut picks: Vec<&str> = Vec::new();
        let pairs = nodes
            .iter()
            .flat_map(|node| npms.iter().map(move |npm| (node, npm)));
        for (node, npm) in pairs {
            let runs = |entry: &Entry| fits(entry.node, node) && fits(entry.npm, npm);
            let pick = match latest.filter(|latest| !open(latest)) {
                Some(latest) if !latest.old && runs(&latest) => Some(latest.version),
                // Otherwise the highest that runs and is not deprecated, then
                // one that runs, then one that is not deprecated.
                _ => fitting
                    .iter()
                    .filter(|(_, entry)| !open(entry))
                    .max_by_key(|(key, entry)| {
                        let runs = runs(entry);
                        (!entry.old && runs, runs, !entry.old, key)
                    })
                    .map(|(_, entry)| entry.version),
            };
            if let Some(version) = pick
                && !picks.contains(&version)
            {
                picks.push(version);
            }
        }
        // pnpm, Yarn and Bun do not look at the Node.js. They take `latest`
        // while it fits, or the highest that fits. pnpm and newer Yarn take
        // the highest that is not deprecated first.
        let highest = |fresh: bool| {
            let rest = fitting.iter().filter(|(_, entry)| !(fresh && entry.old));
            rest.max_by_key(|(key, _)| key).map(|(_, e)| e.version)
        };
        let more = [latest.map(|e| e.version), highest(true), highest(false)];
        let more = more.into_iter().flatten().filter(|_| others);
        // A release with words that are not read may be the pick as well.
        let mut unsure: Vec<_> = all().filter(|entry| open(entry)).collect();
        unsure.sort_by_key(|entry| std::cmp::Reverse(key(true, entry.version)));
        for version in more.chain(unsure.into_iter().map(|entry| entry.version)) {
            if !picks.contains(&version) {
                picks.push(version);
            }
        }
        ensure!(picks.len() <= PICKS, "too many");
        Ok(picks)
    }
}

fn entry<'a>(version: &'a str, manifest: &'a Manifest) -> Entry<'a> {
    let says = |name: &str| {
        let given = match &manifest.engines {
            Value::Object(engines) => engines.get(name).filter(|given| truthy(given)),
            _ => None,
        };
        match given.map(Value::as_str) {
            None => Says::Nothing,
            Some(Some(text)) => Says::Range(text),
            Some(None) => Says::Never,
        }
    };
    Entry {
        version,
        old: truthy(&manifest.deprecated),
        node: says("node"),
        npm: says("npm"),
    }
}

/// What JavaScript takes as true: npm reads `deprecated` and `engines` so.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(yes) => *yes,
        Value::String(text) => !text.is_empty(),
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// The packages that come with one version: what it depends on, what it would
/// like to have, and what it expects beside it. npm installs all three.
fn needs(manifest: &Manifest) -> Result<Vec<Need>> {
    // npm takes what such a release needs from a list inside its archive.
    ensure!(!truthy(&manifest.shrinkwrap), "own list");
    let table = |value: &Value| -> Result<Vec<(String, String)>> {
        match value {
            Value::Object(map) => map
                .iter()
                .map(|(name, spec)| Ok((name.clone(), spec.as_str().context("spec")?.to_owned())))
                .collect(),
            // Very old releases wrote a list or a text. npm takes each item
            // or letter of it as a package with a number for its name.
            Value::Array(list) if !list.is_empty() => bail!("table"),
            Value::String(text) if !text.is_empty() => bail!("table"),
            _ => Ok(Vec::new()),
        }
    };
    // A bundled package is inside the archive and is not fetched by its name.
    // npm reads the second spelling only when the first is not there.
    let (inside, all_inside): (Vec<&str>, bool) =
        match manifest.bundle.as_ref().unwrap_or(&manifest.bundled) {
            Value::Array(names) => (names.iter().filter_map(Value::as_str).collect(), false),
            Value::Bool(all) => (Vec::new(), *all),
            _ => (Vec::new(), false),
        };
    let optional = table(&manifest.optional)?;
    let mut all = Vec::new();
    for (name, spec) in table(&manifest.dependencies)? {
        let also_optional = optional.iter().any(|(other, _)| *other == name);
        if !all_inside && !inside.contains(&name.as_str()) && !also_optional {
            all.push(Need::new(name, spec, false));
        }
    }
    // npm goes on when one of these cannot be installed.
    for (name, spec) in optional {
        all.push(Need::new(name, spec, true));
    }
    for (name, spec) in table(&manifest.peers)? {
        let skipped = manifest.peer_notes[&name]["optional"] == true;
        if !skipped && !all.iter().any(|need| need.name == name) {
            all.push(Need::new(name, spec, true));
        }
    }
    ensure!(all.len() <= 2000, "too many");
    Ok(all)
}

/// Answer one question from the document: what would `name@spec` install?
pub fn answer(doc: &Doc, spec: &str) -> Result<Answer> {
    if doc.versions.is_empty() {
        return Ok(Answer::Missing);
    }
    let first = doc.first()?;
    let wanted = wanted(spec).context("not from the registry")?;
    // npm also takes a version that is written more loosely than is read
    // here, and versions that a registry holds back.
    for (version, manifest) in &doc.versions {
        let plain = key(true, version).is_some() && !version.contains('+');
        let same = |given: &Value, text: &str| given.is_null() || given.as_str() == Some(text);
        ensure!(plain && same(&manifest.version, version), "version");
        ensure!(same(&manifest.name, &doc.name), "name");
    }
    ensure!(
        !truthy(&doc.staged) && !truthy(&doc.restricted),
        "held back"
    );
    let picks = doc
        .picks(&wanted)?
        .into_iter()
        .map(|version| {
            Ok(Pick {
                version: version.to_owned(),
                python: String::new(),
                unsure: false,
                needs: needs(doc.versions.get(version).context("version")?)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(if picks.is_empty() {
        Answer::NoFit { first }
    } else {
        let marks = Vec::new();
        Answer::Fit {
            first,
            picks,
            marks,
        }
    })
}

#[cfg(test)]
mod tests;
