//! Read PyPI's list of the files of one project, and pick from it the
//! releases that pip could install.
use super::{
    Gap, PICKS, PYTHON,
    marker::{self, Mark, Python},
    spec::{self, Spec},
};
use crate::{
    canonical,
    malware::version::{Key, key},
};
use anyhow::{Context, Result, ensure};
use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Deserialize)]
struct Simple {
    name: String,
    files: Vec<File>,
}
#[derive(Deserialize)]
struct File {
    filename: String,
    url: String,
    #[serde(default)]
    yanked: Value,
    #[serde(rename = "upload-time")]
    at: Option<String>,
    #[serde(rename = "core-metadata", default)]
    metadata: Value,
    #[serde(rename = "requires-python", default)]
    python: Option<String>,
}

/// The releases of one project, the highest first.
pub struct Index {
    pub first: u64,
    releases: Vec<Release>,
    /// The releases inside a line of Python that a release names.
    pub marks: BTreeSet<Mark>,
    /// The versions of files that releases of pip read in other ways than
    /// are read here.
    odd: BTreeSet<Key>,
    /// Such a file, and its version cannot be told.
    unread: bool,
}
pub struct Release {
    pub version: String,
    key: Key,
    /// Every file of the release was withdrawn.
    yanked: bool,
    /// Where PyPI serves the metadata of its wheels, once for each wheel
    /// that says something else. Nothing when what the release needs cannot
    /// be learned that way.
    pub metadata: Option<Vec<String>>,
    /// The Python releases it accepts, as it writes them. Empty for all, and
    /// `?` when its files do not say the same.
    pub python: String,
    /// It may not install where its words about Python say it does: it has
    /// neither a source archive nor a wheel for every system.
    pub unsure: bool,
}

/// A wheel says more than this many different things about one release.
const WHEELS: usize = 12;

/// The files of one release. With each, whether it is a wheel that installs
/// on every system, another wheel, or a source archive.
type Files<'a> = Vec<(&'a File, Option<bool>)>;

/// The name of an archive without its ending, for every kind that pip unpacks.
fn archive(filename: &str) -> Option<&str> {
    let ends = [
        ".tar.gz",
        ".zip",
        ".tar.bz2",
        ".tgz",
        ".tar.xz",
        ".tar",
        ".tbz",
        ".txz",
        ".tlz",
        ".tar.lz",
        ".tar.lzma",
    ];
    ends.iter().find_map(|end| filename.strip_suffix(end))
}

/// The version in a file name, and whether the file is a wheel that installs
/// on every system, another wheel, or a source archive. Nothing for a file
/// that pip does not install.
fn version_of<'a>(name: &str, filename: &'a str) -> Option<(&'a str, Option<bool>)> {
    if let Some(stem) = filename.strip_suffix(".whl") {
        let parts: Vec<&str> = stem.split('-').collect();
        // A sixth part is a build number, and starts with a digit.
        let built = parts.len() == 5
            || parts.len() == 6 && parts[2].starts_with(|c: char| c.is_ascii_digit());
        let named = built && canonical(parts[0]).is_ok_and(|n| n == name);
        let tags = &parts[parts.len().saturating_sub(3)..];
        let every = tags.len() == 3
            && tags[0].split('.').any(|python| python == "py3")
            && tags[1] == "none"
            && tags[2] == "any";
        return named.then(|| (parts[1], Some(every)));
    }
    let stem = archive(filename)?;
    stem.match_indices('-').find_map(|(at, _)| {
        let (project, version) = (&stem[..at], &stem[at + 1..]);
        (canonical(project).is_ok_and(|n| n == name) && key(false, version).is_some())
            .then_some((version, None))
    })
}

/// The address of a wheel's metadata, when the wheel is on PyPI's file host.
fn metadata_url(file: &File) -> Option<String> {
    let url = Url::parse(&file.url).ok()?;
    let plain = url.scheme() == "https"
        && url.host_str() == Some("files.pythonhosted.org")
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path().starts_with("/packages/")
        && url.path().rsplit('/').next() == Some(&file.filename);
    plain.then(|| format!("{url}.metadata"))
}

/// True for a wheel that some Python in `PYTHON` could install, going by
/// the Pythons that its name gives.
fn for_python3(filename: &str) -> bool {
    let Some(stem) = filename.strip_suffix(".whl") else {
        return false;
    };
    let mut parts = stem.rsplit('-').skip(1);
    let (Some(abi), Some(pythons)) = (parts.next(), parts.next()) else {
        return false;
    };
    let stable = abi.split('.').any(|abi| abi == "abi3");
    let until = |minor: &str| minor.parse().is_ok_and(|m: u64| m <= *PYTHON.end());
    pythons.split('.').any(|tag| match tag.split_at_checked(3) {
        Some(("py3", minor)) => minor.is_empty() || until(minor),
        Some(("cp3", minor)) => {
            until(minor) && (stable || minor.parse().is_ok_and(|m: u64| m >= *PYTHON.start()))
        }
        _ => false,
    })
}

/// One release from its files. pip looks at the files that were not
/// withdrawn, and at all of them when every one was.
fn release(version: &str, key: Key, files: &Files) -> Release {
    let gone = |file: &File| !matches!(file.yanked, Value::Bool(false) | Value::Null);
    let yanked = files.iter().all(|(file, _)| gone(file));
    let live = || files.iter().filter(|(file, _)| yanked || !gone(file));
    let pythons: BTreeSet<&str> = live()
        .map(|(file, _)| file.python.as_deref().unwrap_or(""))
        .collect();
    let python = match pythons.first() {
        Some(python) if pythons.len() == 1 && python.len() <= 256 => python,
        _ => "?",
    };
    let everywhere = live().any(|(_, wheel)| *wheel != Some(false));
    // One address for each wheel that says something else about the release.
    let mut said: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (file, _) in live().filter(|(_, wheel)| wheel.is_some()) {
        let address = match &file.metadata {
            Value::Bool(false) | Value::Null => None,
            _ => metadata_url(file),
        };
        let same = match (&file.metadata["sha256"], &address) {
            (Value::String(hash), Some(_)) => hash.clone(),
            _ => file.filename.clone(),
        };
        said.insert(same, address);
    }
    // pip builds the source archive where no wheel fits. Beside wheels for
    // Python 2 or for old releases only, that is on every Python in `PYTHON`,
    // and what the build asks for cannot be learned from those wheels.
    let built = live().any(|(_, wheel)| wheel.is_none())
        && !live().any(|(file, wheel)| wheel.is_some() && for_python3(&file.filename));
    let known = !said.is_empty() && said.len() <= WHEELS && !built;
    let metadata: Option<Vec<String>> = said.into_values().collect();
    Release {
        version: version.to_ascii_lowercase(),
        key,
        yanked,
        metadata: metadata.filter(|_| known),
        python: python.to_owned(),
        unsure: !everywhere,
    }
}

/// A file that pip installs, whose name its releases read in other ways than
/// are read here: with a label after `+`, with letters that are not ASCII,
/// with numbers of any length, as an archive for one Python. They also differ
/// on `_` in a wheel's version. The version that such a file holds, or
/// nothing when it cannot be told.
fn odd_file(name: &str, filename: &str) -> Option<Option<Key>> {
    let usual = |text: &str| {
        let ascii = |b: u8| b.is_ascii_alphanumeric() || b"._!-".contains(&b);
        let short = |n: &str| n.len() <= 18;
        text.bytes().all(ascii) && text.split(|c: char| !c.is_ascii_digit()).all(short)
    };
    let public = |version: &str| key(false, version.split('+').next().unwrap_or_default());
    if let Some(stem) = archive(filename) {
        // `-py3` after the project's name is for one Python. A project such as
        // `markdown-it-py` has those letters in its name.
        let after = stem.match_indices('-').find_map(|(at, _)| {
            let project = canonical(&stem[..at]).is_ok_and(|n| n == name);
            project.then(|| &stem[at + 1..])
        });
        if usual(stem) && !after.is_some_and(|after| after.contains("-py")) {
            return None;
        }
        let version = stem.match_indices('-').find_map(|(at, _)| {
            let project = canonical(&stem[..at]).is_ok_and(|n| n == name);
            let version = stem[at + 1..].split("-py").next().unwrap_or_default();
            project.then(|| public(version)).flatten()
        });
        return Some(version);
    }
    let parts: Vec<&str> = filename.strip_suffix(".whl")?.split('-').collect();
    if !matches!(parts.len(), 5 | 6) {
        return None;
    }
    let (project, version) = (parts[0], parts[1]);
    // With `_` read as it stands, and as `-`.
    let dashed = key(false, &version.replace('_', "-"));
    let same = key(false, version) == dashed;
    // pip takes some other letters and digits for the usual ones.
    let odd = !filename.is_ascii() || project.contains("__") || !usual(version) || !same;
    odd.then(|| public(version).or(dashed))
}

/// Read PyPI's list of the files of `name` as it arrives.
pub fn read(name: &str, body: impl Read) -> Result<Index> {
    let doc: Simple = serde_json::from_reader(body)?;
    ensure!(canonical(&doc.name)? == name, "name");
    let mut first = None;
    let (mut odd, mut unread) = (BTreeSet::new(), false);
    let mut files: BTreeMap<Key, (&str, Files)> = BTreeMap::new();
    for file in &doc.files {
        if let Some(at) = &file.at {
            let at = u64::try_from(OffsetDateTime::parse(at, &Rfc3339)?.unix_timestamp())?;
            first = Some(first.map_or(at, |first: u64| first.min(at)));
        }
        match odd_file(name, &file.filename) {
            Some(Some(key)) => {
                odd.insert(key);
            }
            Some(None) => unread = true,
            None => (),
        }
        let read = version_of(name, &file.filename);
        let read = read.and_then(|(version, wheel)| Some((key(false, version)?, version, wheel)));
        let Some((key, version, wheel)) = read else {
            continue;
        };
        let held = files.entry(key).or_insert((version, Vec::new()));
        held.1.push((file, wheel));
    }
    let mut marks = BTreeSet::new();
    let mut releases = Vec::new();
    for (key, (version, files)) in files.into_iter().rev() {
        let release = release(version, key, &files);
        if let Some(spec) = spec::python(&release.python) {
            spec.named()
                .for_each(|numbers| marker::marks(numbers, &mut marks));
        }
        releases.push(release);
    }
    Ok(Index {
        first: first.context("no date")?,
        releases,
        marks,
        odd,
        unread,
    })
}

/// What an install asks of one package.
pub struct Asked<'a> {
    /// What the command asks for, when it names the package.
    pub root: Option<&'a Spec>,
    /// What each package that needs it asks for.
    pub groups: &'a [Spec],
    /// Pre-releases count like any other release.
    pub pre: bool,
}

impl Asked<'_> {
    fn all(&self) -> impl Iterator<Item = &Spec> {
        self.root.into_iter().chain(self.groups)
    }

    /// Whether a limit lets pre-releases in.
    pub fn early(&self) -> bool {
        self.pre || self.all().any(Spec::early)
    }

    /// Whether every limit accepts the version.
    pub fn fits(&self, key: &Key) -> bool {
        self.all().all(|spec| spec.admits(key))
    }

    /// Whether what holds through the whole install accepts the version: the
    /// command's own limit, or one of the packages that need it.
    fn some(&self, key: &Key) -> bool {
        match self.root {
            Some(root) => root.admits(key),
            None => self.groups.is_empty() || self.groups.iter().any(|spec| spec.admits(key)),
        }
    }
}

/// One release, as far as the choice below looks at it.
pub struct Seen<'a> {
    pub key: &'a Key,
    /// Whether it installs under the Python in question. Nothing when that
    /// is not known.
    pub runs: Option<bool>,
    /// Every limit accepts it.
    pub admits: bool,
    /// It was withdrawn, so pip leaves it out.
    pub yanked: bool,
}

impl Release {
    /// Whether a wheel's own metadata names this release of `name`.
    pub fn suits(&self, name: &str, meta: &super::metadata::Meta) -> bool {
        meta.suits(name, &self.key, &self.python)
    }
}

/// Whether a release installs under `python`, as far as its words about
/// Python and its files say.
pub fn runs(python: &Python, wanted: &str, unsure: bool) -> Option<bool> {
    match python.runs(wanted) {
        Some(true) if unsure => None,
        other => other,
    }
}

/// The releases that pip could settle on under one Python, as places in
/// `list`, which is in pip's order of choice. The first place is the release
/// that every limit accepts. pip meets the limits one after another, and
/// before it knows them all it can settle on a higher release that only
/// some accept. It never goes below the release that all accept, as long as
/// there is one for every package. Nothing in the list fits: no places. An
/// error when a release that may or may not install decides the answer.
pub fn choose(list: &[Seen], asked: &Asked) -> Result<Vec<usize>, Gap> {
    // A limit that may or may not let pre-releases in makes no difference
    // as long as there is none to let in.
    let early = |r: &Seen| r.key.early() && r.runs != Some(false) && asked.some(r.key);
    if asked.all().any(Spec::doubt) && list.iter().any(early) {
        return Err(Gap::Unresolved);
    }
    let fits = |r: &Seen| r.admits && !r.yanked;
    let Some(floor) = list.iter().position(|r| fits(r) && r.runs == Some(true)) else {
        let open = list.iter().any(|r| fits(r) && r.runs.is_none());
        return if open {
            Err(Gap::Unresolved)
        } else {
            Ok(Vec::new())
        };
    };
    let lowest = list[floor].key;
    // Releases of pip do not agree on when a pre-release is taken, unless
    // all of them count, or the one limit there is names one.
    let alone = asked.early() && asked.all().count() == 1;
    if lowest.early() && !asked.pre && !alone {
        return Err(Gap::Unresolved);
    }
    let early = asked.early();
    let above = |r: &Seen| {
        r.runs != Some(false)
            && !r.yanked
            && asked.some(r.key)
            && r.key >= lowest
            && (early || !r.key.early())
    };
    let rest = (0..list.len()).filter(|at| *at != floor && above(&list[*at]));
    let all: Vec<usize> = std::iter::once(floor).chain(rest).collect();
    if all.len() > PICKS {
        return Err(Gap::Limit);
    }
    Ok(all)
}

/// Every release that pip could settle on under one Python, the one that
/// suits everything first.
pub fn span<'a>(index: &'a Index, asked: &Asked, python: &Python) -> Result<Vec<&'a Release>, Gap> {
    if index.unread {
        return Err(Gap::Unresolved);
    }
    // pip takes a withdrawn release that is named exactly, and warns.
    let pinned = |r: &Release| r.yanked && asked.all().any(|spec| spec.pins(&r.key));
    if index.releases.iter().any(pinned) {
        return Err(Gap::Unresolved);
    }
    let early = asked.early();
    let mut order: Vec<&Release> = index.releases.iter().collect();
    // The highest first, and pre-releases last unless they count like the rest.
    order.sort_by_key(|r| !early && r.key.early());
    let list: Vec<Seen> = order
        .iter()
        .map(|r| Seen {
            key: &r.key,
            runs: runs(python, &r.python, r.unsure),
            admits: asked.fits(&r.key),
            yanked: r.yanked,
        })
        .collect();
    let chosen = choose(&list, asked)?;
    // pip takes the highest first, so a file that may or may not be there
    // for it matters only above the release that suits everything.
    let lowest = chosen.first().map(|at| list[*at].key);
    let above = |odd: &Key| lowest.is_none_or(|low| odd >= low) && asked.some(odd);
    if index.odd.iter().any(above) {
        return Err(Gap::Unresolved);
    }
    Ok(chosen.into_iter().map(|at| order[at]).collect())
}

#[cfg(test)]
mod tests;
