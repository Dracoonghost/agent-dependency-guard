//! Work out every package that a plain install would bring in: the named
//! packages, what they depend on, and so on down, each at the version the
//! installer would pick today. Only the public registry's own lists are read.
//! No installer runs and no package is downloaded or opened.
//!
//! The result is ADG's own reading. Which version an installer picks depends
//! on the Node.js or Python it runs under, and nobody knows that here. So the
//! set holds every version that one of the releases in `NODE` or `PYTHON`
//! would pick, and it names packages that a given machine leaves out. It does
//! not know what a project has installed already.
use crate::{
    malware::version::key,
    registry::{self, Registry},
    sources::Sources,
};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

mod index;
mod marker;
mod metadata;
mod npm;
mod pypi;
mod range;
mod show;
mod spec;
pub use {range::fits, show::run};

/// The newest version can change at any time. The registries let their own
/// lists be kept for five to ten minutes.
const TTL: u64 = 600;
const RECORD_MAX: usize = 512 << 10;
const WORKERS: usize = 8;
/// A set with more packages than this is not followed to its end.
const PACKAGES: usize = 500;
/// More versions of one package than the releases below can pick are an error.
const PICKS: usize = 32;
/// The Node.js releases that an install may run under, as major versions.
/// Add a line when one comes out.
pub(crate) const NODE: std::ops::RangeInclusive<u64> = 20..=28;
/// The npm releases that go with them, as major versions.
pub(crate) const NPM: std::ops::RangeInclusive<u64> = 9..=13;
/// The Python releases that an install may run under, as minor versions of 3.
pub(crate) const PYTHON: std::ops::RangeInclusive<u64> = 9..=15;

/// A package as a command names it: `spec` is what follows the name, such as
/// `^1.2`, `latest` or `>=2,<3`.
#[derive(Clone, Debug)]
pub struct Want {
    pub name: String,
    pub spec: String,
    pub extras: Vec<String>,
}

/// What the registry says about a package that the command names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Root {
    /// The registry has no package to install under this name.
    Missing,
    /// When its oldest remaining release was published, and the version that
    /// would be installed. No version when none fits what the command asks for.
    Found {
        first: u64,
        version: Option<String>,
    },
    Unanswered,
}

/// Why a set may lack packages. The later ones say more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gap {
    /// The registry gave no usable answer in time.
    Unanswered,
    /// Too many packages.
    Limit,
    /// A package asks for something that no version on the registry provides,
    /// or that ADG does not read.
    Unresolved,
    /// A package comes from a repository, a file or a web address.
    Elsewhere,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    pub version: String,
    /// When the oldest remaining release of the package was published.
    pub first: u64,
    /// The position in the command, for a package that the command names.
    pub root: Option<usize>,
}

pub struct Closure {
    /// One for each package the command names, in order.
    pub roots: Vec<Root>,
    pub members: Vec<Member>,
    /// Nothing when `members` holds every package and version.
    pub gap: Option<Gap>,
}

/// One package that comes with another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "(String, String, bool)", into = "(String, String, bool)")]
pub(crate) struct Need {
    pub name: String,
    pub spec: String,
    /// The install goes on without it when it cannot be had.
    pub optional: bool,
}

impl Need {
    fn new(name: String, spec: String, optional: bool) -> Self {
        Need {
            name,
            spec,
            optional,
        }
    }
}

impl From<(String, String, bool)> for Need {
    fn from((name, spec, optional): (String, String, bool)) -> Self {
        Need::new(name, spec, optional)
    }
}

impl From<Need> for (String, String, bool) {
    fn from(need: Need) -> Self {
        (need.name, need.spec, need.optional)
    }
}

/// One version that an installer could pick, with what comes with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pick<N = Need> {
    pub version: String,
    /// PyPI only: the Python releases that the version accepts, as it writes
    /// them. Empty for all.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub python: String,
    /// PyPI only: the version has neither a source archive nor a wheel for
    /// every system, so it may not install where it says it does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsure: bool,
    #[serde(default = "Vec::new", skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<N>,
}

/// The registry's answer to "what would this name and limit install?".
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Answer<N = Need> {
    Missing,
    NoFit {
        first: u64,
    },
    /// The versions that could be picked, in the installer's order of choice.
    /// For PyPI also the releases inside a line of Python that the package
    /// names: what installs can change there.
    Fit {
        first: u64,
        picks: Vec<Pick<N>>,
        marks: Vec<marker::Mark>,
    },
}

/// The kept form of an answer.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<N> {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    missing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first: Option<u64>,
    #[serde(default = "Vec::new", skip_serializing_if = "Vec::is_empty")]
    picks: Vec<Pick<N>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    marks: Vec<marker::Mark>,
}

/// What a fetch gave.
pub(crate) enum Fetched<D> {
    Doc(D),
    Missing,
    Failed,
}

pub(crate) struct Ctx<'a> {
    sources: &'a Sources,
    client: Option<&'a Client>,
    now: u64,
    end: Instant,
}

impl Ctx<'_> {
    /// A kept answer that is still fresh.
    fn load<N: DeserializeOwned>(&self, npm: bool, question: &str, ttl: u64) -> Option<Answer<N>> {
        let kept = |_: &Client| anyhow::bail!("not kept");
        let (raw, _) = self
            .sources
            .read(question, self.now, ttl, RECORD_MAX, kept)
            .ok()?;
        let record: Record<N> = serde_json::from_slice(&raw).ok()?;
        let version =
            |pick: &Pick<N>| pick.version.len() <= 128 && key(npm, &pick.version).is_some();
        let marked = record.marks.len() <= 64 && (!npm || record.marks.is_empty());
        match record {
            Record {
                missing: true,
                first: None,
                picks,
                marks,
            } if picks.is_empty() && marks.is_empty() => Some(Answer::Missing),
            Record {
                missing: false,
                first: Some(first),
                picks,
                marks,
            } if picks.is_empty() && marks.is_empty() => Some(Answer::NoFit { first }),
            Record {
                missing: false,
                first: Some(first),
                picks,
                marks,
            } if picks.len() <= PICKS && picks.iter().all(version) && marked => Some(Answer::Fit {
                first,
                picks,
                marks,
            }),
            _ => None,
        }
    }

    /// Keep an answer that the registry just gave.
    fn keep<N: Serialize + Clone>(&self, question: &str, answer: &Answer<N>) {
        if self.client.is_none() {
            return;
        }
        let record = match answer {
            Answer::Missing => Record::<N> {
                missing: true,
                first: None,
                picks: Vec::new(),
                marks: Vec::new(),
            },
            Answer::NoFit { first } => Record {
                missing: false,
                first: Some(*first),
                picks: Vec::new(),
                marks: Vec::new(),
            },
            Answer::Fit {
                first,
                picks,
                marks,
            } => Record {
                missing: false,
                first: Some(*first),
                picks: picks.clone(),
                marks: marks.clone(),
            },
        };
        if let Ok(bytes) = serde_json::to_vec(&record)
            && bytes.len() <= RECORD_MAX
        {
            // A lifetime of nothing makes the kept copy old, so this one replaces it.
            let _ = self
                .sources
                .read(question, self.now, 0, RECORD_MAX, |_| Ok(bytes));
        }
    }
}

/// Run `work` on every job, a few at a time. A job that was not run gives nothing.
fn each<J: Sync, T: Send>(jobs: &[J], work: impl Fn(&J) -> T + Sync) -> Vec<Option<T>> {
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<Option<T>>> = Mutex::new(jobs.iter().map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..WORKERS.min(jobs.len()) {
            scope.spawn(|| {
                while let Some((at, job)) = {
                    let at = next.fetch_add(1, Ordering::Relaxed);
                    jobs.get(at).map(|job| (at, job))
                } {
                    let result = work(job);
                    if let Ok(mut done) = done.lock() {
                        done[at] = Some(result);
                    }
                }
            });
        }
    });
    done.into_inner().unwrap_or_default()
}

fn worse(gap: &mut Option<Gap>, found: Gap) {
    *gap = (*gap).max(Some(found));
}

/// One thing to ask the npm registry.
struct Edge {
    name: String,
    spec: String,
    optional: bool,
    root: Option<usize>,
}

fn npm(ctx: &Ctx, wants: &[Want]) -> Closure {
    let mut roots = vec![Root::Unanswered; wants.len()];
    let mut gap = None;
    let mut members: BTreeMap<(String, String), (u64, Option<usize>)> = BTreeMap::new();
    // Asked for twice, a package that may be left out is still asked for as
    // one that must be there.
    let mut asked = HashSet::new();
    let mut docs: HashMap<String, Fetched<npm::Doc>> = HashMap::new();
    let mut level: Vec<Edge> = wants
        .iter()
        .enumerate()
        .map(|(at, want)| Edge {
            name: want.name.clone(),
            spec: want.spec.clone(),
            optional: false,
            root: Some(at),
        })
        .collect();
    while !level.is_empty() {
        if Instant::now() >= ctx.end {
            worse(&mut gap, Gap::Unanswered);
            break;
        }
        let mut answers: Vec<(Edge, Option<Answer>)> = Vec::new();
        for mut edge in std::mem::take(&mut level) {
            if let Some((name, spec)) = npm::alias(&edge.spec) {
                (edge.name, edge.spec) = (name.to_owned(), spec.to_owned());
            }
            if !npm::name_ok(&edge.name) || npm::elsewhere(&edge.spec) {
                worse(&mut gap, Gap::Elsewhere);
                continue;
            }
            if !npm::from_registry(&edge.spec) {
                worse(&mut gap, Gap::Unresolved);
                continue;
            }
            // A second question about a named package still sets its place.
            let question = (edge.name.clone(), edge.spec.clone(), edge.optional);
            if !asked.insert(question) && edge.root.is_none() {
                continue;
            }
            let question = format!("pick:npm:{}@{}", edge.name, edge.spec);
            let kept = ctx.load(true, &question, TTL).filter(|answer| {
                // A missing name leads to a refusal that nobody can approve, and
                // it may have been published since. Ask again when that is possible.
                !(matches!(answer, Answer::Missing) && edge.root.is_some() && ctx.client.is_some())
            });
            answers.push((edge, kept));
        }
        let mut names: Vec<&str> = answers
            .iter()
            .filter(|(edge, kept)| kept.is_none() && !docs.contains_key(&edge.name))
            .map(|(edge, _)| edge.name.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        if docs.len() + names.len() > PACKAGES {
            worse(&mut gap, Gap::Limit);
            names.truncate(PACKAGES.saturating_sub(docs.len()));
        }
        let (client, end) = (ctx.client, ctx.end);
        let fetched = each(&names, |name| {
            let left = end.saturating_duration_since(Instant::now());
            let Some(client) = client.filter(|_| !left.is_zero()) else {
                return Fetched::Failed;
            };
            const KIND: &str = "application/json";
            match registry::open(client, &npm::url(name), KIND, &[KIND], left) {
                Ok(Some(body)) => npm::read(name, body).map_or(Fetched::Failed, Fetched::Doc),
                Ok(None) => Fetched::Missing,
                Err(_) => Fetched::Failed,
            }
        });
        let names: Vec<String> = names.into_iter().map(str::to_owned).collect();
        for (name, doc) in names.into_iter().zip(fetched) {
            docs.insert(name, doc.unwrap_or(Fetched::Failed));
        }
        for (edge, kept) in answers {
            let answer = match kept {
                Some(answer) => answer,
                None => {
                    let answer = match docs.get(&edge.name) {
                        Some(Fetched::Doc(doc)) => match npm::answer(doc, &edge.spec) {
                            Ok(answer) => answer,
                            Err(_) => {
                                worse(&mut gap, Gap::Unresolved);
                                continue;
                            }
                        },
                        Some(Fetched::Missing) => Answer::Missing,
                        Some(Fetched::Failed) | None => {
                            worse(&mut gap, Gap::Unanswered);
                            continue;
                        }
                    };
                    ctx.keep(&format!("pick:npm:{}@{}", edge.name, edge.spec), &answer);
                    answer
                }
            };
            let (first, picks) = match answer {
                Answer::Fit { first, picks, .. } => (first, picks),
                other => {
                    if let Some(at) = edge.root {
                        roots[at] = match other {
                            Answer::NoFit { first } => Root::Found {
                                first,
                                version: None,
                            },
                            _ => Root::Missing,
                        };
                    }
                    // npm stops when a package that must be there cannot be had.
                    if !edge.optional {
                        worse(&mut gap, Gap::Unresolved);
                    }
                    continue;
                }
            };
            if let Some(at) = edge.root {
                roots[at] = Root::Found {
                    first,
                    version: picks.first().map(|pick| pick.version.clone()),
                };
            }
            for pick in picks {
                let place = (edge.name.clone(), pick.version);
                if let Some(member) = members.get_mut(&place) {
                    member.1 = member.1.or(edge.root);
                    continue;
                }
                members.insert(place, (first, edge.root));
                if members.len() > PACKAGES * 4 {
                    worse(&mut gap, Gap::Limit);
                    continue;
                }
                level.extend(pick.needs.into_iter().map(|need| Edge {
                    name: need.name,
                    spec: need.spec,
                    optional: need.optional,
                    root: None,
                }));
            }
        }
    }
    Closure {
        roots,
        members: members
            .into_iter()
            .map(|((name, version), (first, root))| Member {
                name,
                version,
                first,
                root,
            })
            .collect(),
        gap,
    }
}

/// Every package that installing `wants` would bring in, as far as the
/// registry says before `end`. With `pre`, pre-releases count as pip's `--pre`
/// makes them count. Answers come from the cache while they are fresh. A
/// `sources` without the network gives only those.
pub fn resolve(
    sources: &Sources,
    registry: Registry,
    wants: &[Want],
    pre: bool,
    now: u64,
    end: Instant,
) -> Closure {
    let ctx = Ctx {
        sources,
        client: sources.client(),
        now,
        end,
    };
    match registry {
        Registry::Npm => npm(&ctx, wants),
        Registry::PyPI => pypi::walk(&ctx, wants, pre),
    }
}
