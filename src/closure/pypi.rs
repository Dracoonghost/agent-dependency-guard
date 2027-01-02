//! Work out the versions that pip would install, from PyPI's own lists: the
//! list of a project's files, and the metadata that PyPI serves beside a wheel.
//!
//! pip settles on one version of each package that suits everything asking
//! for it. It meets what the packages ask of each other one after another,
//! so before it knows all of it, it can settle on a higher version that
//! suits only a part. This keeps, for each package, every version from the
//! one that suits everything up to the highest that suits a part, with what
//! each of them needs, until nothing new turns up. Where no version of a
//! package suits everything, pip steps back, and the set counts as not
//! worked out. All of it once for each Python that the install may run under.
use super::{
    Answer, Closure, Ctx, Fetched, Gap, Member, PACKAGES, Root, Want,
    index::{self, Asked, Index, Seen},
    marker::{self, Holds, Mark, Python},
    spec::{self, Spec},
    worse,
};
use crate::malware::version::key;
use std::collections::{BTreeMap, BTreeSet, HashMap};

mod fetch;

/// More passes than this over the packages of one install are an error.
const PASSES: usize = 48;
/// More Python releases than this to try are an error.
const WORLDS: usize = 40;

/// What an install asks of one package, as far as it is known.
#[derive(Default)]
struct Limits {
    /// What the command asks for, when it names the package.
    root: Option<String>,
    /// What each package that needs it asks for. Empty text for any version.
    groups: BTreeSet<String>,
    extras: BTreeSet<String>,
}

/// One question about one package.
struct Ask {
    name: String,
    root: Option<Spec>,
    groups: Vec<Spec>,
    question: String,
    extras: BTreeSet<String>,
}

/// Why no set came out for one Python.
enum Stop {
    /// A named package has no release for this Python. pip installs nothing.
    NoPython,
    Gap(Gap),
}

/// The versions of one install, each with the time of its package's first release.
type Set = BTreeMap<(String, String), u64>;

struct Walk<'a, 'c> {
    ctx: &'a Ctx<'c>,
    pre: bool,
    indexes: HashMap<String, Fetched<Index>>,
    answers: HashMap<String, Result<Answer<String>, Gap>>,
}

impl Walk<'_, '_> {
    fn asked<'a>(&self, ask: &'a Ask) -> Asked<'a> {
        Asked {
            root: ask.root.as_ref(),
            groups: &ask.groups,
            pre: self.pre,
        }
    }

    /// Every version that pip could install under `python` for the packages
    /// in `wants` and all that they need. The releases inside a line of
    /// Python that a package or a condition names go to `marks`.
    fn settle(
        &mut self,
        wants: &[Want],
        python: &Python,
        roots: &mut [Root],
        marks: &mut BTreeSet<Mark>,
    ) -> Result<Set, Stop> {
        let unread = Stop::Gap(Gap::Unresolved);
        let mut known: BTreeMap<String, Limits> = BTreeMap::new();
        for want in wants {
            let limits = known.entry(want.name.clone()).or_default();
            // Named twice, a package must suit both.
            let before = limits.root.take().unwrap_or_default();
            let both = [before.as_str(), want.spec.as_str()];
            let both: Vec<&str> = both.into_iter().filter(|text| !text.is_empty()).collect();
            let Some(spec) = spec::parse(&both.join(",")) else {
                return Err(unread);
            };
            limits.root = Some(spec.text);
            limits.extras.extend(want.extras.iter().cloned());
        }
        let flag = if self.pre { "+pre" } else { "" };
        let (minor, patch) = python.mark;
        for _ in 0..PASSES {
            if known.len() > PACKAGES {
                return Err(Stop::Gap(Gap::Limit));
            }
            let asks: Vec<Ask> = known
                .iter()
                .map(|(name, limits)| {
                    let groups: Vec<&str> = limits.groups.iter().map(String::as_str).collect();
                    let root = limits.root.as_ref().map(|root| format!("={root}"));
                    let root = root.unwrap_or_default();
                    Ask {
                        question: format!(
                            "pick:PyPI{flag}:{name}@{root}|{}#3.{minor}.{patch}",
                            groups.join("&")
                        ),
                        root: limits.root.as_deref().and_then(spec::parse),
                        groups: groups.iter().filter_map(|text| spec::parse(text)).collect(),
                        extras: limits.extras.clone(),
                        name: name.clone(),
                    }
                })
                .collect();
            let mut gap = self.answer(&asks, python);
            let (mut none, mut changed) = (false, false);
            let mut members = Set::new();
            for ask in &asks {
                let mut named = |root: Root| {
                    for (at, want) in wants.iter().enumerate() {
                        if want.name == ask.name {
                            roots[at] = root.clone();
                        }
                    }
                };
                let (first, picks) = match self.answers.get(&ask.question) {
                    Some(Ok(Answer::Fit {
                        first,
                        picks,
                        marks: found,
                    })) => {
                        marks.extend(found);
                        (*first, picks.as_slice())
                    }
                    Some(Ok(Answer::NoFit { first })) => (*first, [].as_slice()),
                    Some(Ok(Answer::Missing)) => {
                        named(Root::Missing);
                        worse(&mut gap, Gap::Unresolved);
                        continue;
                    }
                    Some(Err(found)) => {
                        worse(&mut gap, *found);
                        continue;
                    }
                    None => {
                        worse(&mut gap, Gap::Unanswered);
                        continue;
                    }
                };
                let asked = self.asked(ask);
                let keys: Vec<_> = picks.iter().map(|pick| key(false, &pick.version)).collect();
                let list: Option<Vec<Seen>> = picks
                    .iter()
                    .zip(&keys)
                    .map(|(pick, key)| {
                        let key = key.as_ref()?;
                        Some(Seen {
                            key,
                            runs: index::runs(python, &pick.python, pick.unsure),
                            admits: asked.fits(key),
                            yanked: false,
                        })
                    })
                    .collect();
                let chosen = match list.map(|list| index::choose(&list, &asked)) {
                    Some(Ok(chosen)) => chosen,
                    Some(Err(found)) => {
                        worse(&mut gap, found);
                        continue;
                    }
                    None => {
                        worse(&mut gap, Gap::Unresolved);
                        continue;
                    }
                };
                let Some(lowest) = chosen.first() else {
                    // No release of it installs here. pip stops when the
                    // command alone asks for what cannot be had. Otherwise
                    // it steps back.
                    named(Root::Found {
                        first,
                        version: None,
                    });
                    if ask.root.is_some() && ask.groups.is_empty() {
                        none = true;
                    } else {
                        worse(&mut gap, Gap::Unresolved);
                    }
                    continue;
                };
                named(Root::Found {
                    first,
                    version: Some(picks[*lowest].version.clone()),
                });
                // With an extra, pip holds on to the version that it met
                // first, and steps back when another package cannot take it.
                if !ask.extras.is_empty() && chosen.len() > 1 {
                    worse(&mut gap, Gap::Unresolved);
                }
                for pick in chosen.iter().map(|at| &picks[*at]) {
                    members.insert((ask.name.clone(), pick.version.clone()), first);
                    for line in &pick.needs {
                        let Some(need) = spec::requirement(line) else {
                            worse(&mut gap, Gap::Unresolved);
                            continue;
                        };
                        if need.elsewhere {
                            worse(&mut gap, Gap::Elsewhere);
                            continue;
                        }
                        // Needed when the condition can hold for the package
                        // alone, or for one of the extras it was asked for with.
                        let mut wanted = need.marker.is_none();
                        let extras = ask.extras.iter().map(String::as_str);
                        for extra in std::iter::once("").chain(extras) {
                            let Some(text) = &need.marker else {
                                break;
                            };
                            match marker::holds(text, extra, python, marks) {
                                Some(Holds::No) => (),
                                Some(_) => wanted = true,
                                None => worse(&mut gap, Gap::Unresolved),
                            }
                        }
                        if !wanted {
                            continue;
                        }
                        let limits = known.entry(need.name).or_default();
                        changed |= limits.groups.insert(need.spec.text);
                        for extra in need.extras {
                            changed |= limits.extras.insert(extra);
                        }
                    }
                }
            }
            if none {
                return Err(Stop::NoPython);
            }
            if let Some(gap) = gap {
                return Err(Stop::Gap(gap));
            }
            if !changed {
                return Ok(members);
            }
        }
        Err(unread)
    }
}

pub(super) fn walk(ctx: &Ctx, wants: &[Want], pre: bool) -> Closure {
    let mut walk = Walk {
        ctx,
        pre,
        indexes: HashMap::new(),
        answers: HashMap::new(),
    };
    let mut roots = vec![Root::Unanswered; wants.len()];
    let mut members = Set::new();
    let mut gap = None;
    let mut installs = false;
    let mut marks = BTreeSet::new();
    let mut done = BTreeSet::new();
    // More Python releases to try turn up on the way, and one can come before
    // those done in the order of `worlds`.
    while let Some(world) = marker::worlds(&marks)
        .into_iter()
        .find(|w| !done.contains(w))
        && let Some(python) = Python::at(world)
    {
        done.insert(world);
        let mut found = vec![Root::Unanswered; wants.len()];
        let stop = match walk.settle(wants, &python, &mut found, &mut marks) {
            Ok(set) => {
                installs = true;
                members.extend(set);
                None
            }
            Err(stop) => Some(stop),
        };
        // What is known about a named package under the newest Python that
        // has an answer for it, and a version under the newest that has one.
        for (root, found) in roots.iter_mut().zip(found) {
            let version =
                |root: &Root| matches!(root, Root::Found { version, .. } if version.is_some());
            let none = matches!(root, Root::Found { version: None, .. });
            if *root == Root::Unanswered || (none && version(&found)) {
                *root = found;
            }
        }
        if let Some(Stop::Gap(found)) = stop {
            worse(&mut gap, found);
            break;
        }
        if done.len() > WORLDS {
            worse(&mut gap, Gap::Limit);
            break;
        }
    }
    // No Python at all takes what the command names.
    if !installs && gap.is_none() {
        gap = Some(Gap::Unresolved);
    }
    Closure {
        roots,
        members: members
            .into_iter()
            .map(|((name, version), first)| Member {
                root: wants.iter().position(|want| want.name == name),
                name,
                version,
                first,
            })
            .collect(),
        gap,
    }
}
