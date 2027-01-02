//! Answer for a plain install from every package it would bring in: the named
//! packages and all that come with them, as the public registry lists them
//! now. A set is clear when ADG worked out all of it, no package in it is
//! new, and a current malware list names none of them.
use super::{NEW_DAYS, Project, Seen, WAIT, named, present, project, settings, words};
use crate::allow::{self, Allowed};
use adg::{
    Decision, Policy, Report,
    closure::{self, Closure, Member, Root},
    malware::{self, Kind},
    registry::{self, Fact, Registry},
    sources::Sources,
};
use std::{
    path::Path,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

/// A malware list built this many days ago or more is too old to clear a set.
const LIST_DAYS: u64 = 7;
const UPDATE: &str = "adg --public --cache DIR malware update";

/// A package name or a version as the registry has it, when it is safe to
/// show. The names in the command stay private. A package that only comes
/// with them is named, so that a person can look at it.
fn shown<'a>(text: &'a str, other: &'a str) -> &'a str {
    let plain = (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@/._~-+!".contains(&b));
    if plain { text } else { other }
}

fn ago(days: u64) -> String {
    match days {
        0 => "less than a day ago".to_owned(),
        1 => "1 day ago".to_owned(),
        _ => format!("{days} days ago"),
    }
}

/// One answer's view of a set: the packages, with those that the command
/// names first, and the names in the command.
struct Parts<'a> {
    members: Vec<&'a Member>,
    names: &'a [String],
    ecosystem: &'static str,
}

impl<'a> Parts<'a> {
    fn new(registry: Registry, set: &'a Closure, names: &'a [String]) -> Self {
        let mut members: Vec<&Member> = set.members.iter().collect();
        members.sort_by_key(|member| member.root.unwrap_or(usize::MAX));
        let ecosystem = match registry {
            Registry::Npm => "npm",
            Registry::PyPI => "PyPI",
        };
        Parts {
            members,
            names,
            ecosystem,
        }
    }

    /// A named package by its place in the command.
    fn which(&self, at: usize) -> String {
        match self.names.len() {
            1 => "the package in this command".to_owned(),
            total => format!("package {} of the {total} in this command", at + 1),
        }
    }

    /// The name of a package that only comes with the named ones. A name in
    /// the command stays private, also where it comes in a second time.
    fn name(&self, member: &'a Member) -> &'a str {
        if self.names.contains(&member.name) {
            "a package"
        } else {
            shown(&member.name, "a package")
        }
    }
}

/// The refusal for a package of the set that the malware list names.
fn listed(sources: &Sources, parts: &Parts) -> Option<Seen> {
    let (member, hit) = parts.members.iter().find_map(|member| {
        let (name, version) = (&member.name, Some(member.version.as_str()));
        Some((
            member,
            malware::listed(sources, parts.ecosystem, name, version)?,
        ))
    })?;
    let source = format!("({}, list of {})", hit.id, hit.day);
    let version = shown(&member.version, "(not shown)");
    Some(Seen::Refuse(match member.root {
        Some(at) => {
            let which = parts.which(at);
            format!(
                "ADG BLOCK (advisory.malware). The registry would give version {version} of {which}, and OSV lists that version as malware {source}. Do not install it. Ask the person which release to use, then check that exact version with check_dependency."
            )
        }
        None => {
            let name = parts.name(member);
            let what = match hit.kind {
                Kind::Every => "every version of it",
                Kind::Onward | Kind::Version => "that version",
            };
            format!(
                "ADG BLOCK (advisory.malware). This install would bring in {name} {version} as a dependency, and OSV lists {what} as malware {source}. Do not install it. Tell the person which package you wanted and why."
            )
        }
    }))
}

/// The refusal for a package of the set that the project's policy stands
/// against, or an advisory check that is already in the cache. Nothing is
/// fetched for this, so a package without such a check is not held up. With
/// `spelling` the names in the command are also compared with the names
/// that the policy protects.
fn held(
    (cache, allowed): (Option<&Path>, &Allowed),
    policy: &Policy,
    parts: &Parts,
    spelling: bool,
) -> Option<Seen> {
    const TELL: &str = "Tell the person which package you wanted and why.";
    let python = parts.ecosystem == "PyPI";
    let denied = |member: &&&Member| python && policy.deny.contains(&member.name);
    if let Some(member) = parts.members.iter().find(denied) {
        return Some(Seen::Refuse(match member.root {
            Some(at) => format!(
                "ADG BLOCK (policy.denied). The policy of this project denies {}. Do not install it.",
                parts.which(at)
            ),
            None => format!(
                "ADG BLOCK (policy.denied). This install would bring in {} as a dependency, and the policy of this project denies that package. Do not install it. {TELL}",
                parts.name(member)
            ),
        }));
    }
    let close = parts.names.iter().enumerate().find_map(|(at, name)| {
        let owner = policy.similar_owners(name).into_iter().next()?;
        (python && spelling).then_some((at, owner))
    });
    if let Some((at, owner)) = close {
        return Some(Seen::Refuse(format!(
            "ADG REVIEW (name.similar). The spelling of {} resembles {owner}, a package that the policy of this project protects. Confirm the intended package with the person before installing.",
            parts.which(at)
        )));
    }
    let checks = Sources::new(false, cache.map(Path::to_owned)).ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let (member, found) = parts.members.iter().find_map(|member| {
        let mut report = Report::new(policy, now);
        let (name, version) = (&member.name, &member.version);
        checks.lookup(parts.ecosystem, name, version, policy, &mut report);
        let excepted = allowed.covers(parts.ecosystem, name, version);
        let against = |f: &adg::Finding| {
            matches!(f.decision, Decision::Block | Decision::Review)
                && (!excepted || allow::NEVER.contains(&f.rule))
        };
        Some((member, report.findings.into_iter().find(against)?))
    })?;
    let lead = match found.decision {
        Decision::Block => format!("ADG BLOCK ({}).", found.rule),
        _ => format!("ADG REVIEW ({}).", found.rule),
    };
    let version = shown(&member.version, "(not shown)");
    let exception = if allow::NEVER.contains(&found.rule) {
        String::new()
    } else {
        format!(" {}", allow::HINT)
    };
    Some(Seen::Refuse(match member.root {
        Some(at) => format!(
            "{lead} The registry would give version {version} of {}, and an advisory check in ADG's cache stands against that version. Ask the person which release to use, then check that exact version with check_dependency.{exception}",
            parts.which(at)
        ),
        None => format!(
            "{lead} This install would bring in {} {version} as a dependency, and an advisory check in ADG's cache stands against that version. {TELL}{exception}",
            parts.name(member)
        ),
    }))
}

/// The question about the newest package that only comes with the named ones.
fn new(registry: Registry, parts: &Parts, allowed: &Allowed, now: u64) -> Option<Seen> {
    let member = parts
        .members
        .iter()
        .filter(|member| member.root.is_none())
        .filter(|member| !allowed.covers(parts.ecosystem, &member.name, &member.version))
        .max_by_key(|member| member.first)?;
    let days = now.saturating_sub(member.first) / 86400;
    if days >= NEW_DAYS {
        return None;
    }
    let lead = format!(
        "ADG REVIEW (registry.new). This install would bring in {}, a package first published on {} {}. A new package that arrives with a known one can mean that the known package was taken over.",
        parts.name(member),
        registry.host(),
        ago(days)
    );
    Some(Seen::New {
        ask: format!("{lead} Approve the install only if you know this package."),
        refuse: format!(
            "{lead} Ask the person to confirm this package before it is installed. {}",
            allow::HINT
        ),
    })
}

/// Whether the cache holds a malware list that is new enough and has
/// packages of this registry, and if not, why.
fn list(cache: Option<&Path>, registry: Registry, now: u64) -> Result<(), String> {
    let Ok(Some(summary)) = malware::status(cache) else {
        return Err("its cache has no malware list".to_owned());
    };
    let packages = match registry {
        Registry::Npm => summary.npm,
        Registry::PyPI => summary.pypi,
    };
    let days = now.saturating_sub(summary.built) / 86400;
    if packages == 0 {
        Err(format!(
            "its malware list has no packages from {}",
            registry.host()
        ))
    } else if summary.built > now.saturating_add(86400) {
        Err("its malware list has a date that is still to come".to_owned())
    } else if days >= LIST_DAYS {
        Err(format!("its malware list is {days} days old"))
    } else {
        Ok(())
    }
}

/// The answer when nothing stands against a package of the set. `named` is
/// the answer about the named packages alone: whether each exists and how
/// new it is.
fn verdict(
    cache: Option<&Path>,
    registry: Registry,
    (set, parts): (&Closure, &Parts),
    allowed: &Allowed,
    named: Option<Seen>,
    whole: bool,
    now: u64,
) -> Option<Seen> {
    if matches!(named, Some(Seen::Refuse(_) | Seen::New { .. })) {
        return named;
    }
    if let Some(question) = new(registry, parts, allowed, now) {
        return Some(question);
    }
    let found = |root: &Root| {
        matches!(
            root,
            Root::Found {
                version: Some(_),
                ..
            }
        )
    };
    if !whole || set.gap.is_some() || set.members.is_empty() || !set.roots.iter().all(found) {
        return named;
    }
    let Err(why) = list(cache, registry, now) else {
        return Some(Seen::Clear);
    };
    let count = match set.members.len() {
        1 => "the 1 package".to_owned(),
        n => format!("the {n} packages"),
    };
    let lead = format!(
        "ADG worked out {count} that this command would install from {}, and none is new. It cannot clear the install, because {why}.",
        registry.host()
    );
    Some(Seen::Unlisted {
        ask: format!(
            "{lead} Approve it only if you expect this install. To let ADG finish such checks, run outside the agent: {UPDATE}"
        ),
        refuse: format!(
            "{lead} Ask the developer to run this outside the agent, then try again: {UPDATE}"
        ),
    })
}

/// Ask the public registry about a plain install. Nothing when the command is
/// not plain, the package may come from somewhere else, the cache cannot be
/// used, or too little was learned. With `online` false only answers already
/// in the cache are used. With `about_names` false the answer leaves out
/// whether a named package exists and how new it is: the caller has checked
/// the named package itself.
pub fn seen(
    raw: &str,
    cwd: Option<&Path>,
    cache: Option<&Path>,
    online: bool,
    about_names: bool,
    policy: &Policy,
) -> Option<Seen> {
    let plain = named(raw)?;
    let (registry, names) = (plain.registry, plain.names());
    // A package manager works in the folder itself, whatever link led there.
    let cwd = &cwd?.canonicalize().ok()?;
    let settings::Public { scopes, picks, .. } = settings::public_only(registry, cwd)?;
    if registry == Registry::Npm
        // A package under a scope can be private, on the public registry too.
        && (scopes && names.iter().any(|name| name.starts_with('@')) || project::local(cwd, &names))
    {
        return None;
    }
    let sources = Sources::new(online, cache.map(Path::to_owned)).ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let end = Instant::now() + WAIT;
    let set = closure::resolve(&sources, registry, &plain.wants, plain.pre, now, end);
    let facts: Vec<_> = set
        .roots
        .iter()
        .zip(&names)
        .map(|(root, name)| match root {
            Root::Missing => Some(Fact::Missing),
            Root::Found { first, .. } => Some(Fact::First(*first)),
            // The set has nothing on this name. An earlier answer may.
            Root::Unanswered => {
                let left = end.saturating_duration_since(Instant::now());
                registry::lookup(&sources, registry, name, now, left)
            }
        })
        .collect();
    // The project can replace a package that only comes with the named ones,
    // or give it a place of its own. Then the registry's set is not the
    // install's set.
    let others: Vec<String> = set
        .members
        .iter()
        .filter(|member| member.root.is_none())
        .map(|member| member.name.clone())
        .collect();
    // The command also installs what the project asks for and does not hold.
    // A name without a version keeps the range that the project has for it.
    let again = plain.wants.iter().filter(|want| want.spec.is_empty());
    let again: Vec<&str> = again.map(|want| want.name.as_str()).collect();
    let settled = match plain.project {
        Project::None => true,
        Project::Node => present::node(cwd, &again),
        Project::Unread => false,
    };
    let whole = !plain.other_picks
        && !picks
        && settled
        && !(registry == Registry::Npm
            && (scopes && others.iter().any(|name| name.starts_with('@'))
                || project::local(cwd, &others)));
    let named = words(registry, &facts, now).filter(|_| about_names);
    let parts = Parts::new(registry, &set, &names);
    let allowed = allow::load(cache);
    let answer = listed(&sources, &parts)
        .or_else(|| held((cache, &allowed), policy, &parts, about_names))
        .or_else(|| verdict(cache, registry, (&set, &parts), &allowed, named, whole, now));
    // Closing the connection waits for a name lookup that has stalled, which
    // can take far longer than `WAIT`. The hook exits once it has answered.
    std::mem::forget(sources);
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_name_is_shown() {
        for name in [
            "left-pad",
            "@types/node",
            "JSONStream",
            "a.b_c~d",
            "1!2.0+local",
        ] {
            assert_eq!(shown(name, "a package"), name);
        }
        for name in ["", "a b", "a\nb", "a<b>", "a`b`", "é", &"a".repeat(65)] {
            assert_eq!(shown(name, "a package"), "a package");
        }
        assert_eq!(
            (ago(0), ago(1), ago(29)),
            (
                "less than a day ago".to_owned(),
                "1 day ago".to_owned(),
                "29 days ago".to_owned()
            )
        );
    }
}
