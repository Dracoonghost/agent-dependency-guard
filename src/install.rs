//! Read a plain install command as data: the one exact pin ADG can check, and
//! the names a public registry can be asked about. Never run or expand it.
use crate::{
    request::{self, Package},
    shell::{self, Join},
};
use adg::{
    closure::Want,
    registry::{Fact, Registry},
};
use std::time::Duration;

mod full;
mod listed;
mod present;
mod project;
mod settings;
pub use full::seen;
pub use listed::{Listed, listed, redirected};

/// A package first published less than this many days ago is new.
const NEW_DAYS: u64 = 30;
/// Time for all registry answers together. After it the hook answers without them.
const WAIT: Duration = Duration::from_secs(8);
const NAMES: usize = 8;

// Flags that take no value and cannot change where a package comes from.
const NPM_FLAGS: &str = "-D --save-dev -S --save -P --save-prod -E --save-exact -O --save-optional \
    --save-peer --no-save -g --global --dev --peer --optional --exact --legacy-peer-deps --force -f \
    --no-audit --no-fund --ignore-scripts --silent --quiet --verbose --prefer-offline --no-package-lock";
const PYPI_FLAGS: &str = "-U --upgrade --user -q --quiet -v --verbose --pre --no-cache-dir --no-deps \
    --force-reinstall -I --ignore-installed --break-system-packages --disable-pip-version-check \
    --no-input --dev --system --prefer-binary --no-build-isolation --compile --no-compile";

/// What the public registry says about the names in a plain install.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    /// A refusal. One name has no package, or the install would bring in a
    /// package that the malware list, the policy or an earlier advisory
    /// check stands against.
    Refuse(String),
    /// One package is new. A question for a person, and a refusal without one.
    New { ask: String, refuse: String },
    /// A question. Every name has a package and none is new.
    Known(String),
    /// ADG worked out every package of the install and none is new, but it
    /// has no current malware list to check them against.
    Unlisted { ask: String, refuse: String },
    /// Every package of the install is known: none is new and none is on a
    /// current malware list.
    Clear,
}

/// A plain install: where its packages come from and what it asks for.
#[derive(Debug)]
struct Plain {
    registry: Registry,
    wants: Vec<Want>,
    /// pip's `--pre`: pre-releases count like any other release.
    pre: bool,
    /// The command picks versions in a way that ADG does not follow.
    other_picks: bool,
    project: Project,
}

/// What else the command installs beside the packages it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Project {
    /// Nothing: pip, and npm with `-g`.
    None,
    /// What the package files of a Node.js project ask for and do not hold.
    Node,
    /// More than ADG can work out. The set is worked out as npm and pip pick
    /// it. pnpm, Yarn and Bun pick by rules of their own and add packages
    /// from lists that they carry. uv settles a clash between two packages
    /// by taking an older release of one of them, where pip narrows the
    /// other. Poetry keeps a lock that ADG does not read.
    Unread,
}

impl Plain {
    fn names(&self) -> Vec<String> {
        self.wants.iter().map(|want| want.name.clone()).collect()
    }
}

// Positive grammar for an exact, single-pin invocation. Anything more complex
// that mentions a supported install verb must be reviewed outside this hook.
pub fn exact(raw: &str) -> Option<Package> {
    if raw.contains(['\n', '\r']) {
        return None;
    }
    let words = raw
        .split_ascii_whitespace()
        .map(|word| {
            for quote in ['\'', '"'] {
                if let Some(inside) = word.strip_prefix(quote).and_then(|s| s.strip_suffix(quote)) {
                    return inside;
                }
            }
            word
        })
        .collect::<Vec<_>>();
    let (eco, name, version) = match words.as_slice() {
        ["pip" | "pip3", "install", spec]
        | ["python" | "python3", "-m", "pip", "install", spec]
        | ["uv", "pip", "install", spec]
        | ["uv", "add", spec] => {
            let (name, v) = spec.split_once("==")?;
            ("PyPI", name, v)
        }
        ["npm", "install" | "i" | "add", spec] | ["yarn" | "pnpm" | "bun", "add", spec] => {
            let (name, v) = spec.rsplit_once('@')?;
            ("npm", name, v)
        }
        ["cargo", "add", spec] => {
            let (name, v) = spec.split_once("@=")?;
            ("crates.io", name, v)
        }
        ["go", "get", spec] => {
            let (name, v) = spec.rsplit_once('@')?;
            ("Go", name, v)
        }
        ["gem", "install", n, "-v", v] => ("RubyGems", *n, *v),
        ["composer", "require", spec] => {
            let (name, v) = spec.split_once(':')?;
            ("Packagist", name, v)
        }
        ["dotnet", "add", "package", n, "--version", v] => ("NuGet", *n, *v),
        _ => return None,
    };
    let package = Package {
        ecosystem: eco.into(),
        name: name.into(),
        version: version.into(),
    };
    package.normalized().ok()?;
    Some(package)
}

/// A plain install that stands alone: one command that writes nowhere and
/// waits for nothing.
fn named(raw: &str) -> Option<Plain> {
    let script = shell::parse(raw).ok()?;
    let [cmd] = script.commands.as_slice() else {
        return None;
    };
    if script.nested || cmd.writes || !cmd.input.is_empty() || cmd.after == Join::Background {
        return None;
    }
    plain(cmd)
}

/// A plain install: known flags, and names with at most a version. A path,
/// URL, alias, unknown flag or anything the shell would expand gives nothing.
fn plain(cmd: &shell::Command) -> Option<Plain> {
    let words = cmd
        .words
        .iter()
        .map(|w| (!w.dynamic).then_some(w.text.as_str()))
        .collect::<Option<Vec<_>>>()?;
    let (registry, flags, args, mut project) = match words.as_slice() {
        ["npm", "install" | "i" | "add", rest @ ..] => {
            (Registry::Npm, NPM_FLAGS, rest, Project::Node)
        }
        ["pnpm" | "bun", "add" | "install" | "i", rest @ ..] | ["yarn", "add", rest @ ..] => {
            (Registry::Npm, NPM_FLAGS, rest, Project::Unread)
        }
        ["pip" | "pip3", "install", rest @ ..]
        | ["python" | "python3", "-m", "pip", "install", rest @ ..] => {
            (Registry::PyPI, PYPI_FLAGS, rest, Project::None)
        }
        ["uv", "pip", "install", rest @ ..] | ["uv" | "poetry", "add", rest @ ..] => {
            (Registry::PyPI, PYPI_FLAGS, rest, Project::Unread)
        }
        _ => return None,
    };
    let mut wants = Vec::new();
    let (mut pre, mut other_picks) = (false, false);
    for arg in args {
        if arg.starts_with('-') {
            if !flags.split_ascii_whitespace().any(|flag| flag == *arg) {
                return None;
            }
            pre |= *arg == "--pre";
            // An older release can win over the newest: one with a ready-made
            // file, or one that npm still has in its own cache.
            other_picks |= matches!(*arg, "--prefer-binary" | "--prefer-offline");
            if matches!(*arg, "-g" | "--global") && project == Project::Node {
                project = Project::None;
            }
            continue;
        }
        wants.push(match registry {
            // npm reads these after a flag as the flag's value.
            Registry::Npm if matches!(*arg, "true" | "false") => return None,
            Registry::Npm => npm_spec(arg)?,
            Registry::PyPI => pypi_want(arg)?,
        });
    }
    (1..=NAMES).contains(&wants.len()).then_some(Plain {
        registry,
        wants,
        pre,
        other_picks,
        project,
    })
}

/// `name`, `name@version` or `name@tag`, with an optional scope.
fn npm_spec(spec: &str) -> Option<Want> {
    // A scope starts with `@`, so look for the version after the first character.
    let (name, version) = match spec.char_indices().skip(1).find(|(_, c)| *c == '@') {
        Some((at, _)) => (&spec[..at], &spec[at + 1..]),
        None => (spec, ""),
    };
    let archive = [".tgz", ".tar.gz", ".tar"]
        .iter()
        .any(|end| name.ends_with(end));
    (request::npm_name(name) && !archive && project::plain(version)).then(|| Want {
        name: name.to_owned(),
        spec: version.to_owned(),
        extras: Vec::new(),
    })
}

/// A Python requirement in parts: the name, its extras and its version limits.
fn pypi_want(spec: &str) -> Option<Want> {
    let (name, _) = pypi_spec(spec)?;
    let (mut rest, mut extras) = (
        &spec[spec
            .find(['[', '<', '>', '=', '!', '~', ' '])
            .unwrap_or(spec.len())..],
        Vec::new(),
    );
    if let Some(inside) = rest.strip_prefix('[') {
        let (list, after) = inside.split_once(']')?;
        for extra in list.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            extras.push(adg::canonical(extra).ok()?);
        }
        rest = after;
    }
    Some(Want {
        name,
        spec: rest.trim().to_owned(),
        extras,
    })
}

/// A name with optional extras and version limits. No URL, path or marker.
/// The second part is the version when the only limit is `==` one version.
fn pypi_spec(spec: &str) -> Option<(String, String)> {
    let end = spec
        .find(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c)))
        .unwrap_or(spec.len());
    let (name, mut rest) = spec.split_at(end);
    if let Some(inside) = rest.strip_prefix('[') {
        let (extras, after) = inside.split_once(']')?;
        if !extras
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-, ".contains(&b))
        {
            return None;
        }
        rest = after;
    }
    let rest = rest.trim_start();
    let limits = rest.is_empty()
        || rest.starts_with(['<', '>', '=', '!', '~'])
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"<>=!~,.*+-_ ".contains(&b));
    // pip reads a name with one of these endings as a file.
    let archive = name.rsplit_once('.').is_some_and(|(_, end)| {
        let end = end.to_ascii_lowercase();
        [
            "whl", "zip", "tar", "gz", "tgz", "bz2", "tbz", "xz", "txz", "lz", "tlz", "lzma", "egg",
        ]
        .contains(&end.as_str())
    });
    let pin = rest
        .strip_prefix("==")
        .map(str::trim)
        .filter(|v| {
            v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-_!".contains(&b))
        })
        .unwrap_or_default();
    (limits && !archive)
        .then(|| adg::canonical(name).ok())
        .flatten()
        .map(|name| (name, pin.to_owned()))
}

/// Put the registry's answers into words. Never name a package: the client
/// shows this text, and the command stays private.
fn words(registry: Registry, facts: &[Option<Fact>], now: u64) -> Option<Seen> {
    let host = registry.host();
    let total = facts.len();
    if let Some(at) = facts.iter().position(|f| *f == Some(Fact::Missing)) {
        let which = if total == 1 {
            "the name in this command".to_owned()
        } else {
            format!("name {} of the {total}", at + 1)
        };
        return Some(Seen::Refuse(format!(
            "ADG BLOCK (registry.missing). {host} has no package with {which}. The name may be invented or misspelled, and anyone can register such a name later. Do not guess another spelling. Confirm the exact name with the person or the project's own documentation."
        )));
    }
    let (first, at) = facts
        .iter()
        .enumerate()
        .filter_map(|(at, fact)| match fact {
            Some(Fact::First(first)) => Some((*first, at)),
            _ => None,
        })
        .max()?;
    let days = now.saturating_sub(first) / 86400;
    if days < NEW_DAYS {
        let which = if total == 1 {
            "The name in this command".to_owned()
        } else {
            format!("Name {} of the {total} in this command", at + 1)
        };
        let when = match days {
            0 => "less than a day ago".to_owned(),
            1 => "1 day ago".to_owned(),
            _ => format!("{days} days ago"),
        };
        let lead = format!(
            "ADG REVIEW (registry.new). {which} was first published on {host} {when}. A name this new can be a copy of a known package, or a name that an agent made up and someone then registered."
        );
        return Some(Seen::New {
            ask: format!("{lead} Approve the install only if you know this package."),
            refuse: format!(
                "{lead} Ask the person to confirm this package before it is installed. {}",
                crate::allow::HINT
            ),
        });
    }
    if facts.iter().any(Option::is_none) {
        return None;
    }
    let day = time::OffsetDateTime::from_unix_timestamp(i64::try_from(first).ok()?)
        .ok()?
        .date();
    let day = format!(
        "{:04}-{:02}-{:02}",
        day.year(),
        u8::from(day.month()),
        day.day()
    );
    Some(Seen::Known(if total == 1 {
        format!(
            "ADG found the name in this command on {host}, first published {day}. It has not checked the version this command would install or the packages that come with it. Approve it only if you expect this install."
        )
    } else {
        let all = if total == 2 {
            "both".to_owned()
        } else {
            format!("all {total}")
        };
        format!(
            "ADG found {all} names in this command on {host}. The newest was first published {day}. It has not checked the versions this command would install or the packages that come with them. Approve it only if you expect this install."
        )
    }))
}

#[cfg(test)]
mod tests;
