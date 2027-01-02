//! Read the condition under which a Python package needs another, as in
//! `; extra == "socks" and python_version < "3.11"`. pip leaves out a release
//! with a condition that it cannot read, so a condition that is not read here
//! has no answer.
use super::{PYTHON, spec};
use crate::{
    canonical,
    malware::version::{Key, key},
};
use std::collections::BTreeSet;

/// One Python release that an install may run under.
pub struct Python {
    /// As `python_full_version` gives it, such as `3.12.0`.
    full: Key,
    /// As `python_version` gives it, such as `3.12`.
    short: Key,
    /// Its minor and patch numbers.
    pub mark: Mark,
}

/// A Python release inside one line, as its minor and patch numbers. What
/// installs can change there.
pub type Mark = (u64, u64);

impl Python {
    pub fn at((minor, patch): Mark) -> Option<Python> {
        Some(Python {
            full: key(false, &format!("3.{minor}.{patch}"))?,
            short: key(false, &format!("3.{minor}"))?,
            mark: (minor, patch),
        })
    }

    /// The first release of every line, the newest first.
    pub fn lines() -> Vec<Mark> {
        PYTHON.rev().map(|minor| (minor, 0)).collect()
    }

    /// Whether a release that asks for `wanted` installs under this Python.
    /// Nothing when the words are not read here: pip may read them, and it
    /// takes a release whose words it cannot read.
    pub fn runs(&self, wanted: &str) -> Option<bool> {
        Some(spec::python(wanted)?.admits(&self.full))
    }
}

/// The release inside a line of Python that these version numbers name.
/// `>3.9` leaves out 3.9.0 alone, so two numbers name the first release.
pub fn marks(numbers: &[u64], all: &mut BTreeSet<Mark>) {
    if let [3, minor, rest @ ..] = numbers
        && PYTHON.contains(minor)
        && let patch = rest.first().copied().unwrap_or(0)
        && patch <= 255
    {
        all.insert((*minor, patch));
    }
}

/// Every Python release to work an install out for: the first of each line,
/// the newest line first, and each named release with the one after it.
pub fn worlds(marks: &BTreeSet<Mark>) -> Vec<Mark> {
    let mut all = Python::lines();
    for (minor, patch) in marks {
        for world in [(*minor, *patch), (*minor, patch + 1)] {
            if !all.contains(&world) {
                all.push(world);
            }
        }
    }
    all
}

/// What a condition is read for: the extra that the package was asked for
/// with, or nothing, and the Python.
type On<'a> = (&'a str, &'a Python);

/// Whether a condition holds. Nobody knows here which system the install
/// runs on, so a condition about the system may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holds {
    No,
    Maybe,
    Yes,
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Open,
    Close,
    And,
    Or,
    Op(String),
    Name(String),
    Text(String),
}

/// Every name that pip knows in a condition.
const NAMES: [&str; 18] = [
    "python_version",
    "python_full_version",
    "os_name",
    "sys_platform",
    "platform_release",
    "platform_system",
    "platform_version",
    "platform_machine",
    "platform_python_implementation",
    "implementation_name",
    "implementation_version",
    "extra",
    "os.name",
    "sys.platform",
    "platform.version",
    "platform.machine",
    "platform.python_implementation",
    "python_implementation",
];

fn tokens(text: &str) -> Option<Vec<Token>> {
    let mut all = Vec::new();
    let blank = [' ', '\t'];
    let mut rest = text.trim_start_matches(blank);
    while let Some(first) = rest.chars().next() {
        let taken = match first {
            '(' => {
                all.push(Token::Open);
                1
            }
            ')' => {
                all.push(Token::Close);
                1
            }
            '\'' | '"' => {
                let end = rest[1..].find(first)?;
                // pip reads the text as Python does, where `\` starts a sign.
                if rest[1..=end].contains('\\') {
                    return None;
                }
                all.push(Token::Text(rest[1..=end].to_owned()));
                end + 2
            }
            '<' | '>' | '=' | '!' | '~' => {
                let end = rest
                    .find(|c: char| !"<>=!~".contains(c))
                    .unwrap_or(rest.len());
                let op = &rest[..end];
                if !["===", "==", "~=", "!=", "<=", ">=", "<", ">"].contains(&op) {
                    return None;
                }
                all.push(Token::Op(op.to_owned()));
                end
            }
            _ => {
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || "._".contains(c)))
                    .unwrap_or(rest.len());
                let word = &rest[..end];
                match word {
                    "and" => all.push(Token::And),
                    "or" => all.push(Token::Or),
                    "in" => all.push(Token::Op("in".into())),
                    // `not in` is one sign.
                    "not" => {
                        let after = rest[end..].trim_start_matches(blank);
                        let tail = after.strip_prefix("in")?;
                        // Something must part the two words, and end the second.
                        let word = |c: char| c.is_ascii_alphanumeric() || "._".contains(c);
                        if after.len() == rest[end..].len() || tail.starts_with(word) {
                            return None;
                        }
                        all.push(Token::Op("not in".into()));
                        return tokens(tail).map(|more| {
                            all.extend(more);
                            all
                        });
                    }
                    _ if NAMES.contains(&word) => all.push(Token::Name(word.to_owned())),
                    _ => return None,
                }
                end
            }
        };
        rest = rest[taken..].trim_start_matches(blank);
    }
    (all.len() <= 256).then_some(all)
}

/// One comparison of a name with a text. `extra` is the extra the package
/// was asked for, or nothing. No answer where pip stops with an error.
fn compare(name: &str, op: &str, text: &str, (extra, python): On) -> Option<Holds> {
    let yes = |holds: bool| if holds { Holds::Yes } else { Holds::No };
    // pip compares versions for four of the names when the text is a
    // version, and text otherwise. It cannot compare text with these two.
    let versions = [
        "python_version",
        "python_full_version",
        "implementation_version",
        "platform_release",
    ];
    let near = op == "~=" && versions.contains(&name) && spec::one(op, text).is_some();
    if matches!(op, "~=" | "===") && !near {
        return None;
    }
    Some(match name {
        // Older releases of pip compare versions here as well.
        "extra" if spec::one("==", text).is_some() => Holds::Maybe,
        "extra" => {
            // pip compares the two as package names. Some releases of it
            // compare the text as written, so only what differs either way
            // is sure to differ.
            let same = match canonical(text) {
                Ok(wanted) => wanted == extra,
                Err(_) if text.is_empty() => extra.is_empty(),
                Err(_) => return Some(Holds::Maybe),
            };
            match (op, same) {
                ("==", false) => Holds::No,
                ("!=", false) | ("==", true) => Holds::Yes,
                _ => Holds::Maybe,
            }
        }
        "python_version" | "python_full_version" => {
            let key = if name == "python_version" {
                &python.short
            } else {
                &python.full
            };
            // `in` and `not in` compare text. They are rare and may hold.
            let limit = Some(op).filter(|op| !op.contains("in"));
            match limit.and_then(|op| spec::one(op, text)) {
                Some(spec) => yes(spec.admits(key)),
                None => Holds::Maybe,
            }
        }
        _ => Holds::Maybe,
    })
}

fn or(tokens: &[Token], at: &mut usize, on: On) -> Option<Holds> {
    let mut all = and(tokens, at, on)?;
    while tokens.get(*at) == Some(&Token::Or) {
        *at += 1;
        let next = and(tokens, at, on)?;
        all = match (all, next) {
            (Holds::Yes, _) | (_, Holds::Yes) => Holds::Yes,
            (Holds::No, Holds::No) => Holds::No,
            _ => Holds::Maybe,
        };
    }
    Some(all)
}

fn and(tokens: &[Token], at: &mut usize, on: On) -> Option<Holds> {
    let mut all = one(tokens, at, on)?;
    while tokens.get(*at) == Some(&Token::And) {
        *at += 1;
        let next = one(tokens, at, on)?;
        all = match (all, next) {
            (Holds::No, _) | (_, Holds::No) => Holds::No,
            (Holds::Yes, Holds::Yes) => Holds::Yes,
            _ => Holds::Maybe,
        };
    }
    Some(all)
}

fn one(tokens: &[Token], at: &mut usize, on: On) -> Option<Holds> {
    if tokens.get(*at) == Some(&Token::Open) {
        *at += 1;
        let inside = or(tokens, at, on)?;
        (tokens.get(*at) == Some(&Token::Close)).then(|| *at += 1)?;
        return Some(inside);
    }
    let [left, Token::Op(op), right] = tokens.get(*at..*at + 3)? else {
        return None;
    };
    *at += 3;
    match (left, right) {
        (Token::Name(name), Token::Text(text)) => compare(name, op, text, on),
        // The text comes first. pip compares the same way, which is not
        // worked out here, and stops where it cannot compare.
        (Token::Text(_), Token::Name(_)) if !matches!(op.as_str(), "~=" | "===") => {
            Some(Holds::Maybe)
        }
        _ => None,
    }
}

/// Whether the condition after `;` holds for a package asked for with this
/// extra, under this Python. Nothing for a condition that is not read. The
/// releases inside a line of Python that the condition names go to `named`.
pub fn holds(
    marker: &str,
    extra: &str,
    python: &Python,
    named: &mut BTreeSet<Mark>,
) -> Option<Holds> {
    let tokens = tokens(marker)?;
    for pair in tokens.windows(3) {
        let text = match pair {
            [Token::Name(name), _, Token::Text(text)]
            | [Token::Text(text), _, Token::Name(name)]
                if name == "python_full_version" =>
            {
                text
            }
            _ => continue,
        };
        let version = text.trim_matches([' ', '\t']).trim_end_matches(".*");
        if let Some(key) = key(false, version) {
            marks(key.release(), named);
        }
    }
    let mut at = 0;
    or(&tokens, &mut at, (extra, python)).filter(|_| at == tokens.len())
}

#[cfg(test)]
mod tests;
