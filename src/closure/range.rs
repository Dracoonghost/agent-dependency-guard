//! Read an npm version range the way npm's own reader does, as far as picking
//! a version needs it. Only what the strict form of that reader takes is read
//! here. npm also takes looser forms, so a range that this does not read
//! gives nothing, and the caller then has no answer for it.
use crate::malware::version::{Key, key};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
}

/// Alternatives joined by `||`. Each is a list of limits that must all hold.
#[derive(Debug)]
pub struct Range(Vec<Vec<(Op, Key)>>);

/// The limits of one alternative, and whether it stands for any version, as
/// `*` and nothing do.
type Alternative = (Vec<(Op, Key)>, bool);

/// A version of up to three parts, where `x`, `*` or nothing leaves a part open.
struct Partial {
    major: Option<u64>,
    minor: Option<u64>,
    patch: Option<u64>,
    pre: String,
}

fn version(major: u64, minor: u64, patch: u64, pre: &str) -> Option<Key> {
    key(true, &format!("{major}.{minor}.{patch}{pre}"))
}

/// The lowest pre-release of a version. A limit below it also keeps out every
/// pre-release of that version.
fn floor(major: u64, minor: u64, patch: u64) -> Option<Key> {
    version(major, minor, patch, "-0")
}

fn partial(text: &str) -> Option<Partial> {
    let text = text.strip_prefix('v').unwrap_or(text);
    // Build data never changes which version is picked, but npm drops a limit
    // whose build data is not well formed.
    let (text, build) = match text.split_once('+') {
        Some((before, build)) => (before, Some(build)),
        None => (text, None),
    };
    let word = |part: &str| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if build.is_some_and(|build| !build.split('.').all(word)) {
        return None;
    }
    let (numbers, pre) = match text.split_once('-') {
        Some((numbers, pre)) => (numbers, format!("-{pre}")),
        None => (text, String::new()),
    };
    let mut parts = [None; 3];
    let mut open = false;
    let mut count = 0;
    for (at, part) in numbers.split('.').enumerate() {
        if at == 3 {
            return None;
        }
        count += 1;
        if matches!(part, "x" | "X" | "*") {
            open = true;
        } else {
            // No number starts with a zero, and none follows an open part.
            let digits = !part.is_empty() && part.len() <= 15;
            let plain = part == "0" || !part.starts_with('0');
            if !digits || !plain || !part.bytes().all(|b| b.is_ascii_digit()) || open {
                return None;
            }
            parts[at] = part.parse().ok();
        }
    }
    // A pre-release belongs to a full version only, and so does build data.
    if (!pre.is_empty() || build.is_some()) && (open || count != 3) {
        return None;
    }
    if numbers.is_empty() {
        return None;
    }
    Some(Partial {
        major: parts[0],
        minor: parts[1],
        patch: parts[2],
        pre,
    })
}

/// The limits that one word of a range stands for.
fn limits(op: &str, p: &Partial) -> Option<Vec<(Op, Key)>> {
    if !matches!(op, "" | "=" | "<" | "<=" | ">" | ">=" | "~" | "~>" | "^") {
        return None;
    }
    let any = || Some(vec![(Op::Ge, version(0, 0, 0, "")?)]);
    let none = || Some(vec![(Op::Lt, floor(0, 0, 0)?)]);
    let Some(major) = p.major else {
        return match op {
            "<" | ">" => none(),
            _ => any(),
        };
    };
    let (minor, patch) = (p.minor.unwrap_or(0), p.patch.unwrap_or(0));
    let from = (Op::Ge, version(major, minor, patch, &p.pre)?);
    // The first version above everything that the written parts allow.
    let next = || match (p.minor, p.patch) {
        (None, _) => floor(major.checked_add(1)?, 0, 0),
        (Some(minor), _) => floor(major, minor.checked_add(1)?, 0),
    };
    let whole = p.minor.is_some() && p.patch.is_some();
    Some(match op {
        "^" => {
            let to = match (major, p.minor, p.patch) {
                (0, Some(0), Some(patch)) => floor(0, 0, patch.checked_add(1)?),
                (0, Some(minor), _) => floor(0, minor.checked_add(1)?, 0),
                _ => floor(major.checked_add(1)?, 0, 0),
            };
            vec![from, (Op::Lt, to?)]
        }
        "~" | "~>" => vec![from, (Op::Lt, next()?)],
        "" | "=" if whole => vec![(Op::Eq, from.1)],
        "" | "=" => vec![from, (Op::Lt, next()?)],
        ">=" => vec![from],
        ">" if whole => vec![(Op::Gt, from.1)],
        // Above 1.2 means from 1.3.0 on.
        ">" => vec![(Op::Ge, key(true, &base(&next()?))?)],
        "<" if whole => vec![(Op::Lt, from.1)],
        "<" => vec![(Op::Lt, floor(major, minor, patch)?)],
        "<=" if whole => vec![(Op::Le, from.1)],
        "<=" => vec![(Op::Lt, next()?)],
        _ => return None,
    })
}

/// A version without its pre-release, as text.
fn base(key: &Key) -> String {
    let numbers: Vec<_> = key.release().iter().map(u64::to_string).collect();
    numbers.join(".")
}

/// One alternative: `A - B`, or words such as `>=1.2 <2`, `^1.2.3` and `1.x`.
fn alternative(text: &str) -> Option<Alternative> {
    let words: Vec<&str> = text.split_ascii_whitespace().collect();
    if let [low, "-", high] = words.as_slice() {
        let (low, high) = (partial(low)?, partial(high)?);
        let mut both = limits(">=", &low)?;
        both.extend(limits("<=", &high)?);
        return Some((both, low.major.is_none() && high.major.is_none()));
    }
    let mut all = Vec::new();
    let mut open = true;
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        let end = word
            .find(|c: char| !"<>=~^".contains(c))
            .unwrap_or(word.len());
        let (op, rest) = word.split_at(end);
        // npm allows a space between the sign and the version.
        let rest = if rest.is_empty() { words.next()? } else { rest };
        let part = partial(rest)?;
        // From zero on is any version as well.
        let zero = op == ">="
            && part.pre.is_empty()
            && [part.major, part.minor, part.patch]
                .iter()
                .all(|n| n.is_none_or(|n| n == 0));
        open &= zero || part.major.is_none() && !matches!(op, "<" | ">");
        all.extend(limits(op, &part)?);
    }
    if all.is_empty() {
        all = limits("", &partial("*")?)?;
    }
    Some((all, open))
}

pub fn parse(text: &str) -> Option<Range> {
    if text.len() > 256 || !text.is_ascii() {
        return None;
    }
    let all = text
        .split("||")
        .map(alternative)
        .collect::<Option<Vec<_>>>()?;
    // npm reads a range with one alternative for any version as that alone,
    // so a pre-release that another alternative names is not taken.
    let open = all.iter().position(|(_, open)| *open);
    let mut all = all.into_iter().map(|(limits, _)| limits);
    Some(Range(match open {
        Some(at) => all.nth(at).into_iter().collect(),
        None => all.collect(),
    }))
}

impl Range {
    /// Every version that a limit of this range names. What the range takes
    /// changes only at one of them.
    pub fn bounds(&self) -> impl Iterator<Item = &Key> {
        self.0.iter().flatten().map(|(_, bound)| bound)
    }

    /// Whether the range takes this version. It takes a pre-release only where
    /// one of its own limits names a pre-release of the same version.
    pub fn admits(&self, version: &Key) -> bool {
        self.0.iter().any(|limits| {
            limits.iter().all(|(op, bound)| match op {
                Op::Lt => version < bound,
                Op::Le => version <= bound,
                Op::Gt => version > bound,
                Op::Ge => version >= bound,
                Op::Eq => version == bound,
            }) && (!version.early()
                || limits
                    .iter()
                    .any(|(_, bound)| bound.early() && bound.release() == version.release()))
        })
    }
}

/// Whether an installed npm version meets what a package file asks for.
/// Nothing when the words are not a version or a range: a tag, a folder, a
/// repository or another package.
pub fn fits(spec: &str, version: &str) -> Option<bool> {
    let range = parse(spec)?;
    Some(crate::malware::version::key(true, version).is_some_and(|key| range.admits(&key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_installed_version_fits_or_not() {
        for (spec, version, said) in [
            ("^1.2.0", "1.9.3", Some(true)),
            ("^1.2.0", "2.0.0", Some(false)),
            ("1.2.3", "1.2.3", Some(true)),
            ("1.2.3", "1.2.4", Some(false)),
            ("*", "0.0.1", Some(true)),
            ("", "3.0.0", Some(true)),
            ("^1.2.0", "1.3.0-rc.1", Some(false)),
            ("^1.2.0", "one", Some(false)),
            ("latest", "1.0.0", None),
            ("workspace:*", "1.0.0", None),
            ("file:../x", "1.0.0", None),
            ("npm:other@^1", "1.0.0", None),
            ("github:a/b", "1.0.0", None),
        ] {
            assert_eq!(fits(spec, version), said, "{spec:?} {version:?}");
        }
    }

    #[test]
    fn ranges_take_the_versions_that_npm_takes() {
        // Each row is checked against node-semver 7.7: range, taken, not taken.
        for (range, yes, no) in [
            ("", "0.0.0 1.2.3 99.0.0", "1.2.3-rc.1"),
            ("*", "0.0.1 7.0.0", "7.0.0-0"),
            ("x", "1.0.0", "1.0.0-beta"),
            ("1.2.3", "1.2.3 1.2.3+build", "1.2.4 1.2.3-rc.1 1.2.2"),
            ("=1.2.3", "1.2.3", "1.2.4"),
            ("v1.2.3", "1.2.3", "1.2.2"),
            ("1", "1.0.0 1.9.9", "2.0.0 0.9.9 2.0.0-0 1.5.0-rc.1"),
            ("1.x", "1.0.0 1.9.9", "2.0.0 0.9.9"),
            ("1.2", "1.2.0 1.2.99", "1.3.0 1.1.9"),
            ("1.2.x", "1.2.0 1.2.99", "1.3.0 1.1.9"),
            ("1.2.*", "1.2.0", "1.3.0"),
            ("^1.2.3", "1.2.3 1.9.0", "2.0.0 1.2.2 2.0.0-rc.1 1.3.0-beta"),
            ("^0.2.3", "0.2.3 0.2.9", "0.3.0 0.2.2 0.3.0-0"),
            ("^0.0.3", "0.0.3", "0.0.4 0.0.2"),
            ("^1.2", "1.2.0 1.99.0", "2.0.0 1.1.9"),
            ("^0.0", "0.0.0 0.0.9", "0.1.0"),
            ("^0.x", "0.0.0 0.9.9", "1.0.0"),
            ("^0", "0.0.0 0.9.9", "1.0.0"),
            ("^1", "1.0.0 1.9.9", "2.0.0"),
            ("^0.1", "0.1.0 0.1.9", "0.2.0"),
            (
                "^1.2.3-beta.2",
                "1.2.3-beta.2 1.2.3-beta.4 1.2.3 1.8.0",
                "1.2.3-beta.1 1.2.4-beta.2 2.0.0",
            ),
            ("^0.0.3-beta", "0.0.3-beta 0.0.3-pr.2 0.0.3", "0.0.4"),
            ("~1.2.3", "1.2.3 1.2.9", "1.3.0 1.2.2"),
            ("~1.2", "1.2.0 1.2.9", "1.3.0"),
            ("~1", "1.0.0 1.9.0", "2.0.0"),
            ("~0.2.3", "0.2.3 0.2.9", "0.3.0"),
            ("~>1.2.3", "1.2.4", "1.3.0"),
            ("~ 1.2.3", "1.2.4", "1.3.0"),
            (
                "~1.2.3-beta.2",
                "1.2.3-beta.2 1.2.3 1.2.9",
                "1.2.4-beta.2 1.3.0",
            ),
            (">=1.2.3", "1.2.3 9.0.0", "1.2.2 2.0.0-rc.1"),
            (">= 1.2.3", "1.2.3", "1.2.2"),
            (">1.2.3", "1.2.4", "1.2.3"),
            (">1.2", "1.3.0", "1.2.9"),
            (">1", "2.0.0", "1.9.9"),
            ("<1.2.3", "1.2.2 0.0.1", "1.2.3 1.2.3-rc.1"),
            ("<1.2", "1.1.9", "1.2.0 1.2.0-rc.1"),
            ("<1", "0.9.9", "1.0.0"),
            ("<=1.2.3", "1.2.3", "1.2.4"),
            ("<=1.2", "1.2.9", "1.3.0"),
            ("<=1", "1.9.9", "2.0.0"),
            (">=1.2.3 <2.0.0", "1.2.3 1.9.9", "2.0.0 1.2.2"),
            (
                ">=1.0.0-rc.1 <2",
                "1.0.0-rc.1 1.0.0-rc.2 1.5.0",
                "1.5.0-rc.1",
            ),
            ("1.2.3 - 2.3.4", "1.2.3 2.3.4 2.0.0", "2.3.5 1.2.2"),
            ("1.2 - 2.3.4", "1.2.0 2.3.4", "1.1.9"),
            ("1.2.3 - 2.3", "2.3.9", "2.4.0"),
            ("1.2.3 - 2", "2.9.9", "3.0.0"),
            ("^1.2.3 || ^2.0.0", "1.5.0 2.5.0", "3.0.0 1.2.2"),
            (
                "1.x || >=2.5.0 || 5.0.0 - 7.2.3",
                "1.9.0 2.5.0 6.0.0",
                "2.4.9",
            ),
            (
                "^16.8 || ^17 || ^18",
                "16.8.0 17.0.2 18.3.1",
                "16.7.0 19.0.0",
            ),
            (">=*", "1.0.0", ""),
            ("<*", "", "0.0.0 1.0.0"),
            (">*", "", "0.0.0 1.0.0"),
            ("  ^1.0.0  ", "1.0.0", "2.0.0"),
        ] {
            let read = parse(range).unwrap_or_else(|| panic!("{range:?} not read"));
            for (text, want) in [(yes, true), (no, false)] {
                for version in text.split_ascii_whitespace() {
                    let key = key(true, version).unwrap();
                    assert_eq!(read.admits(&key), want, "{range:?} {version}");
                }
            }
        }
    }

    #[test]
    fn what_is_not_a_range_gives_nothing() {
        for text in [
            "latest",
            "next",
            "npm:other@1",
            "github:a/b",
            "file:../a",
            "https://example.com/a.tgz",
            "1.2.3.4",
            "^1.2.3 ||| 2",
            ">=",
            "1.2.x-beta",
            "1.x.3",
            "^^1",
            "=>1",
            "1.2-beta",
            "é",
        ] {
            assert!(parse(text).is_none(), "{text:?}");
        }
        assert!(parse(&"1".repeat(300)).is_none());
    }
}
