//! Read what a Python package asks for: the name, the extras, the versions it
//! accepts and the condition under which it is needed at all. Only what pip's
//! own reader takes is read, and of that only the plain forms. pip leaves out
//! a release with a line that it cannot read, so a line that is not read here
//! has no answer.
use crate::{
    canonical,
    malware::version::{Key, key},
};

#[derive(Debug)]
enum Limit {
    /// `==`, or `!=` when `not` is set.
    Same {
        key: Key,
        not: bool,
    },
    /// `==1.4.*`, or `!=1.4.*` when `not` is set.
    Prefix {
        epoch: u64,
        numbers: Vec<u64>,
        not: bool,
    },
    AtLeast(Key),
    AtMost(Key),
    Above(Key),
    Below(Key),
    /// `~=1.4.2`: from that version on, inside `1.4.*`.
    Near {
        key: Key,
        epoch: u64,
        numbers: Vec<u64>,
    },
}

/// The versions a package accepts, as in `>=2,<3`.
#[derive(Debug)]
pub struct Spec {
    limits: Vec<Limit>,
    /// The same limits in one fixed order, without spaces.
    pub text: String,
}

/// Where a list of limits stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// In a requirement.
    Requirement,
    /// As the Python that a release accepts. pip skips an empty item there.
    Python,
    /// In a condition, which compares with one version.
    One,
}

const BLANK: [char; 2] = [' ', '\t'];

/// The numbers a version starts with, and its epoch.
fn numbers(text: &str) -> Option<(u64, Vec<u64>)> {
    let (epoch, text) = match text.split_once('!') {
        Some((epoch, text)) => (epoch.parse().ok()?, text),
        None => (0, text),
    };
    let end = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let all = text[..end]
        .trim_end_matches('.')
        .split('.')
        .map(|part| (part.len() <= 15).then(|| part.parse().ok()).flatten())
        .collect::<Option<Vec<u64>>>()?;
    Some((epoch, all))
}

fn starts_with(key: &Key, epoch: u64, numbers: &[u64]) -> bool {
    let release = key.release();
    key.epoch() == epoch
        && numbers
            .iter()
            .enumerate()
            .all(|(at, n)| release.get(at).copied().unwrap_or(0) == *n)
}

/// One limit, such as `>= 2.0`, and the same in a fixed form.
fn limit(item: &str) -> Option<(Limit, String)> {
    // `===` compares text. pip reads what follows it in more than one way.
    if item.starts_with("===") {
        return None;
    }
    let op = ["~=", "==", "!=", "<=", ">=", "<", ">"]
        .into_iter()
        .find(|op| item.starts_with(op))?;
    let version = item[op.len()..].trim_start_matches(BLANK);
    // A local label counts for `==` alone, and in a way of its own.
    let plain = !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".*!-_".contains(&b));
    if !plain {
        return None;
    }
    let not = op == "!=";
    let read = match (op, version.strip_suffix(".*")) {
        ("==" | "!=", Some(start)) => {
            let (epoch, numbers) = numbers(start)?;
            // Nothing but numbers may come before the star.
            key(false, start).filter(|k| !k.early() && !k.post())?;
            Limit::Prefix {
                epoch,
                numbers,
                not,
            }
        }
        (_, Some(_)) => return None,
        _ => {
            let key = key(false, version)?;
            match op {
                "==" | "!=" => Limit::Same { key, not },
                ">=" => Limit::AtLeast(key),
                "<=" => Limit::AtMost(key),
                // Releases of pip do not agree on what is above a
                // pre-release, nor on what is below a post-release.
                ">" if key.early() => return None,
                "<" if key.post() && !key.early() => return None,
                ">" => Limit::Above(key),
                "<" => Limit::Below(key),
                _ => {
                    let (epoch, mut numbers) = numbers(version)?;
                    // `~=1` names no series to stay inside. And pip finds the
                    // series by the look of the words, so only the usual
                    // ones are read: `1.4rc1`, `1.4.post2`, `1.4.dev3`.
                    let digit = |c: char| c.is_ascii_digit();
                    let mut tail = version.split_once('!').map_or(version, |(_, rest)| rest);
                    loop {
                        tail = tail.trim_start_matches(digit);
                        match tail.strip_prefix('.') {
                            Some(after) if after.starts_with(digit) => tail = after,
                            _ => break,
                        }
                    }
                    let word = tail.trim_end_matches(digit);
                    let usual = ["a", "b", "rc", ".post", ".dev"].contains(&word);
                    if numbers.len() < 2 || !(tail.is_empty() || usual && word.len() < tail.len()) {
                        return None;
                    }
                    numbers.pop();
                    Limit::Near {
                        key,
                        epoch,
                        numbers,
                    }
                }
            }
        }
    };
    Some((read, format!("{op}{}", version.to_ascii_lowercase())))
}

fn read(text: &str, form: Form) -> Option<Spec> {
    let printable = |b: u8| b == b'\t' || (b' '..=b'~').contains(&b);
    if text.len() > 1024 || !text.bytes().all(printable) {
        return None;
    }
    let mut limits = Vec::new();
    let mut words = Vec::new();
    let text = text.trim_matches(BLANK);
    for item in text.split(',').map(|item| item.trim_matches(BLANK)) {
        if item.is_empty() {
            match form {
                Form::Python => continue,
                Form::Requirement if text.is_empty() => continue,
                _ => return None,
            }
        }
        let (limit, word) = limit(item)?;
        limits.push(limit);
        words.push(word);
    }
    if form == Form::One && limits.len() != 1 {
        return None;
    }
    words.sort();
    words.dedup();
    Some(Spec {
        limits,
        text: words.join(","),
    })
}

/// The limits of a requirement, as a command or a package writes them.
pub fn parse(text: &str) -> Option<Spec> {
    read(text, Form::Requirement)
}

/// The Python releases that a release says it accepts.
pub fn python(text: &str) -> Option<Spec> {
    read(text, Form::Python)
}

/// One comparison with one version, as a condition writes it.
pub fn one(op: &str, version: &str) -> Option<Spec> {
    read(&format!("{op}{version}"), Form::One)
}

impl Spec {
    /// Whether this accepts the version.
    pub fn admits(&self, k: &Key) -> bool {
        self.limits.iter().all(|limit| match limit {
            Limit::Same { key, not } => (k == key) != *not,
            Limit::Prefix {
                epoch,
                numbers,
                not,
            } => starts_with(k, *epoch, numbers) != *not,
            Limit::AtLeast(key) => k >= key,
            Limit::AtMost(key) => k <= key,
            // Not a post-release of the version itself.
            Limit::Above(key) => k > key && !(k.post() && k.same_release(key) && !key.post()),
            // Not a pre-release of the version itself.
            Limit::Below(key) => k < key && !(k.early() && k.same_release(key) && !key.early()),
            Limit::Near {
                key,
                epoch,
                numbers,
            } => k >= key && starts_with(k, *epoch, numbers),
        })
    }

    /// True when a limit itself names a pre-release, which lets them in.
    pub fn early(&self) -> bool {
        self.limits.iter().any(|limit| match limit {
            Limit::Same { key, not: false }
            | Limit::AtLeast(key)
            | Limit::AtMost(key)
            | Limit::Near { key, .. } => key.early(),
            _ => false,
        })
    }

    /// True for a limit like `<2.0a0`. Releases of pip do not agree on
    /// whether it lets pre-releases in.
    pub fn doubt(&self) -> bool {
        let below = |limit: &Limit| matches!(limit, Limit::Below(key) if key.early());
        self.limits.iter().any(below)
    }

    /// True when this names exactly that version, as `==1.2.3` does.
    pub fn pins(&self, k: &Key) -> bool {
        self.limits.iter().any(|limit| match limit {
            Limit::Same { key, not: false } => key == k,
            _ => false,
        })
    }

    /// The numbers of each version that a limit names. What the limits
    /// accept changes only at one of them.
    pub fn named(&self) -> impl Iterator<Item = &[u64]> {
        self.limits.iter().map(|limit| match limit {
            Limit::Same { key, .. }
            | Limit::AtLeast(key)
            | Limit::AtMost(key)
            | Limit::Above(key)
            | Limit::Below(key)
            | Limit::Near { key, .. } => key.release(),
            Limit::Prefix { numbers, .. } => numbers,
        })
    }
}

/// One requirement, as a package's metadata or a command writes it.
#[derive(Debug)]
pub struct Requirement {
    pub name: String,
    pub extras: Vec<String>,
    pub spec: Spec,
    /// The condition after `;`, when there is one.
    pub marker: Option<String>,
    /// The package comes from a web address or a path, not from the registry.
    /// Nothing else of such a line is read.
    pub elsewhere: bool,
}

pub fn requirement(line: &str) -> Option<Requirement> {
    // pip takes spaces and tabs between the parts, and nothing else.
    let printable = |b: u8| b == b'\t' || (b' '..=b'~').contains(&b);
    if line.len() > 2048 || !line.bytes().all(printable) {
        return None;
    }
    let line = line.trim_matches(BLANK);
    let end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c)))
        .unwrap_or(line.len());
    let name = canonical(&line[..end]).ok()?;
    let mut rest = line[end..].trim_start_matches(BLANK);
    let mut extras = Vec::new();
    if let Some(inside) = rest.strip_prefix('[') {
        let (list, after) = inside.split_once(']')?;
        if !list.trim_matches(BLANK).is_empty() {
            for extra in list.split(',') {
                extras.push(canonical(extra.trim_matches(BLANK)).ok()?);
            }
        }
        if extras.len() > 64 {
            return None;
        }
        rest = after.trim_start_matches(BLANK);
    }
    if rest.starts_with('@') {
        // The address is not read, nor a condition after it.
        return Some(Requirement {
            name,
            extras,
            spec: parse("")?,
            marker: None,
            elsewhere: true,
        });
    }
    let (spec, marker) = match rest.split_once(';') {
        Some((spec, marker)) => (spec, Some(marker.trim_matches(BLANK).to_owned())),
        None => (rest, None),
    };
    let spec = spec.trim_matches(BLANK);
    let spec = match spec.strip_prefix('(') {
        Some(inside) => inside.strip_suffix(')')?,
        None => spec,
    };
    Some(Requirement {
        name,
        extras,
        spec: parse(spec)?,
        marker,
        elsewhere: false,
    })
}

#[cfg(test)]
mod tests;
