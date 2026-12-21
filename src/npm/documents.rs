//! Narrow document formats. No expansion, rendering, filesystem or network I/O.
use std::collections::BTreeSet;

// SHA-256 of the standard MIT grant and disclaimer after lowercasing ASCII
// and joining whitespace-separated words with one space. Reference text is
// the MIT license shipped with regex-syntax 0.8.12, excluding its heading
// and attribution. This recognizes a document, never a package or publisher.
const MIT_BODY: &str = "56959050891f7b737ac4e803051170c7197f02df73d80bd9a78d968e305bf558";

pub(super) fn executable_mit(data: &[u8]) -> bool {
    if !(900..=4096).contains(&data.len()) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let text = text.replace("\r\n", "\n");
    let Some(attribution) = text
        .strip_prefix("The MIT License (MIT)\n\n")
        .or_else(|| text.strip_prefix("MIT License\n-----------\n\n"))
        .or_else(|| text.strip_prefix("MIT License\n\n"))
    else {
        return false;
    };
    let Some((line, body)) = attribution.split_once("\n\n") else {
        return false;
    };
    let Some(owner) = line
        .strip_prefix("Copyright (c) ")
        .or_else(|| line.strip_prefix("Copyright (C) "))
    else {
        return false;
    };
    let dated = owner
        .get(..4)
        .is_some_and(|year| year.bytes().all(|b| b.is_ascii_digit()));
    let valid_attribution = if dated {
        owner
            .chars()
            .all(|c| c.is_alphanumeric() || " ,.-&".contains(c))
            && owner.chars().any(char::is_alphabetic)
    } else {
        // Without a year, accept only a short alphabetic attribution.
        (2..=5).contains(&owner.split(' ').count())
            && owner
                .split(' ')
                .all(|word| !word.is_empty() && word.chars().all(char::is_alphabetic))
    };
    if owner.len() > 200
        || !valid_attribution
        || !body
            .bytes()
            .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\t'))
    {
        return false;
    }
    let normalized = body
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    adg::digest(normalized.as_bytes()) == MIT_BODY
}

// Literal Apple XML preamble only. The DTD is never opened. No entities,
// attributes on user elements, nested collections or arbitrary XML.
pub(super) fn entitlements(text: &str) -> Option<(usize, usize)> {
    const DECL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>"#;
    const DTD: &str = r#"<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">"#;
    let text = text.trim_ascii().strip_prefix(DECL)?.trim_ascii_start();
    let text = text.strip_prefix(DTD).unwrap_or(text).trim_ascii_start();
    let mut entries = text
        .strip_prefix("<plist version=\"1.0\">")?
        .trim_ascii_start()
        .strip_prefix("<dict>")?
        .strip_suffix("</plist>")?
        .trim_ascii_end()
        .strip_suffix("</dict>")?
        .trim_ascii();
    let mut seen = BTreeSet::new();
    let mut active = 0;
    let mut code = 0;
    while !entries.is_empty() {
        let (key, rest) = entries.strip_prefix("<key>")?.split_once("</key>")?;
        let key = key.strip_prefix("com.apple.security.")?;
        if seen.len() >= 128
            || key.is_empty()
            || key.len() > 128
            || !key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-.".contains(&c))
            || !seen.insert(key)
        {
            return None;
        }
        let rest = rest.trim_ascii_start();
        if let Some(tail) = rest.strip_prefix("<true/>") {
            active += 1;
            if key.starts_with("cs.") {
                code += 1;
            }
            entries = tail.trim_ascii_start();
        } else {
            entries = rest.strip_prefix("<false/>")?.trim_ascii_start();
        }
    }
    (!seen.is_empty()).then_some((active, code))
}

pub(super) fn changelog(text: &str) -> bool {
    let mut releases = 0;
    let mut items = 0;
    for line in text.lines().filter(|s| !s.trim().is_empty()) {
        if line.len() > 4096 {
            return false;
        }
        if let Some((date, title)) = line.split_once(": ")
            && date.len() == 10
            && time::Date::parse(
                date,
                time::macros::format_description!("[year]-[month]-[day]"),
            )
            .is_ok()
            && !title.is_empty()
            && title
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b". -".contains(&c))
        {
            releases += 1;
        } else if releases > 0 && line.starts_with(' ') && line.trim_start().starts_with('*') {
            items += 1;
        } else if !line.starts_with("    ") || items == 0 {
            return false;
        }
    }
    releases >= 2 && items >= releases
}

pub(super) fn jsdoc(mut text: &str) -> bool {
    let mut count = 0;
    while !text.trim_ascii_start().is_empty() {
        text = text.trim_ascii_start();
        if !text.starts_with("/**") {
            return false;
        }
        // The final star of an empty doc comment also begins its terminator.
        let Some((_, rest)) = text[2..].split_once("*/") else {
            return false;
        };
        text = rest;
        count += 1;
    }
    count > 0
}

// A literal man(7) subset. In particular, no includes, macro definitions,
// command escapes or control-character changes.
pub(super) fn man(text: &str) -> bool {
    if !text.starts_with(".TH ") || !text.lines().any(|l| l.starts_with(".SH ")) {
        return false;
    }
    text.lines().all(|line| {
        if line.len() > 4096 || line.trim_start().starts_with('\'') {
            return false;
        }
        let mut it = line.bytes();
        while let Some(b) = it.next() {
            if b != b'\\' {
                continue;
            }
            match it.next() {
                Some(b'-' | b'.' | b'|') => {}
                Some(b'f') if matches!(it.next(), Some(b'B' | b'P' | b'R' | b'I')) => {}
                Some(b'(') if it.next() == Some(b'b') && it.next() == Some(b'u') => {}
                _ => return false,
            }
        }
        !line.trim_start().starts_with('.')
            || matches!(
                line.split_ascii_whitespace().next(),
                Some(".TH" | ".SH" | ".br" | ".P" | ".IP" | ".RS" | ".RE" | ".nf" | ".fi")
            )
    })
}

pub(super) fn grammar(text: &str) -> bool {
    let mut rules = BTreeSet::new();
    for line in text.lines().filter(|s| !s.trim().is_empty()) {
        let Some((name, rhs)) = line.split_once("::=") else {
            return false;
        };
        let name = name.trim();
        if name.is_empty()
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            || !rules.insert(name)
            || rules.len() > 1024
            || rhs.trim().is_empty()
            || rhs.len() > 4096
            || !rhs
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b" ^-+*?=><[]()~|'.".contains(&c))
        {
            return false;
        }
        let mut stack = Vec::new();
        let mut quoted = false;
        for c in rhs.bytes() {
            if c == b'\'' {
                quoted = !quoted;
            } else if !quoted {
                match c {
                    b'(' | b'[' if stack.len() < 32 => stack.push(c),
                    b')' if stack.pop() == Some(b'(') => {}
                    b']' if stack.pop() == Some(b'[') => {}
                    b'(' | b'[' | b')' | b']' => return false,
                    _ => {}
                }
            }
        }
        if quoted || !stack.is_empty() {
            return false;
        }
    }
    !rules.is_empty()
}
