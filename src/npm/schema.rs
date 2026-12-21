//! Conservative lexical inventory for non-executable protobuf definitions.
//! Only declarations are supported. Imports and options are never evaluated.
use super::{Decision, Scan};

fn ident(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn tokens(mut input: &str) -> Option<Vec<&str>> {
    let mut words = Vec::new();
    while !input.is_empty() {
        input = input.trim_ascii_start();
        if input.is_empty() {
            break;
        }
        if let Some(comment) = input.strip_prefix("//") {
            input = comment.split_once('\n').map_or("", |(_, tail)| tail);
            continue;
        }
        if let Some(comment) = input.strip_prefix("/*") {
            input = comment.split_once("*/")?.1;
            continue;
        }
        if words.len() >= 65536 {
            return None;
        }
        let first = input.as_bytes()[0];
        let len = if first == b'"' {
            let mut bytes = input.bytes().enumerate().skip(1);
            loop {
                let (i, b) = bytes.next()?;
                match b {
                    b'"' => break i + 1,
                    b'\\' if matches!(bytes.next()?.1, b'"' | b'\\' | b'n' | b't' | b'r') => {}
                    b'\\' | b'\r' | b'\n' => return None,
                    _ => {}
                }
            }
        } else if first.is_ascii_alphanumeric() || first == b'_' {
            input
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count()
        } else if b"{}();=,[]<>.:-+".contains(&first) {
            1
        } else {
            return None;
        };
        let (word, tail) = input.split_at(len);
        words.push(word);
        input = tail;
    }
    Some(words)
}

#[derive(Default)]
struct Inventory {
    declarations: usize,
    imports: usize,
    services: usize,
    options: usize,
}

fn qualified(words: &[&str]) -> bool {
    !words.len().is_multiple_of(2)
        && words
            .iter()
            .enumerate()
            .all(|(i, s)| if i % 2 == 0 { ident(s) } else { *s == "." })
}

fn typename(words: &[&str]) -> bool {
    qualified(words.strip_prefix(&["."]).unwrap_or(words))
}

fn field_type(words: &[&str]) -> bool {
    match words {
        ["map", "<", key, ",", value @ .., ">"] => ident(key) && typename(value),
        ["optional" | "required" | "repeated", kind @ ..] => typename(kind),
        _ => typename(words),
    }
}

fn rpc(words: &[&str]) -> bool {
    let Some(at) = words.windows(3).position(|w| w == [")", "returns", "("]) else {
        return false;
    };
    [&words[..at], &words[at + 3..]]
        .iter()
        .all(|w| typename(w.strip_prefix(&["stream"]).unwrap_or(w)))
}

fn import_path(token: &str) -> bool {
    token
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .is_some_and(|s| {
            s.ends_with(".proto")
                && s.len() <= 256
                && s.split('/').all(|part| {
                    !part.is_empty()
                        && !part.starts_with('.')
                        && !part.ends_with('.')
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                })
        })
}

fn inventory(text: &str) -> Option<Inventory> {
    let words = tokens(text)?;
    let ["syntax", "=", "\"proto3\"" | "\"proto2\"", ";", body @ ..] = words.as_slice() else {
        return None;
    };
    let mut result = Inventory::default();
    let mut scopes = Vec::new();
    let mut delimiters = Vec::new();
    let mut start = 0;
    let mut package = false;
    for (i, &word) in body.iter().enumerate() {
        if i - start > 1024 || scopes.len() > 32 || delimiters.len() > 32 {
            return None;
        }
        let line = &body[start..i];
        let scope = scopes.last().copied();
        if matches!(word, "(" | "[" | "<")
            || (word == "{"
                && (!delimiters.is_empty()
                    || line.first() == Some(&"option") && line.contains(&"=")))
        {
            delimiters.push(match word {
                "(" => ")",
                "[" => "]",
                "<" => ">",
                _ => "}",
            });
            continue;
        }
        if !delimiters.is_empty() {
            if matches!(word, ")" | "]" | ">" | "}") && delimiters.pop() != Some(word) {
                return None;
            }
            if word == ";" {
                return None;
            }
            continue;
        }
        match word {
            ")" | "]" | ">" => return None,
            "}" => {
                if !line.is_empty() {
                    return None;
                }
                scopes.pop()?;
            }
            "{" => {
                let kind = match line {
                    [kind @ ("message" | "enum"), name]
                        if ident(name) && matches!(scope, None | Some("message")) =>
                    {
                        result.declarations += 1;
                        *kind
                    }
                    ["extend", name @ ..] if qualified(name) => "extend",
                    ["oneof", name] if scope == Some("message") && ident(name) => "oneof",
                    ["service", name] if scope.is_none() && ident(name) => {
                        result.services += 1;
                        "service"
                    }
                    ["rpc", name, "(", rest @ .., ")"]
                        if scope == Some("service") && ident(name) && rpc(rest) =>
                    {
                        "rpc"
                    }
                    _ => return None,
                };
                scopes.push(kind);
            }
            ";" => match line {
                ["package", name @ ..] if !package && scope.is_none() && qualified(name) => {
                    package = true
                }
                ["import", file] | ["import", "public" | "weak", file]
                    if scope.is_none() && import_path(file) =>
                {
                    result.imports += 1
                }
                ["option", rest @ ..]
                    if rest.len() >= 3 && rest.contains(&"=") && rest.last() != Some(&"=") =>
                {
                    result.options += 1
                }
                ["rpc", name, "(", rest @ .., ")"]
                    if scope == Some("service") && ident(name) && rpc(rest) => {}
                ["reserved" | "extensions", _, ..] if matches!(scope, Some("message" | "enum")) => {
                }
                _ if matches!(scope, Some("message" | "enum" | "extend" | "oneof")) => {
                    let eq = line.iter().position(|s| *s == "=")?;
                    if eq == 0
                        || !ident(line[eq - 1])
                        || (scope == Some("enum") && eq != 1)
                        || (scope != Some("enum") && !field_type(&line[..eq - 1]))
                    {
                        return None;
                    }
                    let tail = &line[eq + 1..];
                    let tail = tail.strip_prefix(&["-"]).unwrap_or(tail);
                    if tail.first()?.parse::<u32>().is_err()
                        || tail.len() > 1 && (tail[1] != "[" || tail.last() != Some(&"]"))
                    {
                        return None;
                    }
                }
                _ => return None,
            },
            _ => continue,
        }
        start = i + 1;
    }
    (start == body.len()
        && package
        && scopes.is_empty()
        && delimiters.is_empty()
        && result.declarations + result.services + result.imports > 0)
        .then_some(result)
}

pub(super) fn review(scan: &mut Scan, path: &str, text: &str) -> bool {
    let Some(i) = inventory(text) else {
        return false;
    };
    scan.add(Decision::Review,"npm.protobuf-schema",path,
        &format!("Protobuf declaration scan found {} message or enum definitions, {} services, {} imports and {} option statements.",i.declarations,i.services,i.imports,i.options),
        "Verify imports and code generation options before running any generator.");
    true
}
