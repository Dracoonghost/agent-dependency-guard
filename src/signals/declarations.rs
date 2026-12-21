//! Compatibility with declaration forms missing from the pinned grammar.
//! A retry is valid only when every substitution has the expected AST role.
use std::collections::BTreeMap;
use tree_sitter::Node;

#[derive(Clone, Copy)]
enum Form {
    TypeModule,
    TypeExport,
    AnonymousSignature,
    Variance,
}

// Accept a type name or an explicit type query. In particular a runtime
// member access or a function call does not establish a type position.
fn type_module(mut node: Node<'_>) -> bool {
    for _ in 0..8 {
        let Some(parent) = node.parent() else {
            return false;
        };
        match parent.kind() {
            "nested_type_identifier" => return parent.child_by_field_name("module") == Some(node),
            "nested_identifier" | "member_expression"
                if parent.child_by_field_name("object") == Some(node) =>
            {
                node = parent
            }
            "type_query" => return node.kind() == "member_expression",
            _ => return false,
        }
    }
    false
}

#[derive(Default)]
pub(super) struct Checks {
    edits: BTreeMap<usize, Form>,
    comments: Vec<std::ops::Range<usize>>,
}

impl Checks {
    fn comment_at(&self, at: usize) -> Option<usize> {
        let i = self.comments.partition_point(|r| r.end <= at);
        self.comments
            .get(i)
            .filter(|r| r.contains(&at))
            .map(|r| r.start)
    }

    pub(super) fn visit(&mut self, node: Node<'_>) {
        if node.kind() == "comment" && self.comments.len() < 2048 {
            self.comments.push(node.byte_range());
        }
        let at = node.start_byte();
        let Some(form) = self.edits.get(&at) else {
            return;
        };
        let verified = match form {
            Form::TypeModule => {
                node.kind() == "identifier" && node.end_byte() == at + 1 && type_module(node)
            }
            Form::TypeExport => {
                node.kind() == "export_statement"
                    && node
                        .child_by_field_name("source")
                        .is_some_and(|n| n.kind() == "string")
            }
            Form::AnonymousSignature => {
                node.kind() == "export_statement"
                    && node.child_by_field_name("declaration").is_some_and(|d| {
                        d.kind() == "function_signature"
                            && d.child_by_field_name("name").is_some_and(|name| {
                                name.start_byte() == at + "export function ".len()
                            })
                    })
            }
            Form::Variance => {
                node.kind() == "type_parameter"
                    && node.parent().is_some_and(|p| p.kind() == "type_parameters")
                    && node
                        .child_by_field_name("name")
                        .is_some_and(|name| name.start_byte() == at)
            }
        };
        if verified {
            self.edits.remove(&at);
        }
    }

    pub(super) fn complete(&self) -> bool {
        self.edits.is_empty()
    }
}

// Only an unescaped, bounded module specifier. The caller still parses the
// entire rewritten file, preserving every byte offset and line number.
fn quoted_module(s: &str) -> Option<usize> {
    let quote = *s.as_bytes().first()?;
    if !matches!(quote, b'\'' | b'"') {
        return None;
    }
    let value = &s.as_bytes()[1..];
    let end = value.iter().take(257).position(|&c| c == quote)?;
    (end > 0
        && value[..end]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"@._/+-".contains(b)))
    .then_some(end + 2)
}

pub(super) fn retry(path: &str, source: &str, original: &Checks) -> Option<(String, Checks)> {
    if ![".d.ts", ".d.cts", ".d.mts"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
    {
        return None;
    }
    let mut out = source.as_bytes().to_vec();
    let mut checks = Checks::default();
    for (at, _) in source.match_indices("import(") {
        if at > 0 && !b" \t\n:=<,([{>|&?".contains(&out[at - 1]) {
            continue;
        }
        // JSDoc type examples are already comments in the original tree.
        // Leave those bytes intact rather than rewriting them as code.
        if original
            .comment_at(at)
            .is_some_and(|i| source[i..].starts_with("/**"))
        {
            continue;
        }
        let arg = at + "import(".len();
        let Some(len) = quoted_module(&source[arg..]) else {
            continue;
        };
        let end = arg + len;
        if !source[end..].starts_with(").") {
            continue;
        }
        // import("pkg").Name<T> becomes I            .Name<T>.
        // A runtime member expression will fail the type-position check.
        out[at] = b'I';
        out[at + 1..=end].fill(b' ');
        checks.edits.insert(at, Form::TypeModule);
        if checks.edits.len() > 512 {
            return None;
        }
    }
    for (at, _) in source.match_indices("export type * from ") {
        let tail = &source[at + "export type * from ".len()..];
        if quoted_module(tail).is_none() {
            continue;
        }
        out[at + 7..at + 11].fill(b' ');
        checks.edits.insert(at, Form::TypeExport);
        if checks.edits.len() > 512 {
            return None;
        }
    }
    // A declaration-only default function can omit its name. Substitute a
    // placeholder within the prefix, leaving parameters and return type intact.
    const PREFIX: &str = "export default function ";
    const NAMED: &[u8] = b"export function __adg";
    for (at, _) in source.match_indices(PREFIX) {
        let end = at + PREFIX.len();
        if !source[end..].starts_with(['(', '<']) {
            continue;
        }
        out[at..end].fill(b' ');
        out[at..at + NAMED.len()].copy_from_slice(NAMED);
        checks.edits.insert(at, Form::AnonymousSignature);
        if checks.edits.len() > 512 {
            return None;
        }
    }
    // Variance affects type checking only. Require each remaining name to
    // be a real type parameter, never a value expression or mapped key.
    for (at, _) in source.match_indices(['<', ',']) {
        let tail = source[at + 1..].trim_start_matches([' ', '\t', '\n']);
        let Some(modifier) = ["in out ", "in ", "out "]
            .into_iter()
            .find(|s| tail.starts_with(s))
        else {
            continue;
        };
        let start = source.len() - tail.len();
        if original.comment_at(start).is_some() {
            continue;
        }
        let end = start + modifier.len();
        if !source[end..].starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            continue;
        }
        out[start..end].fill(b' ');
        checks.edits.insert(end, Form::Variance);
        if checks.edits.len() > 512 {
            return None;
        }
    }
    if checks.complete() {
        return None;
    }
    Some((String::from_utf8(out).ok()?, checks))
}
