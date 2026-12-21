//! Local JavaScript/TypeScript guard shapes. Match affirmative syntax in
//! neighboring statements only. Never infer safety from a missing match.
pub(super) mod inputs;
use super::{Hits, Node, behavior::arg, field, literal, text};

fn first(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .take(16)
        .find(|n| n.kind() != "comment")
}

fn strip_parens(mut n: Node<'_>) -> Option<Node<'_>> {
    for _ in 0..4 {
        if n.kind() != "parenthesized_expression" {
            break;
        }
        n = first(n)?;
    }
    Some(n)
}

fn statement(n: Node<'_>) -> Option<Node<'_>> {
    let body = n.child_by_field_name("consequence")?;
    if body.kind() == "statement_block" {
        first(body)
    } else {
        Some(body)
    }
}

fn expression<'t>(n: Node<'t>, kind: &str) -> Option<Node<'t>> {
    if n.kind() != "expression_statement" {
        return None;
    }
    strip_parens(first(n)?).filter(|v| v.kind() == kind)
}

fn comparison<'s>(n: Node<'_>, s: &'s str) -> Option<(&'s str, &'s str)> {
    let n = strip_parens(n)?;
    if n.kind() != "binary_expression" || !matches!(field(n, "operator", s), "===" | "==") {
        return None;
    }
    let mut key = strip_parens(n.child_by_field_name("left")?)?;
    let mut value = strip_parens(n.child_by_field_name("right")?)?;
    if value.kind() == "identifier" {
        std::mem::swap(&mut key, &mut value);
    }
    if key.kind() != "identifier" {
        return None;
    }
    Some((text(key, s), literal(value, s)?))
}

fn indexed<'s>(n: Node<'_>, key: &str, s: &'s str) -> Option<&'s str> {
    let n = strip_parens(n)?;
    let object = n.child_by_field_name("object")?;
    if n.kind() == "subscript_expression"
        && object.kind() == "identifier"
        && field(n, "index", s) == key
    {
        Some(text(object, s))
    } else {
        None
    }
}

// A two-key early exit followed by a nested update using the existing
// property or an object fallback. The guard, read and write must agree.
fn path_update<'t>(branch: Node<'t>, cond: Node<'t>, s: &str) -> Option<Node<'t>> {
    let (key, a) = comparison(cond.child_by_field_name("left")?, s)?;
    let (other, b) = comparison(cond.child_by_field_name("right")?, s)?;
    if key != other
        || !matches!(
            (a, b),
            ("__proto__", "prototype") | ("prototype", "__proto__")
        )
        || branch.child_by_field_name("alternative").is_some()
        || !matches!(
            statement(branch)?.kind(),
            "return_statement" | "throw_statement"
        )
    {
        return None;
    }
    let mut next = branch.next_named_sibling()?;
    for _ in 0..16 {
        if next.kind() != "comment" {
            break;
        }
        next = next.next_named_sibling()?;
    }
    if next.kind() == "if_statement" {
        // Require a remaining-length check here. A second condition may
        // itself enforce a more complete key or ownership check.
        let remaining = strip_parens(next.child_by_field_name("condition")?)?;
        let length = if remaining.kind() == "binary_expression"
            && field(remaining, "operator", s) == ">"
            && field(remaining, "right", s) == "0"
        {
            remaining.child_by_field_name("left")?
        } else {
            remaining
        };
        if length.kind() != "member_expression" || field(length, "property", s) != "length" {
            return None;
        }
        next = statement(next)?;
    }
    let write = expression(next, "assignment_expression")?;
    let dst = indexed(write.child_by_field_name("left")?, key, s)?;
    let call = strip_parens(write.child_by_field_name("right")?)?;
    if call.kind() != "call_expression" {
        return None;
    }
    let fallback = strip_parens(arg(call, 0)?)?;
    if fallback.kind() == "binary_expression"
        && matches!(field(fallback, "operator", s), "||" | "??")
        && indexed(fallback.child_by_field_name("left")?, key, s)? == dst
        && strip_parens(fallback.child_by_field_name("right")?)?.kind() == "object"
    {
        return Some(write);
    }
    None
}

fn type_owner<'s>(n: Node<'_>, s: &'s str) -> Option<&'s str> {
    let n = strip_parens(n)?;
    let obj = n.child_by_field_name("object")?;
    if obj.kind() != "identifier" {
        return None;
    }
    match n.kind() {
        "member_expression" if field(n, "property", s) == "type" => Some(text(obj, s)),
        "subscript_expression" if literal(n.child_by_field_name("index")?, s)? == "type" => {
            Some(text(obj, s))
        }
        _ => None,
    }
}

// Re-reading a property is distinct from using a checked local snapshot.
// Look only at direct terms of the conjunction, never a sibling function.
fn blob_header<'t>(branch: Node<'t>, cond: Node<'t>, s: &str) -> Option<Node<'t>> {
    let call = expression(statement(branch)?, "call_expression")?;
    let method = call.child_by_field_name("function")?;
    if !matches!(
        field(method, "property", s),
        "push" | "append" | "set" | "setHeader"
    ) || !literal(arg(call, 0)?, s)?.eq_ignore_ascii_case("content-type")
    {
        return None;
    }
    let body = type_owner(arg(call, 1)?, s)?;
    let mut read = false;
    let mut blob = false;
    let mut pending = vec![cond];
    for _ in 0..16 {
        let term = strip_parens(pending.pop()?)?;
        match term.kind() {
            "binary_expression" if field(term, "operator", s) == "&&" => {
                pending.push(term.child_by_field_name("left")?);
                pending.push(term.child_by_field_name("right")?);
            }
            "binary_expression" if field(term, "operator", s) == "instanceof" => {
                blob |= field(term, "left", s) == body && field(term, "right", s) == "Blob";
            }
            "call_expression" => {
                let f = term.child_by_field_name("function")?;
                blob |= (text(f, s) == "isBlobLike" || field(f, "property", s) == "isBlobLike")
                    && arg(term, 0).is_some_and(|v| text(v, s) == body);
            }
            _ => read |= type_owner(term, s) == Some(body),
        }
        if read && blob {
            return Some(call);
        }
    }
    None
}

pub(super) fn check(branch: Node<'_>, s: &str, hits: &mut Hits) {
    let Some(cond) = branch
        .child_by_field_name("condition")
        .and_then(strip_parens)
    else {
        return;
    };
    if inputs::late_charset(branch, cond, s).is_some() {
        hits.mark("late-charset", branch.start_position().row + 1);
    }
    if cond.kind() != "binary_expression" {
        return;
    }
    if field(cond, "operator", s) == "||"
        && let Some(site) = inputs::traversal(branch, cond, s)
    {
        hits.mark("indexed-traversal", site.start_position().row + 1);
    }
    let (key, node) = match field(cond, "operator", s) {
        "||" => ("path-guard", path_update(branch, cond, s)),
        "&&" => ("blob-header", blob_header(branch, cond, s)),
        _ => return,
    };
    if let Some(n) = node {
        hits.mark(key, n.start_position().row + 1);
    }
}
