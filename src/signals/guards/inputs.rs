//! Structural review indicators for input handling in JS and TS.
//! Never run the statements. Inspect a fixed number of fields and neighbors.
use super::{Hits, Node, arg, expression, field, first, literal, statement, strip_parens, text};

fn next_statement(mut n: Node<'_>) -> Option<Node<'_>> {
    for _ in 0..16 {
        n = n.next_named_sibling()?;
        if n.kind() != "comment" {
            return Some(n);
        }
    }
    None
}

// A charset rejection between decoder setup and consumption can leave a
// live stream behind. Follow only direct siblings in the same block.
fn previous(mut node: Node<'_>) -> Option<Node<'_>> {
    for _ in 0..16 {
        node = node.prev_named_sibling()?;
        if node.kind() != "comment" {
            return Some(node);
        }
    }
    None
}

fn decoder_binding<'s>(mut node: Node<'_>, s: &'s str) -> Option<&'s str> {
    if node.kind() == "try_statement" {
        if node.child_by_field_name("finalizer").is_some() {
            return None;
        }
        let body = node.child_by_field_name("body")?;
        if body.named_child_count() > 16 {
            return None;
        }
        node = first(body)?;
        // A block-local binding cannot be read by a following sibling.
        // Only allow length bookkeeping between setup and the guard.
        if node.kind() == "lexical_declaration" {
            return None;
        }
        let mut tail = node;
        while let Some(next) = next_statement(tail) {
            let write = expression(next, "assignment_expression")?;
            if field(write.child_by_field_name("left")?, "property", s) != "length"
                && field(write.child_by_field_name("right")?, "property", s) != "length"
            {
                return None;
            }
            tail = next;
        }
    }
    let (name, value) = match node.kind() {
        "lexical_declaration" | "variable_declaration" => {
            if node.named_child_count() != 1 {
                return None;
            }
            let decl = first(node)?;
            (
                decl.child_by_field_name("name")?,
                decl.child_by_field_name("value")?,
            )
        }
        _ => {
            let write = expression(node, "assignment_expression")?;
            (
                write.child_by_field_name("left")?,
                write.child_by_field_name("right")?,
            )
        }
    };
    if name.kind() != "identifier" || value.kind() != "call_expression" {
        return None;
    }
    let func = value.child_by_field_name("function")?;
    let decoder = |v: Node<'_>| {
        v.child_by_field_name("function").is_some_and(|f| {
            matches!(
                field(f, "property", s),
                "createGunzip"
                    | "createInflate"
                    | "createBrotliDecompress"
                    | "createZstdDecompress"
                    | "createUnzip"
            )
        })
    };
    let inflate_arg =
        |index| arg(value, index).is_some_and(|a| field(a, "property", s) == "inflate");
    if decoder(value)
        || (field(func, "property", s) == "pipe" && decoder(arg(value, 0)?))
        || (func.kind() == "identifier" && (inflate_arg(1) || inflate_arg(2)))
    {
        return Some(text(name, s));
    }
    None
}

pub(super) fn late_charset(branch: Node<'_>, cond: Node<'_>, s: &str) -> Option<()> {
    let check = if operator(cond, s) == "&&" {
        cond.child_by_field_name("right")?
    } else {
        cond
    };
    let call = negated(check, s)?;
    if field(call.child_by_field_name("function")?, "property", s) != "encodingExists"
        || arg(call, 0)?.kind() != "identifier"
        || !matches!(
            statement(branch)?.kind(),
            "return_statement" | "throw_statement"
        )
        || branch.child_by_field_name("alternative").is_some()
    {
        return None;
    }
    let mut setup = previous(branch)?;
    for _ in 0..2 {
        let Some(write) = expression(setup, "assignment_expression") else {
            break;
        };
        if !matches!(
            field(write.child_by_field_name("left")?, "property", s),
            "encoding" | "length"
        ) {
            break;
        }
        setup = previous(setup)?;
    }
    let stream = decoder_binding(setup, s)?;
    let mut next = next_statement(branch)?;
    let mut read = expression(next, "call_expression")?;
    if matches!(field(read, "function", s), "debug" | "trace") {
        next = next_statement(next)?;
        read = expression(next, "call_expression")?;
    }
    // A direct reader receiving the stream and a callback. Ignore unrelated
    // streams, listener registration, and cleanup before returning.
    let callback = |index| {
        arg(read, index)
            .is_some_and(|v| matches!(v.kind(), "function_expression" | "arrow_function"))
    };
    (text(arg(read, 0)?, s) == stream && (callback(1) || callback(2))).then_some(())
}

fn operator<'a>(n: Node<'_>, s: &'a str) -> &'a str {
    field(n, "operator", s)
}

fn member<'a>(n: Node<'_>, s: &'a str) -> Option<(&'a str, &'a str)> {
    if n.kind() != "subscript_expression" || n.byte_range().len() > 256 {
        return None;
    }
    let obj = n.child_by_field_name("object")?;
    let idx = n.child_by_field_name("index")?;
    if !matches!(obj.kind(), "identifier" | "member_expression") || idx.kind() != "identifier" {
        return None;
    }
    Some((text(obj, s), text(idx, s)))
}

fn negated<'t>(term: Node<'t>, s: &str) -> Option<Node<'t>> {
    let term = strip_parens(term)?;
    if term.kind() != "unary_expression" || operator(term, s) != "!" {
        return None;
    }
    strip_parens(term.child_by_field_name("argument")?)
}

// A truthiness test and an object-type test can accept inherited properties.
// Tie both tests to an initialization and the same subsequent traversal.
pub(super) fn traversal<'t>(branch: Node<'t>, cond: Node<'t>, s: &str) -> Option<Node<'t>> {
    let entry = member(negated(cond.child_by_field_name("left")?, s)?, s)?;
    let check = negated(cond.child_by_field_name("right")?, s)?;
    let f = check.child_by_field_name("function")?;
    if !(text(f, s) == "isObject" || field(f, "property", s) == "isObject")
        || member(arg(check, 0)?, s)? != entry
        || branch.child_by_field_name("alternative").is_some()
    {
        return None;
    }
    let write = expression(statement(branch)?, "assignment_expression")?;
    if member(write.child_by_field_name("left")?, s)? != entry
        || !matches!(
            write.child_by_field_name("right")?.kind(),
            "array" | "object"
        )
    {
        return None;
    }
    let next = next_statement(branch)?;
    let call = match next.kind() {
        "lexical_declaration" | "variable_declaration" => {
            first(next)?.child_by_field_name("value")?
        }
        "return_statement" | "expression_statement" => first(next)?,
        _ => return None,
    };
    if call.kind() != "call_expression" {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .take(8)
        .any(|n| member(n, s) == Some(entry))
        .then_some(call)
}

// Query builders sometimes use the result of an indexed lookup as a mutable
// condition. Require a matching fallback assignment and an operator write.
fn query<'t>(decl: Node<'t>, value: Node<'t>, s: &str) -> Option<Node<'t>> {
    if !matches!(operator(value, s), "||" | "??") {
        return None;
    }
    let key = member(value.child_by_field_name("left")?, s)?;
    let init = strip_parens(value.child_by_field_name("right")?)?;
    if init.kind() != "assignment_expression"
        || member(init.child_by_field_name("left")?, s)? != key
        || init.child_by_field_name("right")?.kind() != "object"
    {
        return None;
    }
    let assignment = expression(next_statement(decl.parent()?)?, "assignment_expression")?;
    let target = assignment.child_by_field_name("left")?;
    if target.kind() != "member_expression"
        || field(target, "object", s) != field(decl, "name", s)
        || !matches!(
            field(target, "property", s),
            "$in"
                | "$nin"
                | "$gt"
                | "$gte"
                | "$lt"
                | "$lte"
                | "$mod"
                | "$exists"
                | "$elemMatch"
                | "$eq"
                | "$ne"
                | "$regex"
                | "$all"
                | "$size"
        )
    {
        return None;
    }
    Some(assignment)
}

// Recognize the exact numeric bypass plus truthy default conversion. A
// validated value might still be checked by the receiver or a later statement.
fn byte_limit(n: Node<'_>, s: &str) -> Option<()> {
    let test = strip_parens(n.child_by_field_name("condition")?)?;
    let typeof_expr = test.child_by_field_name("left")?;
    let limit = typeof_expr.child_by_field_name("argument")?;
    if operator(typeof_expr, s) != "typeof"
        || limit.kind() != "member_expression"
        || field(limit, "property", s) != "limit"
        || literal(test.child_by_field_name("right")?, s)? != "number"
    {
        return None;
    }
    let (parsed, number) = match operator(test, s) {
        "!==" => ("consequence", "alternative"),
        "===" => ("alternative", "consequence"),
        _ => return None,
    };
    let call = strip_parens(n.child_by_field_name(parsed)?)?;
    let parse = call.child_by_field_name("function")?;
    let fallback = strip_parens(arg(call, 0)?)?;
    if field(n, number, s) != text(limit, s)
        || field(parse, "object", s) != "bytes"
        || field(parse, "property", s) != "parse"
        || operator(fallback, s) != "||"
        || field(fallback, "left", s) != text(limit, s)
        || literal(fallback.child_by_field_name("right")?, s)?.is_empty()
    {
        return None;
    }
    Some(())
}

// Repeated first-index lookups during deduplication of a variadic input.
// Restrict to the callback's own item, index and the same dynamic list.
fn rescan<'t>(decl: Node<'t>, value: Node<'t>, s: &str) -> Option<Node<'t>> {
    if field(value, "function", s) != "Array.prototype.concat.apply"
        || arg(value, 0)?.kind() != "array"
        || text(arg(value, 1)?, s) != "arguments"
    {
        return None;
    }
    let ret = next_statement(decl.parent()?)?;
    let filter = first(ret)?;
    let f = filter.child_by_field_name("function")?;
    let list = field(decl, "name", s);
    if ret.kind() != "return_statement"
        || field(f, "property", s) != "filter"
        || field(f, "object", s) != list
    {
        return None;
    }
    let callback = arg(filter, 0)?;
    let params = callback.child_by_field_name("parameters")?;
    let mut c = params.walk();
    let mut names = params
        .named_children(&mut c)
        .take(8)
        .filter(|n| n.kind() != "comment");
    let item = names.next()?;
    let index = names.next()?;
    let body = callback.child_by_field_name("body")?;
    let cmp = if body.kind() == "statement_block" {
        let r = first(body)?;
        if r.kind() != "return_statement" {
            return None;
        }
        first(r)?
    } else {
        body
    };
    let cmp = strip_parens(cmp)?;
    if !matches!(operator(cmp, s), "===" | "==") {
        return None;
    }
    let mut call = cmp.child_by_field_name("left")?;
    let mut pos = cmp.child_by_field_name("right")?;
    if pos.kind() == "call_expression" {
        std::mem::swap(&mut call, &mut pos);
    }
    let method = call.child_by_field_name("function")?;
    if text(index, s) == text(pos, s)
        && text(item, s) == text(arg(call, 0)?, s)
        && field(method, "object", s) == list
        && field(method, "property", s) == "indexOf"
    {
        return Some(call);
    }
    None
}

// A regex test of the entire input inside a filter over that input's
// match positions can rescan it once per position. Ignore nested callbacks.
fn index_filter<'t>(call: Node<'t>, s: &str) -> Option<Node<'t>> {
    let filter = call.child_by_field_name("function")?;
    if field(filter, "property", s) != "filter" {
        return None;
    }
    let positions = filter.child_by_field_name("object")?;
    if !matches!(
        field(positions, "function", s),
        "indexesOf" | "indicesOf" | "allIndexesOf"
    ) {
        return None;
    }
    let input = arg(positions, 0)?;
    let callback = arg(call, 0)?;
    let param = callback
        .child_by_field_name("parameters")
        .and_then(first)
        .or_else(|| callback.child_by_field_name("parameter"))?;
    if input.kind() != "identifier"
        || text(param, s) == text(input, s)
        || literal(arg(positions, 1)?, s).is_none_or(|v| v.len() != 1)
    {
        return None;
    }
    let body = callback.child_by_field_name("body")?;
    let test = |n: Node<'t>| {
        let f = n.child_by_field_name("function")?;
        (f.child_by_field_name("object")?.kind() == "regex"
            && field(f, "property", s) == "test"
            && text(arg(n, 0)?, s) == text(input, s))
        .then_some(n)
    };
    if body.kind() != "statement_block" {
        return test(body);
    }
    let mut cur = body.walk();
    for stmt in body.named_children(&mut cur).take(12) {
        match stmt.kind() {
            "comment" => continue,
            "return_statement" => return test(first(stmt)?),
            "variable_declaration" | "lexical_declaration" => {
                let decl = first(stmt)?;
                if field(decl, "name", s) == text(input, s) {
                    return None;
                }
                if let Some(m) = test(decl.child_by_field_name("value")?) {
                    return Some(m);
                }
            }
            _ => return None,
        }
    }
    None
}

pub(in crate::signals) fn declaration(decl: Node<'_>, s: &str, hits: &mut Hits) {
    let Some(value) = decl.child_by_field_name("value") else {
        return;
    };
    if value.byte_range().len() > 1024 {
        return;
    }
    let (id, site) = match value.kind() {
        "binary_expression" => ("query-operator", query(decl, value, s)),
        "ternary_expression" => ("byte-limit", byte_limit(value, s).map(|_| value)),
        "call_expression" => match index_filter(value, s) {
            Some(test) => ("index-filter", Some(test)),
            None => ("list-rescan", rescan(decl, value, s)),
        },
        _ => return,
    };
    if let Some(site) = site {
        hits.mark(id, site.start_position().row + 1);
    }
}

// Local typed task runners. Report a direct Node launch with a variable
// driver, directory and serialized task. Isolation may be provided externally.
pub(in crate::signals) fn task_runner(call: Node<'_>, s: &str, hits: &mut Hits) {
    if !matches!(
        field(call, "function", s),
        "execFile" | "execFileAsync" | "execFileSync" | "spawn" | "spawnSync"
    ) || arg(call, 0).is_none_or(|a| text(a, s) != "process.execPath")
    {
        return;
    }
    let Some(argv) = arg(call, 1).filter(|n| n.kind() == "array" && n.named_child_count() <= 12)
    else {
        return;
    };
    let mut cursor = argv.walk();
    let mut items = argv
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .peekable();
    let mut typed = false;
    while let Some(flag) = items.peek().and_then(|n| literal(*n, s)) {
        match flag {
            "--experimental-strip-types" | "--strip-types" => typed = true,
            "--no-warnings" => (),
            _ => return,
        }
        items.next();
    }
    if typed
        && items.next().is_some_and(|d| d.kind() == "identifier")
        && items
            .next()
            .is_some_and(|d| matches!(field(d, "property", s), "dir" | "directory" | "cwd"))
        && items
            .next()
            .is_some_and(|d| field(d, "function", s) == "JSON.stringify" && arg(d, 0).is_some())
        && items.next().is_none()
    {
        hits.mark("typed-task", call.start_position().row + 1);
    }
}
