//! Small, conservative syntax checks for direct arguments and a local binding.
//! No evaluation, string expansion, or cross-function inference.
use super::{Hits, Node, callee, symbol, text};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq)]
enum Origin {
    Environment,
    Remote,
}

#[derive(Default)]
pub(super) struct Bindings<'a> {
    origins: BTreeMap<(usize, &'a str), Origin>,
    pub(super) behavior: super::behavior::Behavior<'a>,
}

pub(super) fn scope(node: Node<'_>) -> Option<usize> {
    std::iter::successors(node.parent(), |p| p.parent())
        .take(128)
        .find(|p| {
            matches!(
                p.kind(),
                "module"
                    | "program"
                    | "block"
                    | "statement_block"
                    | "function"
                    | "function_expression"
                    | "function_definition"
                    | "arrow_function"
                    | "lambda"
                    | "class_body"
            )
        })
        .map(|p| p.id())
}

impl<'a> Bindings<'a> {
    pub(super) fn bind(&mut self, n: Node<'_>, s: &'a str, names: &BTreeMap<String, String>) {
        self.behavior.bind(n, s, names);
        let (left, right) = if n.kind() == "variable_declarator" {
            ("name", "value")
        } else {
            ("left", "right")
        };
        let Some(id) = n
            .child_by_field_name(left)
            .filter(|p| p.kind() == "identifier" && p.byte_range().len() <= 128)
        else {
            return;
        };
        let Some(parent) = scope(n) else { return };
        let key = (parent, text(id, s));
        self.origins.remove(&key);
        if self.origins.len() < 1024
            && let Some(value) = n.child_by_field_name(right)
            && let Some(origin) = self.origin(value, s, names, 0, false)
        {
            self.origins.insert(key, origin);
        }
    }

    fn origin(
        &self,
        n: Node<'_>,
        s: &str,
        names: &BTreeMap<String, String>,
        depth: u8,
        follow: bool,
    ) -> Option<Origin> {
        if depth > 5 || n.byte_range().len() > 2048 {
            return None;
        }
        let child = |v| self.origin(v, s, names, depth + 1, follow);
        match n.kind() {
            "identifier" if follow => self.origins.get(&(scope(n)?, text(n, s))).copied(),
            "member_expression" | "attribute" => {
                if matches!(
                    symbol(n, s, names).as_str(),
                    "process.env" | "os.environ" | "import.meta.env"
                ) {
                    return Some(Origin::Environment);
                }
                let field = n
                    .child_by_field_name("attribute")
                    .or_else(|| n.child_by_field_name("property"))?;
                if matches!(text(field, s), "text" | "content" | "data" | "body") {
                    return child(n.child_by_field_name("object")?)
                        .filter(|v| *v == Origin::Remote);
                }
                None
            }
            "await_expression" | "await" | "parenthesized_expression" => child(n.named_child(0)?),
            "call" | "call_expression" => {
                let f = callee(n, s, names);
                if Hits::classify(&f) == "network" {
                    return Some(Origin::Remote);
                }
                if f == "os.environ.copy" {
                    return Some(Origin::Environment);
                }
                if matches!(
                    f.as_str(),
                    "JSON.stringify" | "json.dumps" | "dict" | "Object.entries" | "Object.values"
                ) {
                    return child(n.child_by_field_name("arguments")?.named_child(0)?);
                }
                if f.ends_with(".text") || f.ends_with(".read") {
                    return child(
                        n.child_by_field_name("function")?
                            .child_by_field_name("object")?,
                    )
                    .filter(|v| *v == Origin::Remote);
                }
                None
            }
            _ => None,
        }
    }

    pub(super) fn check(
        &self,
        args: Node<'_>,
        s: &str,
        names: &BTreeMap<String, String>,
        kind: &str,
        hits: &mut Hits,
        line: usize,
    ) {
        if !matches!(kind, "network" | "dynamic" | "process") {
            return;
        }
        let mut cursor = args.walk();
        for arg in args.named_children(&mut cursor).take(12) {
            let mut inner = arg.walk();
            // Follow argument values, never field names or unrelated subtrees.
            let values = arg
                .named_children(&mut inner)
                .take(24)
                .filter(|a| a.kind() == "pair")
                .filter_map(|a| a.child_by_field_name("value"));
            let direct = if arg.kind() == "keyword_argument" {
                arg.child_by_field_name("value")
            } else {
                Some(arg)
            };
            for node in direct.into_iter().chain(values) {
                match (kind, self.origin(node, s, names, 0, true)) {
                    ("network", Some(Origin::Environment)) => {
                        hits.mark("environment-transfer", line)
                    }
                    ("dynamic" | "process", Some(Origin::Remote)) => {
                        hits.mark("remote-execution", line)
                    }
                    _ => {}
                }
            }
        }
    }
}
