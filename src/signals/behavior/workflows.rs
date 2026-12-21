//! Recognize writes to repository workflow files. This is syntactic evidence,
//! never proof of a remote request or of the type of a user-defined client.
use super::{Node, Trace, WORKFLOW_PATH, arg, literal, receiver, text};
use crate::signals::field;

pub(super) const REPOSITORY: u32 = 1 << 14;
pub(super) const CONTENTS_URL: u32 = 1 << 15;

const PATH_OPTION: u32 = 1 << 16;
const WRITE_OPTION: u32 = 1 << 17;

// Keep a top-level option separate from the value itself. Nested examples
// and workflow names in other fields must not imply a repository change.
pub(super) fn option_flags(item: Node<'_>, s: &str, flags: u32) -> u32 {
    let key = match item.kind() {
        "pair" => field(item, "key", s).trim_matches(['\'', '"']),
        "shorthand_property_identifier" => text(item, s),
        _ => return 0,
    };
    match key {
        "path" if flags & WORKFLOW_PATH != 0 => PATH_OPTION,
        "method"
            if item
                .child_by_field_name("value")
                .is_some_and(|v| write_verb(v, s)) =>
        {
            WRITE_OPTION
        }
        _ => 0,
    }
}

// Only literal repository contents routes. A query string mentioning a
// workflow and lookalike hosts are insufficient. No URL is ever requested.
pub(super) fn contents_url(raw: &str) -> bool {
    let value = raw.split(['?', '#']).next().unwrap_or_default();
    let Some(route) = value
        .strip_prefix("https://api.github.com/repos/")
        .or_else(|| value.strip_prefix("/repos/"))
        .or_else(|| value.strip_prefix("/api/v3/repos/"))
    else {
        return false;
    };
    let mut parts = route.splitn(4, '/');
    if parts.next().is_none_or(str::is_empty)
        || parts.next().is_none_or(str::is_empty)
        || parts.next() != Some("contents")
    {
        return false;
    }
    let Some(path) = parts.next() else {
        return false;
    };
    let normalized = path.replace("%2f", "/").replace("%2e", ".");
    normalized
        .strip_prefix(".github/workflows/")
        .is_some_and(|leaf| {
            !leaf.contains('/') && (leaf.ends_with(".yml") || leaf.ends_with(".yaml"))
        })
}

// A repository API's positional signature can also occur on other objects.
// Require a repository origin, explicit API-style receiver or named fields.
fn client_hint(f: &str) -> bool {
    let Some((owner, _)) = f.rsplit_once('.') else {
        return false;
    };
    owner.rsplit('.').next().is_some_and(|leaf| {
        leaf.split('_').any(|word| {
            matches!(
                word.to_ascii_lowercase().as_str(),
                "api" | "client" | "repo" | "repository" | "github" | "gh" | "octokit"
            )
        })
    })
}

fn named<'a>(args: Node<'a>, key: &str, s: &str) -> Option<Node<'a>> {
    let mut c = args.walk();
    args.named_children(&mut c)
        .take(24)
        .find_map(|item| match item.kind() {
            "pair" if field(item, "key", s).trim_matches(['\'', '"']) == key => {
                item.child_by_field_name("value")
            }
            "keyword_argument" if field(item, "name", s) == key => {
                item.child_by_field_name("value")
            }
            "shorthand_property_identifier" if text(item, s) == key => Some(item),
            _ => None,
        })
}

fn write_verb(v: Node<'_>, s: &str) -> bool {
    literal(v, s).is_some_and(|v| matches!(v.to_ascii_uppercase().as_str(), "PUT" | "DELETE"))
}

impl Trace<'_, '_> {
    pub(super) fn workflow_call(
        &mut self,
        n: Node<'_>,
        f: &str,
        first: Node<'_>,
        args: Node<'_>,
    ) -> bool {
        let s = self.src;
        let method = f.rsplit('.').next().unwrap_or_default();
        match method {
            "create_file" | "update_file" | "delete_file" if receiver(n).is_some() => {
                let explicit_path = named(args, "path", s);
                let path = explicit_path.unwrap_or(first);
                if self.read(path, 0) & WORKFLOW_PATH == 0 {
                    return false;
                }
                let message = named(args, "message", s);
                let data = named(
                    args,
                    if method == "delete_file" {
                        "sha"
                    } else {
                        "content"
                    },
                    s,
                );
                let positional = arg(n, 2).is_some_and(|v| v.kind() != "keyword_argument");
                let shape = positional
                    || data.is_some()
                        && (message.is_some()
                            || arg(n, 1).is_some_and(|v| v.kind() != "keyword_argument"));
                shape
                    && (client_hint(f)
                        || data.is_some() && message.is_some()
                        || receiver(n).is_some_and(|v| self.read(v, 0) & REPOSITORY != 0))
            }
            "createOrUpdateFileContents" | "deleteFile" => {
                let github = method == "createOrUpdateFileContents"
                    || f.ends_with(".repos.deleteFile")
                    || named(first, "sha", s).is_some() && named(first, "repo", s).is_some();
                github && self.read(first, 0) & PATH_OPTION != 0
            }
            "request" => {
                if let Some(route) = literal(first, s)
                    && matches!(
                        route,
                        "PUT /repos/{owner}/{repo}/contents/{path}"
                            | "DELETE /repos/{owner}/{repo}/contents/{path}"
                    )
                {
                    return arg(n, 1).is_some_and(|v| self.read(v, 0) & PATH_OPTION != 0);
                }
                let verb = named(args, "method", s).unwrap_or(first);
                let url = named(args, "url", s).or_else(|| arg(n, 1));
                write_verb(verb, s) && url.is_some_and(|v| self.read(v, 0) & CONTENTS_URL != 0)
            }
            "put" | "delete" if f.contains('.') => {
                let url = named(args, "url", s).unwrap_or(first);
                self.read(url, 0) & CONTENTS_URL != 0
            }
            "fetch" => {
                self.read(first, 0) & CONTENTS_URL != 0
                    && arg(n, 1).is_some_and(|v| self.read(v, 0) & WRITE_OPTION != 0)
            }
            _ => false,
        }
    }
}
