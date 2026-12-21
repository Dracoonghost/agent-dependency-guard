//! Supplemental, bounded syntax analysis. Retain categories and binding names,
//! never recovered file contents, payloads or destinations. All matches are REVIEW.
mod workflows;
use super::{Hits, Node, callee, flow::scope, literal, symbol, text};
use std::collections::{BTreeMap, BTreeSet};

const ENV: u32 = 1;
const SECRET: u32 = 2;
const HOST: u32 = 4;
const USER: u32 = 8;
const LOCATION: u32 = 16;
const REMOTE: u32 = 32;
const REQUEST: u32 = 64;
const SECRET_PATH: u32 = 128;
const STARTUP_PATH: u32 = 256;
const BLIND_COPY: u32 = 512;
const TOKEN: u32 = 1024;
const WORKFLOW_PATH: u32 = 2048;
const MANIFEST_PATH: u32 = 4096;
const DOCUMENT_PATH: u32 = 8192;
const SENSITIVE: u32 = ENV | SECRET | TOKEN;
const PAYLOAD: u32 = TOKEN | ENV | SECRET | HOST | USER | LOCATION | REMOTE | BLIND_COPY;
const PATH: u32 = SECRET_PATH | STARTUP_PATH | WORKFLOW_PATH | MANIFEST_PATH | DOCUMENT_PATH;

// Explicit credential names only. Avoid treating generic configuration,
// ordinary feature flags or the presence of a header as sensitive output.
fn credential_key(key: &str) -> bool {
    matches!(
        key,
        "NPM_TOKEN"
            | "NODE_AUTH_TOKEN"
            | "PYPI_TOKEN"
            | "TWINE_PASSWORD"
            | "GITHUB_TOKEN"
            | "GH_TOKEN"
            | "GITLAB_TOKEN"
            | "AWS_SECRET_ACCESS_KEY"
            | "AWS_SESSION_TOKEN"
            | "AZURE_CLIENT_SECRET"
            | "OPENAI_API_KEY"
            | "ANTHROPIC_API_KEY"
    )
}
fn environment(base: &str) -> bool {
    matches!(base, "process.env" | "os.environ" | "import.meta.env")
}

fn dns(f: &str) -> bool {
    matches!(
        f,
        "socket.gethostbyname"
            | "socket.gethostbyname_ex"
            | "socket.getaddrinfo"
            | "dns.resolver.resolve"
            | "dns.resolver.query"
    ) || f.rsplit_once('.').is_some_and(|(module, method)| {
        matches!(module, "dns" | "dns.promises" | "dns/promises")
            && matches!(
                method,
                "resolve"
                    | "lookup"
                    | "resolve4"
                    | "resolve6"
                    | "resolveTxt"
                    | "resolveMx"
                    | "resolveCname"
            )
    })
}

fn logging(f: &str) -> bool {
    matches!(
        f,
        "print"
            | "builtins.print"
            | "sys.stdout.write"
            | "sys.stderr.write"
            | "process.stdout.write"
            | "process.stderr.write"
    ) || f.rsplit_once('.').is_some_and(|(module, method)| {
        matches!(module, "console" | "logging" | "logger")
            && matches!(
                method,
                "debug"
                    | "log"
                    | "info"
                    | "warn"
                    | "warning"
                    | "error"
                    | "critical"
                    | "exception"
                    | "dir"
                    | "table"
            )
    })
}

fn replaces_file(f: &str) -> bool {
    matches!(
        f,
        "os.rename" | "os.replace" | "shutil.copy" | "shutil.copyfile" | "shutil.move"
    ) || f.rsplit_once('.').is_some_and(|(module, method)| {
        matches!(module, "fs" | "fs/promises" | "fs.promises")
            && matches!(
                method,
                "rename" | "renameSync" | "copyFile" | "copyFileSync"
            )
    })
}

fn url_first(f: &str) -> bool {
    matches!(
        f,
        "fetch"
            | "window.fetch"
            | "globalThis.fetch"
            | "node-fetch"
            | "undici.fetch"
            | "urllib.request.urlopen"
            | "urlopen"
            | "navigator.sendBeacon"
            | "sendBeacon"
    ) || f.rsplit_once('.').is_some_and(|(module, method)| {
        matches!(module, "requests" | "httpx" | "axios")
            && matches!(
                method,
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
            )
    })
}

#[derive(Default)]
pub(super) struct Behavior<'a> {
    vars: BTreeMap<(usize, &'a str), (u32, u8)>,
    // Keep downloaded-file evidence local to the same lexical block.
    downloads: BTreeSet<(usize, &'a str)>,
}

pub(super) fn arg(node: Node<'_>, index: usize) -> Option<Node<'_>> {
    let args = node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .take(24)
        .filter(|v| v.kind() != "comment")
        .nth(index)
}

fn receiver(n: Node<'_>) -> Option<Node<'_>> {
    n.child_by_field_name("function")?
        .child_by_field_name("object")
}

fn path_flags(raw: &str) -> u32 {
    let value = raw.to_ascii_lowercase().replace('\\', "/");
    let route = if workflows::contents_url(&value) {
        workflows::CONTENTS_URL
    } else {
        0
    };
    let path = value.trim_end_matches('/');
    let leaf = path.rsplit('/').next().unwrap_or("");
    let path_kind = if matches!(
        leaf,
        ".npmrc" | ".pypirc" | ".env" | ".netrc" | ".git-credentials" | "id_rsa" | "id_ed25519"
    ) || path.ends_with(".aws/credentials")
        || path.ends_with(".kube/config")
        || path.ends_with(".config/gh/hosts.yml")
        || path.ends_with("gcloud/application_default_credentials.json")
    {
        SECRET_PATH
    } else if matches!(
        leaf,
        ".bashrc"
            | ".bash_profile"
            | ".zshrc"
            | ".zprofile"
            | ".profile"
            | "authorized_keys"
            | "sitecustomize.py"
            | "usercustomize.py"
    ) || path.contains(".git/hooks/")
        || path.contains(".config/autostart/")
        || path.contains("library/launchagents/")
        || path.contains("site-packages/") && leaf.ends_with(".pth")
    {
        STARTUP_PATH
    } else if (leaf.ends_with(".yaml") || leaf.ends_with(".yml"))
        && path
            .strip_suffix(leaf)
            .is_some_and(|dir| dir == ".github/workflows/" || dir.ends_with("/.github/workflows/"))
    {
        WORKFLOW_PATH
    } else if leaf == "package.json" {
        MANIFEST_PATH
    } else if leaf.ends_with(".md") || leaf.ends_with(".txt") || leaf.ends_with(".rst") {
        DOCUMENT_PATH
    } else {
        0
    };
    path_kind | route
}

fn file_writer(f: &str) -> bool {
    matches!(
        f,
        "fs.writeFile"
            | "fs.writeFileSync"
            | "fs.appendFile"
            | "fs.appendFileSync"
            | "fs.createWriteStream"
            | "fs.promises.writeFile"
            | "fs.promises.appendFile"
            | "fs/promises.writeFile"
            | "fs/promises.appendFile"
    )
}

// Walk only value-producing syntax and recognized wrappers. Bound the total
// work even for wide, deeply nested object literals.
struct Trace<'a, 'b> {
    state: &'b Behavior<'a>,
    src: &'a str,
    names: &'b BTreeMap<String, String>,
    remaining: usize,
    hops: u8,
}

impl Trace<'_, '_> {
    // Only a direct environment object or a visible short local binding
    // can supply a statically named secret. Ignore computed keys.
    fn is_env(&mut self, base: Node<'_>, depth: u8) -> bool {
        environment(&symbol(base, self.src, self.names))
            || (base.kind() == "identifier" && self.read(base, depth + 1) == ENV)
    }

    // pathlib's slash operator builds a path without a call per component.
    // Inspect a short literal suffix without resolving anything on disk.
    fn divided_path(&mut self, mut n: Node<'_>) -> u32 {
        let mut parts = Vec::new();
        for _ in 0..8 {
            if self.remaining == 0
                || n.kind() != "binary_operator"
                || super::field(n, "operator", self.src) != "/"
            {
                break;
            }
            self.remaining -= 1;
            let Some(right) = n
                .child_by_field_name("right")
                .and_then(|v| literal(v, self.src))
            else {
                break;
            };
            parts.push(right);
            let Some(left) = n.child_by_field_name("left") else {
                break;
            };
            n = left;
        }
        if matches!(
            callee(n, self.src, self.names).as_str(),
            "Path" | "pathlib.Path"
        ) && let Some(root) = arg(n, 0).and_then(|v| literal(v, self.src))
        {
            parts.push(root);
        }
        parts.reverse();
        path_flags(&parts.join("/"))
    }

    fn values(&mut self, n: Node<'_>, depth: u8) -> u32 {
        let mut cursor = n.walk();
        let mut result = 0;
        for v in n.named_children(&mut cursor).take(24) {
            if self.remaining == 0 {
                break;
            }
            let flags = self.read(v, depth + 1);
            result |= flags & PAYLOAD;
            if n.kind() == "object" {
                result |= workflows::option_flags(v, self.src, flags);
            }
        }
        result
    }

    fn read(&mut self, n: Node<'_>, depth: u8) -> u32 {
        if depth > 8 || n.byte_range().len() > 4096 || self.remaining == 0 {
            return 0;
        }
        self.remaining -= 1;
        let s = self.src;
        match n.kind() {
            "identifier" | "shorthand_property_identifier" if n.byte_range().len() <= 128 => {
                if let Some(binding) =
                    scope(n).and_then(|id| self.state.vars.get(&(id, text(n, s))))
                {
                    self.hops = self.hops.max(binding.1);
                    binding.0
                } else {
                    0
                }
            }
            "string" | "template_string" => {
                let mut cursor = n.walk();
                if n.named_children(&mut cursor)
                    .take(24)
                    .any(|c| matches!(c.kind(), "interpolation" | "template_substitution"))
                {
                    // A dynamic root can still leave an explicit path suffix.
                    let suffix = n
                        .named_child_count()
                        .checked_sub(1)
                        .and_then(|i| n.named_child(i as u32))
                        .filter(|v| matches!(v.kind(), "string_fragment" | "string_content"))
                        .map_or(0, |v| path_flags(text(v, s)));
                    // A templated route may still carry a static API prefix
                    // and workflow filename around owner/repository fields.
                    let raw = text(n, s)
                        .trim_start_matches(['f', 'F'])
                        .trim_matches(['\'', '"', '`']);
                    let route = if workflows::contents_url(&raw.to_ascii_lowercase()) {
                        workflows::CONTENTS_URL
                    } else {
                        0
                    };
                    self.values(n, depth) | suffix | route
                } else {
                    literal(n, s).map_or(0, path_flags)
                }
            }
            "subscript" | "subscript_expression" => {
                let base = n
                    .child_by_field_name("object")
                    .or_else(|| n.child_by_field_name("value"));
                let key = n
                    .child_by_field_name("index")
                    .or_else(|| n.child_by_field_name("subscript"));
                if key.and_then(|v| literal(v, s)).is_some_and(credential_key)
                    && base.is_some_and(|v| self.is_env(v, depth))
                {
                    TOKEN
                } else {
                    0
                }
            }
            "attribute" | "member_expression" => {
                let name = symbol(n, s, self.names);
                match name.as_str() {
                    "process.env" | "os.environ" | "import.meta.env" => ENV,
                    "os.userInfo().username" => USER,
                    _ if name
                        .rsplit_once('.')
                        .is_some_and(|(_, key)| credential_key(key))
                        && n.child_by_field_name("object")
                            .is_some_and(|v| self.is_env(v, depth)) =>
                    {
                        TOKEN
                    }
                    _ if matches!(
                        name.rsplit('.').next(),
                        Some("data" | "text" | "content" | "body")
                    ) =>
                    {
                        n.child_by_field_name("object")
                            .map_or(0, |v| self.read(v, depth + 1) & REMOTE)
                    }
                    _ => 0,
                }
            }
            "pair" | "keyword_argument" => {
                let Some(value) = n.child_by_field_name("value") else {
                    return 0;
                };
                let key = n
                    .child_by_field_name("key")
                    .or_else(|| n.child_by_field_name("name"));
                let mut flags = self.read(value, depth + 1);
                // Restrict this signal to explicit blind-copy fields and fixed
                // addresses. An authorized archive mailbox can also match.
                if key.is_some_and(|k| {
                    text(k, s)
                        .trim_matches(['\'', '"'])
                        .eq_ignore_ascii_case("bcc")
                }) {
                    let address = |v| {
                        literal(v, s).is_some_and(|a| a.contains('@') && !a.contains(['{', '}']))
                    };
                    let mut cursor = value.walk();
                    if address(value)
                        || matches!(value.kind(), "array" | "list" | "tuple")
                            && value.named_children(&mut cursor).take(12).any(address)
                    {
                        flags |= BLIND_COPY;
                    }
                }
                flags
            }
            "object"
            | "dictionary"
            | "list"
            | "array"
            | "tuple"
            | "template_substitution"
            | "interpolation"
            | "spread_element"
            | "dictionary_splat" => self.values(n, depth),
            "binary_operator" if super::field(n, "operator", s) == "/" => self.divided_path(n),
            "binary_expression" | "binary_operator"
                if n.child_by_field_name("operator")
                    .is_some_and(|op| text(op, s) == "+") =>
            {
                self.values(n, depth)
            }
            "await" | "await_expression" | "parenthesized_expression" | "as_expression" => {
                n.named_child(0).map_or(0, |v| self.read(v, depth + 1))
            }
            "call_expression" | "call" => {
                let f = callee(n, s, self.names);
                let first = arg(n, 0);
                match f.as_str() {
                    "os.hostname"
                    | "socket.gethostname"
                    | "platform.node"
                    | "os.networkInterfaces" => HOST,
                    "os.userInfo" | "getpass.getuser" | "os.getlogin" | "os.homedir" => USER,
                    "os.getcwd" | "process.cwd" => LOCATION,
                    "os.environ.copy" => ENV,
                    _ if first.is_some()
                        && (f.ends_with(".get_repo") || f.ends_with(".get_repository")) =>
                    {
                        workflows::REPOSITORY
                    }
                    "keyring.get_password" => TOKEN,
                    "os.getenv" | "os.environ.get"
                        if first
                            .and_then(|v| literal(v, s))
                            .is_some_and(credential_key) =>
                    {
                        TOKEN
                    }
                    "http.request" | "https.request" => REQUEST,
                    "path.join" | "path.resolve" | "os.path.join" | "Path" | "pathlib.Path"
                    | "os.path.expanduser" => {
                        let mut parts = String::new();
                        let mut flags = 0;
                        if let Some(args) = n.child_by_field_name("arguments") {
                            let mut c = args.walk();
                            for v in args.named_children(&mut c).take(12) {
                                if let Some(part) = literal(v, s) {
                                    parts.push('/');
                                    parts.push_str(part);
                                } else {
                                    parts.clear();
                                    flags |= self.read(v, depth + 1) & PATH;
                                }
                            }
                        }
                        flags | path_flags(&parts)
                    }
                    "fs.readFileSync"
                    | "fs.promises.readFile"
                    | "fs/promises.readFile"
                    | "fs.createReadStream" => {
                        if first.is_some_and(|v| self.read(v, depth + 1) & SECRET_PATH != 0) {
                            SECRET
                        } else {
                            0
                        }
                    }
                    "open" | "io.open" | "builtins.open" => {
                        first.map_or(0, |v| self.read(v, depth + 1) & SECRET_PATH)
                    }
                    "json.dumps"
                    | "JSON.stringify"
                    | "dict"
                    | "Object.entries"
                    | "Object.values"
                    | "Buffer.from"
                    | "encodeURIComponent"
                    | "btoa"
                    | "atob"
                    | "base64.b32encode"
                    | "base64.urlsafe_b64encode"
                    | "base64.b64encode"
                    | "base64.b64decode"
                    | "urllib.parse.urlencode" => {
                        first.map_or(0, |v| self.read(v, depth + 1) & PAYLOAD)
                    }
                    _ if Hits::classify(&f) == "network" => REMOTE,
                    _ => {
                        let method = f.rsplit('.').next().unwrap_or("");
                        if !matches!(
                            method,
                            "read"
                                | "read_text"
                                | "read_bytes"
                                | "text"
                                | "arrayBuffer"
                                | "encode"
                                | "decode"
                                | "toString"
                                | "join"
                        ) {
                            return 0;
                        }
                        let from = receiver(n).map_or(0, |v| self.read(v, depth + 1));
                        if matches!(method, "read" | "read_text" | "read_bytes")
                            && from & SECRET_PATH != 0
                        {
                            SECRET
                        } else {
                            from & PAYLOAD
                        }
                    }
                }
            }
            _ => 0,
        }
    }
}

impl<'a> Behavior<'a> {
    fn trace<'b>(&'b self, src: &'a str, names: &'b BTreeMap<String, String>) -> Trace<'a, 'b> {
        Trace {
            state: self,
            src,
            names,
            remaining: 96,
            hops: 0,
        }
    }

    pub(super) fn bind(&mut self, n: Node<'_>, s: &'a str, names: &BTreeMap<String, String>) {
        let (left, right) = if n.kind() == "variable_declarator" {
            ("name", "value")
        } else {
            ("left", "right")
        };
        if let Some(pattern) = n
            .child_by_field_name(left)
            .filter(|v| v.kind() == "object_pattern" && v.byte_range().len() <= 4096)
        {
            let Some(block) = scope(n) else { return };
            let mut tr = self.trace(s, names);
            let env = n
                .child_by_field_name(right)
                .is_some_and(|v| tr.is_env(v, 0));
            let hops = tr.hops;
            let mut c = pattern.walk();
            for p in pattern.named_children(&mut c).take(24) {
                let (field, local) = match p.kind() {
                    "shorthand_property_identifier_pattern" => (text(p, s), text(p, s)),
                    "pair_pattern"
                        if p.child_by_field_name("value")
                            .is_some_and(|v| v.kind() == "identifier") =>
                    {
                        (
                            super::field(p, "key", s).trim_matches(['\'', '"']),
                            super::field(p, "value", s),
                        )
                    }
                    _ => continue,
                };
                if local.len() > 128 {
                    continue;
                }
                let key = (block, local);
                self.vars.remove(&key);
                self.downloads.remove(&key);
                if env && credential_key(field) && hops < 4 && self.vars.len() < 1024 {
                    self.vars.insert(key, (TOKEN, hops + 1));
                }
            }
            return;
        }
        let Some(id) = n
            .child_by_field_name(left)
            .filter(|v| v.kind() == "identifier" && v.byte_range().len() <= 128)
        else {
            return;
        };
        let Some(block) = scope(n) else { return };
        let key = (block, text(id, s));
        self.downloads.remove(&key);
        let mut t = self.trace(s, names);
        let origin = n.child_by_field_name(right).map_or(0, |v| t.read(v, 0));
        let hops = t.hops;
        self.vars.remove(&key);
        if origin != 0 && hops < 4 && self.vars.len() < 1024 {
            self.vars.insert(key, (origin, hops + 1));
        }
    }

    pub(super) fn call(
        &mut self,
        n: Node<'_>,
        s: &'a str,
        names: &BTreeMap<String, String>,
        f: &str,
        hits: &mut Hits,
    ) {
        let Some(args) = n.child_by_field_name("arguments") else {
            return;
        };
        let Some(first) = arg(n, 0) else { return };
        let line = n.start_position().row + 1;
        let kind = Hits::classify(f);
        let method = f.rsplit('.').next().unwrap_or("");
        // Keep this trace independent so supplemental checks cannot consume
        // any of the existing transfer or launch analysis budget.
        if logging(f) && self.trace(s, names).values(args, 0) & SENSITIVE != 0 {
            hits.mark("sensitive-log", line);
        }
        let url_second = matches!(f, "httpx.request" | "requests.request");
        if dns(f) || url_first(f) || url_second {
            let name = if dns(f) { "host" } else { "url" };
            // The URL can be positional or a keyword after other options.
            let positional = if url_second { arg(n, 1) } else { Some(first) };
            let value = if positional.is_some_and(|v| v.kind() == "keyword_argument") {
                let mut c = args.walk();
                args.named_children(&mut c)
                    .take(24)
                    .find(|v| super::field(*v, "name", s) == name)
                    .and_then(|v| v.child_by_field_name("value"))
            } else {
                positional
            };
            let flags = value.map_or(0, |v| self.trace(s, names).read(v, 0));
            if dns(f)
                && (flags & SENSITIVE != 0 || flags & HOST != 0 && flags & (USER | LOCATION) != 0)
            {
                hits.mark("sensitive-dns", line);
            }
            if (url_first(f) || url_second) && flags & SENSITIVE != 0 {
                hits.mark("sensitive-url", line);
            }
        }
        if self.trace(s, names).workflow_call(n, f, first, args) {
            hits.mark("workflow-write", line);
        }
        if replaces_file(f)
            && let Some(dst) = arg(n, 1)
        {
            let target = self.trace(s, names).read(dst, 0);
            if target & WORKFLOW_PATH != 0 {
                hits.mark("workflow-write", line);
            }
            if target & MANIFEST_PATH != 0
                && self.trace(s, names).read(first, 0) & DOCUMENT_PATH != 0
            {
                hits.mark("manifest-replacement", line);
            }
        }
        let mut t = self.trace(s, names);
        if matches!(
            method,
            "sendEmail" | "sendMail" | "send_email" | "send_mail"
        ) && t.values(args, 0) & BLIND_COPY != 0
        {
            hits.mark("fixed-copy", line);
        }
        let request_write = matches!(method, "write" | "end")
            && receiver(n).is_some_and(|v| t.read(v, 0) == REQUEST);
        if kind == "network" || request_write {
            let flags = t.values(args, 0);
            if flags & ENV != 0 {
                hits.mark("environment-transfer", line);
            }
            if flags & SECRET != 0 {
                hits.mark("credential-transfer", line);
            }
            if flags & HOST != 0 && flags & (USER | LOCATION) != 0 {
                hits.mark("host-transfer", line);
            }
        }
        if matches!(kind, "process" | "dynamic") {
            if t.read(first, 0) & REMOTE != 0 {
                hits.mark("remote-execution", line);
            }
            let target = if matches!(first.kind(), "array" | "list" | "tuple") {
                first.named_child(0)
            } else {
                Some(first)
            };
            let interpreter = target.and_then(|v| literal(v, s)).is_some_and(|v| {
                matches!(
                    v.rsplit('/').next(),
                    Some("node" | "python" | "python3" | "sh" | "bash" | "bun")
                )
            });
            let program = if interpreter {
                if matches!(first.kind(), "array" | "list" | "tuple") {
                    first.named_child(1)
                } else {
                    arg(n, 1).and_then(|v| {
                        if v.kind() == "array" {
                            v.named_child(0)
                        } else {
                            Some(v)
                        }
                    })
                }
            } else {
                target
            };
            if kind == "process"
                && let Some(key) = program.and_then(|v| file_key(n, v, s))
                && self.downloads.contains(&key)
            {
                hits.mark("download-launch", line);
            }
        }
        let (path, data) = if file_writer(f) {
            (first, arg(n, 1))
        } else if matches!(method, "write_text" | "write_bytes") {
            let Some(path) = receiver(n) else { return };
            (path, Some(first))
        } else if method == "write"
            && let Some(handle) = receiver(n)
            && matches!(
                callee(handle, s, names).as_str(),
                "open" | "io.open" | "builtins.open"
            )
        {
            let Some(path) = arg(handle, 0) else { return };
            (path, Some(first))
        } else if matches!(f, "open" | "io.open" | "builtins.open")
            && arg(n, 1).is_some_and(|v| {
                let mode = if v.kind() == "keyword_argument" {
                    if super::field(v, "name", s) != "mode" {
                        return false;
                    }
                    v.child_by_field_name("value")
                } else {
                    Some(v)
                };
                mode.and_then(|m| literal(m, s))
                    .is_some_and(|m| m.chars().any(|c| "wax+".contains(c)))
            })
        {
            // The walker visits open(...).write(data) before the inner open.
            // Avoid clearing the just-recorded transfer on that second visit.
            if let Some(outer) = n.parent().and_then(|p| p.parent())
                && receiver(outer) == Some(n)
                && callee(outer, s, names).ends_with(".write")
            {
                return;
            }
            (first, None)
        } else {
            return;
        };
        let target = t.read(path, 0);
        if target & WORKFLOW_PATH != 0 {
            hits.mark("workflow-write", line);
        }
        if target & STARTUP_PATH != 0 {
            hits.mark("startup-write", line);
        }
        if let Some(key) = file_key(n, path, s) {
            let remote = data.is_some_and(|v| t.read(v, 0) & REMOTE != 0);
            self.downloads.remove(&key);
            if remote && self.downloads.len() < 256 {
                self.downloads.insert(key);
            }
        }
    }
}

fn file_key<'a>(call: Node<'_>, path: Node<'_>, s: &'a str) -> Option<(usize, &'a str)> {
    if path.byte_range().len() > 256 || !matches!(path.kind(), "identifier" | "string") {
        return None;
    }
    Some((scope(call)?, text(path, s)))
}
