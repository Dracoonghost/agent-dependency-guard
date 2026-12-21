//! Static capabilities only. Never evaluate code or retain source text.
mod behavior;
mod compact;
mod declarations;
mod flow;
mod guards;
pub mod library;
mod signatures;
use crate::{Decision, Finding};
pub use signatures::signature_self_test;
use std::{
    collections::BTreeMap,
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser};

const LIMIT: usize = 512 * 1024;

#[derive(Default, Debug)]
pub struct Scan {
    pub findings: Vec<Finding>,
    pub signatures: crate::assessment::Signatures,
    count: usize,
    bytes: usize,
}

pub fn source(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, ext)| {
        matches!(
            ext.to_ascii_lowercase().as_str(),
            "py" | "pyw" | "pth" | "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "tsx" | "jsx"
        )
    })
}

impl Scan {
    pub fn add(
        &mut self,
        decision: Decision,
        rule: &'static str,
        subject: &str,
        evidence: &str,
        remedy: &'static str,
    ) {
        let finding = || Finding {
            decision,
            rule,
            subject: subject.into(),
            evidence: evidence.into(),
            remedy,
        };
        if self.findings.len() < 100 {
            self.findings.push(finding());
            return;
        }
        // A long run of repeated gaps or reviews must not hide a new rule.
        // Preserve the first location for each rule and the truncation marker.
        if !self.findings.iter().any(|f| f.rule == rule) {
            let mut seen = std::collections::BTreeSet::new();
            if let Some(slot) = self.findings.iter_mut().find(|f| !seen.insert(f.rule)) {
                *slot = finding();
            }
        }
        if self.findings.len() == 100 {
            self.findings.push(Finding {
                decision: Decision::Unknown,
                rule: "source.finding-limit",
                subject: "input".into(),
                evidence: "Additional indicators omitted.".into(),
                remedy: "Review a smaller input.",
            });
        }
    }

    pub fn gap(&mut self, path: &str, rule: &'static str) {
        self.gap_reason(path, rule, "Static inspection incomplete.");
    }

    fn gap_reason(&mut self, path: &str, rule: &'static str, reason: &'static str) {
        self.add(
            Decision::Unknown,
            rule,
            path,
            reason,
            "Check format, encoding, limits and uninspected files independently.",
        );
    }

    pub fn inspect(&mut self, path: &str, bytes: &[u8]) {
        self.inspect_source(path, bytes, false)
    }

    pub fn inspect_npm(&mut self, path: &str, bytes: &[u8]) {
        let javascript = matches!(
            path.rsplit_once('.').map(|(_, ext)| ext),
            Some("js" | "mjs" | "cjs")
        );
        self.inspect_source(path, bytes, javascript)
    }

    fn inspect_source(&mut self, path: &str, bytes: &[u8], javascript: bool) {
        self.count += 1;
        self.bytes += bytes.len();
        let issue = if self.count > 2048 {
            Some("Source member count limit.")
        } else if self.bytes > 16 * 1024 * 1024 {
            Some("Total source byte limit.")
        } else if bytes.len() > LIMIT {
            Some("Source file byte limit.")
        } else {
            None
        };
        if let Some(reason) = issue {
            return self.gap_reason(path, "source.incomplete", reason);
        }
        let nul = bytes.contains(&0);
        if nul {
            self.gap_reason(path, "source.incomplete", "Source contains a NUL byte.");
            if !javascript {
                return;
            }
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            if nul {
                return;
            }
            return self.gap_reason(path, "source.incomplete", "Source is not UTF-8.");
        };
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let normalized;
        let text = if text.contains('\r') {
            normalized = text.replace("\r\n", "\n").replace('\r', "\n");
            normalized.as_str()
        } else {
            text
        };
        // A packed JS string can contain NUL. Retain the gap and report only
        // host calls from a successful bounded parse of the complete text.
        if nul {
            if text.contains("WebAssembly")
                && let Ok(mut checks) = compact::Checks::prepare(text, true)
            {
                let mut hits = Hits::default();
                let masked = checks.mask_nuls(text);
                if parse(path, &masked, &mut hits, &mut checks).is_ok() {
                    hits.emit_wasm(self, path);
                }
            }
            return;
        }
        let mut checks = match compact::Checks::prepare(text, javascript) {
            Ok(checks) => checks,
            Err(reason) => return self.gap_reason(path, "source.line-limit", reason),
        };
        let additional_review = checks.needs_review();
        let lower = path.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or_default();
        let mut hits = Hits::default();
        if (name.ends_with(".py") || name.ends_with(".pyw")) && unsupported_encoding(text) {
            return self.gap(path, "source.encoding");
        }
        let mut imports = String::new();
        let text = if name.ends_with(".pth") {
            for (idx, line) in text.lines().enumerate() {
                if line.starts_with("import ") || line.starts_with("import\t") {
                    hits.mark("startup", idx + 1);
                    imports.push_str(line);
                }
                imports.push('\n');
            }
            if !hits.0.contains_key("startup") {
                return;
            }
            imports.as_str()
        } else {
            text
        };
        let result = parse(&lower, text, &mut hits, &mut checks);
        if checks.overlong {
            self.gap_reason(path, "source.line-limit", compact::LENGTH);
        } else if let Err(reason) = result {
            let rule = if matches!(reason, compact::LENGTH | compact::REPLACEMENT) {
                "source.line-limit"
            } else {
                "source.syntax-or-limit"
            };
            self.gap_reason(path, rule, reason);
        } else if additional_review {
            self.add(
                Decision::Review,
                "npm.compact-source",
                path,
                "JavaScript required bounded inspection of a long line or literal replacement characters.",
                "Check the readable upstream source and verify the packaged output before use.",
            );
        }
        hits.emit(
            self,
            path,
            matches!(name, "setup.py" | "sitecustomize.py" | "usercustomize.py"),
        );
    }

    // Lifecycle fields are shell fragments. Treat their contents as text, never as commands.
    pub fn script(&mut self, path: &str, command: &str) {
        let mut hits = Hits::default();
        for (i, line) in command.lines().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            hits.shell(line, i + 1);
            hits.credential(line, i + 1);
            for call in line.split('(').take(line.matches('(').count()) {
                let ident = call
                    .trim_end()
                    .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '_')
                    .next()
                    .unwrap_or("");
                hits.call(ident, i + 1);
            }
        }
        hits.emit(self, path, false)
    }
}

// Python may select a different decoder even when the input is valid UTF-8.
fn unsupported_encoding(text: &str) -> bool {
    text.lines()
        .take(2)
        .filter(|l| l.trim_start().starts_with('#'))
        .any(|line| {
            line.match_indices("coding").any(|(offset, _)| {
                let Some(tail) = line[offset + 6..].strip_prefix([':', '=']) else {
                    return false;
                };
                let enc = tail
                    .trim_start()
                    .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                !(matches!(enc.as_str(), "utf8" | "utf-8" | "utf_8" | "utf-8-sig")
                    || text.is_ascii() && matches!(enc.as_str(), "ascii" | "us-ascii"))
            })
        })
}

#[derive(Default)]
struct Hits(BTreeMap<&'static str, usize>);
impl Hits {
    fn mark(&mut self, kind: &'static str, line: usize) {
        self.0.entry(kind).or_insert(line);
    }
    fn credential_path(&mut self, s: &str, line: usize) {
        let s = s.to_ascii_lowercase().replace('\\', "/");
        if [
            ".ssh/",
            ".aws/credentials",
            ".npmrc",
            ".pypirc",
            ".netrc",
            ".git-credentials",
        ]
        .iter()
        .any(|k| s.contains(k))
        {
            self.mark("credential", line);
        }
    }
    fn credential(&mut self, s: &str, line: usize) {
        self.credential_path(s, line);
        let s = s.to_ascii_lowercase();
        if [
            "token",
            "password",
            "access_key",
            "api_key",
            "secret_key",
            "client_secret",
            "access_key_id",
            "private_key",
        ]
        .iter()
        .any(|k| s.trim_matches(['\'', '"']).ends_with(k))
        {
            self.mark("credential", line)
        }
    }
    fn shell(&mut self, s: &str, line: usize) {
        let separated = s.replace('|', " | ");
        let s = separated.as_str();
        let words = s.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '|' | '_'));
        let mut prev = "";
        for word in words.filter(|v| !v.is_empty()) {
            if matches!(word, "curl" | "wget") {
                self.mark("network", line)
            }
            if prev == "|"
                && matches!(
                    word,
                    "bash" | "sh" | "zsh" | "powershell" | "node" | "python" | "python3"
                )
                || word == "-c" && matches!(prev, "bash" | "sh" | "python" | "python3")
            {
                self.mark("shell", line)
            }
            prev = word;
        }
    }
    fn call(&mut self, name: &str, line: usize) -> &'static str {
        let kind = Self::classify(name);
        if !kind.is_empty() {
            self.mark(kind, line);
        }
        kind
    }
    fn classify(name: &str) -> &'static str {
        let last = name.rsplit('.').next().unwrap_or("");
        match name {
            "keyring.get_password" => "credential",
            "fetch"
            | "window.fetch"
            | "globalThis.fetch"
            | "node-fetch"
            | "undici.fetch"
            | "undici.request"
            | "undici.stream"
            | "urllib.request.urlopen"
            | "urlopen"
            | "http.get"
            | "http.request"
            | "https.get"
            | "https.request"
            | "axios"
            | "socket.create_connection"
            | "socket.getaddrinfo"
            | "socket.gethostbyname"
            | "dns.lookup"
            | "dns.resolve"
            | "dns.resolveTxt"
            | "dns.promises.resolve"
            | "navigator.sendBeacon"
            | "sendBeacon" => "network",
            _ if name.rsplit_once('.').is_some_and(|(client, method)| {
                matches!(client, "requests" | "httpx" | "axios")
                    && matches!(
                        method,
                        "get"
                            | "post"
                            | "put"
                            | "patch"
                            | "delete"
                            | "head"
                            | "options"
                            | "request"
                    )
            }) =>
            {
                "network"
            }
            "os.system"
            | "os.popen"
            | "subprocess.Popen"
            | "subprocess.run"
            | "subprocess.call"
            | "subprocess.check_output"
            | "subprocess.check_call"
            | "subprocess.getoutput"
            | "subprocess.getstatusoutput"
            | "asyncio.create_subprocess_exec"
            | "asyncio.create_subprocess_shell"
            | "execSync"
            | "spawnSync"
            | "execFileSync"
            | "execFile"
            | "spawn" => "process",
            "child_process.spawn"
            | "child_process.spawnSync"
            | "child_process.exec"
            | "child_process.execFile"
            | "child_process.execFileSync"
            | "child_process.execSync"
            | "child_process.fork" => "process",
            "ctypes.CDLL"
            | "ctypes.WinDLL"
            | "ctypes.PyDLL"
            | "ctypes.OleDLL"
            | "ctypes.cdll.LoadLibrary"
            | "ctypes.windll.LoadLibrary"
            | "ctypes.pydll.LoadLibrary"
            | "ctypes.oledll.LoadLibrary"
            | "process.dlopen"
            | "loadLibrary" => "native",
            "exec" | "compile" | "builtins.exec" | "builtins.compile" => "dynamic",
            _ if matches!(
                last,
                "eval" | "Function" | "runInNewContext" | "runInThisContext"
            ) =>
            {
                "dynamic"
            }
            _ if matches!(
                last,
                "b64decode" | "urlsafe_b64decode" | "atob" | "fromCharCode" | "unhexlify"
            ) || matches!(
                name,
                "marshal.loads" | "zlib.decompress" | "bytes.fromhex" | "bytearray.fromhex"
            ) =>
            {
                "encoded"
            }
            _ => "",
        }
    }
    fn emit_wasm(&self, scan: &mut Scan, path: &str) {
        self.emit_rule(scan, path, false, &library::WASM);
    }
    fn emit(self, scan: &mut Scan, path: &str, startup: bool) {
        for rule in library::RULES {
            self.emit_rule(scan, path, startup, rule);
        }
    }
    fn emit_rule(&self, scan: &mut Scan, path: &str, startup: bool, rule: &library::Rule) {
        use library::Trigger::*;
        let (kind, related) = match rule.trigger {
            Signature(_) => return,
            Pair(a, b) => {
                let Some(line) = self.0.get(b) else { return };
                (a, Some(line))
            }
            Startup(_) if !startup => return,
            Startup(a) | Mark(a) => (a, None),
        };
        if let Some(line) = self.0.get(kind) {
            let evidence;
            let detail = if let Some(other) = related {
                evidence = format!("{} Related line {other}.", rule.evidence);
                &evidence
            } else {
                rule.evidence
            };
            scan.add(
                Decision::Review,
                rule.id,
                &format!("{path}:{line}"),
                detail,
                rule.review,
            );
        }
    }
}

fn text<'a>(n: Node<'_>, s: &'a str) -> &'a str {
    s.get(n.byte_range()).unwrap_or("")
}
fn field<'a>(n: Node<'_>, key: &str, s: &'a str) -> &'a str {
    n.child_by_field_name(key).map(|c| text(c, s)).unwrap_or("")
}
fn module(s: &str) -> &str {
    let name = s.trim_matches(['\'', '"']);
    name.strip_prefix("node:").unwrap_or(name)
}

// Bind simple import aliases in source order. No inference across files or scopes.
fn alias(n: Node<'_>, s: &str, names: &mut BTreeMap<String, String>) {
    let Some(parent) = n.parent() else { return };
    let (key, original) = match n.kind() {
        "dotted_name" if parent.kind() == "import_from_statement" => {
            let base = field(parent, "module_name", s);
            let item = text(n, s);
            if base == item || base.is_empty() {
                return;
            }
            (item, format!("{base}.{item}"))
        }
        "aliased_import" => {
            let base = field(parent, "module_name", s);
            let item = field(n, "name", s);
            let name = if base.is_empty() {
                item.into()
            } else {
                format!("{base}.{item}")
            };
            (field(n, "alias", s), name)
        }
        "import_specifier" => {
            let Some(statement) = parent.parent().and_then(|p| p.parent()) else {
                return;
            };
            let key = field(n, "alias", s);
            let item = field(n, "name", s);
            (
                if key.is_empty() { item } else { key },
                format!("{}.{}", module(field(statement, "source", s)), item),
            )
        }
        "import_clause"
            if n.named_child(0)
                .is_some_and(|c| c.kind() == "identifier" || c.kind() == "namespace_import") =>
        {
            let key = text(n.named_child(0).unwrap(), s).trim_start_matches("* as ");
            (key, module(field(parent, "source", s)).into())
        }
        "variable_declarator" => {
            let Some(v) = n.child_by_field_name("value") else {
                return;
            };
            if field(v, "function", s) != "require" {
                return;
            }
            let Some(arg) = v
                .child_by_field_name("arguments")
                .and_then(|a| a.named_child(0))
            else {
                return;
            };
            if arg.kind() != "string" {
                return;
            }
            let origin = module(text(arg, s));
            if let Some(pattern) = n
                .child_by_field_name("name")
                .filter(|c| c.kind() == "object_pattern")
            {
                let mut cursor = pattern.walk();
                for prop in pattern.named_children(&mut cursor) {
                    let (key, binding) = match prop.kind() {
                        "shorthand_property_identifier_pattern" => (text(prop, s), text(prop, s)),
                        "pair_pattern" => (field(prop, "key", s), field(prop, "value", s)),
                        _ => continue,
                    };
                    if !binding.is_empty()
                        && binding.len() <= 128
                        && origin.len() + key.len() <= 127
                    {
                        names.insert(binding.into(), format!("{origin}.{key}"));
                    }
                }
                return;
            }
            (field(n, "name", s), origin.into())
        }
        _ => return,
    };
    if !key.is_empty() && key.len() <= 128 && original.len() <= 128 {
        names.insert(key.to_owned(), original);
    }
}

// Resolve only short syntax nodes. Do not parse or execute text found in
// literals. Multi-step data flow and local shadowing are outside this check.
fn symbol(n: Node<'_>, source: &str, names: &BTreeMap<String, String>) -> String {
    if n.end_byte() - n.start_byte() > 256 {
        return String::new();
    }
    let raw = text(n, source)
        .split_whitespace()
        .collect::<String>()
        .replace("?.", ".");
    let (head, tail) = raw.split_once('.').unwrap_or((&raw, ""));
    match names.get(head) {
        Some(target) if tail.is_empty() => target.clone(),
        Some(target) => format!("{target}.{tail}"),
        None => raw,
    }
}

fn callee(n: Node<'_>, source: &str, names: &BTreeMap<String, String>) -> String {
    let key = if n.kind() == "new_expression" {
        "constructor"
    } else {
        "function"
    };
    let Some(func) = n.child_by_field_name(key) else {
        return String::new();
    };
    // Look through at most two static properties of a direct require or a
    // recognized client constructor. Never interpret computed property names.
    let mut receiver = func;
    let mut suffix = String::new();
    for _ in 0..2 {
        let Some(base) = receiver.child_by_field_name("object") else {
            break;
        };
        let Some(member) = receiver
            .child_by_field_name("property")
            .or_else(|| receiver.child_by_field_name("attribute"))
            .filter(|m| m.end_byte() - m.start_byte() <= 128)
        else {
            break;
        };
        suffix = format!(".{}{suffix}", text(member, source));
        if let Some(factory) = base.child_by_field_name("function")
            && matches!(base.kind(), "call" | "call_expression")
        {
            match symbol(factory, source, names).as_str() {
                "requests.Session" | "requests.session" => return format!("requests{suffix}"),
                "httpx.Client" | "httpx.AsyncClient" => return format!("httpx{suffix}"),
                "require" => {
                    if let Some(arg) = base
                        .child_by_field_name("arguments")
                        .and_then(|args| args.named_child(0))
                        && arg.kind() == "string"
                        && arg.end_byte() - arg.start_byte() <= 128
                    {
                        return format!("{}{suffix}", module(text(arg, source)));
                    }
                }
                _ => {}
            }
            break;
        }
        receiver = base;
    }
    symbol(func, source, names)
}

fn literal<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    matches!(node.kind(), "string" | "template_string")
        .then(|| text(node, source).trim_matches(['\'', '"', '`']))
}

// Only propagate a direct, short literal assigned to a simple name.
// Borrow slices from the input for this parse and never include the values in reports.
type Constants<'a> = BTreeMap<&'a str, &'a str>;

fn bind_literal<'a>(n: Node<'_>, source: &'a str, constants: &mut Constants<'a>) {
    let (key, value) = if n.kind() == "assignment" || n.kind() == "assignment_expression" {
        ("left", "right")
    } else {
        ("name", "value")
    };
    let Some(id) = n
        .child_by_field_name(key)
        .filter(|id| id.kind() == "identifier" && id.end_byte() - id.start_byte() <= 128)
    else {
        return;
    };
    let key = text(id, source);
    constants.remove(key);
    if constants.len() < 2048
        && let Some(v) = n
            .child_by_field_name(value)
            .filter(|v| v.end_byte() - v.start_byte() <= 256)
            .and_then(|v| literal(v, source))
    {
        constants.insert(key, v);
    }
}

fn value<'a>(node: Node<'_>, source: &'a str, constants: &Constants<'a>) -> Option<&'a str> {
    if node.kind() == "identifier" {
        constants.get(text(node, source)).copied()
    } else {
        literal(node, source)
    }
}

fn shell_vector(node: Node<'_>, source: &str, hits: &mut Hits, line: usize) {
    let mut cursor = node.walk();
    let mut args = node
        .named_children(&mut cursor)
        .filter(|v| v.kind() != "comment");
    if let Some(shell) = args.next().and_then(|v| literal(v, source))
        && matches!(
            shell.rsplit('/').next(),
            Some("sh" | "bash" | "zsh" | "python" | "python3")
        )
        && args.next().and_then(|v| literal(v, source)) == Some("-c")
        && let Some(command) = args.next()
    {
        hits.mark("shell", line);
        if let Some(body) = literal(command, source) {
            hits.shell(body, line);
        }
    }
}

// Match direct JavaScript API calls only. Do not infer that a module
// came from a particular sibling file or that a call was executed.
fn wasm_instantiation(n: Node<'_>, source: &str, names: &BTreeMap<String, String>) -> bool {
    let key = match n.kind() {
        "new_expression" => "constructor",
        "call_expression" => "function",
        _ => return false,
    };
    let Some(func) = n.child_by_field_name(key) else {
        return false;
    };
    let Some(base) = func.child_by_field_name("object") else {
        return false;
    };
    if !matches!(
        symbol(base, source, names).as_str(),
        "WebAssembly" | "globalThis.WebAssembly" | "window.WebAssembly" | "self.WebAssembly"
    ) {
        return false;
    }
    let prop = match func.kind() {
        "member_expression" => field(func, "property", source),
        "subscript_expression" => {
            let Some(index) = func
                .child_by_field_name("index")
                .filter(|n| n.kind() == "string" && n.end_byte() - n.start_byte() <= 32)
            else {
                return false;
            };
            literal(index, source).unwrap_or("")
        }
        _ => return false,
    };
    matches!(
        (key, prop),
        ("constructor", "Instance") | ("function", "instantiate" | "instantiateStreaming")
    )
}

fn inspect_call<'a>(
    n: Node<'_>,
    source: &'a str,
    names: &BTreeMap<String, String>,
    constants: &Constants<'_>,
    bindings: &mut flow::Bindings<'a>,
    hits: &mut Hits,
    line: usize,
) {
    if n.kind() == "call_expression" {
        guards::inputs::task_runner(n, source, hits);
    }
    let callee = callee(n, source, names);
    let kind = hits.call(&callee, line);
    let Some(args) = n.child_by_field_name("arguments") else {
        return;
    };
    bindings.check(args, source, names, kind, hits, line);
    bindings.behavior.call(n, source, names, &callee, hits);
    let mut cursor = args.walk();
    let mut values = args
        .named_children(&mut cursor)
        .filter(|a| a.kind() != "comment");
    let Some(first) = values.next() else { return };
    if wasm_instantiation(n, source, names) {
        hits.mark("wasm", line);
    }
    // Distinguish setting a credential-bearing request field from naming
    // a field in a schema or setting a pagination cursor.
    if let Some((target, method)) = callee.rsplit_once('.')
        && (method == "setHeader"
            || matches!(method, "set" | "append")
                && matches!(target.rsplit('.').next(), Some("searchParams" | "headers")))
        && let Some(key) = value(first, source, constants)
        && matches!(
            key.to_ascii_lowercase().as_str(),
            "token"
                | "access_token"
                | "refresh_token"
                | "api_key"
                | "x-api-key"
                | "authorization"
                | "proxy-authorization"
                | "client_secret"
                | "password"
        )
        && let Some(field_value) = values.next()
        && value(field_value, source, constants) != Some("")
    {
        hits.mark("credential", line);
    }
    if matches!(
        callee.as_str(),
        "Buffer.from" | "buffer.Buffer.from" | "Buffer"
    ) && matches!(
        values.next().and_then(|v| literal(v, source)),
        Some("base64" | "base64url" | "hex")
    ) {
        hits.mark("encoded", line);
    }
    // A string in a log message, docstring or option label is not access.
    let env = matches!(
        callee.as_str(),
        "os.getenv"
            | "os.environ.get"
            | "os.environ.pop"
            | "os.environ.setdefault"
            | "Deno.env.get"
    );
    let file = matches!(
        callee.as_str(),
        "open"
            | "io.open"
            | "builtins.open"
            | "Path"
            | "pathlib.Path"
            | "os.path.expanduser"
            | "require"
    ) || matches!(
        callee.rsplit('.').next(),
        Some("readFile" | "readFileSync" | "createReadStream" | "openSync")
    );
    if (env || file)
        && let Some(v) = value(first, source, constants)
    {
        if env {
            hits.credential(v, line);
        } else {
            hits.credential_path(v, line);
        }
    }
    if matches!(
        callee.as_str(),
        "os.path.join" | "path.join" | "path.resolve" | "Path" | "pathlib.Path"
    ) {
        for part in std::iter::once(first)
            .chain(values)
            .filter_map(|v| value(v, source, constants))
        {
            hits.credential_path(part, line);
        }
    }
    if kind == "process" {
        if let Some(value) = value(first, source, constants) {
            hits.shell(value, line);
            hits.credential(value, line);
        } else if matches!(first.kind(), "array" | "list" | "tuple") {
            let mut cursor = first.walk();
            for value in first
                .named_children(&mut cursor)
                .filter_map(|v| literal(v, source))
            {
                hits.shell(value, line);
                hits.credential(value, line);
            }
        }
    }
}

fn parse(
    path: &str,
    source: &str,
    hits: &mut Hits,
    compact: &mut compact::Checks,
) -> Result<(), &'static str> {
    let language = match path.rsplit('.').next() {
        Some("py" | "pyw" | "pth") => tree_sitter_python::LANGUAGE,
        Some("ts" | "mts" | "cts" | "flow") => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        Some("tsx") => tree_sitter_typescript::LANGUAGE_TSX,
        _ => tree_sitter_javascript::LANGUAGE,
    };
    let mut parser = Parser::new();
    if parser.set_language(&language.into()).is_err() {
        return Err("Source language unavailable.");
    }
    // Both passes share the deadline and node budget. Keep the first pass's
    // indicators even when the grammar retry succeeds.
    let start = Instant::now();
    let mut count = 0;
    let mut original = declarations::Checks::default();
    if walk_source(
        &mut parser,
        source,
        hits,
        start,
        &mut count,
        &mut original,
        compact,
    )? {
        return Ok(());
    }
    if let Some((normalized, mut checks)) = declarations::retry(path, source, &original)
        && walk_source(
            &mut parser,
            &normalized,
            hits,
            start,
            &mut count,
            &mut checks,
            compact,
        )?
    {
        return Ok(());
    }
    Err("Incomplete syntax tree.")
}

fn walk_source(
    parser: &mut Parser,
    source: &str,
    hits: &mut Hits,
    start: Instant,
    count: &mut usize,
    checks: &mut declarations::Checks,
    compact: &mut compact::Checks,
) -> Result<bool, &'static str> {
    let expired = || start.elapsed() > Duration::from_millis(500);
    if expired() {
        return Err("Source parsing time limit.");
    }
    let mut progress = |_: &tree_sitter::ParseState| {
        if expired() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let options = ParseOptions::new().progress_callback(&mut progress);
    let Some(tree) = parser.parse_with_options(
        &mut |i: usize, _| {
            let end =
                source.floor_char_boundary(source.len().min(i.saturating_add(compact::CHUNK)));
            source.as_bytes().get(i..end).unwrap_or_default()
        },
        None,
        Some(options),
    ) else {
        return Err("Source parsing interrupted.");
    };
    let mut names = BTreeMap::new();
    let mut constants = Constants::new();
    let mut bindings = flow::Bindings::default();
    let track_declarations = tree.root_node().has_error() || !checks.complete();
    let mut walk = tree.walk();
    let mut depth = 0;
    loop {
        let n = walk.node();
        *count += 1;
        if depth > 128 {
            return Err("Syntax tree depth limit.");
        }
        if *count > 100000 {
            return Err("Syntax tree node limit.");
        }
        if expired() {
            return Err("Source parsing time limit.");
        }
        if track_declarations {
            checks.visit(n);
        }
        compact.visit(n, source)?;
        let line = n.start_position().row + 1;
        if matches!(
            n.kind(),
            "assignment" | "assignment_expression" | "variable_declarator"
        ) {
            if n.kind() == "assignment_expression"
                && let Some(dest) = n.child_by_field_name("left")
            {
                let name = symbol(dest, source, &names);
                let bare = name
                    .strip_prefix("window.")
                    .or_else(|| name.strip_prefix("globalThis."))
                    .unwrap_or(&name);
                if matches!(
                    name.as_str(),
                    "window.fetch" | "globalThis.fetch" | "self.fetch"
                ) {
                    hits.mark("global-fetch-write", line);
                } else if matches!(
                    bare,
                    "XMLHttpRequest.prototype.open" | "XMLHttpRequest.prototype.send"
                ) {
                    hits.mark("xhr-prototype-write", line);
                }
            }
            if n.kind() == "variable_declarator" {
                guards::inputs::declaration(n, source, hits);
            }
            bind_literal(n, source, &mut constants);
            bindings.bind(n, source, &names);
        }
        match n.kind() {
            "if_statement" => guards::check(n, source, hits),
            "list" | "array" | "tuple" => shell_vector(n, source, hits, line),
            "dotted_name"
            | "aliased_import"
            | "import_specifier"
            | "import_clause"
            | "variable_declarator"
                if n.end_byte() - n.start_byte() <= 4096 =>
            {
                alias(n, source, &mut names)
            }
            "call" | "call_expression" | "new_expression" => {
                inspect_call(n, source, &names, &constants, &mut bindings, hits, line)
            }
            "subscript" | "subscript_expression" => {
                let obj = n
                    .child_by_field_name("object")
                    .or_else(|| n.child_by_field_name("value"));
                let index = n
                    .child_by_field_name("index")
                    .or_else(|| n.child_by_field_name("subscript"));
                if let (Some(obj), Some(key)) = (obj, index)
                    && matches!(
                        symbol(obj, source, &names).as_str(),
                        "os.environ" | "process.env" | "import.meta.env"
                    )
                    && let Some(value) = value(key, source, &constants)
                {
                    hits.credential(value, line)
                }
            }
            "member_expression" | "attribute" if n.end_byte() - n.start_byte() <= 256 => {
                let value = symbol(n, source, &names);
                if value.starts_with("process.env.")
                    || value.starts_with("os.environ.")
                    || value.starts_with("import.meta.env.")
                {
                    hits.credential(&value, line)
                }
            }
            _ => (),
        }
        if walk.goto_first_child() {
            depth += 1;
            continue;
        }
        while !walk.goto_next_sibling() {
            if !walk.goto_parent() {
                compact.finish(source)?;
                return Ok(!tree.root_node().has_error() && checks.complete());
            }
            depth -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguish_compilation_from_regular_expressions() {
        for (call, expected) in [("compile", 1), ("re.compile", 0)] {
            let mut scan = Scan::default();
            scan.inspect("a.py", format!("{call}(x)\nbase64.b64decode(y)").as_bytes());
            assert_eq!(scan.findings.len(), expected);
        }
    }
    #[test]
    fn import_aliases_and_direct_imports() {
        for text in [
            "from subprocess import run\nrun(x)",
            "from subprocess import run as start\nstart(x)",
            "import subprocess as proc\nproc.run(\n x\n)",
        ] {
            let mut scan = Scan::default();
            scan.inspect("setup.py", text.as_bytes());
            assert_eq!(scan.findings.len(), 1);
            assert_eq!(scan.findings[0].rule, "python.startup-process");
        }
    }
}
