//! Collect lexical indicators before expensive syntax work, under the
//! same deadline. Evidence is review-only and only for incomplete inputs.
use crate::{
    Decision,
    signals::{Hits, Scan},
};
use std::{collections::BTreeMap, time::Instant};

// Track both coordinates in the single pass. Reporting must never
// rescan a prefix after the parser has exhausted its deadline.
#[derive(Default, Clone, Copy)]
struct Offset {
    raw: usize,
    parsed: usize,
}

type Token<'a> = (&'a [u8], Offset);

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    removed: usize,
    deadline: Instant,
    // Brace depth within each nested template substitution.
    templates: Vec<usize>,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn take(&mut self) -> Option<u8> {
        if self.pos.is_multiple_of(1024) && Instant::now() >= self.deadline {
            return None;
        }
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\r' && self.peek() == Some(b'\n') {
            self.removed += 1;
        }
        Some(b)
    }

    fn line_end(&self) -> bool {
        matches!(self.peek(), Some(b'\r' | b'\n'))
            || matches!(self.bytes[self.pos..], [0xe2, 0x80, 0xa8 | 0xa9, ..])
    }

    fn template(&mut self) -> Option<&'static [u8]> {
        loop {
            match self.take()? {
                b'\\' => {
                    self.take()?;
                }
                b'$' if self.peek() == Some(b'{') => {
                    if self.templates.len() >= 32 {
                        return None;
                    }
                    self.take()?;
                    self.templates.push(0);
                    return Some(b"${");
                }
                b'`' => return Some(b"`"),
                _ => {}
            }
        }
    }

    fn regex(&mut self) -> Option<()> {
        let mut class = false;
        while !self.line_end() {
            match self.take()? {
                b'\\' => {
                    self.take()?;
                }
                b'[' => class = true,
                b']' => class = false,
                b'/' if !class => return Some(()),
                _ => {}
            }
        }
        None
    }

    fn next(&mut self, previous: &[u8]) -> Option<Token<'a>> {
        loop {
            let start = Offset {
                raw: self.pos,
                parsed: self.pos - self.removed,
            };
            if self.line_end() && self.peek() == Some(0xe2) {
                for _ in 0..3 {
                    self.take()?;
                }
                continue;
            }
            let b = self.take()?;
            match b {
                b if b.is_ascii_whitespace() => continue,
                b'/' if self.peek() == Some(b'/') => {
                    while !self.line_end() {
                        self.take()?;
                    }
                    continue;
                }
                b'/' if self.peek() == Some(b'*') => {
                    self.take()?;
                    while self.take()? != b'*' || self.peek() != Some(b'/') {}
                    self.take()?;
                    continue;
                }
                // A slash is context-sensitive. Approximate common expression
                // starts. A lexical match never establishes executable syntax.
                b'/' if starts_expression(previous) => self.regex()?,
                quote @ (b'\'' | b'"') => loop {
                    match self.take()? {
                        b'\\' => {
                            let escaped = self.take()?;
                            if escaped == b'\r' && self.peek() == Some(b'\n') {
                                self.take()?;
                            }
                        }
                        b'\r' | b'\n' => return None,
                        c if c == quote => break,
                        _ => {}
                    }
                },
                b'`' => return Some((self.template()?, start)),
                b'{' if !self.templates.is_empty() => *self.templates.last_mut()? += 1,
                b'}' if !self.templates.is_empty() => {
                    let depth = self.templates.last_mut()?;
                    if *depth > 0 {
                        *depth -= 1;
                    } else {
                        self.templates.pop();
                        return Some((self.template()?, start));
                    }
                }
                b'?' if self.peek() == Some(b'.') => {
                    self.take()?;
                    if self.peek() == Some(b'(') {
                        continue;
                    }
                    return Some((b".", start));
                }
                b'+' | b'-' if self.peek() == Some(b) => {
                    self.take()?;
                }
                b if word(b) => {
                    while self.peek().is_some_and(word) && !self.line_end() {
                        self.take()?;
                    }
                }
                _ => {}
            }
            return Some((&self.bytes[start.raw..self.pos], start));
        }
    }
}

fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'#' | b'\\') || !b.is_ascii()
}

fn starts_expression(previous: &[u8]) -> bool {
    matches!(
        previous,
        b"" | b"${"
            | b"return"
            | b"throw"
            | b"yield"
            | b"case"
            | b"typeof"
            | b"void"
            | b"await"
            | b"delete"
            | b"in"
            | b"of"
            | b"instanceof"
    ) || previous.len() == 1 && b"([{},;:=!?~+-*/%&|^<>".contains(&previous[0])
}

fn child_module(value: &[u8]) -> bool {
    matches!(
        value,
        b"'child_process'"
            | b"\"child_process\""
            | b"'node:child_process'"
            | b"\"node:child_process\""
    )
}

// Return the first byte of the relevant spelling, never the argument text.
fn indicator([a, b, c, d, e]: [Token<'_>; 5]) -> Option<(&'static str, Offset, &'static str)> {
    let direct = |prev: &[u8]| !matches!(prev, b"." | b"function" | b"#");
    match (a.0, b.0, c.0, d.0) {
        (
            b"(",
            b"instantiate" | b"instantiateStreaming" | b"compile" | b"compileStreaming",
            b".",
            b"WebAssembly",
        ) if direct(e.0) => Some((
            "npm.partial-wasm",
            d.1,
            "WebAssembly compilation or instantiation",
        )),
        (b"(", b"Module" | b"Instance", b".", b"WebAssembly") if e.0 == b"new" => {
            Some(("npm.partial-wasm", d.1, "WebAssembly constructor"))
        }
        (b"(", b"dlopen", b".", b"process") if direct(e.0) => {
            Some(("npm.partial-native", d.1, "Native library loading"))
        }
        (b"(", b"Worker" | b"SharedWorker", b"new", _) if direct(d.0) => {
            Some(("npm.partial-worker", b.1, "Worker construction"))
        }
        (b"(", b"Function", b"new", _) if direct(d.0) => {
            Some(("npm.partial-dynamic", b.1, "Function construction"))
        }
        (
            b"(",
            b"exec" | b"execSync" | b"execFile" | b"execFileSync" | b"spawn" | b"spawnSync"
            | b"fork",
            b".",
            b"child_process",
        ) if direct(e.0) => Some(("npm.partial-process", d.1, "Child process call")),
        (b")", name, b"(", b"require" | b"import") if direct(e.0) && child_module(name) => {
            Some(("npm.partial-process", d.1, "Child process module reference"))
        }
        (name, b"from" | b"import", _, _) if direct(c.0) && child_module(name) => {
            Some(("npm.partial-process", b.1, "Child process module reference"))
        }
        _ => None,
    }
}

// Class and object methods named eval are common. Wait for the closing
// parenthesis and the following token before distinguishing a call from
// a declaration. Keep just one pending candidate, even if calls nest.
#[derive(Default)]
struct Eval {
    start: Option<Offset>,
    depth: usize,
}

impl Eval {
    fn advance(&mut self, [token, name, before, prior, _]: &[Token<'_>; 5]) -> Option<Offset> {
        let mut hit = None;
        if self.depth == 0 {
            let candidate = self.start.take();
            if !matches!(token.0, b"{" | b":") {
                hit = candidate;
            }
            if token.0 == b"("
                && name.0 == b"eval"
                && !matches!(before.0, b"." | b"function")
                && !(before.0 == b"*" && prior.0 == b"function")
            {
                self.start = Some(name.1);
                self.depth = 1;
            }
        } else if token.0 == b"(" {
            self.depth += 1;
        } else if token.0 == b")" {
            self.depth -= 1;
        }
        hit
    }
}

type Location = (Offset, &'static str);

/// At most two locations per category. Hold these until the syntax pass
/// has determined whether a gap exists. Never emit them on a complete file.
#[derive(Default)]
pub(in crate::signals) struct Indicators(BTreeMap<&'static str, (Location, Location)>);

impl Indicators {
    fn record(&mut self, rule: &'static str, at: Location) {
        self.0
            .entry(rule)
            .and_modify(|pair| pair.1 = at)
            .or_insert((at, at));
    }

    pub(in crate::signals) fn collect(source: &str, deadline: Instant) -> Self {
        let mut found = Self::default();
        // Negative filter only. Every supported spelling has at least one
        // of these literal parts. Never use the filter for a syntax verdict.
        if Instant::now() >= deadline
            || ![
                "Function",
                "eval",
                "Worker",
                "WebAssembly",
                "child_process",
                "dlopen",
            ]
            .iter()
            .any(|part| Instant::now() < deadline && source.contains(part))
        {
            return found;
        }
        let bytes = source.as_bytes();
        let bom = if bytes.starts_with(b"\xef\xbb\xbf") {
            3
        } else {
            0
        };
        let mut lexer = Cursor {
            bytes,
            pos: bom,
            removed: bom,
            deadline,
            templates: Vec::new(),
        };
        if bytes[lexer.pos..].starts_with(b"#!") {
            while !lexer.line_end() {
                if lexer.take().is_none() {
                    return found;
                }
            }
        }
        let mut recent: [Token<'_>; 5] = [(b"", Offset::default()); 5];
        let mut eval = Eval::default();
        while let Some(token) = lexer.next(recent[0].0) {
            recent = [token, recent[0], recent[1], recent[2], recent[3]];
            if let Some(offset) = eval.advance(&recent) {
                found.record("npm.partial-dynamic", (offset, "eval call"));
            }
            if (matches!(token.0, b"(" | b")") || child_module(token.0))
                && let Some((rule, offset, label)) = indicator(recent)
            {
                found.record(rule, (offset, label));
            }
        }
        if lexer.pos == bytes.len()
            && eval.depth == 0
            && let Some(offset) = eval.start
        {
            found.record("npm.partial-dynamic", (offset, "eval call"));
        }
        found
    }

    pub(in crate::signals) fn emit(self, scan: &mut Scan, path: &str, hits: &Hits) {
        for (rule, (first, last)) in self.0 {
            let (offset, label) = if hits.density_stop.is_some_and(|stop| last.0.parsed >= stop) {
                last
            } else {
                first
            };
            if let Some(site) = hits.reported_site(rule)
                && offset.parsed == site
            {
                continue;
            }
            scan.add(
                Decision::Review,
                rule,
                &format!("{path} [byte {}]", offset.raw),
                &format!(
                    "{label} pattern in a partial lexical scan. Syntax and execution unverified."
                ),
                "Inspect the original source at the zero-based byte offset and verify the build.",
            );
        }
    }
}

#[cfg(test)]
fn recover(scan: &mut Scan, path: &str, bytes: &[u8], deadline: Instant) {
    let source = std::str::from_utf8(bytes).unwrap();
    Indicators::collect(source, deadline).emit(scan, path, &Hits::default());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::FILE_TIME;

    fn inventory(source: &str) -> Scan {
        let mut scan = Scan::default();
        recover(
            &mut scan,
            "bundle.js",
            source.as_bytes(),
            Instant::now() + FILE_TIME,
        );
        scan
    }

    #[test]
    fn reports_only_first_original_offset_per_capability() {
        let source = "\u{feff}#!/bin/node\r\n// €\u{2028}process /* note */ ?. dlopen(value);\nprocess.dlopen(again)";
        let scan = inventory(source);
        assert_eq!(scan.findings.len(), 1);
        assert_eq!(scan.findings[0].rule, "npm.partial-native");
        assert_eq!(
            scan.findings[0].subject,
            format!("bundle.js [byte {}]", source.find("process").unwrap())
        );
        assert!(!scan.findings[0].evidence.contains("value"));
    }

    #[test]
    fn recognizes_calls_and_module_references() {
        for (kind, source) in [
            ("process", "require('node:child_process')"),
            ("process", "import('child_process')"),
            ("process", "import {fork} from 'node:child_process'"),
            ("process", "child_process.spawnSync(example)"),
            ("wasm", "new WebAssembly.Instance(example)"),
            ("wasm", "WebAssembly?.instantiateStreaming?.(example)"),
            ("worker", "new /*note*/ SharedWorker(url)"),
            ("dynamic", "new Function(example)"),
            ("dynamic", "eval(atob(value))"),
            ("dynamic", "function f(){eval(a)}"),
            ("dynamic", "x++ / 2; eval(a);"),
            ("native", "x / 2; process.dlopen(example); /*"),
            (
                "native",
                "const t = `text ${`${({a: process.dlopen(x)})}`}`;",
            ),
        ] {
            let scan = inventory(source);
            assert_eq!(scan.findings.len(), 1, "{source}");
            assert_eq!(scan.findings[0].rule, format!("npm.partial-{kind}"));
            assert_eq!(scan.findings[0].decision, Decision::Review);
        }
    }

    #[test]
    fn ignores_literal_text_methods_and_other_receivers() {
        for source in [
            r#"const text = "quote \" new Function(value)";"#,
            "/*new Worker(x)*/ // process.dlopen(x)",
            "const t = `new Worker(x) ${'eval(x)'}`;",
            "const t = `${/eval(x)/.test(x)}`;",
            r#"const re = /[\/]new Worker(x)/g;"#,
            "function f(){return /eval(x)/.test(x)}",
            "const s = 'unterminated new Worker(x);",
            "a.process.dlopen(x); obj?.WebAssembly.instantiate(x);",
            "someeval(x); $.eval(x); obj.require('child_process');",
            "function eval(a) {}; const o = { eval(x){} };",
            "class Parser { f() {} eval(a,b) /*comment*/ {return b} }",
            "class Parser { eval(x): unknown {return x;} }",
            "require('child_process'+suffix); require('node:fs')",
            "a = process + '.dlopen(x)'; process['dlopen'];",
        ] {
            assert!(inventory(source).findings.is_empty(), "{source}");
        }
    }

    #[test]
    fn respects_deadline_and_nesting_limit() {
        let mut scan = Scan::default();
        recover(
            &mut scan,
            "x.js",
            b"\xef\xbb\xbfnew Worker(x)",
            Instant::now(),
        );
        assert!(scan.findings.is_empty());
        let input = "`${".repeat(33) + "new Worker(x)";
        assert!(inventory(&input).findings.is_empty());
    }

    #[test]
    fn same_call_is_not_repeated_but_same_line_different_offset_is_retained() {
        let text = "\u{feff}// €\r\nprocess.dlopen(a); process.dlopen(b);";
        let mut hits = Hits::default();
        let start = "// €\n".len();
        hits.sites.insert("native", start);
        hits.density_stop = Some(start + 2);
        let mut scan = Scan::default();
        let first = text.split_once(';').unwrap().0;
        Indicators::collect(first, Instant::now() + FILE_TIME).emit(&mut scan, "x.js", &hits);
        assert!(scan.findings.is_empty());
        Indicators::collect(text, Instant::now() + FILE_TIME).emit(&mut scan, "x.js", &hits);
        assert_eq!(scan.findings.len(), 1);
        assert_eq!(
            scan.findings[0].subject,
            format!("x.js [byte {}]", text.rfind("process").unwrap())
        );
    }

    #[test]
    fn unpaired_dynamic_or_process_calls_keep_review_evidence() {
        let source = "new Function(x); child_process.spawn(y)";
        let mut hits = Hits::default();
        hits.sites.insert("dynamic", 4);
        hits.sites
            .insert("process", source.find("child_process").unwrap());
        let mut scan = Scan::default();
        Indicators::collect(source, Instant::now() + FILE_TIME).emit(&mut scan, "x.js", &hits);
        assert_eq!(scan.findings.len(), 2);
        hits.mark("encoded", 1);
        hits.mark("network", 1);
        Indicators::collect(source, Instant::now() + FILE_TIME).emit(&mut scan, "x.js", &hits);
        assert_eq!(scan.findings.len(), 2);
    }

    #[test]
    fn collected_markers_survive_a_parser_deadline_without_a_second_scan() {
        use crate::signals::{PARSE_TIMEOUT, SourceKind, compact, parse};
        let text = "new Worker(url)";
        let mut checks = compact::Checks::prepare(text, SourceKind::NpmJavaScript).unwrap();
        let collected = Indicators::collect(text, Instant::now() + FILE_TIME);
        let mut hits = Hits::default();
        let result = parse("x.js", text, &mut hits, &mut checks, Some(Instant::now()));
        assert_eq!(result, Err(PARSE_TIMEOUT));
        let mut scan = Scan::default();
        scan.gap_reason("x.js", "source.syntax-or-limit", result.unwrap_err());
        collected.emit(&mut scan, "x.js", &hits);
        assert_eq!(scan.findings.len(), 2);
        assert_eq!(scan.findings[0].decision, Decision::Unknown);
        assert_eq!(scan.findings[1].rule, "npm.partial-worker");
        assert_eq!(scan.findings[1].decision, Decision::Review);
    }

    #[test]
    fn partial_findings_never_push_out_primary_evidence() {
        let mut scan = inventory("new Worker(x);");
        for _ in 0..99 {
            scan.gap("bundle.js", "source.syntax-or-limit");
        }
        scan.add(
            Decision::Review,
            "yara.example",
            "later.js",
            "example",
            "check",
        );
        recover(
            &mut scan,
            "end.js",
            b"process.dlopen(x)",
            Instant::now() + FILE_TIME,
        );
        let count = |id| scan.findings.iter().filter(|f| f.rule == id).count();
        assert_eq!(count("source.syntax-or-limit"), 99);
        assert_eq!(count("yara.example"), 1);
        assert_eq!(count("source.finding-limit"), 1);
        assert_eq!(scan.findings.len(), 101);
    }
}
