//! Additional checks for dense npm JavaScript and literal U+FFFD in packages.
//! Only the review-only NUL path uses a same-length copy for parsing.
use super::{SourceKind, large};
use tree_sitter::Node;

pub(super) const CHUNK: usize = 32 * 1024;
pub(super) const LINES: &str = "Source line count limit.";
pub(super) const LENGTH: &str = "Source line length limit.";
pub(super) const REPLACEMENT: &str = "Source contains a replacement character.";

#[derive(Default)]
pub(super) struct Checks {
    dense: bool,
    python: bool,
    // Only trusted npm JavaScript can continue the bounded syntax pass after
    // a long region. The coverage gap remains mandatory.
    collect_indicators: bool,
    pub(super) overlong: bool,
    pub(super) documentation: Option<large::Documentation>,
    nul_source: Option<String>,
    nul_count: usize,
    start: usize,
    remaining: usize,
}

impl Checks {
    pub(super) fn prepare(source: &str, kind: SourceKind) -> Result<Self, &'static str> {
        let remaining = source.matches('\u{fffd}').count();
        let javascript = kind == SourceKind::NpmJavaScript;
        let python = kind == SourceKind::WheelPython;
        if remaining > 0 && !(javascript || python) {
            return Err(REPLACEMENT);
        }
        let collect_indicators = javascript;
        let mut overlong = false;
        let mut dense = false;
        let mut documentation = None;
        for (i, line) in source.lines().enumerate() {
            if i == large::MAX_LINES {
                documentation = Some(large::Documentation::candidate(source, kind)?);
            }
            if line.len() > CHUNK {
                // Only the full AST can certify actual delimiters.
                if !javascript
                    || line
                        .split_inclusive([';', ','])
                        .any(|part| part.len() > CHUNK)
                {
                    if !collect_indicators {
                        return Err(LENGTH);
                    }
                    overlong = true;
                }
                dense = true;
            }
        }
        Ok(Self {
            dense,
            python,
            collect_indicators,
            overlong,
            documentation,
            remaining,
            ..Self::default()
        })
    }

    // For an already incomplete input, preserve every byte offset and
    // require the parser to place every substitution inside a quoted string.
    pub(super) fn mask_nuls(&mut self, text: &str) -> String {
        self.nul_count = text.matches('\0').count();
        self.nul_source = Some(text.to_owned());
        text.replace('\0', " ")
    }

    fn region(&mut self, text: &str, end: usize) -> Result<(), &'static str> {
        if self.dense {
            let part = text.get(self.start..end).ok_or(LENGTH)?;
            if part.lines().any(|line| line.len() > CHUNK) {
                if !self.collect_indicators {
                    return Err(LENGTH);
                }
                self.overlong = true;
            }
            self.start = end;
        }
        Ok(())
    }

    pub(super) fn visit(&mut self, n: Node<'_>, text: &str) -> Result<(), &'static str> {
        // Object and array entries can be short even on a long generated
        // line. Exclude comma expressions, arguments and all literal text.
        if let Some(doc) = &mut self.documentation {
            doc.visit(n, text)?;
        }
        if self.dense
            && !n.is_missing()
            && (n.kind() == ";"
                || n.kind() == ","
                    && n.parent()
                        .is_some_and(|p| matches!(p.kind(), "array" | "object")))
        {
            self.region(text, n.end_byte())?;
        }
        if let Some(original) = &self.nul_source
            && n.kind() == "string_fragment"
            && n.parent().is_some_and(|p| p.kind() == "string")
        {
            let part = original
                .get(n.byte_range())
                .ok_or("Invalid literal span.")?;
            self.nul_count = self
                .nul_count
                .checked_sub(part.matches('\0').count())
                .ok_or("Overlapping literal spans.")?;
        }
        // Strict UTF-8 was checked on input. Only tolerate literal replacement
        // characters in disjoint comments and ordinary quoted string fragments.
        if self.remaining > 0
            && (n.kind() == "comment"
                || !self.python
                    && n.kind() == "string_fragment"
                    && n.parent().is_some_and(|p| p.kind() == "string")
                || self.python && plain_python_text(n, text))
        {
            let value = text.get(n.byte_range()).ok_or(REPLACEMENT)?;
            self.remaining = self
                .remaining
                .checked_sub(value.matches('\u{fffd}').count())
                .ok_or(REPLACEMENT)?;
        }
        Ok(())
    }

    pub(super) fn finish(&mut self, text: &str) -> Result<(), &'static str> {
        self.region(text, text.len())?;
        if self
            .documentation
            .as_ref()
            .is_some_and(|doc| !doc.complete())
        {
            return Err(LINES);
        }
        if self.nul_count != 0 {
            return Err("NUL outside a quoted string.");
        }
        if self.remaining > 0 {
            return Err(REPLACEMENT);
        }
        Ok(())
    }

    pub(super) fn needs_review(&self) -> bool {
        self.dense || self.remaining > 0
    }
}

// No prefixed strings (including interpolation and bytes), escapes or
// concatenated tokens in the span credited for a replacement character.
fn plain_python_text(n: Node<'_>, text: &str) -> bool {
    n.kind() == "string_content"
        && n.child_count() == 0
        && n.parent().is_some_and(|p| {
            p.kind() == "string"
                && p.child_count() == 3
                && p.child(0).is_some_and(|s| {
                    s.kind() == "string_start"
                        && matches!(
                            text.get(s.byte_range()),
                            Some("'" | "\"" | "'''" | "\"\"\"")
                        )
                })
        })
}
