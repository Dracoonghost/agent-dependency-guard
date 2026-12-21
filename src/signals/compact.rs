//! Additional checks for digest-bound JavaScript with dense source lines.
//! Only the review-only NUL path uses a same-length copy for parsing.
use tree_sitter::Node;

pub(super) const CHUNK: usize = 32 * 1024;
pub(super) const LENGTH: &str = "Source line length limit.";
pub(super) const REPLACEMENT: &str = "Source contains a replacement character.";

#[derive(Default)]
pub(super) struct Checks {
    dense: bool,
    // Only trusted npm JavaScript can continue the bounded syntax pass after
    // a long region. The coverage gap remains mandatory.
    collect_indicators: bool,
    pub(super) overlong: bool,
    nul_source: Option<String>,
    nul_count: usize,
    start: usize,
    remaining: usize,
}

impl Checks {
    pub(super) fn prepare(source: &str, javascript: bool) -> Result<Self, &'static str> {
        let remaining = source.matches('\u{fffd}').count();
        if remaining > 0 && !javascript {
            return Err(REPLACEMENT);
        }
        let collect_indicators = javascript;
        let mut overlong = false;
        let mut dense = false;
        for (i, line) in source.lines().enumerate() {
            if i >= 30000 {
                return Err("Source line count limit.");
            }
            if line.len() > CHUNK {
                // Cheap preflight only. A semicolon in a string, comment or
                // regular expression is not a statement separator.
                if !javascript || line.split_inclusive(';').any(|part| part.len() > CHUNK) {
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
            collect_indicators,
            overlong,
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
        if self.dense && n.kind() == ";" && !n.is_missing() {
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
                || n.kind() == "string_fragment"
                    && n.parent().is_some_and(|p| p.kind() == "string"))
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
