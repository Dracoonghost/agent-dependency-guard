//! A large, digest-bound npm member can have many documentation lines.
//! No source rewrite or line skipping. The first pass can only reject a
//! candidate. Only whole, parser-confirmed comment blocks earn credit.
use super::{LIMIT, SourceKind, eligible};
use crate::signals::compact::{CHUNK, LINES};
use tree_sitter::Node;

pub(in crate::signals) const MAX_LINES: usize = 30_000;

fn marker(line: &str) -> bool {
    let trimmed = line.trim_start_matches([' ', '\t']);
    trimmed.starts_with("/**") || trimmed.starts_with('*')
}

pub(in crate::signals) struct Documentation {
    needed: usize,
    next_row: usize,
}

impl Documentation {
    pub(in crate::signals) fn candidate(
        source: &str,
        kind: SourceKind,
    ) -> Result<Self, &'static str> {
        if source.len() <= LIMIT
            || !eligible(kind, source.len())
            || source.contains(['\u{2028}', '\u{2029}'])
        {
            return Err(LINES);
        }
        // Two cursors, MAX_LINES starts apart, test every overlapping
        // half-open 512 KiB window without allocating a line index.
        let mut trailing = source.split_inclusive('\n');
        let (mut first, mut offset, mut total, mut possible) = (0, 0, 0, 0);
        for line in source.split_inclusive('\n') {
            if total == 2 * MAX_LINES || line.trim_end_matches('\n').len() > CHUNK {
                return Err(LINES);
            }
            if total >= MAX_LINES {
                if offset - first < LIMIT {
                    return Err(LINES);
                }
                first += trailing.next().ok_or(LINES)?.len();
            }
            offset += line.len();
            total += 1;
            possible += usize::from(marker(line));
        }
        if total - possible > MAX_LINES {
            return Err(LINES);
        }
        Ok(Self {
            needed: total.saturating_sub(MAX_LINES),
            next_row: 0,
        })
    }

    pub(in crate::signals) fn visit(
        &mut self,
        n: Node<'_>,
        source: &str,
    ) -> Result<(), &'static str> {
        if self.needed == 0 || n.kind() != "comment" {
            return Ok(());
        }
        let start = n.start_position();
        if start.row < self.next_row {
            return Ok(());
        }
        // Only the first comment starting on a row can be on its own.
        // This also bounds the total prefix/suffix work on long lines.
        self.next_row = n.end_position().row + 1;
        let block = source.get(n.byte_range()).ok_or(LINES)?;
        if !block.starts_with("/**") || !block.ends_with("*/") {
            return Ok(());
        }
        let begin = n.start_byte().checked_sub(start.column).ok_or(LINES)?;
        let prefix = source.get(begin..n.start_byte()).ok_or(LINES)?;
        let suffix = source
            .get(n.end_byte()..)
            .ok_or(LINES)?
            .split('\n')
            .next()
            .ok_or(LINES)?;
        if prefix.trim_matches([' ', '\t']).is_empty()
            && suffix.trim_matches([' ', '\t']).is_empty()
        {
            let credited = block.lines().filter(|line| marker(line)).count();
            self.needed = self.needed.saturating_sub(credited);
        }
        Ok(())
    }

    pub(in crate::signals) fn complete(&self) -> bool {
        self.needed == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::Scan;

    fn candidate(text: &str) -> bool {
        Documentation::candidate(text, SourceKind::NpmJavaScript).is_ok()
    }

    #[test]
    fn sliding_line_density_uses_every_start_and_exact_half_open_span() {
        // Only the unaligned interval starting on the second line will
        // exceed the density cap when one byte is removed.
        let mut span = "/** comment   */\n".repeat(MAX_LINES);
        let extra = LIMIT - span.len();
        span.insert_str(0, &" ".repeat(extra));
        assert_eq!(span.len(), LIMIT);
        let text = format!("// leading line of padding\n{span}end;\n");
        assert!(candidate(&text));
        span.remove(0);
        assert!(!candidate(&format!(
            "// leading line of padding\n{span}end;\n"
        )));
    }

    #[test]
    fn total_line_limit_and_eligibility_are_independent() {
        let mut block = "/** documented entry */\n".repeat(2 * MAX_LINES);
        assert!(candidate(&block));
        assert!(Documentation::candidate(&block, SourceKind::Ordinary).is_err());
        assert!(Documentation::candidate(&block, SourceKind::WheelPython).is_err());
        block.push('x');
        assert!(!candidate(&block));
        assert!(!candidate(&"/**/\n".repeat(MAX_LINES + 1)));
        assert!(!candidate(&format!(
            "{}\u{2028}",
            "/** documented entry */\n".repeat(MAX_LINES)
        )));
    }

    #[test]
    fn only_whole_comment_nodes_can_satisfy_the_line_budget() {
        let pad = "                  \n".repeat(MAX_LINES - 2);
        for (tail, valid) in [
            ("   /** doc\n    * text\n    */\nrun()", true),
            ("  /** desc */\n  /** desc */\nrun()", true),
            ("x(); /** doc\n * text\n */\nrun()", false),
            ("/** doc\n * text\n */ x();\nrun()", false),
            ("const s = \x60\n/** doc */\n/** doc */\n\x60", false),
            ("/*\n * desc\n * desc\n */", false),
            ("/** first */ /** second */\nnext();\nlast();", false),
        ] {
            let mut scan = Scan::default();
            scan.inspect_npm("entry.mjs", format!("{pad}{tail}").as_bytes());
            assert_eq!(scan.findings.len(), 1, "{tail}");
            let expected = if valid {
                "npm.large-source"
            } else {
                "source.line-limit"
            };
            assert_eq!(scan.findings[0].rule, expected, "{tail}");
        }
    }
}
