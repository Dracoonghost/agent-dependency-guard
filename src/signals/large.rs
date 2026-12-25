//! Extra bounds for digest-bound npm JavaScript and TypeScript. Load a
//! single syntax tree in small reads so aliases, scopes and line numbers
//! survive every boundary. A completed scan still requires review.
mod documentation;
mod indicators;
pub(super) use documentation::{Documentation, MAX_LINES};
pub(super) use indicators::Indicators;

use super::{LIMIT, SourceKind};
use std::{collections::VecDeque, time::Duration};

pub(super) const DENSITY: &str = "Syntax tree node limit in a 512 KiB region.";
pub(super) const TOTAL: &str = "Large source total node limit.";
pub(super) const WORK_LIMIT: &str = "Large source parser work limit.";
pub(super) const PACKAGE_TIME: Duration = Duration::from_secs(2);

pub(super) const MAX_BYTES: usize = 4 * LIMIT;
pub(super) const NODES: usize = 100_000;
// Bound work during construction as well as after parsing. The callback
// frequency is parser-specific, so retain independent byte and time caps.
pub(super) const MAX_CALLBACKS: usize = 6_000;

pub(super) fn eligible(kind: SourceKind, size: usize) -> bool {
    matches!(kind, SourceKind::NpmJavaScript | SourceKind::NpmTypeScript) && size <= MAX_BYTES
}

#[derive(Default)]
pub(super) struct Window {
    starts: VecDeque<u32>,
}

impl Window {
    // Preorder yields nondecreasing node starts. The last N starts suffice
    // to check *every* half-open 512 KiB interval, including intervals
    // straddling input reads. Charge parents, tokens and comments too.
    pub(super) fn visit(&mut self, offset: usize) -> Result<(), &'static str> {
        if offset > MAX_BYTES
            || self
                .starts
                .back()
                .is_some_and(|&last| offset < last as usize)
        {
            return Err("Invalid source traversal order.");
        }
        if self.starts.len() == NODES {
            let oldest = self.starts.pop_front().ok_or("Invalid source window.")?;
            if offset - (oldest as usize) < LIMIT {
                return Err(DENSITY);
            }
        }
        self.starts.push_back(offset as u32);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_limits_are_shared_and_cannot_authorize_partial_input() {
        use crate::signals::Scan;
        let input = vec![b' '; LIMIT + 1];
        for (mut scan, expected) in [
            (
                Scan {
                    large_time: PACKAGE_TIME,
                    ..Scan::default()
                },
                "Large source package time limit.",
            ),
            (
                Scan {
                    count: 2048,
                    ..Scan::default()
                },
                "Source member count limit.",
            ),
            (
                Scan {
                    bytes: 16 * 1024 * 1024 - LIMIT,
                    ..Scan::default()
                },
                "Total source byte limit.",
            ),
        ] {
            scan.inspect_npm("test.js", &input);
            assert_eq!(scan.findings.len(), 1);
            assert_eq!(scan.findings[0].decision, crate::Decision::Unknown);
            assert_eq!(scan.findings[0].evidence, expected);
        }
    }

    #[test]
    fn density_across_boundary_and_exact_limit() {
        let mut w = Window::default();
        for _ in 0..NODES {
            w.visit(LIMIT - 1).unwrap();
        }
        assert!(w.visit(LIMIT).is_err());
        let mut w = Window::default();
        for _ in 0..NODES {
            w.visit(0).unwrap();
        }
        w.visit(LIMIT).unwrap();
        assert!(w.visit(LIMIT - 1).is_err());
    }
}
