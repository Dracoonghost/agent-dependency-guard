//! Embedded first-party signatures. Only the scanner binary supplies rule text.
use super::{Scan, library};
use crate::Decision;
use std::{cell::RefCell, sync::LazyLock, time::Duration};
use yara_x::{Compiler, Rules, ScanError, Scanner};

const SOURCE: &str = include_str!("builtin.yar");
static RULES: LazyLock<Option<Rules>> = LazyLock::new(|| {
    let mut compiler = Compiler::new();
    compiler.enable_includes(false);
    compiler.add_source(SOURCE).ok()?;
    let rules = compiler.build();
    // Fail closed on catalog drift even if the current input has no matches.
    if rules.iter().count() != library::counts().0
        || !rules
            .iter()
            .all(|r| library::signature(r.identifier()).is_some())
    {
        return None;
    }
    Some(rules)
});
const MAX_MATCHES: usize = 64;
const PART: usize = 16 << 20;
const OVERLAP: usize = 64 << 10;
const BUDGET: Duration = Duration::from_secs(1);

fn new_scanner() -> Option<Scanner<'static>> {
    let mut scanner = Scanner::new(RULES.as_ref()?);
    // Keep in sync with the position-list fallback in the proximity rules.
    scanner
        .set_timeout(BUDGET)
        .max_matches_per_pattern(MAX_MATCHES);
    Some(scanner)
}

thread_local! {
    // Each thread reuses its own scanner. No per-input compilation or scan of host paths.
    static SCANNER: RefCell<Option<Scanner<'static>>> = RefCell::new(new_scanner());
}

// The YARA-X 1.21 timeout counts global ticks. A 1-second timeout can
// therefore interrupt even a millisecond scan at an epoch boundary. Retry
// once on a fresh scanner only for an early timeout. Both attempts together
// must finish within the original wall-clock budget to accept any result.
fn bounded<T>(
    mut attempt: impl FnMut(bool) -> Result<T, ScanError>,
    elapsed: impl Fn() -> Duration,
) -> Option<T> {
    let complete = match attempt(false) {
        Err(ScanError::Timeout) if elapsed() < Duration::from_millis(100) => attempt(true).ok()?,
        other => other.ok()?,
    };
    (elapsed() < BUDGET).then_some(complete)
}

// A short standalone JS/TS input consisting only of one plain block
// comment has no executable syntax. Do not link DNS references in one
// sentence to credentials and encoding in separate prose. No exemption
// for mixed files, package members, data, uncertain syntax or saturation.
fn prose(data: &[u8]) -> bool {
    data.len() <= 4096
        && data
            .trim_ascii()
            .strip_prefix(b"/*")
            .and_then(|v| v.strip_suffix(b"*/"))
            .is_some_and(|body| {
                body.iter().all(|c| {
                    c.is_ascii_alphanumeric() || c.is_ascii_whitespace() || b"._-/:,".contains(c)
                })
            })
}

fn separated(rule: &yara_x::Rule<'_, '_>, data: &[u8]) -> bool {
    let stops: Vec<_> = data
        .windows(2)
        .enumerate()
        .filter_map(|(i, w)| (w[0] == b'.' && w[1].is_ascii_whitespace()).then_some(i))
        .collect();
    if stops.is_empty() {
        return false;
    }
    let mut groups = vec![0u8; stops.len() + 1];
    let mut seen = 0;
    for pattern in rule.patterns() {
        let name = pattern.identifier();
        let group = if name.starts_with("$dns") {
            1
        } else if name.starts_with("$encode") {
            2
        } else if name.starts_with("$key") {
            4
        } else {
            return false;
        };
        for (i, m) in pattern.matches().enumerate() {
            if i + 1 >= MAX_MATCHES {
                return false;
            }
            let segment = stops.partition_point(|&offset| offset < m.range().start);
            groups[segment] |= group;
            seen |= group;
        }
    }
    seen == 7 && groups.iter().all(|&g| g & 1 == 0 || g == 1)
}

fn matches(data: &[u8]) -> Option<Vec<&'static library::Rule>> {
    scan_bytes(data, false).map(|(rules, _)| rules)
}

fn scan_bytes(data: &[u8], comment: bool) -> Option<(Vec<&'static library::Rule>, bool)> {
    SCANNER.with(|cell| {
        let mut slot = cell.try_borrow_mut().ok()?;
        let started = std::time::Instant::now();
        bounded(
            |retry| {
                if retry {
                    *slot = new_scanner();
                }
                let Some(scanner) = slot.as_mut() else {
                    return Ok(None);
                };
                let found = scanner.scan(data)?;
                let mut informational = false;
                let mut rules = Vec::new();
                for rule in found.matching_rules() {
                    let Some(catalog) = library::signature(rule.identifier()) else {
                        return Ok(None);
                    };
                    if comment && catalog.id == "yara.dns-collection" && separated(&rule, data) {
                        informational = true;
                    }
                    rules.push(catalog);
                }
                Ok(Some((rules, informational)))
            },
            || started.elapsed(),
        )?
    })
}

pub fn signature_self_test() -> bool {
    matches(b"setup_bun.js bun_environment.js")
        .is_some_and(|rules| rules.len() == 1 && rules[0].id == "yara.bun-bootstrap")
        && matches(b"setup_bun.js").is_some_and(|rules| rules.is_empty())
}

/// Scan a large file a part at a time. The parts overlap, so words that
/// stand near each other are still seen together.
fn scan_parts(data: &[u8]) -> Option<(Vec<&'static library::Rule>, bool)> {
    let mut rules: Vec<&'static library::Rule> = Vec::new();
    let mut at = 0;
    loop {
        let end = data.len().min(at + PART);
        for rule in scan_bytes(&data[at..end], false)?.0 {
            if !rules.iter().any(|seen| seen.id == rule.id) {
                rules.push(rule);
            }
        }
        if end == data.len() {
            return Some((rules, false));
        }
        at = end - OVERLAP;
    }
}

impl Scan {
    /// Scan a validated, bounded member once even if it is opaque to the source parsers.
    pub fn signature(&mut self, path: &str, bytes: &[u8]) {
        self.scan_member(path, bytes, false, false);
    }

    /// A compiled file. A large one is scanned in overlapping parts.
    pub(crate) fn signature_program(&mut self, path: &str, bytes: &[u8]) {
        self.scan_member(path, bytes, false, true);
    }

    /// Single source inputs only. Always scan the original bytes, including comments.
    pub fn inspect_standalone(&mut self, path: &str, bytes: &[u8]) {
        if path
            .rsplit_once('.')
            .is_some_and(|(_, ext)| matches!(ext, "js" | "ts" | "mjs" | "cjs" | "mts" | "cts"))
            && prose(bytes)
        {
            self.inspect(path, bytes);
            self.scan_member(path, bytes, self.findings.is_empty(), false);
        } else {
            self.signature(path, bytes);
            self.inspect(path, bytes);
        }
    }

    fn scan_member(&mut self, path: &str, bytes: &[u8], comment: bool, parts: bool) {
        if bytes.is_empty() || self.signatures.incomplete {
            return;
        }
        let scanned = if bytes.len() <= PART {
            scan_bytes(bytes, comment)
        } else {
            parts.then(|| scan_parts(bytes)).flatten()
        };
        if let Some((rules, informational)) = scanned {
            self.signatures.files_scanned += 1;
            self.signatures.files_matched += usize::from(!rules.is_empty());
            if informational && rules.len() == 1 {
                self.signatures.separated_dns_comments += 1;
                return;
            }
            for rule in rules {
                self.add(Decision::Review, rule.id, path, rule.evidence, rule.review);
            }
        } else {
            self.signatures.incomplete = true;
            self.gap_reason(
                path,
                "yara.incomplete",
                "Signature scan failed or exceeded its budget.",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compiled_pack_and_scanner_reset() {
        let probes = [
            ("yara.credential-bundle", ".npmrc .pypirc", "webhook.site/"),
            (
                "yara.ci-runner-workflow",
                "GH_TOKEN .github/workflows/",
                "/actions/runners/registration-token",
            ),
            (
                "yara.encoded-loader",
                "FromBase64String Assembly]::Load",
                "DownloadData",
            ),
            (
                "yara.platform-scripts",
                "child_process process.platform win32 linux 'fixture.bat'",
                "'fixture.sh'",
            ),
            ("yara.bun-bootstrap", "setup_bun.js", "bun_environment.js"),
            (
                "yara.dns-collection",
                ".npmrc .ssh/id_example b32encode",
                "getaddrinfo",
            ),
            (
                "yara.runner-memory",
                "Runner.Worker /proc/ /maps base64",
                "/mem",
            ),
            (
                "yara.manifest-cleanup",
                "package.json .unlink __filename child_process",
                ".rename",
            ),
            (
                "yara.assistant-collection",
                "claude gemini child_process .npmrc",
                ".electrum",
            ),
            (
                "yara.wallet-interceptor",
                "window.ethereum eth_sendTransaction XMLHttpRequest.prototype.open = example",
                "window.fetch=example",
            ),
            (
                "yara.scanner-collection",
                "GITHUB_TOKEN AWS_SECRET_ACCESS_KEY child_process /git/blobs",
                "trufflehog",
            ),
            (
                "yara.publish-mutation",
                "npm publish registry.npmjs.org _authToken package.json writeFile",
                "scripts.preinstall",
            ),
        ];
        let mut seen = std::collections::BTreeSet::new();
        assert_eq!(probes.len(), library::counts().0);
        for (id, control, marker) in probes {
            assert!(seen.insert(id));
            let positive = format!("{control} {marker}");
            let matched = matches(positive.as_bytes()).unwrap();
            assert_eq!(matched.len(), 1, "{id}");
            assert_eq!(matched[0].id, id);
            assert!(matches(control.as_bytes()).unwrap().is_empty(), "{id}");
            assert!(matches(marker.as_bytes()).unwrap().is_empty(), "{id}");
        }
    }
    #[test]
    fn platform_markers_are_local_and_saturation_keeps_review() {
        let unrelated = format!(
            "child_process {} process.platform win32 linux 'fixture.bat' 'fixture.sh'",
            " ".repeat(8192)
        );
        assert!(matches(unrelated.as_bytes()).unwrap().is_empty());
        let saturated = format!("{} {unrelated} child_process", "child_process ".repeat(64));
        assert_eq!(
            matches(saturated.as_bytes()).unwrap()[0].id,
            "yara.platform-scripts"
        );
    }
    #[test]
    fn large_bundles_need_related_operations() {
        let pad = " ".repeat(16384);
        let cleanup = format!(
            "__filename child_process {pad} .rename {}",
            "package.json .unlink ".repeat(70)
        );
        let publish = format!(
            "scripts.preinstall registry.npmjs.org _authToken package.json writeFile {pad} npm publish"
        );
        for (separated, local, id) in [
            (cleanup, "__filename", "yara.manifest-cleanup"),
            (publish, "scripts.preinstall", "yara.publish-mutation"),
        ] {
            assert!(matches(separated.as_bytes()).unwrap().is_empty());
            let saturated = format!("{separated} {pad} {}", format!("{local} ").repeat(70));
            assert_eq!(matches(saturated.as_bytes()).unwrap()[0].id, id);
        }
    }
    #[test]
    fn early_timeout_needs_a_complete_scan_within_budget() {
        use std::cell::Cell;
        for (early, finish, completes, expected, attempts) in [
            (1, 11, true, Some(7), 2),
            (1, 10, false, None, 2),
            (2, 1001, true, None, 2),
            (100, 110, true, None, 1),
            (1000, 1010, false, None, 1),
        ] {
            let count = Cell::new(0);
            let result = bounded(
                |retry| {
                    count.set(count.get() + 1);
                    if retry && completes {
                        Ok(7)
                    } else {
                        Err(ScanError::Timeout)
                    }
                },
                || Duration::from_millis(if count.get() == 1 { early } else { finish }),
            );
            assert_eq!(result, expected);
            assert_eq!(count.get(), attempts);
        }
        assert_eq!(bounded(|_| Ok(7), || BUDGET), None);
    }
    #[test]
    fn failed_signature_check_is_a_gap() {
        let mut scan = Scan::default();
        scan.signature("large", &vec![0; 16 * 1024 * 1024 + 1]);
        assert!(scan.signatures.incomplete);
        assert_eq!(scan.findings[0].decision, Decision::Unknown);
    }
}
