#![forbid(unsafe_code)]
//! Read-only Python wheel review. A report is never an installation credential.
mod archive;
pub mod assessment;
pub use assessment::Assessment;
pub mod closure;
pub mod lock;
pub mod malware;
pub mod markers;
pub mod project;
pub mod registry;
mod requirements;
pub mod resolve;
pub mod rules;
pub mod signals;
pub mod sources;
#[cfg(all(unix, feature = "staging"))]
pub mod staging;
pub mod wheel;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};
use wheel::Wheel;

pub fn hex_bytes(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(2 * b.len());
    for x in b {
        write!(s, "{x:02x}").expect("String write");
    }
    s
}
pub fn digest(b: &[u8]) -> String {
    hex_bytes(&Sha256::digest(b))
}
pub fn bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    ensure!(path.symlink_metadata()?.is_file(), "regular file required");
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        std::fs::File::from(open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= max as u64,
        "regular bounded file required"
    );
    let mut b = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut b)?;
    ensure!(b.len() <= max, "size limit");
    Ok(b)
}
pub fn local(path: &Path) -> Result<Wheel> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("filename")?;
    wheel::parse(name, &bounded(path, wheel::max_bytes(name))?)
}
pub fn canonical(s: &str) -> Result<String> {
    ensure!(
        !s.is_empty()
            && s.len() <= 128
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric(),
        "bad name"
    );
    let mut out = String::new();
    for c in s.bytes() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase() as char)
        } else {
            ensure!(b"-_.".contains(&c), "bad name");
            if !out.ends_with('-') {
                out.push('-');
            }
        }
    }
    Ok(out)
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema_version: u8,
    pub require_advisories: bool,
    pub max_age_seconds: u64,
    pub owners: BTreeMap<String, String>,
    pub shared: BTreeSet<String>,
    #[serde(default)]
    pub deny: BTreeSet<String>,
    #[serde(skip_deserializing, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<rules::Rule>,
}
impl Policy {
    pub fn similar_owners(&self, name: &str) -> BTreeSet<&str> {
        self.owners
            .values()
            .map(String::as_str)
            .filter(|n| similar(name, n))
            .collect()
    }

    pub fn owner_of(&self, module: &str) -> Option<&str> {
        let folded = module.to_ascii_lowercase();
        let mut part = folded.as_str();
        loop {
            if let Some(owner) = self.owners.get(part) {
                return Some(owner);
            }
            part = part.rsplit_once('.')?.0;
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let p: Self = toml::from_str(s)?;
        ensure!(
            p.schema_version == 1
                && (1..=86400).contains(&p.max_age_seconds)
                && p.owners.len() <= 256
                && p.shared.len() <= 256,
            "policy limits"
        );
        for k in p.owners.keys().chain(&p.shared) {
            ensure!(
                k.len() <= 128
                    && *k == k.to_ascii_lowercase()
                    && k.split('.').all(wheel::identifier),
                "invalid namespace"
            );
        }
        for n in p.owners.values().chain(&p.deny) {
            ensure!(canonical(n)? == *n, "expected canonical name");
        }
        for k in p.owners.keys() {
            ensure!(
                !p.shared.iter().any(|s| within(s, k))
                    && !p.owners.keys().any(|o| o != k && within(k, o)),
                "overlapping namespaces"
            );
        }
        Ok(p)
    }
}
pub const DEFAULT_POLICY: &str = include_str!("../examples/default.toml");
#[derive(Clone, Copy, Serialize, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "UPPERCASE")]
pub enum Decision {
    Allow,
    Review,
    Unknown,
    Block,
}
impl Decision {
    pub fn code(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Review => 10,
            Self::Unknown => 12,
            Self::Block => 11,
        }
    }
}
#[derive(Serialize, Debug)]
pub struct Finding {
    pub rule: &'static str,
    pub decision: Decision,
    pub subject: String,
    pub evidence: String,
    pub remedy: &'static str,
}
#[derive(Serialize, Debug)]
pub struct Report {
    pub schema_version: u8,
    pub scanner: &'static str,
    pub scope: &'static str,
    pub evaluated_at: u64,
    pub policy_sha256: String,
    pub decision: Decision,
    pub assessment: Assessment,
    pub findings: Vec<Finding>,
    pub wheels: Vec<Wheel>,
    pub checks: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<project::Inventory>,
    pub graph: Option<lock::Graph>,
    pub install_authorized: bool,
}
fn within(name: &str, parent: &str) -> bool {
    name == parent
        || name
            .strip_prefix(parent)
            .is_some_and(|s| s.starts_with('.'))
}
fn similar(a: &str, b: &str) -> bool {
    if !a.is_ascii()
        || !b.is_ascii()
        || a == b
        || a.len().abs_diff(b.len()) > 1
        || a.len().min(b.len()) < 4
    {
        return false;
    }
    let (a, b) = if a.len() > b.len() { (b, a) } else { (a, b) };
    let i = a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count();
    if a.len() != b.len() {
        return a[i..] == b[i + 1..];
    }
    a[i + 1..] == b[i + 1..]
        || (i + 1 < a.len()
            && a.as_bytes()[i] == b.as_bytes()[i + 1]
            && a.as_bytes()[i + 1] == b.as_bytes()[i]
            && a[i + 2..] == b[i + 2..])
}
impl Report {
    pub fn new(p: &Policy, now: u64) -> Self {
        Self {
            schema_version: 1,
            scanner: env!("CARGO_PKG_VERSION"),
            scope: "wheel-inventory-only",
            evaluated_at: now,
            policy_sha256: digest(&serde_json::to_vec(p).expect("serializable policy")),
            decision: Decision::Allow,
            assessment: Assessment::default(),
            findings: vec![],
            wheels: vec![],
            checks: BTreeMap::from([
                ("target-compatibility".into(), "not-checked".into()),
                ("publisher-provenance".into(), "not-checked".into()),
                ("static-malware-analysis".into(), "not-checked".into()),
            ]),
            project: None,
            graph: None,
            install_authorized: false,
        }
    }
    pub fn finding(
        &mut self,
        d: Decision,
        rule: &'static str,
        subject: &str,
        evidence: &str,
        remedy: &'static str,
    ) {
        self.assessment.finding(rule, d);
        self.decision = self.decision.max(d);
        let finding = || Finding {
            rule,
            decision: d,
            subject: subject.into(),
            evidence: evidence.chars().take(512).collect(),
            remedy,
        };
        if self.findings.len() < 500 {
            self.findings.push(finding());
        } else {
            // Keep evidence for a hard decision even after a long list of gaps.
            if d == Decision::Block
                && let Some(slot) = self
                    .findings
                    .iter_mut()
                    .rev()
                    .find(|f| f.decision != Decision::Block)
            {
                *slot = finding();
            }
            self.checks
                .insert("findings".into(), "truncated at 500".into());
            // This limit affects the display. Each finding already contributed
            // to the right evidence category, even on advisory-only requests.
            self.assessment.findings_truncated = true;
            self.decision = self.decision.max(Decision::Unknown);
        }
    }
    pub fn incomplete(&mut self, rule: &'static str, subject: &str) {
        self.finding(
            Decision::Unknown,
            rule,
            subject,
            "check incomplete",
            "Supply supported inputs and fresh evidence, then retry.",
        )
    }
    pub fn review_spelling(&mut self, name: &str, policy: &Policy) {
        for official in policy.similar_owners(name) {
            self.finding(
                Decision::Review,
                "name.similar",
                name,
                &format!("Spelling resembles the configured owner {official}."),
                "Confirm the intended distribution with its maintainer before installing.",
            );
        }
    }
    pub fn evaluate(&mut self, p: &Policy, mut wheels: Vec<Wheel>) {
        use Decision::*;
        if wheels.is_empty() {
            self.incomplete("inventory.empty", "request");
            return;
        }
        wheels.sort_by(|a, b| a.filename.cmp(&b.filename));
        if !p.rules.is_empty() {
            self.checks.insert(
                "community-rules".into(),
                format!("{} enabled", p.rules.len()),
            );
        }
        self.checks.insert(
            "static-malware-analysis".into(),
            "bounded source indicators and embedded YARA-X signatures".into(),
        );
        let compiled: usize = wheels.iter().map(|w| w.compiled_files).sum();
        if compiled > 0 {
            let s = if compiled == 1 { "" } else { "s" };
            self.checks.insert(
                "compiled-code".into(),
                format!("{compiled} compiled file{s}: signature scan only, code not reviewed"),
            );
        }
        let mut files = BTreeMap::new();
        let mut names = BTreeSet::new();
        let mut roots: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut modules = BTreeMap::new();
        for w in &wheels {
            self.assessment.scanned(w.signals.signatures);
            for rule in &p.rules {
                rule.evaluate(w, self);
            }
            let n = &w.name;
            if !w.fork && !names.insert(n) {
                self.finding(
                    Block,
                    "identity.duplicate",
                    n,
                    "duplicate distribution",
                    "Select one exact artifact.",
                );
            }
            if p.deny.contains(n) {
                self.finding(
                    Block,
                    "policy.denied",
                    n,
                    "denied distribution",
                    "Remove the dependency.",
                );
            }
            if let std::collections::btree_map::Entry::Vacant(e) =
                self.checks.entry(format!("advisories:{n}=={}", w.version))
            {
                e.insert("not-checked".into());
                if p.require_advisories {
                    self.incomplete("advisory.missing", n);
                }
            }
            if !self
                .project
                .as_ref()
                .is_some_and(|inv| inv.packages.contains_key(n))
            {
                self.review_spelling(n, p);
            }
            for signal in &w.signals.findings {
                self.finding(
                    signal.decision,
                    signal.rule,
                    &format!("{}!{}", w.filename, signal.subject),
                    &signal.evidence,
                    signal.remedy,
                );
            }
            for reason in &w.concerns {
                self.incomplete("layout.unsupported", reason);
            }
            // A fork takes the place of the first version, never a place beside it.
            for f in w.files.iter().filter(|_| !w.fork) {
                if let Some(prev) = files.insert(f.to_ascii_lowercase(), n) {
                    self.finding(
                        Block,
                        "file.collision",
                        n,
                        &format!("{f} also provided by {prev}"),
                        "Remove overlapping files.",
                    );
                }
            }
            for module in &w.imports {
                let root = module.split('.').next().unwrap_or_default();
                roots
                    .entry(root.to_ascii_lowercase())
                    .or_default()
                    .insert(n.clone());
                if let Some(owner) = p.owner_of(module)
                    && owner != n
                {
                    self.finding(
                        Block,
                        "import.reserved",
                        n,
                        &format!("{module} reserved for {owner}"),
                        "Remove the unexpected provider or verify ownership independently.",
                    );
                }
            }
            for path in w.files.iter().filter(|_| !w.fork) {
                if let Some(m) = path.strip_suffix(".py") {
                    let written = m.strip_suffix("/__init__").unwrap_or(m).replace('/', ".");
                    let key = written.to_ascii_lowercase();
                    // One distribution can hold `Cython` and `cython.py`, which
                    // Python reads as two modules.
                    if let Some((other, first)) = modules.insert(key.clone(), (n, written.clone()))
                        && (other != n || first == written)
                    {
                        self.finding(
                            Block,
                            "import.collision",
                            n,
                            &format!("{key} overlaps {other}"),
                            "Select one module provider.",
                        );
                    }
                    if p.shared.contains(&key) {
                        self.finding(
                            Block,
                            "import.shared-root",
                            n,
                            path,
                            "Keep the shared namespace free of exclusive modules.",
                        );
                    }
                }
            }
            for claim in &w.declared {
                if !w.imports.iter().any(|i| within(i, claim)) {
                    self.finding(
                        Review,
                        "import.declaration",
                        n,
                        claim,
                        "Verify the declaration against the wheel inventory.",
                    );
                }
            }
            for claim in &w.shared {
                if w.declared.contains(claim) || !w.imports.iter().any(|m| within(m, claim)) {
                    self.finding(
                        Review,
                        "import.namespace",
                        n,
                        claim,
                        "Verify namespace declarations.",
                    );
                }
            }
        }
        for (path, provider) in &files {
            if let Some(other) = path
                .match_indices('/')
                .find_map(|(i, _)| files.get(&path[..i]))
            {
                self.finding(
                    Block,
                    "file.directory-collision",
                    provider,
                    &format!("{path} needs a directory occupied by a file from {other}"),
                    "Remove conflicting package paths.",
                );
            }
        }
        for (key, owner) in &p.owners {
            let mut part = key.as_str();
            while let Some((prefix, _)) = part.rsplit_once('.') {
                if let Some((provider, _)) = modules.get(prefix)
                    && *provider != owner
                {
                    self.finding(
                        Block,
                        "import.parent",
                        provider,
                        key,
                        "Remove the exclusive parent of a protected namespace.",
                    );
                }
                part = prefix;
            }
        }
        for (key, owners) in roots {
            if owners.len() > 1 && !p.shared.contains(&key) {
                self.finding(
                    Review,
                    "import.multiple",
                    &key,
                    "undeclared shared ownership",
                    "Confirm an intentional shared namespace.",
                );
            }
        }
        for w in &wheels {
            for module in &w.imports {
                let mut parent = module.as_str();
                while let Some((prefix, _)) = parent.rsplit_once('.') {
                    if let Some((owner, _)) = modules.get(&prefix.to_ascii_lowercase())
                        && **owner != w.name
                    {
                        self.finding(
                            Block,
                            "import.shadow",
                            &w.name,
                            module,
                            "Remove overlapping package trees.",
                        );
                        break;
                    }
                    parent = prefix;
                }
            }
        }
        self.wheels = wheels;
    }
}

pub fn add_wheel(wheels: &mut Vec<Wheel>, w: Wheel) -> Result<()> {
    let entries = wheels.iter().map(|item| item.files.len()).sum::<usize>() + w.files.len();
    ensure!(
        entries <= 250_000 && wheels.len() < 1000,
        "inventory capacity"
    );
    wheels.push(w);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalization() {
        assert_eq!(canonical("My._-Lib").unwrap(), "my-lib");
        for s in ["", "-p", "x/", "a\nb", "π"] {
            assert!(canonical(s).is_err());
        }
    }
    #[test]
    fn resemblance() {
        for s in ["opena", "openia", "openaii", "openei"] {
            assert!(similar(s, "openai"));
        }
        assert!(!similar("openai", "openai"));
    }
    #[test]
    fn precedence() {
        let mut r = Report::new(&Policy::parse(DEFAULT_POLICY).unwrap(), 1);
        r.incomplete("bad", "input");
        r.finding(Decision::Block, "deny", "x", "", "");
        r.incomplete("bad", "input");
        assert_eq!(r.decision.code(), 11);
    }
}
