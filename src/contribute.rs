//! Validate candidate ownership data without fetching URLs or changing policy.
use adg::{
    Decision, Policy, Report,
    wheel::{Wheel, identifier, valid_version},
};
use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum Action {
    /// Create a pending TOML example without overwriting an existing file.
    Init {
        file: PathBuf,
        #[arg(long)]
        shared: bool,
    },
    /// Check TOML files together against the built-in reservations.
    Validate {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Match one proposal to an existing local wheel. Never downloads.
        #[arg(long)]
        wheel: Option<PathBuf>,
    },
}
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Ownership {
    Exclusive,
    Shared,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    schema_version: u8,
    registry: String,
    distribution: String,
    namespace: String,
    ownership: Ownership,
    review: String,
    contributor: String,
    project_url: String,
    source_url: String,
    version: String,
    wheel_sha256: String,
    allow_module: String,
    block_module: String,
}
fn valid_module(s: &str) -> bool {
    s.len() <= 128 && s == s.to_ascii_lowercase() && s.split('.').all(identifier)
}
fn descendant(module: &str, root: &str) -> bool {
    module
        .strip_prefix(root)
        .is_some_and(|tail| tail.starts_with('.'))
}
impl Entry {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1 && self.registry == "pypi" && self.review == "pending",
            "Use schema_version 1, registry pypi and review pending."
        );
        ensure!(
            adg::canonical(&self.distribution).is_ok_and(|n| n == self.distribution),
            "Use a canonical lowercase distribution name."
        );
        ensure!(
            valid_module(&self.namespace)
                && valid_module(&self.allow_module)
                && valid_module(&self.block_module),
            "Use lowercase dotted Python identifiers."
        );
        ensure!(
            self.project_url == format!("https://pypi.org/project/{}/", self.distribution),
            "Project URL must match the canonical PyPI project."
        );
        let source =
            reqwest::Url::parse(&self.source_url).context("Provide a valid source URL.")?;
        ensure!(
            self.source_url.len() <= 512
                && source.scheme() == "https"
                && source
                    .domain()
                    .is_some_and(|d| d.contains('.') && d != "pypi.org")
                && source.path().len() > 1
                && source.username().is_empty()
                && source.password().is_none()
                && source.query().is_none()
                && source.fragment().is_none()
                && !self.source_url.contains(char::is_whitespace),
            "Use a separate HTTPS source link without credentials, query or fragment."
        );
        ensure!(
            (1..=64).contains(&self.contributor.len())
                && self
                    .contributor
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
            "Use a public contributor handle."
        );
        ensure!(
            valid_version(&self.version)
                && self.wheel_sha256.len() == 64
                && self
                    .wheel_sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "Provide a numeric release and lowercase SHA-256."
        );
        let root = &self.namespace;
        match self.ownership {
            Ownership::Exclusive => ensure!(
                (&self.allow_module == root || descendant(&self.allow_module, root))
                    && (&self.block_module == root || descendant(&self.block_module, root)),
                "Both exclusive test modules must be within the claimed namespace."
            ),
            Ownership::Shared => ensure!(
                !root.contains('.')
                    && descendant(&self.allow_module, root)
                    && self.block_module == *root,
                "Shared entries need a top-level root, an allowed child and a blocked root."
            ),
        }
        Ok(())
    }
    fn cases(&self, p: &Policy) -> Result<()> {
        // Model an inventory only. No submitted files or executable fixtures are loaded.
        let inventory = |name: &str, module: &str| Wheel {
            name: name.into(),
            version: self.version.clone(),
            filename: "synthetic".into(),
            sha256: String::new(),
            imports: BTreeSet::from([module.into()]),
            files: BTreeSet::from([format!("{}.py", module.replace('.', "/"))]),
            declared: BTreeSet::new(),
            shared: BTreeSet::new(),
            requires: vec![],
            extras: BTreeSet::new(),
            requires_python: None,
            signals: Default::default(),
            concerns: BTreeSet::new(),
            compiled_files: 0,
            fork: false,
        };
        let other = if self.distribution == "adg-test-peer" {
            "adg-test-alternate"
        } else {
            "adg-test-peer"
        };
        let mut positive = vec![inventory(&self.distribution, &self.allow_module)];
        if self.ownership == Ownership::Shared {
            let sibling = format!("{}.adg_peer", self.namespace);
            positive.push(inventory(
                other,
                &if sibling == self.allow_module {
                    format!("{}.adg_alt", self.namespace)
                } else {
                    sibling
                },
            ));
        }
        let mut pass = Report::new(p, 0);
        pass.evaluate(p, positive);
        ensure!(
            pass.decision == Decision::Allow,
            "Allowed fixture did not pass. Check other reservations and similar distribution names."
        );
        let mut fail = Report::new(p, 0);
        fail.evaluate(p, vec![inventory(other, &self.block_module)]);
        let expected = match self.ownership {
            Ownership::Exclusive => "import.reserved",
            Ownership::Shared => "import.shared-root",
        };
        ensure!(
            fail.decision == Decision::Block && fail.findings.iter().any(|f| f.rule == expected),
            "Negative fixture did not trigger the expected ownership rule."
        );
        Ok(())
    }
}
fn collect(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = vec![];
    for path in paths {
        if path.symlink_metadata()?.is_dir() {
            for file in fs::read_dir(path)? {
                let f = file?.path();
                if f.extension().is_some_and(|s| s == "toml") {
                    files.push(f);
                }
                ensure!(files.len() <= 256, "Maximum 256 entries.");
            }
        } else {
            files.push(path.clone());
        }
    }
    ensure!(
        (1..=256).contains(&files.len()),
        "Select 1 to 256 TOML files."
    );
    files.sort();
    Ok(files)
}
fn read(path: &Path) -> Result<Entry> {
    let bytes = adg::bounded(path, 16384).context("Use a regular file under 16 KiB.")?;
    let s = std::str::from_utf8(&bytes).context("Use UTF-8 TOML.")?;
    let e: Entry = toml::from_str(s).map_err(|err: toml::de::Error| {
        let line = err
            .span()
            .map(|s| {
                bytes[..s.start.min(bytes.len())]
                    .iter()
                    .filter(|b| **b == b'\n')
                    .count()
                    + 1
            })
            .unwrap_or(1);
        anyhow::anyhow!(
            "Invalid TOML or schema near line {line}. Compare fields with adg contribute init."
        )
    })?;
    e.validate()?;
    Ok(e)
}
fn validate(paths: &[PathBuf], wheel: Option<&Path>) -> Result<usize> {
    let files = collect(paths)?;
    let mut policy = Policy::parse(adg::DEFAULT_POLICY)?;
    policy.require_advisories = false;
    let mut entries = Vec::new();
    let mut shared = BTreeSet::new();
    for (i, path) in files.iter().enumerate() {
        let e = read(path).with_context(|| format!("Entry {}", i + 1))?;
        let root = e.namespace.clone();
        match e.ownership {
            Ownership::Exclusive => ensure!(
                policy.owners.insert(root, e.distribution.clone()).is_none(),
                "Duplicate exclusive namespace or built-in reservation in entry {}.",
                i + 1
            ),
            Ownership::Shared => {
                ensure!(
                    shared.insert((root.clone(), e.distribution.clone())),
                    "Duplicate shared provider in entry {}.",
                    i + 1
                );
                policy.shared.insert(root);
            }
        }
        entries.push(e);
    }
    // Reuse all active policy constraints, including parent/child conflicts.
    let policy = Policy::parse(&toml::to_string(&policy)?).map_err(|_| {
        anyhow::anyhow!("Overlapping namespace claims or policy capacity exceeded.")
    })?;
    for (i, e) in entries.iter().enumerate() {
        e.cases(&policy)
            .with_context(|| format!("Entry {}", i + 1))?;
    }
    if let Some(path) = wheel {
        ensure!(entries.len() == 1, "Use --wheel with one proposal.");
        let e = &entries[0];
        let w = adg::local(path)
            .map_err(|_| anyhow::anyhow!("Unreadable or unsupported local wheel."))?;
        ensure!(
            w.name == e.distribution && w.version == e.version,
            "Wheel name or version differs from the proposal."
        );
        ensure!(
            w.sha256 == e.wheel_sha256,
            "Wheel SHA-256 differs from the proposal."
        );
        let module = e.allow_module.replace('.', "/");
        ensure!(
            w.files.contains(&format!("{module}.py"))
                || w.files.contains(&format!("{module}/__init__.py")),
            "Expected Python module absent from wheel."
        );
        let mut report = Report::new(&policy, 0);
        report.evaluate(&policy, vec![w]);
        ensure!(
            report.decision == Decision::Allow,
            "Inventory needs review. Inspect the wheel separately."
        );
    }
    Ok(entries.len())
}
pub fn run(action: &Action, json: bool) -> u8 {
    let result = (|| -> Result<usize> {
        match action {
            Action::Init { file, shared } => {
                let template = if *shared {
                    include_str!("../examples/shared.toml")
                } else {
                    include_str!("../examples/identity.toml")
                };
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(file)
                    .context("Choose a new file in an existing directory.")?
                    .write_all(template.as_bytes())?;
                Ok(0)
            }
            Action::Validate { paths, wheel } => validate(paths, wheel.as_deref()),
        }
    })();
    match result {
        Ok(count) => {
            let matched = matches!(action, Action::Validate { wheel: Some(_), .. });
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok":true,"validated":count,"local_wheel_matched":matched,"fixtures":2*count,"evidence_verified":false,"activated":false})
                );
            } else if count == 0 {
                println!(
                    "Created a fictional template. Replace the sample values, then run adg contribute validate FILE."
                );
            } else {
                if matched {
                    println!("PASS   Local wheel identity, digest and module match.");
                }
                println!(
                    "PASS   {count} candidate(s), {} ownership tests\nEvidence still needs independent review. Active policy unchanged.",
                    2 * count
                );
            }
            0
        }
        Err(e) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok":false,"error":format!("{e:#}"),"activated":false})
                );
            } else {
                eprintln!("Contribution error: {e:#}");
            }
            2
        }
    }
}
