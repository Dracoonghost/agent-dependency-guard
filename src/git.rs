//! Read pre-push updates and bounded Git objects without checking out a tree.
//! The remote name and URL are deliberately never passed to ADG.
use crate::{check, workspace};
use adg::{Decision, Policy, project};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    rc::Rc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const LIMIT: usize = 8 * 1024 * 1024;

// Only fixed plumbing commands and validated full object IDs reach Git. Close
// the pipe before waiting when a limit is exceeded.
fn git(root: &Path, args: &[&str], max: usize) -> Result<Vec<u8>> {
    let mut child = Command::new("/usr/bin/git")
        .current_dir(root)
        .env_clear()
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "--no-pager",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut bytes = vec![];
    let read = child
        .stdout
        .take()
        .context("pipe")?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes);
    if read.is_err() || bytes.len() > max {
        let _ = child.kill();
    }
    let status = child.wait()?;
    read?;
    ensure!(
        status.success() && bytes.len() <= max,
        "unavailable Git object or limit"
    );
    Ok(bytes)
}

#[cfg(feature = "mcp")]
pub const HOOK: &str = ".git/hooks/pre-push";

#[cfg(all(feature = "mcp", unix))]
pub fn destination(root: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let owner = rustix::process::geteuid().as_raw();
    for path in [root.to_owned(), root.join(".git"), root.join(".git/hooks")] {
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_dir() && meta.uid() == owner && meta.mode() & 0o022 == 0,
            "unsafe Git destination"
        );
    }
    // Unlike object reads, this query must see any system/global hooks manager.
    let status = Command::new("/usr/bin/git")
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .args(["config", "--get", "core.hooksPath"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(status.code() == Some(1), "custom hooks path");
    ensure!(
        git(root, &["rev-parse", "--git-path", "hooks/pre-push"], 4096)?
            == format!("{HOOK}\n").as_bytes(),
        "hook destination"
    );
    let worktrees = git(root, &["worktree", "list", "--porcelain", "-z"], 65536)?;
    ensure!(
        worktrees
            .split(|b| *b == 0)
            .filter(|s| s.starts_with(b"worktree "))
            .count()
            == 1,
        "shared hooks"
    );
    ensure!(
        git(root, &["rev-parse", "--is-inside-work-tree"], 64)? == b"true\n",
        "work tree"
    );
    Ok(())
}

#[cfg(all(feature = "mcp", not(unix)))]
pub fn destination(_: &Path) -> Result<()> {
    anyhow::bail!("Unix hooks only")
}

fn oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// The local name can be a revision expression. Only the destination is a ref.
fn valid_destination(name: &[u8]) -> bool {
    name.starts_with(b"refs/")
        && !name.ends_with(b".")
        && !name.iter().any(|c| b"~^:?*[\\".contains(c))
        && !name.windows(2).any(|w| w == b".." || w == b"@{")
        && name
            .split(|b| *b == b'/')
            .all(|part| !part.is_empty() && !part.starts_with(b".") && !part.ends_with(b".lock"))
}

fn updates(input: &[u8]) -> Result<Vec<(String, Option<String>)>> {
    ensure!(input.len() <= 65536, "ref stream");
    let mut refs = vec![];
    let mut destinations = BTreeSet::new();
    let mut width = None;
    for (i, line) in input.split_inclusive(|b| *b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\n").context("incomplete ref record")?;
        let mut fields = line.split(|b| *b == b' ');
        let mut next = || -> Result<&[u8]> {
            let f = fields.next().context("field")?;
            ensure!(
                !f.is_empty() && f.iter().all(|b| *b > 32 && *b != 127),
                "ref stream"
            );
            Ok(f)
        };
        let local = next()?;
        let head = std::str::from_utf8(next()?)?;
        let remote = next()?;
        ensure!(
            valid_destination(remote) && destinations.insert(remote),
            "invalid or duplicate destination"
        );
        let base = std::str::from_utf8(next()?)?;
        ensure!(
            i < 24
                && fields.next().is_none()
                && oid(head)
                && oid(base)
                && head.len() == base.len()
                && *width.get_or_insert(head.len()) == head.len()
                && (local == b"(delete)") == head.bytes().all(|b| b == b'0')
                && (head.bytes().any(|b| b != b'0') || base.bytes().any(|b| b != b'0')),
            "ref update"
        );
        if head.bytes().any(|b| b != b'0') {
            refs.push((
                head.into(),
                base.bytes().any(|b| b != b'0').then(|| base.to_owned()),
            ));
        }
    }
    Ok(refs)
}

#[derive(PartialEq)]
struct Entry {
    mode: String,
    id: String,
}
impl Entry {
    fn regular(&self) -> bool {
        matches!(self.mode.as_str(), "100644" | "100755")
    }
}
type Tree = BTreeMap<String, Entry>;

// A committed spelling may be the canonical input on a case-insensitive
// checkout. Scan it as that input, but report ambiguous names separately.
fn selected_name(name: &str) -> Option<String> {
    if check::selected(name) {
        return Some(name.into());
    }
    let lower = name.to_ascii_lowercase();
    if check::selected(&lower) {
        return Some(lower);
    }
    workspace::LOCKS
        .iter()
        .find_map(|(f, _)| f.eq_ignore_ascii_case(name).then(|| (*f).into()))
}

fn tree(id: &str) -> Result<Tree> {
    ensure!(oid(id), "invalid object");
    let raw = git(
        Path::new("."),
        &[
            "ls-tree",
            "-r",
            "-z",
            "--full-tree",
            &format!("{id}^{{tree}}"),
        ],
        LIMIT,
    )?;
    let mut entries = Tree::new();
    for record in raw.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let (header, path) = std::str::from_utf8(record)?
            .split_once('\t')
            .context("tree path")?;
        let mut parts = header.split(' ');
        let mode = parts.next().context("mode")?;
        let kind = parts.next().context("type")?;
        let id = parts.next().context("id")?;
        ensure!(
            oid(id)
                && parts.next().is_none()
                && matches!(kind, "blob" | "commit")
                && path.len() <= 2048,
            "tree entry"
        );
        if kind == "commit" || selected_name(leaf(path)).is_some() {
            ensure!(
                entries.len() < 1024
                    && entries
                        .insert(
                            path.into(),
                            Entry {
                                mode: mode.into(),
                                id: id.into()
                            }
                        )
                        .is_none(),
                "tree limit"
            );
        }
    }
    Ok(entries)
}
fn leaf(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or("")
}
fn display(s: &str) -> String {
    s.chars().flat_map(char::escape_default).collect()
}

#[derive(Default)]
struct Budget {
    total: usize,
    files: usize,
    exhausted: bool,
    blobs: BTreeMap<String, Rc<[u8]>>,
}
impl Budget {
    fn blob(&mut self, entry: &Entry) -> Result<Rc<[u8]>> {
        ensure!(entry.regular(), "unsupported mode");
        if let Some(bytes) = self.blobs.get(&entry.id) {
            return Ok(bytes.clone());
        }
        let size = git(Path::new("."), &["cat-file", "-s", &entry.id], 32)?;
        let len = std::str::from_utf8(&size)?.trim().parse::<usize>()?;
        if len > LIMIT || self.total + len > 4 * LIMIT {
            self.exhausted = true;
            anyhow::bail!("blob limit");
        }
        self.total += len;
        let data = git(Path::new("."), &["cat-file", "blob", &entry.id], len)?;
        ensure!(data.len() == len, "short blob");
        let data = Rc::<[u8]>::from(data);
        self.blobs.insert(entry.id.clone(), data.clone());
        Ok(data)
    }
}

struct Review<'a> {
    engine: check::Offline<'a>,
    budget: Budget,
    decision: Decision,
    findings: Vec<Value>,
    omitted: usize,
    inputs: Vec<Value>,
    tips: Vec<Value>,
}

fn versions(name: &str, bytes: &[u8]) -> Result<BTreeSet<(String, String)>> {
    if name == "package.json" {
        crate::npm::declarations(bytes)
    } else if project::FILES.contains(&name) {
        Ok(project::Inventory::parse(name, bytes)?
            .packages
            .into_iter()
            .flat_map(|(n, item)| {
                let mut named: Vec<_> = item.others.keys().map(|v| format!("=={v}")).collect();
                named.push(item.requirement);
                named.into_iter().map(move |version| (n.clone(), version))
            })
            .collect())
    } else if workspace::LOCKS.iter().any(|(f, _)| *f == name) {
        workspace::parse(name, bytes)
    } else {
        Ok(BTreeSet::new())
    }
}

impl Review<'_> {
    fn finding(&mut self, path: &str, f: Value) {
        let value = json!({"tip":self.tips.len(),"file":display(path),"finding":f});
        if self.findings.len() < 100 {
            self.findings.push(value);
        } else {
            self.omitted += 1;
            self.decision = self.decision.max(Decision::Unknown);
            if f["decision"] == "BLOCK"
                && let Some(row) = self
                    .findings
                    .iter_mut()
                    .rev()
                    .find(|v| v["finding"]["decision"] != "BLOCK")
            {
                *row = value;
            }
        }
    }
    fn issue(&mut self, path: &str, rule: &str, d: Decision) {
        self.decision = self.decision.max(d);
        self.finding(path,json!({"rule":rule,"decision":d,"remedy":"Review this input and provide complete local evidence."}));
    }
    fn inspect(
        &mut self,
        path: &str,
        entry: &Entry,
        prior: Option<&Entry>,
        tip: &Tree,
    ) -> Result<()> {
        let selected = selected_name(leaf(path)).context("selected name")?;
        let name = selected.as_str();
        let data = self.budget.blob(entry)?;
        let changed = prior != Some(entry);
        let compare = name == "package.json"
            || project::FILES.contains(&name)
            || workspace::LOCKS.iter().any(|(f, _)| *f == name);
        let mut old = None;
        let mut file_status = Decision::Allow;
        if name != leaf(path) {
            file_status = Decision::Unknown;
            self.issue(path, "git.ambiguous-path", Decision::Unknown);
        }
        if changed
            && compare
            && let Some(prev) = prior.filter(|p| p.regular())
        {
            match self.budget.blob(prev) {
                Ok(bytes) => old = Some(bytes),
                Err(_) => {
                    file_status = Decision::Unknown;
                    self.issue(path, "git.baseline-unreadable", Decision::Unknown);
                }
            }
        }
        let before = if changed {
            old.as_deref()
        } else {
            Some(data.as_ref())
        };
        let (decision, mut row) = self.engine.review(name, &data, before, None)?;
        self.decision = self.decision.max(decision);
        for item in row["findings"].as_array_mut().context("report")?.drain(..) {
            self.finding(path, item);
        }
        let pins: BTreeSet<(String, String)> = serde_json::from_value(row["versions"].take())?;
        if name == "package.json" {
            let dir = path.strip_suffix(leaf(path)).unwrap_or("");
            let sibling = |k: &str| tip.get(&format!("{dir}{k}")).filter(|e| e.regular());
            if let Some(lock) =
                sibling("npm-shrinkwrap.json").or_else(|| sibling("package-lock.json"))
            {
                let matched = self
                    .budget
                    .blob(lock)
                    .and_then(|bytes| crate::npm::matches_root(&data, &bytes));
                if !matches!(matched, Ok(true)) {
                    file_status = Decision::Unknown;
                    self.issue(path, "npm.root-unverified", Decision::Unknown);
                }
            } else if !pins.is_empty() {
                let alternate = ["yarn.lock", "pnpm-lock.yaml"]
                    .into_iter()
                    .find_map(|k| sibling(k).map(|e| (k, e)));
                let rule = if let Some((k, entry)) = alternate {
                    let versions = self
                        .budget
                        .blob(entry)
                        .and_then(|b| workspace::parse(k, &b));
                    let verified = versions.is_ok_and(|versions| {
                        pins.iter().all(|(n, v)| {
                            crate::request::release(v) && versions.contains(&(n.clone(), v.clone()))
                        })
                    });
                    (!verified).then_some("npm.root-unverified")
                } else {
                    Some("npm.lock-unavailable")
                };
                if let Some(rule) = rule {
                    file_status = Decision::Unknown;
                    self.issue(path, rule, Decision::Unknown);
                }
            }
        }
        let previous = if let Some(bytes) = old {
            versions(name, &bytes).unwrap_or_else(|_| {
                file_status = Decision::Unknown;
                self.issue(path, "git.baseline-invalid", Decision::Unknown);
                BTreeSet::new()
            })
        } else {
            BTreeSet::new()
        };
        let introduced = if changed {
            pins.difference(&previous).collect::<Vec<_>>()
        } else {
            vec![]
        };
        let removed = previous.difference(&pins).collect::<Vec<_>>();
        self.inputs.push(json!({"tip":self.tips.len(),"file":display(path),"changed":changed,"decision":decision.max(file_status),"scope":row["scope"],"assessment":row["assessment"],
            "sha256":adg::digest(&data),"versions":pins.len(),"introduced_count":introduced.len(),"introduced":introduced.iter().take(25).collect::<Vec<_>>(),
            "removed_count":removed.len(),"removed":removed.iter().take(25).collect::<Vec<_>>() }));
        Ok(())
    }
    fn compare(&mut self, head: &str, base: Option<&str>) -> Result<()> {
        let tip = tree(head)?;
        let prior = base.and_then(|id| tree(id).ok());
        self.tips.push(json!({"head":head,"base":base,"comparison":if prior.is_some(){"remote-object"}else{"full-tip-only"},"selected":tip.len()}));
        if base.is_some() && prior.is_none() {
            self.issue("baseline", "git.base-unavailable", Decision::Unknown);
        }
        let previous = prior.unwrap_or_default();
        for (path, entry) in &tip {
            if self.budget.files >= 128 {
                self.budget.exhausted = true;
                self.issue(path, "git.file-limit", Decision::Unknown);
                break;
            }
            self.budget.files += 1;
            if !entry.regular() {
                self.issue(path, "git.symlink-or-submodule", Decision::Unknown);
            } else if self.inspect(path, entry, previous.get(path), &tip).is_err() {
                self.issue(path, "git.unreadable-or-unsupported", Decision::Unknown);
            }
        }
        for path in previous.keys().filter(|p| !tip.contains_key(*p)) {
            self.issue(path, "git.removed-dependency-input", Decision::Review);
        }
        Ok(())
    }
}

pub fn run(
    hook: bool,
    strict: bool,
    policy: &Policy,
    cache: Option<PathBuf>,
    as_json: bool,
) -> Result<u8> {
    // Bound the entire command including stdin and a stuck Git subprocess.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(90));
        eprintln!("ADG could not complete the Git review within 90 seconds. Push stopped.");
        std::process::exit(2)
    });
    let refs = if hook {
        let mut input = vec![];
        std::io::stdin().take(65537).read_to_end(&mut input)?;
        updates(&input)?
    } else {
        let head = git(
            Path::new("."),
            &["rev-parse", "--verify", "HEAD^{commit}"],
            128,
        )?;
        vec![(std::str::from_utf8(&head)?.trim().to_owned(), None)]
    };
    if !refs.is_empty() {
        let length =
            match git(Path::new("."), &["rev-parse", "--show-object-format"], 16)?.as_slice() {
                b"sha1\n" => 40,
                b"sha256\n" => 64,
                _ => anyhow::bail!("unsupported repository format"),
            };
        ensure!(
            refs.iter().all(|(head, _)| head.len() == length),
            "object length"
        );
    }
    ensure!(policy.require_advisories, "mandatory advisory evidence");
    adg::sources::Sources::new(false, cache.clone())?;
    let engine = check::Offline {
        policy,
        cache,
        now: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    };
    let mut r = Review {
        engine,
        budget: Budget::default(),
        decision: Decision::Allow,
        findings: vec![],
        omitted: 0,
        inputs: vec![],
        tips: vec![],
    };
    for (head, base) in &refs {
        r.compare(head, base.as_deref())?;
    }
    // A structural limit can hide an entire later input. Do not turn
    // exhaustion of the scanner's budget into an ordinary policy warning.
    let stop = r.budget.exhausted
        || r.decision == Decision::Block
        || strict && r.decision != Decision::Allow;
    if as_json {
        println!(
            "{}",
            json!({"decision":r.decision,"network":false,"install_authorized":false,"scope":"selected-tip-inputs",
            "strict":strict,"budget_exhausted":r.budget.exhausted,"stopped":hook && stop,"tips":r.tips,"inputs":r.inputs,"findings":r.findings,"omitted":r.omitted})
        );
    } else {
        for (i, tip) in r.tips.iter().enumerate() {
            eprintln!(
                "ADG tip {} · {} · {}",
                i + 1,
                &tip["head"].as_str().unwrap_or("")[..12],
                tip["comparison"].as_str().unwrap_or("")
            );
        }
        for row in &r.inputs {
            if row["changed"] == true {
                eprintln!(
                    "  [{}] {}  +{} / -{} versions",
                    row["tip"],
                    row["file"].as_str().unwrap_or(""),
                    row["introduced_count"],
                    row["removed_count"]
                );
                for pin in row["introduced"].as_array().into_iter().flatten().take(5) {
                    eprintln!(
                        "    + {} {}",
                        pin[0].as_str().unwrap_or(""),
                        pin[1].as_str().unwrap_or("")
                    );
                }
            }
        }
        for v in &r.findings {
            let f = &v["finding"];
            let get = |k: &str| f[k].as_str().unwrap_or("");
            eprintln!(
                "  [{}] {} {} [{}] {} {} {}",
                v["tip"],
                v["file"].as_str().unwrap_or(""),
                get("decision"),
                get("rule"),
                get("subject"),
                get("evidence"),
                get("remedy")
            );
        }
        if r.budget.exhausted {
            eprintln!(
                "Git review budget exhausted. Reduce the number or size of inputs and retry."
            );
        }
        if r.inputs.is_empty() {
            eprintln!("No supported regular inputs reviewed. No project clearance.");
        }
        eprintln!(
            "ADG {} · {} inputs · {} omitted · {}",
            format!("{:?}", r.decision).to_uppercase(),
            r.inputs.len(),
            r.omitted,
            if !hook {
                "tip review only"
            } else if stop {
                "push stopped"
            } else if r.decision == Decision::Allow {
                "selected inputs only"
            } else {
                "warning only, evidence needs review"
            }
        );
    }
    Ok(if hook {
        u8::from(stop)
    } else {
        r.decision.code()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_handles_both_object_formats_and_deletions() {
        for len in [40, 64] {
            let new = "a".repeat(len);
            let zero = "0".repeat(len);
            let records = format!(
                "HEAD {new} refs/heads/test {zero}\n(delete) {zero} refs/heads/other {new}\n"
            );
            assert_eq!(updates(records.as_bytes()).unwrap(), vec![(new, None)]);
        }
        assert!(updates(b"").unwrap().is_empty());
    }

    #[test]
    fn malformed_or_excessive_updates_are_rejected_as_a_unit() {
        let head = "a".repeat(40);
        let good = format!("HEAD {head} refs/heads/branch {head}\n");
        for bad in [
            good.repeat(25),
            format!("{good}invalid"),
            good.replace('a', "\0"),
            good.replace(' ', "  "),
            good.replace(&head, &"0".repeat(40)),
        ] {
            assert!(updates(bad.as_bytes()).is_err());
        }
    }
}
