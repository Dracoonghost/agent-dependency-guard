//! A person's exceptions: one package at one exact version that the hook lets
//! pass although ADG holds something against it. Only a person adds one, at a
//! terminal. A malware listing and the project's own policy still apply.
use crate::request::{self, Package};
use adg::{
    Policy,
    sources::{Sources, cache_file},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    io::{ErrorKind, IsTerminal, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// The file of exceptions in the cache folder.
const FILE: &str = "adg-allowed.json";
const MAX: usize = 256 * 1024;
/// What no exception lifts.
pub const NEVER: [&str; 3] = ["advisory.malware", "policy.denied", "import.reserved"];
/// Added to a refusal that an exception would lift.
#[cfg(feature = "mcp")]
pub const HINT: &str = "A developer who accepts it can run adg allow for that package and version in their own terminal.";

#[derive(clap::Args)]
pub struct Allow {
    /// NAME@VERSION, such as left-pad@1.3.0.
    #[arg(required_unless_present = "list")]
    package: Option<String>,
    /// The registry: npm, pypi, or another that `request` takes.
    #[arg(long)]
    ecosystem: Option<String>,
    /// Take an exception back.
    #[arg(long)]
    remove: bool,
    /// Show every exception in the cache.
    #[arg(long, conflicts_with_all = ["package", "ecosystem", "remove"])]
    list: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    schema_version: u8,
    allowed: Vec<Entry>,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Entry {
    ecosystem: String,
    name: String,
    version: String,
    /// The day it was added, in UTC.
    day: String,
}

impl Entry {
    fn is(&self, ecosystem: &str, name: &str, version: &str) -> bool {
        self.ecosystem == ecosystem && self.name == name && self.version == version
    }
}

/// The exceptions that a check works with.
#[derive(Default)]
pub struct Allowed(Vec<Entry>);

impl Allowed {
    pub fn covers(&self, ecosystem: &str, name: &str, version: &str) -> bool {
        self.0.iter().any(|e| e.is(ecosystem, name, version))
    }
}

/// The exceptions in this cache. A file that cannot be read, or that others
/// could have changed, counts as none.
pub fn load(cache: Option<&Path>) -> Allowed {
    Allowed(cache.and_then(|dir| read(dir).ok()).unwrap_or_default())
}

fn read(dir: &Path) -> Result<Vec<Entry>> {
    // The folder must be private.
    Sources::new(false, Some(dir.to_owned()))?;
    let path = dir.join(FILE);
    if matches!(path.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound) {
        return Ok(Vec::new());
    }
    let list: List = serde_json::from_slice(&cache_file(&path, MAX)?)?;
    ensure!(list.schema_version == 1, "unknown format");
    Ok(list.allowed)
}

fn write(dir: &Path, allowed: Vec<Entry>) -> Result<()> {
    let data = serde_json::to_vec_pretty(&List {
        schema_version: 1,
        allowed,
    })?;
    ensure!(data.len() <= MAX, "too many exceptions");
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(&data)?;
    file.persist(dir.join(FILE))?;
    Ok(())
}

/// A person types at this process. Claude Code marks the shells it starts.
fn person() -> bool {
    std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::env::var_os("CLAUDECODE").is_none()
}

fn today() -> Result<String> {
    let at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    Ok(time::OffsetDateTime::from_unix_timestamp(at.try_into()?)?
        .date()
        .to_string())
}

/// Text from a package or an advisory, kept from steering the terminal.
fn shown(value: &serde_json::Value) -> String {
    let text = value.as_str().unwrap_or_default();
    text.chars().filter(|c| !c.is_control()).collect()
}

pub fn run(
    args: Allow,
    policy: Option<PathBuf>,
    cache: Option<PathBuf>,
    public: bool,
) -> Result<u8> {
    let dir = cache.context("name the hook's cache folder with --cache DIR")?;
    let mut allowed = read(&dir).context("cannot use the exceptions in this cache")?;
    if args.list {
        if allowed.is_empty() {
            println!("No exceptions.");
        }
        for e in allowed {
            let (ecosystem, name, version) = (&e.ecosystem, &e.name, &e.version);
            println!("{ecosystem} {name}@{version}  since {}", e.day);
        }
        return Ok(0);
    }
    let spec = args.package.context("write NAME@VERSION")?;
    let (name, version) = spec
        .rsplit_once('@')
        .filter(|(name, version)| !name.is_empty() && !version.is_empty())
        .context("write NAME@VERSION, such as left-pad@1.3.0")?;
    let package = Package {
        ecosystem: args
            .ecosystem
            .context("say which registry: --ecosystem npm or --ecosystem pypi")?,
        name: name.into(),
        version: version.into(),
    };
    let (ecosystem, name) = package.normalized()?;
    let version = &package.version;
    let before = allowed.len();
    allowed.retain(|e| !e.is(ecosystem, &name, version));
    if args.remove {
        if allowed.len() == before {
            eprintln!("There is no such exception.");
            return Ok(2);
        }
        write(&dir, allowed)?;
        println!("Removed. ADG holds back {ecosystem} {name}@{version} again where it did before.");
        return Ok(0);
    }
    if !person() {
        eprintln!(
            "An exception needs a person. Run this in your own terminal, outside the agent. ADG does not take one without a terminal, or where CLAUDECODE is set."
        );
        return Ok(2);
    }
    let policy = match policy {
        Some(file) => Policy::parse(&crate::policy_text(&file)?)?,
        None => Policy::parse(adg::DEFAULT_POLICY)?,
    };
    let (_, report) = request::review(&package, &policy, Some(&dir), public)?;
    println!(
        "{ecosystem} {name}@{version}: ADG says {}.",
        shown(&report["decision"])
    );
    let findings = report["findings"].as_array().context("findings")?;
    for f in findings.iter().take(12) {
        let (rule, evidence) = (shown(&f["rule"]), shown(&f["evidence"]));
        println!("  [{rule}] {evidence}  {}", shown(&f["remedy"]));
    }
    if findings.len() > 12 {
        println!(
            "  and {} more. See them all with adg request.",
            findings.len() - 12
        );
    }
    if findings
        .iter()
        .any(|f| NEVER.iter().any(|rule| f["rule"] == *rule))
    {
        println!(
            "ADG makes no exception here: OSV lists this as malware, or the project's policy forbids it."
        );
        return Ok(11);
    }
    println!(
        "An exception lets the hook pass this exact version in every project that uses this cache, whatever is above, and also when it is new. A later malware listing and the project's policy still stop it."
    );
    print!("Type {spec} to allow it: ");
    std::io::stdout().flush()?;
    let mut typed = String::new();
    std::io::stdin().read_line(&mut typed)?;
    if typed.trim_end() != spec {
        println!("Nothing changed.");
        return Ok(2);
    }
    allowed.push(Entry {
        ecosystem: ecosystem.into(),
        name,
        version: version.clone(),
        day: today()?,
    });
    write(&dir, allowed)?;
    println!(
        "Allowed. Take it back with: adg --cache DIR allow --remove {spec} --ecosystem {}",
        package.ecosystem.to_ascii_lowercase()
    );
    Ok(0)
}

/// Whether a shell command would run `adg allow` or change its file. An agent
/// is refused that. Text that only mentions it passes.
#[cfg(feature = "mcp")]
pub fn attempted(raw: &str) -> bool {
    use crate::{
        commands,
        shell::{self, Join},
    };
    if !touches(raw) {
        return false;
    }
    let Ok(script) = shell::parse(raw) else {
        return true;
    };
    // Some(true) for a command that only prints, outside any group or branch.
    let text = |cmd: &shell::Command| {
        let (words, plain) = commands::strip(&cmd.words)?;
        commands::is_text(words).then_some(plain)
    };
    // What is only printed runs nothing.
    if script
        .commands
        .iter()
        .all(|cmd| text(cmd).is_some() && !cmd.writes)
    {
        return false;
    }
    script.commands.iter().any(|cmd| {
        // Printed text becomes a command when it reaches a program or a file,
        // which a group or a substitution can do from further away.
        let stays = !cmd.writes && cmd.after != Join::Pipe && !script.nested;
        !(stays && text(cmd) == Some(true)) && touches(&format!("{}\n{}", cmd.source, cmd.input))
    })
}

/// The file's name, or the program `adg` with `allow` somewhere after it.
#[cfg(feature = "mcp")]
fn touches(text: &str) -> bool {
    let text = text
        .replace("\\\r\n", "")
        .replace("\\\n", "")
        .replace(['\'', '"', '\\'], "")
        .to_ascii_lowercase();
    if text.contains(FILE) {
        return true;
    }
    let mut adg = false;
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "._-/".contains(c)))
        .any(|word| {
            let base = word.rsplit('/').next().unwrap_or(word);
            if matches!(base, "adg" | "adg.exe") {
                adg = true;
                return false;
            }
            adg && word == "allow"
        })
}
