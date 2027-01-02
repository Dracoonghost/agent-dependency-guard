#![forbid(unsafe_code)]
mod allow;
mod check;
mod commands;
#[cfg(feature = "mcp")]
mod connect;
mod contribute;
mod demo;
mod diagnostics;
mod git;
#[cfg(feature = "mcp")]
mod hook;
#[cfg(feature = "mcp")]
mod install;
mod installed;
mod locks;
#[cfg(feature = "mcp")]
mod mcp;
mod npm;
mod request;
#[cfg(all(unix, feature = "mcp"))]
mod settings_fs;
#[cfg(feature = "mcp")]
mod setup;
mod shell;
mod ui;
mod workspace;
use adg::{Decision, Policy, Report, bounded, lock::pin, sources::Sources};
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::{
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
#[command(
    version,
    about = "Review dependencies, lockfiles and source locally. Nothing is installed.",
    after_help = "Start offline\n  adg              Discover inputs without changing files\n  adg demo         Try three fictional reviews\n  adg check        Review this directory in the terminal\n  adg ui           Open a private HTML snapshot\n\nCheck exit codes   0 ALLOW   10 REVIEW   11 BLOCK   12 UNKNOWN   2 input error"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
    /// Explicitly selected trusted policy. Never auto-discovered.
    #[arg(long, global = true)]
    policy: Option<PathBuf>,
    /// Explicitly enable a trusted review-only TOML rule pack.
    #[arg(long, global = true)]
    rules: Option<PathBuf>,
    #[arg(long, global = true)]
    json: bool,
    /// Permit public PyPI and OSV lookups for all given names.
    #[arg(long, global = true, conflicts_with = "offline")]
    public: bool,
    /// Forbid network use (default).
    #[arg(long, global = true)]
    offline: bool,
    /// Optional private evidence cache directory.
    #[arg(long, global = true)]
    cache: Option<PathBuf>,
}
#[derive(Subcommand)]
enum Command {
    /// Review recognized top-level inputs, one source file, lock, npm tarball or pure wheel.
    Check {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Match one Python manifest against a trusted directory of local wheels.
        #[arg(long)]
        wheelhouse: Option<PathBuf>,
        /// Independently trusted SRI for one npm .tgz, e.g. sha512-BASE64.
        #[arg(long, conflicts_with = "wheelhouse")]
        integrity: Option<String>,
    },
    /// Open an offline report in the browser. Use --output to save without opening.
    Ui {
        /// Same offline inputs as check. Exit 0 means the snapshot was saved.
        path: Option<PathBuf>,
        /// Match one Python manifest against a trusted directory of local wheels.
        #[arg(long, conflicts_with = "demo", requires = "path")]
        wheelhouse: Option<PathBuf>,
        /// Independently trusted SRI for one npm .tgz, e.g. sha512-BASE64.
        #[arg(long, requires = "path", conflicts_with_all = ["wheelhouse", "demo"])]
        integrity: Option<String>,
        /// Explore three fictional dependency reviews.
        #[arg(long, conflicts_with = "path")]
        demo: bool,
        /// Save as a new .html file instead of opening a browser.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Experimental offline preparation of a separate, inactive Python tree.
    #[cfg(all(unix, feature = "staging"))]
    Stage {
        #[arg(long)]
        vault: PathBuf,
        #[command(subcommand)]
        action: StageAction,
    },
    /// Detect project files offline and suggest commands without changing anything.
    Init {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// List locked versions. Query OSV only with explicit --public.
    Audit { path: Option<PathBuf> },
    /// List embedded threat rules or validate a community pack.
    Rules {
        #[command(subcommand)]
        action: RuleAction,
    },
    /// Run three synthetic ownership checks locally without Python.
    Demo,
    /// Display policy, cache and compiled capabilities for this invocation.
    Status,
    /// Check configuration and exercise the offline scanner.
    Doctor,
    /// Prepare or test a pending community identity mapping.
    Contribute {
        #[command(subcommand)]
        action: contribute::Action,
    },
    /// Review pure wheels together or inspect one source, manifest or npm archive.
    Inspect {
        #[arg(required = true)]
        wheels: Vec<PathBuf>,
        /// Trusted SRI digest for one npm .tgz, e.g. sha512-BASE64.
        #[arg(long)]
        integrity: Option<String>,
    },
    /// Bind a local npm tarball to an exact pin in an existing private cache, without installing.
    CacheNpm {
        name: String,
        version: String,
        archive: PathBuf,
        /// Independently trusted SRI digest for this tarball.
        #[arg(long)]
        integrity: String,
    },
    /// Resolve a numeric requirement against a local wheel directory, without installing.
    Resolve {
        requirement: String,
        #[arg(long)]
        wheelhouse: PathBuf,
        #[arg(long)]
        python: PathBuf,
        #[arg(long)]
        pip_wheel: PathBuf,
    },
    /// Compare two manifests or the working tree against Git HEAD.
    Diff {
        #[arg(long)]
        before: Option<PathBuf>,
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Inspect a Python project, a supported manifest, or exact package pins.
    Scan {
        pins: Vec<String>,
        /// Read local pure wheels for an explicitly selected project.
        #[arg(long)]
        wheelhouse: Option<PathBuf>,
        #[arg(long)]
        requirements: Option<PathBuf>,
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Check a local JSON lock, selected extras and supported target conditions.
    Plan { lock: PathBuf },
    /// Check one exact dependency proposal. Public lookups require an explicit flag.
    Request(request::Package),
    /// Inspect selected dependency inputs from the committed HEAD tree offline.
    Head,
    /// Read Git pre-push records from stdin. BLOCK always stops the push.
    PrePush {
        /// Also stop on REVIEW or UNKNOWN.
        #[arg(long)]
        strict: bool,
    },
    /// Discover clients and preview project-local live MCP and shell hooks.
    #[cfg(feature = "mcp")]
    Setup(setup::Setup),
    /// Preview or apply project agent setup together with Git pre-push protection.
    #[cfg(feature = "mcp")]
    Sync(setup::Setup),
    /// Evaluate one client shell event from stdin without running the command.
    #[cfg(feature = "mcp")]
    Hook {
        #[arg(value_enum)]
        client: connect::Client,
        /// Stop recognized direct installs even after an advisory-only pass.
        #[arg(long)]
        hold: bool,
        /// Ask the public npm or PyPI registry whether a named package exists and
        /// when it was first published. With --offline, use only cached answers.
        #[arg(long)]
        registry: bool,
    },
    /// Serve dynamic package checks (--live) or a fixed snapshot over offline MCP.
    #[cfg(feature = "mcp")]
    Serve {
        #[command(flatten)]
        input: connect::Input,
    },
    /// Print an offline MCP configuration without changing client settings.
    #[cfg(feature = "mcp")]
    Connect {
        #[arg(value_enum)]
        client: connect::Client,
        #[command(flatten)]
        input: connect::Input,
    },
    /// Let the hook pass one package version that ADG holds back. Only a
    /// person can add one, in their own terminal.
    Allow(allow::Allow),
    /// Validate a policy without scanning.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Keep a local list of the npm and PyPI packages that OSV records as malware.
    Malware {
        #[command(subcommand)]
        action: MalwareAction,
    },
    /// List every package that a plain install would bring in, without
    /// installing or downloading any. Asks the registry only with --public.
    Packages {
        /// npm or pypi.
        registry: String,
        /// Packages as the install command names them, such as `express@^5`
        /// or `requests[socks]>=2`.
        #[arg(required = true)]
        specs: Vec<String>,
        /// For pypi: count pre-releases, as pip does with --pre.
        #[arg(long)]
        pre: bool,
    },
}
#[derive(Subcommand)]
enum MalwareAction {
    /// Rebuild the list in --cache from OSV's public export, which needs
    /// --public, or from export archives that are already on disk.
    Update { archives: Vec<PathBuf> },
    /// Show when the list was built and how many packages it names.
    Status,
}
#[derive(Subcommand)]
#[cfg(all(unix, feature = "staging"))]
enum StageAction {
    Review,
    /// Permanently veto a plan in this vault, including outstanding receipts.
    Reject {
        digest: String,
    },
    /// Hand off one approved tree to a separate Linux guest in an isolated test runner.
    #[cfg(feature = "managed")]
    Publish {
        receipt: String,
    },
    Approve {
        digest: String,
    },
    Prepare {
        receipt: String,
    },
    /// Recheck a prepared tree and its evidence without modifying its files.
    Verify {
        receipt: String,
    },
}
#[derive(Subcommand)]
enum RuleAction {
    /// Show the built-in YARA-X and Rust source detection library offline.
    List,
    /// Check a community rule pack and its fixtures without activating it.
    Validate { file: PathBuf },
}
#[derive(Subcommand)]
enum PolicyAction {
    Validate,
}
fn text(path: &std::path::Path) -> Result<String> {
    Ok(String::from_utf8(bounded(path, 256 * 1024)?)?)
}
fn policy_text(path: &std::path::Path) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = path.symlink_metadata()?;
        ensure!(
            m.is_file()
                && m.mode() & 0o022 == 0
                && (m.uid() == 0 || m.uid() == rustix::process::geteuid().as_raw()),
            "unsafe policy file"
        );
    }
    text(path)
}
fn is_project_input(pins: &[String]) -> bool {
    let [value] = pins else { return false };
    let path = std::path::Path::new(value);
    !value.contains("==")
        && (path.is_dir() || adg::project::FILES.iter().any(|name| path.ends_with(name)))
}
fn run(args: Args) -> Result<u8> {
    if matches!(args.command, Command::Allow(_)) {
        ensure!(!args.json && args.rules.is_none(), "plain text only");
        let Command::Allow(allow) = args.command else {
            unreachable!()
        };
        return allow::run(allow, args.policy, args.cache, args.public);
    }
    if let Command::Malware { action } = &args.command {
        let update = match action {
            MalwareAction::Update { archives } => Some(archives.as_slice()),
            MalwareAction::Status => None,
        };
        let cache = args.cache.as_deref();
        return Ok(adg::malware::run(update, cache, args.public, args.json));
    }
    if let Command::Packages {
        registry,
        specs,
        pre,
    } = &args.command
    {
        let cache = args.cache.as_deref();
        return Ok(adg::closure::run(
            registry,
            specs,
            *pre,
            cache,
            args.public,
            args.json,
        ));
    }
    #[cfg(feature = "mcp")]
    let sync = matches!(args.command, Command::Sync(_));
    #[cfg(feature = "mcp")]
    if let Command::Setup(setup) | Command::Sync(setup) = args.command {
        ensure!(!args.public && args.rules.is_none(), "offline setup");
        return setup::run(setup, args.cache, args.policy, args.json, sync);
    }

    #[cfg(feature = "mcp")]
    if let Command::Hook {
        client,
        hold,
        registry,
    } = args.command
    {
        let policy = (|| {
            ensure!(
                !args.public && !args.json && args.rules.is_none(),
                "offline hook"
            );
            let policy = match &args.policy {
                Some(file) => Policy::parse(&policy_text(file)?)?,
                None => Policy::parse(adg::DEFAULT_POLICY)?,
            };
            ensure!(policy.require_advisories, "fresh evidence");
            Ok(policy)
        })();
        let registry = registry.then_some(!args.offline);
        return Ok(hook::run(
            client,
            args.cache.as_deref(),
            hold,
            registry,
            policy,
        ));
    }

    if let Command::Inspect {
        ref wheels,
        ref integrity,
    } = args.command
    {
        let single = wheels.len() == 1
            && wheels[0]
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(check::extra);
        if single {
            ensure!(
                !args.public && args.policy.is_none() && args.rules.is_none(),
                "static inspection only"
            );
            return check::run(
                &wheels[0],
                None,
                args.cache,
                args.json,
                integrity.as_deref(),
            );
        }
        ensure!(integrity.is_none(), "require a tarball");
    }
    if let Command::Check {
        path,
        wheelhouse,
        integrity,
    } = args.command
    {
        ensure!(
            !args.public && args.policy.is_none() && args.rules.is_none(),
            "fixed offline policy"
        );
        return check::run(
            &path,
            wheelhouse.as_deref(),
            args.cache,
            args.json,
            integrity.as_deref(),
        );
    }
    if let Command::Ui {
        path,
        demo,
        output,
        wheelhouse,
        integrity,
    } = args.command
    {
        if args.public
            || args.json
            || args.policy.is_some()
            || args.rules.is_some()
            || (demo && args.cache.is_some())
        {
            eprintln!(
                "The browser report uses the built-in policy offline. Use --output FILE.html or run a CLI scan for other options."
            );
            return Ok(2);
        }
        return ui::run(
            path,
            demo,
            output,
            args.cache,
            wheelhouse,
            integrity.as_deref(),
        );
    }
    #[cfg(all(unix, feature = "staging"))]
    if let Command::Stage { vault, action } = args.command {
        ensure!(
            !args.public && args.cache.is_none() && args.policy.is_none() && args.rules.is_none(),
            "isolated staging"
        );
        let result = match action {
            StageAction::Review => adg::staging::review(&vault),
            StageAction::Reject { digest } => adg::staging::reject(&vault, &digest),
            #[cfg(feature = "managed")]
            StageAction::Publish { receipt } => adg::staging::publish(&vault, &receipt),
            StageAction::Approve { digest } => adg::staging::approve(&vault, &digest),
            StageAction::Verify { receipt } => adg::staging::recheck(&vault, &receipt),
            StageAction::Prepare { receipt } => adg::staging::prepare(&vault, &receipt),
        };
        match result {
            Ok(value) => {
                println!("{}", serde_json::to_string_pretty(&value)?);
                return Ok(0);
            }
            Err(_) => {
                if args.json {
                    println!(r#"{{"error":"staging refused","install_authorized":false}}"#)
                }
                eprintln!(
                    "Staging refused. Check the private vault, lock target, current evidence and receipt. Review again before retrying."
                );
                return Ok(2);
            }
        }
    }
    if let Command::Init { ref path } = args.command {
        ensure!(
            !args.public && args.cache.is_none() && args.policy.is_none() && args.rules.is_none(),
            "discovery only"
        );
        return workspace::init(path, args.json);
    }
    if let Command::Audit { ref path } = args.command {
        ensure!(
            args.policy.is_none() && args.rules.is_none(),
            "advisories only"
        );
        let selected = match path {
            Some(p) => p.clone(),
            None if !args.public => workspace::single_lock()?,
            None => {
                eprintln!(
                    "For public lookups, first review the offline inventory and specify a lock filename."
                );
                anyhow::bail!("explicit path required")
            }
        };
        let result = workspace::audit(&selected, args.public, args.cache, args.json);
        if result.is_err() && !args.json {
            eprintln!(
                "Cannot audit this lock. Run adg init to see formats. Check registry sources, exact versions, supported lock schema and private cache permissions."
            );
            return Ok(2);
        }
        return result;
    }
    if matches!(
        args.command,
        Command::Rules {
            action: RuleAction::List
        }
    ) {
        use adg::signals::library::{RULES, VERSION, counts};
        ensure!(
            !args.public && args.policy.is_none() && args.cache.is_none() && args.rules.is_none(),
            "built-in rules only"
        );
        let (yara, rust) = counts();
        if args.json {
            println!(
                "{}",
                serde_json::json!({"version":VERSION,"match_decision":"REVIEW",
                "yara_x":yara,"rust":rust,"rules":RULES,"network":false,"install_authorized":false})
            );
        } else {
            println!("ADG threat library {VERSION} · {yara} YARA-X · {rust} Rust · REVIEW");
            for rule in RULES {
                println!("{}  {}\n  {}", rule.id, rule.evidence, rule.review);
            }
        }
        return Ok(0);
    }
    if let Command::Rules {
        action: RuleAction::Validate { ref file },
    } = args.command
    {
        ensure!(
            !args.public && args.policy.is_none() && args.cache.is_none() && args.rules.is_none(),
            "offline only"
        );
        let data = adg::bounded(file, 65536)?;
        return match adg::rules::parse(std::str::from_utf8(&data)?) {
            Ok(rules) => {
                if args.json {
                    println!(
                        "{}",
                        serde_json::json!({"valid":true,"rules":rules.len(),"fixtures":2*rules.len(),"activated":false})
                    );
                } else {
                    println!(
                        "PASS   {} review rules, {} fixtures. Active policy unchanged.",
                        rules.len(),
                        2 * rules.len()
                    );
                }
                Ok(0)
            }
            Err(err) => {
                if args.json {
                    println!(
                        "{}",
                        serde_json::json!({"valid":false,"error":err.to_string()})
                    );
                } else {
                    eprintln!("{err}");
                }
                Ok(2)
            }
        };
    }
    if matches!(args.command, Command::Demo | Command::Contribute { .. }) {
        ensure!(
            !args.public && args.policy.is_none() && args.cache.is_none() && args.rules.is_none(),
            "fixed offline configuration"
        );
        if let Command::Contribute { ref action } = args.command {
            return Ok(contribute::run(action, args.json));
        }
        return demo::run(args.json);
    }
    if let Command::Diff {
        ref before,
        ref path,
    } = args.command
    {
        ensure!(
            !args.public && args.policy.is_none() && args.cache.is_none() && args.rules.is_none(),
            "diff is offline"
        );
        if let Ok(code) = adg::project::diff(before.as_deref(), path, args.json) {
            return Ok(code);
        }
        if args.json {
            println!(
                "{}",
                serde_json::json!({"schema_version":1,"scope":"declaration-diff","error":"unsupported or unavailable inputs","install_authorized":false})
            );
        } else {
            eprintln!(
                "Cannot compare these manifests. Use adg diff --before OLD NEW with supported files or directories."
            );
        }
        return Ok(2);
    }
    #[cfg(feature = "mcp")]
    if let Command::Connect { client, input } = args.command {
        ensure!(
            !args.public && args.policy.is_none() && args.rules.is_none(),
            "offline built-in policy"
        );
        return connect::render(client, input, args.cache, args.json);
    }
    #[cfg(feature = "mcp")]
    if let Command::Serve { ref input } = args.command
        && let Some(path) = &input.audit
    {
        ensure!(
            !args.public && !args.json && args.policy.is_none() && args.rules.is_none(),
            "offline advisory scope"
        );
        let (_, mut value) = workspace::review(path, false, args.cache)?;
        value["snapshot"] = true.into();
        return mcp::serve_snapshot(value);
    }
    let custom = args.policy.is_some();
    let mut p = Policy::parse(&match args.policy {
        Some(path) => policy_text(&path)?,
        None => adg::DEFAULT_POLICY.into(),
    })?;
    if let Some(file) = args.rules {
        p.rules = adg::rules::parse(std::str::from_utf8(&bounded(&file, 65536)?)?)?;
    }
    if matches!(args.command, Command::Head | Command::PrePush { .. }) {
        ensure!(!args.public && p.rules.is_empty(), "offline Git review");
        return git::run(
            matches!(args.command, Command::PrePush { .. }),
            matches!(args.command, Command::PrePush { strict: true }),
            &p,
            args.cache,
            args.json,
        );
    }
    if let Command::CacheNpm {
        name,
        version,
        archive,
        integrity,
    } = args.command
    {
        ensure!(
            !args.public && !custom && p.rules.is_empty(),
            "offline npm evidence only"
        );
        let cache = args.cache.as_deref().context("private cache required")?;
        let pin = request::Package {
            ecosystem: "npm".to_owned(),
            name,
            version,
        };
        pin.normalized()?;
        npm::cache::insert(cache, &pin.name, &pin.version, &archive, &integrity)?;
        return request::run(&pin, &p, Some(cache), false, args.json);
    }
    if let Command::Request(ref pkg) = args.command {
        ensure!(
            pkg.ecosystem.eq_ignore_ascii_case("pypi") || (!custom && p.rules.is_empty()),
            "Python policy only"
        );
        return request::run(pkg, &p, args.cache.as_deref(), args.public, args.json);
    }
    if matches!(args.command, Command::Doctor | Command::Status) {
        ensure!(!args.public, "offline diagnostics");
        return diagnostics::run(
            &p,
            custom,
            args.cache,
            matches!(args.command, Command::Doctor),
            args.json,
        );
    }
    if matches!(args.command, Command::Policy { .. }) {
        if args.json {
            println!("{{\"valid\":true}}");
        } else {
            println!("Policy v1 valid");
        }
        return Ok(0);
    }
    let mut report = Report::new(&p, SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs());
    #[cfg(feature = "mcp")]
    if let Command::Serve { ref input } = args.command {
        ensure!(!args.public && !args.json, "stdio requires offline mode");
        if input.live {
            return mcp::serve_live(p, args.cache);
        }
        return mcp::serve(
            input.lock.as_deref().context("lock")?,
            &p,
            report,
            args.cache,
        );
    }
    ensure!(
        !matches!(args.command, Command::Resolve { .. }) || !args.public,
        "local resolution only"
    );
    let mut artifacts = Vec::new();
    let lookup = args.public || args.cache.is_some();
    let sources = Sources::new(args.public, args.cache)?;
    match args.command {
        Command::Resolve {
            requirement,
            wheelhouse,
            python,
            pip_wheel,
        } => {
            report.scope = "local-resolution-only";
            match adg::resolve::review(&requirement, &wheelhouse, &python, &pip_wheel, &mut report) {
                Ok(wheels) => {
                    if lookup {
                        for w in &wheels {
                            if !p.deny.contains(&w.name) {
                                sources.advisory(&w.name, &w.version, &p, &mut report);
                            }
                        }
                    }
                    artifacts = wheels;
                }
                Err(_) => report.finding(
                    Decision::Unknown,
                    "resolver.incomplete",
                    "local wheelhouse",
                    "Could not verify an offline resolution",
                    "Check the trusted Python path, pinned pip wheel, supported requirements and complete local wheel set.",
                ),
            }
        }
        Command::Inspect { wheels, .. } => {
            ensure!(wheels.len() <= 100, "too many files");
            let mut size = 0u64;
            for (i, path) in wheels.iter().enumerate() {
                size = size
                    .saturating_add(path.symlink_metadata().map(|m| m.len()).unwrap_or_default());
                if size > 500 * 1024 * 1024 {
                    report.incomplete("inventory.limit", "request");
                    break;
                }
                match adg::local(path) {
                    Ok(w) => {
                        if lookup && !p.deny.contains(&w.name) {
                            sources.advisory(&w.name, &w.version, &p, &mut report);
                        }
                        if adg::add_wheel(&mut artifacts, w).is_err() {
                            report.incomplete("inventory.limit", "request");
                            break;
                        }
                    }
                    Err(_) => report
                        .incomplete("wheel.invalid-or-unsupported", &format!("input {}", i + 1)),
                }
            }
        }
        Command::Scan {
            ref pins,
            requirements: None,
            project: None,
            ref wheelhouse,
        } if is_project_input(pins) => {
            match adg::project::scan(
                std::path::Path::new(&pins[0]),
                wheelhouse.as_deref(),
                &sources,
                lookup,
                &p,
                &mut report,
            ) {
                Ok(w) => artifacts = w,
                Err(_) => report.finding(
                    Decision::Unknown,
                    "project.unsupported",
                    "project",
                    "Ambiguous, unsupported or invalid manifest or wheelhouse",
                    "Select one supported uv.lock, poetry.lock, requirements.txt or pyproject.toml explicitly.",
                ),
            }
        }
        Command::Scan {
            wheelhouse: Some(_),
            ..
        } => {
            anyhow::bail!("use --wheelhouse with a project path")
        }
        Command::Scan {
            mut pins,
            wheelhouse: None,
            requirements,
            project,
        } => {
            if let Some(path) = requirements {
                pins.extend(
                    text(&path)?
                        .lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.starts_with('#'))
                        .map(String::from),
                );
            }
            if let Some(path) = project {
                let raw = text(&path.join("pyproject.toml"))?;
                let doc: toml::Table = toml::from_str(&raw)?;
                let project = doc.get("project").context("project")?;
                let deps = project
                    .get("dependencies")
                    .and_then(|x| x.as_array())
                    .context("static dependencies")?;
                for dep in deps {
                    pins.push(dep.as_str().context("dependency")?.to_string());
                }
                report.checks.insert(
                    "project".into(),
                    "only project.dependencies, excluding optional, build and group dependencies"
                        .into(),
                );
            }
            // A whole project is better read with `adg scan FILE`.
            ensure!(!pins.is_empty() && pins.len() <= 100, "pin count");
            // Check the entire list before the first public query.
            let parsed = pins
                .iter()
                .map(|s| pin(s.trim()))
                .collect::<Result<Vec<_>>>();
            if let Ok(parsed) = parsed {
                for (n, v) in parsed {
                    if p.deny.contains(&n) {
                        report.finding(
                            Decision::Block,
                            "policy.denied",
                            &n,
                            "denied distribution",
                            "Remove the dependency.",
                        );
                        continue;
                    }
                    sources.advisory(&n, &v, &p, &mut report);
                    if report.decision == Decision::Block {
                        report
                            .checks
                            .insert(format!("artifact:{n}"), "skipped after block".into());
                        continue;
                    }
                    match sources.public(&n, &v, &mut report) {
                        Ok(w) => {
                            if adg::add_wheel(&mut artifacts, w).is_err() {
                                report.incomplete("inventory.limit", "request");
                                break;
                            }
                        }
                        Err(_) => report.incomplete("registry.unavailable-or-unsupported", &n),
                    }
                }
            } else {
                report.incomplete("request.unsupported", "use exact numeric pins only");
            }
        }
        Command::Plan { lock } => match adg::lock::review(&lock, &mut report) {
            Ok(wheels) => {
                artifacts = wheels;
                if lookup {
                    for w in &artifacts {
                        if p.deny.contains(&w.name) {
                            continue;
                        }
                        sources.advisory(&w.name, &w.version, &p, &mut report);
                    }
                }
            }
            Err(_) => report.incomplete("lock.invalid-or-unavailable", "lock"),
        },
        #[cfg(feature = "mcp")]
        Command::Setup(_)
        | Command::Sync(_)
        | Command::Serve { .. }
        | Command::Connect { .. }
        | Command::Hook { .. } => unreachable!(),
        #[cfg(all(unix, feature = "staging"))]
        Command::Stage { .. } => unreachable!(),
        Command::CacheNpm { .. }
        | Command::Request(_)
        | Command::Head
        | Command::PrePush { .. }
        | Command::Ui { .. }
        | Command::Check { .. }
        | Command::Init { .. }
        | Command::Audit { .. }
        | Command::Diff { .. }
        | Command::Rules { .. }
        | Command::Policy { .. }
        | Command::Allow(_)
        | Command::Malware { .. }
        | Command::Packages { .. }
        | Command::Demo
        | Command::Status
        | Command::Doctor
        | Command::Contribute { .. } => unreachable!(),
    }
    report.evaluate(&p, artifacts);
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{}  •  {} wheel(s)  •  inventory only, no installation authorization",
            format!("{:?}", report.decision).to_uppercase(),
            report.wheels.len()
        );
        println!("  {}", report.assessment.summary());
        if let Some(inv) = &report.project {
            println!("  {} · {} declarations", inv.manifest, inv.packages.len());
            for (n, item) in inv.packages.iter().take(30) {
                println!("    {n}{}", item.requirement);
            }
            if inv.packages.len() > 30 {
                println!("    Remaining declarations are available with --json.");
            }
        }
        if let Some(graph) = &report.graph {
            println!("  Review input sha256:{}", graph.input_sha256);
            for (parent, children) in &graph.edges {
                for child in children {
                    println!("  {parent} -> {child}");
                }
            }
        }
        for w in &report.wheels {
            println!("  {}=={}  sha256:{}", w.name, w.version, w.sha256);
        }
        for f in &report.findings {
            println!(
                "  [{}] {} — {}\n    {}",
                f.rule, f.subject, f.evidence, f.remedy
            );
        }
        for (key, status) in &report.checks {
            println!("  {key}: {status}");
        }
    }
    Ok(report.decision.code())
}
fn main() -> ExitCode {
    let args = if std::env::args_os().len() == 1 {
        Args::parse_from(["adg", "init"])
    } else {
        Args::parse()
    };
    let json = args.json;
    #[cfg(feature = "mcp")]
    let json = json && !matches!(args.command, Command::Serve { .. });
    match run(args) {
        Ok(n) => ExitCode::from(n),
        Err(_) => {
            if json {
                println!(
                    "{{\"error\":\"invalid configuration or input\",\"install_authorized\":false}}"
                );
            }
            eprintln!(
                "Invalid configuration or input. Check policy, file permissions, cache and exact pins."
            );
            ExitCode::from(2)
        }
    }
}
