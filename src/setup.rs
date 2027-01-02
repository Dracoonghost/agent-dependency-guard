//! Create project-local client settings on explicit request. No client executables are launched.
use crate::connect::{Client, literal};
use crate::git::{self, HOOK};
#[cfg(unix)]
use crate::settings_fs::{create, remove, state};
use anyhow::{Context, Result, ensure};
use serde_json::json;
#[cfg(not(unix))]
use std::io::{ErrorKind, Write};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(clap::Args)]
pub struct Setup {
    /// Omit to discover installed clients. Supply one or more names to select explicitly.
    #[arg(value_enum, conflicts_with = "all")]
    clients: Vec<Client>,
    /// Configure every supported client in this project.
    #[arg(long)]
    all: bool,
    /// Write settings. Without this flag only preview the change.
    #[arg(long)]
    apply: bool,
    /// Check selected settings and cache directory without writing. Does not test a live client.
    #[arg(long, conflicts_with_all = ["apply", "remove"])]
    verify: bool,
    /// Remove unchanged generated files. Repeat the original options.
    #[arg(long)]
    remove: bool,
    /// Stop all recognized direct installs, including pins with clean evidence.
    #[arg(long)]
    hold: bool,
    /// Let the hook ask the public npm or PyPI registry whether a named package
    /// exists and when it was first published. Off unless given.
    #[arg(long, conflicts_with = "git_only")]
    registry: bool,
    /// Include Git pre-push in the same plan. Always on for sync.
    #[arg(long)]
    git: bool,
    /// Configure only Git protection, without agent or MCP files.
    #[arg(long,conflicts_with_all=["clients","all","hold"])]
    git_only: bool,
    /// Stop pushes on REVIEW and UNKNOWN as well as BLOCK. Implies --git.
    #[arg(long)]
    strict: bool,
    /// Trusted project root. Generated settings include absolute paths.
    #[arg(long, default_value = ".")]
    project: PathBuf,
}

const CLIENTS: [Client; 5] = [
    Client::Codex,
    Client::Claude,
    Client::Cursor,
    Client::Kiro,
    Client::Gemini,
];

fn detected(c: Client, dir: &Path) -> bool {
    let (name, app) = match c {
        Client::Codex => ("codex", "Codex"),
        Client::Claude => ("claude", "Claude Code"),
        Client::Cursor => ("cursor", "Cursor"),
        Client::Kiro => ("kiro-cli", "Kiro"),
        Client::Gemini => ("gemini", "Gemini CLI"),
    };
    let marker = format!(".{}", name.trim_end_matches("-cli"));
    let installed = std::env::var_os("PATH").is_some_and(|search| {
        std::env::split_paths(&search)
            .filter(|p| p.is_absolute())
            .any(|p| p.join(name).is_file())
    });
    installed
        || dir.join(&marker).is_dir()
        || std::env::var_os("HOME").is_some_and(|h| PathBuf::from(h).join(marker).is_dir())
        || (cfg!(target_os = "macos")
            && (Path::new("/Applications")
                .join(format!("{app}.app"))
                .is_dir()
                || (c == Client::Codex
                    && Path::new(
                        "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex",
                    )
                    .is_file())))
}

type Files = BTreeMap<&'static str, String>;

fn settings(
    client: Client,
    exe: &str,
    cache: &str,
    policy: Option<&str>,
    hold: bool,
    registry: bool,
) -> Result<Files> {
    let mut files = Files::new();
    let mut args = vec!["serve", "--live", "--offline", "--cache", cache];
    if let Some(path) = policy {
        args.extend(["--policy", path]);
    }
    let mut server = json!({"command":exe,"args":args});
    if client == Client::Claude {
        server["type"] = "stdio".into()
    }
    let mut mcp = json!({"mcpServers":{"adg":server}});
    let mode = if hold { " --hold" } else { "" };
    let name = format!("{client:?}").to_lowercase();
    let policy_arg = policy
        .map(|p| format!(" --policy '{p}'"))
        .unwrap_or_default();
    let reach = if registry { "--registry" } else { "--offline" };
    let cmd = format!("'{exe}' hook {name} {reach} --cache '{cache}'{policy_arg}{mode}");
    // Normalize missing/failed executables to the clients' blocking exit status.
    let cmd = format!("{cmd} || exit 2");
    let event = json!({"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":cmd}]}]}});
    let pretty = |value: &serde_json::Value| serde_json::to_string_pretty(value).map(|s| s + "\n");
    match client {
        Client::Codex => {
            files.insert(
                ".codex/config.toml",
                toml::to_string_pretty(&json!({"mcp_servers":{"adg":server}}))?,
            );
            files.insert(".codex/hooks.json", pretty(&event)?);
        }
        Client::Claude => {
            files.insert(".mcp.json", pretty(&mcp)?);
            files.insert(".claude/settings.local.json", pretty(&event)?);
        }
        Client::Cursor => {
            files.insert(".cursor/mcp.json", pretty(&mcp)?);
            files.insert(
                ".cursor/hooks.json",
                pretty(&json!({"version":1,"hooks":{"beforeShellExecution":[
                    {"command":cmd,"failClosed":true}
                ]}}))?,
            );
        }
        Client::Kiro => {
            files.insert(".kiro/settings/mcp.json", pretty(&mcp)?);
            files.insert(".kiro/hooks/adg.json",pretty(&json!({"version":"v1","hooks":[
                {"name":"ADG dependency review","trigger":"PreToolUse","matcher":"shell","action":{"type":"command","command":cmd}}
            ]}))?);
        }
        Client::Gemini => {
            mcp["hooks"] = json!({"BeforeTool":[{"matcher":"^run_shell_command$","hooks":[
                {"name":"adg","type":"command","command":cmd}
            ]}]});
            files.insert(".gemini/settings.json", pretty(&mcp)?);
        }
    }
    Ok(files)
}

#[cfg(not(unix))]
// Reject symlinked client directories. Never open an existing file for writing.
fn state(root: &Path, name: &str, expected: &str) -> Result<&'static str> {
    let mut p = root.to_owned();
    for part in Path::new(name).components() {
        p.push(part);
        match p.symlink_metadata() {
            Ok(m) if p == root.join(name) => {
                return Ok(
                    if m.is_file()
                        && adg::bounded(&p, 1024 * 1024).is_ok_and(|v| v == expected.as_bytes())
                    {
                        "matches"
                    } else {
                        "conflict"
                    },
                );
            }
            Ok(m) if m.is_dir() => (),
            Ok(_) => return Ok("conflict"),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok("missing"),
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("settings path")
}

#[cfg(not(unix))]
fn create(root: &Path, name: &str, content: &str) -> Result<()> {
    ensure!(state(root, name, content)? == "missing", "changed settings");
    let path = root.join(name);
    let parent = path.parent().context("parent")?;
    fs::create_dir_all(parent)?;
    ensure!(state(root, name, content)? == "missing", "changed settings");
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(content.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn remove(root: &Path, name: &str, content: &str) -> Result<()> {
    ensure!(state(root, name, content)? == "matches", "changed settings");
    fs::remove_file(root.join(name))?;
    Ok(())
}

pub fn run(
    setup: Setup,
    cache: Option<PathBuf>,
    policy: Option<PathBuf>,
    as_json: bool,
    sync: bool,
) -> Result<u8> {
    ensure!(setup.project.symlink_metadata()?.is_dir(), "project");
    let root = setup.project.canonicalize()?;
    ensure!(
        !root
            .to_str()
            .context("project")?
            .chars()
            .any(char::is_control),
        "project path"
    );
    let use_git = sync || setup.git || setup.git_only || setup.strict;
    if use_git && git::destination(&root).is_err() {
        eprintln!(
            "Git setup requires a trusted, unshared repository root with a normal .git/hooks directory and no custom core.hooksPath. Keep existing hook managers and invoke adg pre-push explicitly from your wrapper."
        );
        return Ok(2);
    }
    let selected = CLIENTS
        .into_iter()
        .filter(|_| !setup.git_only)
        .filter(|c| {
            setup.all
                || setup.clients.contains(c)
                || (setup.clients.is_empty() && detected(*c, &root))
        })
        .collect::<Vec<_>>();
    if selected.is_empty() && !use_git {
        eprintln!("No supported clients detected. Specify a client, for example adg setup codex.");
        return Ok(2);
    }
    let exe = literal(&std::env::current_exe()?)?;
    ensure!(
        !Path::new(&exe).starts_with(&root),
        "keep scanner outside project"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(&exe)?;
        ensure!(
            m.mode() & 0o022 == 0
                && (m.uid() == 0 || m.uid() == rustix::process::geteuid().as_raw()),
            "unsafe scanner"
        );
    }
    let path = match cache {
        Some(p) => p,
        None => PathBuf::from(std::env::var_os("HOME").context("HOME")?).join(".adg-cache"),
    };
    ensure!(path.is_absolute(), "absolute cache required");
    let parent = path.parent().context("parent")?.canonicalize()?;
    let cache = parent.join(path.file_name().context("directory")?);
    ensure!(
        !cache.starts_with(&root),
        "private cache must be outside project"
    );
    ensure!(!cache.is_symlink(), "cache symlink");
    let cache_present = !setup.remove && cache.try_exists()?;
    if cache_present {
        adg::sources::Sources::new(false, Some(cache.clone()))?;
    }
    let dir = cache.to_str().context("cache")?;
    let policy = if let Some(file) = policy {
        let path = literal(&file)?;
        ensure!(
            !Path::new(&path).starts_with(&root) && file.symlink_metadata()?.is_file(),
            "external policy required"
        );
        ensure!(
            adg::Policy::parse(&crate::policy_text(&file)?)?.require_advisories,
            "mandatory evidence"
        );
        Some(path)
    } else {
        None
    };
    for s in [exe.as_str(), dir].into_iter().chain(policy.as_deref()) {
        ensure!(
            !s.chars().any(|c| c.is_control()
                || matches!(c, '\'' | '$' | '%' | '{' | '}' | '\u{0060}' | '\\' | '"')),
            "unsupported path"
        );
    }
    let mut plan = Files::new();
    let mut clients = Vec::new();
    for c in selected {
        clients.push(format!("{c:?}").to_lowercase());
        plan.extend(settings(
            c,
            &exe,
            dir,
            policy.as_deref(),
            setup.hold,
            setup.registry,
        )?);
    }
    if use_git {
        let policy_arg = policy
            .as_deref()
            .map(|p| format!(" --policy '{p}'"))
            .unwrap_or_default();
        let mode = if setup.strict { " --strict" } else { "" };
        plan.insert(HOOK,format!("#!/bin/sh\n# ADG project pre-push v1\nexec '{exe}' pre-push --offline --cache '{dir}'{policy_arg}{mode}\n"));
    }
    let mut actions = BTreeMap::new();
    for (name, content) in &plan {
        let action = match (state(&root, name, content)?, setup.remove) {
            ("matches", _) if setup.verify => "matches",
            ("missing", _) if setup.verify => "missing",
            ("matches", true) => "remove",
            ("matches", false) => "unchanged",
            ("missing", false) => "create",
            ("missing", true) => "absent",
            _ => "conflict",
        };
        actions.insert(*name, action);
    }
    let conflict = actions.values().any(|s| *s == "conflict");
    // Verification only describes the selected generated files and the cache directory.
    let verified = setup.verify
        && cache_present
        && !actions.is_empty()
        && actions.values().all(|s| *s == "matches");
    if setup.apply && !conflict {
        if !setup.remove {
            if !cache.try_exists()? {
                let mut b = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    b.mode(0o700);
                }
                b.create(&cache)?;
            }
            adg::sources::Sources::new(false, Some(cache.clone()))?;
        }
        let mut changed: Vec<&str> = Vec::new();
        for (&name, &action) in &actions {
            let content = &plan[name];
            let update = match action {
                "create" => create(&root, name, content),
                "remove" => remove(&root, name, content),
                _ => continue,
            };
            if let Err(e) = update {
                for saved in changed.into_iter().rev() {
                    let undo = if setup.remove {
                        create(&root, saved, &plan[saved])
                    } else {
                        remove(&root, saved, &plan[saved])
                    };
                    if undo.is_err() {
                        eprintln!("Rollback incomplete. Check {saved} before retrying.");
                    }
                }
                return Err(e);
            }
            changed.push(name);
        }
    }
    if as_json {
        let mut result = json!({"clients":clients,"files":actions,"applied":setup.apply&&!conflict,
            "conflict":conflict,"hold":setup.hold,"registry":setup.registry,"cache":dir,"network":false,"install_authorized":false,
            "git":use_git,"strict":setup.strict,"executable":exe,"policy":policy,"project":root,"configuration":plan});
        if setup.verify {
            result["settings_verified"] = verified.into();
            result["cache_present"] = cache_present.into();
        }
        println!("{result}");
    } else {
        println!(
            "ADG · {} · project settings · {}",
            if clients.is_empty() {
                "Git".to_owned()
            } else {
                clients.join(", ")
            },
            if conflict {
                "conflict"
            } else if setup.verify {
                if verified { "verified" } else { "incomplete" }
            } else if setup.apply {
                "applied"
            } else {
                "preview"
            }
        );
        println!("  Project  {}", root.display());
        println!(
            "  Scanner  {exe}\n  Policy   {}\n  Cache    {dir}",
            policy.as_deref().unwrap_or("built-in")
        );
        if use_git {
            println!(
                "  Git      {}",
                if setup.strict {
                    "strict · stop BLOCK, REVIEW and UNKNOWN"
                } else {
                    "stop BLOCK, warn on REVIEW or UNKNOWN"
                }
            );
        }
        if !clients.is_empty() {
            println!(
                "  Agents   {}",
                if setup.hold {
                    "hold every recognized direct install, even ALLOW"
                } else {
                    "stop recognized installs on BLOCK, REVIEW or UNKNOWN"
                }
            );
            if setup.registry {
                println!("  Registry ask public npm and PyPI whether a named package exists");
            }
        }
        let changes = actions.values().any(|s| matches!(*s, "create" | "remove"));
        for (path, action) in actions {
            println!("  {action:10} {path}")
        }
        if conflict {
            eprintln!(
                "No files changed. Keep your settings. Preview again without --apply and add --json to compare the expected entries."
            );
        } else if setup.verify {
            if verified {
                println!(
                    "Selected settings match and the private cache directory exists. Evidence freshness and live hook execution were not tested."
                );
            } else {
                if !cache_present {
                    eprintln!("Private cache directory missing.");
                }
                eprintln!("No files changed. Repeat without --verify to preview setup.");
            }
        } else if !setup.apply {
            let creates_cache = !setup.remove && !cache_present;
            if changes || creates_cache {
                println!(
                    "Preview only. Verify paths and trust the project before repeating with --apply."
                );
                if creates_cache {
                    println!(
                        "Applying also creates the private cache. An empty cache cannot satisfy required advisory checks."
                    );
                }
            } else if setup.remove {
                println!("No matching files to remove.");
            } else {
                println!("All listed files already match. No changes needed.");
            }
        } else if setup.remove {
            println!("Cache and directories preserved. Restart any affected clients.");
        } else {
            if !clients.is_empty() {
                println!(
                    "Restart the client and review its MCP and hook trust prompts. Keep these machine-specific settings local."
                );
                println!(
                    "Test with a check_dependency request. Missing evidence stops recognized installs."
                );
            }
            println!(
                "Repeat with --verify in place of --apply to check the selected files. To undo, repeat the original options with --remove --apply."
            );
        }
    }
    Ok(if conflict || (setup.verify && !verified) {
        2
    } else {
        0
    })
}
