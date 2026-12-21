//! Render local MCP settings without editing a client configuration.
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Client {
    Codex,
    Claude,
    Cursor,
    Gemini,
    Kiro,
}

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
pub struct Input {
    /// Review new exact package coordinates on each call. No installation tools.
    #[arg(long)]
    pub live: bool,
    /// ADG Python JSON lock and adjacent wheels.
    #[arg(long)]
    pub lock: Option<PathBuf>,
    /// Supported ecosystem lockfile for an advisory-only review.
    #[arg(long)]
    pub audit: Option<PathBuf>,
}

pub fn literal(path: &Path) -> Result<String> {
    let path = path.canonicalize()?;
    let s = path.to_str().context("unicode path")?;
    ensure!(
        !s.chars()
            .any(|c| c.is_control() || matches!(c, '$' | '%' | '{' | '}')),
        "client expansion"
    );
    Ok(s.to_owned())
}
pub fn render(
    client: Client,
    input: Input,
    cache: Option<PathBuf>,
    json_output: bool,
) -> Result<u8> {
    let mut args = if input.live {
        vec![
            "serve".to_owned(),
            "--live".to_owned(),
            "--offline".to_owned(),
        ]
    } else {
        let (flag, path) = if let Some(path) = input.lock {
            let policy = adg::Policy::parse(adg::DEFAULT_POLICY)?;
            adg::lock::review(&path, &mut adg::Report::new(&policy, 0))?;
            ("--lock", path)
        } else {
            let path = input.audit.context("audit file")?;
            crate::workspace::review(&path, false, None)?;
            ("--audit", path)
        };
        vec![
            "serve".to_owned(),
            flag.to_owned(),
            literal(&path)?,
            "--offline".to_owned(),
        ]
    };
    let command = literal(&std::env::current_exe()?)?;
    if let Some(dir) = cache {
        adg::sources::Sources::new(false, Some(dir.clone()))?;
        args.extend(["--cache".to_owned(), literal(&dir)?]);
    }
    let mut server = json!({"command":command,"args":args});
    if matches!(client, Client::Claude) {
        server["type"] = "stdio".into()
    }
    if matches!(client, Client::Codex) {
        let settings = json!({"mcp_servers":{"adg":server}});
        if json_output {
            println!("{settings}")
        } else {
            print!("{}", toml::to_string_pretty(&settings)?)
        }
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"mcpServers":{"adg":server}}))?
        );
    }
    Ok(0)
}
