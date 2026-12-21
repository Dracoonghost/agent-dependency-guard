//! Inspect a shell event as bounded data. Never execute, interpolate, log or echo the command.
use crate::{
    connect::Client,
    request::{self, Package},
};
use adg::{Decision, Policy};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{io::Read, path::Path};

const INVALID: &str = "ADG could not verify the install request. Stop and ask the developer to review an exact package and lockfile.";
const UNRESOLVED: &str = "ADG needs a single exact version. Use check_dependency for the package and ask the developer to review any lockfile, flags, or combined command.";

fn command(client: Client, data: &Value) -> Result<&str> {
    let field = match client {
        Client::Cursor => {
            ensure!(
                data.get("hook_event_name")
                    .is_none_or(|v| v == "beforeShellExecution"),
                "event"
            );
            &data["command"]
        }
        Client::Codex | Client::Claude | Client::Gemini | Client::Kiro => {
            let (event, tool) = match client {
                Client::Gemini => ("BeforeTool", Some("run_shell_command")),
                Client::Kiro => {
                    ensure!(
                        matches!(
                            data["tool_name"].as_str(),
                            Some(
                                "shell"
                                    | "execute_bash"
                                    | "bash"
                                    | "execute_shell"
                                    | "shell_command"
                            )
                        ),
                        "tool"
                    );
                    ("PreToolUse", None)
                }
                _ => ("PreToolUse", Some("Bash")),
            };
            ensure!(data["hook_event_name"] == event, "event");
            if let Some(required) = tool {
                ensure!(data["tool_name"] == required, "tool")
            }
            &data["tool_input"]["command"]
        }
    };
    let raw = field.as_str().context("command")?;
    ensure!(
        !raw.trim().is_empty()
            && raw.len() <= 32768
            && !raw
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')),
        "size"
    );
    Ok(raw)
}

// Positive grammar for an exact, single-pin invocation. Anything more complex
// that mentions a supported install verb must be reviewed outside this hook.
fn exact(raw: &str) -> Option<Package> {
    if raw.contains(['\n', '\r']) {
        return None;
    }
    let words = raw
        .split_ascii_whitespace()
        .map(|word| {
            for quote in ['\'', '"'] {
                if let Some(inside) = word.strip_prefix(quote).and_then(|s| s.strip_suffix(quote)) {
                    return inside;
                }
            }
            word
        })
        .collect::<Vec<_>>();
    let (eco, name, version) = match words.as_slice() {
        ["pip" | "pip3", "install", spec]
        | ["python" | "python3", "-m", "pip", "install", spec]
        | ["uv", "pip", "install", spec]
        | ["uv", "add", spec] => {
            let (name, v) = spec.split_once("==")?;
            ("PyPI", name, v)
        }
        ["npm", "install" | "i" | "add", spec] | ["yarn" | "pnpm" | "bun", "add", spec] => {
            let (name, v) = spec.rsplit_once('@')?;
            ("npm", name, v)
        }
        ["cargo", "add", spec] => {
            let (name, v) = spec.split_once("@=")?;
            ("crates.io", name, v)
        }
        ["go", "get", spec] => {
            let (name, v) = spec.rsplit_once('@')?;
            ("Go", name, v)
        }
        ["gem", "install", n, "-v", v] => ("RubyGems", *n, *v),
        ["composer", "require", spec] => {
            let (name, v) = spec.split_once(':')?;
            ("Packagist", name, v)
        }
        ["dotnet", "add", "package", n, "--version", v] => ("NuGet", *n, *v),
        _ => return None,
    };
    let package = Package {
        ecosystem: eco.into(),
        name: name.into(),
        version: version.into(),
    };
    package.normalized().ok()?;
    Some(package)
}

fn installer(raw: &str) -> bool {
    // A narrowly parsed exact command can defer to client permissions.
    // Broader recognition only ever requests a stop. Do not expand or run a shell.
    let text = raw
        .replace("\\\r\n", "")
        .replace("\\\n", "")
        .replace(['\'', '"'], "")
        .to_ascii_lowercase();
    let joined = text.replace('\\', "");
    [text.as_str(), joined.as_str()].into_iter().any(|s| {
        installer_segment(s)
            || s.split([';', '|', '&', '\n', '\r', '(', ')', '\u{60}'])
                .any(installer_segment)
    })
}

fn installer_segment(s: &str) -> bool {
    let mut manager = None;
    let mut implicit = false;
    for word in s
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
        .filter(|s| !s.is_empty())
    {
        let tool = word
            .strip_suffix(".exe")
            .or_else(|| word.strip_suffix(".cmd"))
            .unwrap_or(word);
        if matches!(tool, "npx" | "pipx" | "uvx" | "bunx") {
            return true;
        }
        if let Some(active) = manager {
            if matches!(
                tool,
                "install"
                    | "i"
                    | "in"
                    | "ci"
                    | "add"
                    | "sync"
                    | "update"
                    | "upgrade"
                    | "require"
                    | "get"
                    | "restore"
                    | "download"
                    | "install-dev"
                    | "install-test"
                    | "rebuild"
                    | "isntall"
                    | "up"
                    | "dlx"
            ) || matches!(
                (active, tool),
                (
                    "npm" | "pnpm" | "bun",
                    "exec"
                        | "x"
                        | "create"
                        | "clean-install"
                        | "install-ci-test"
                        | "it"
                        | "cit"
                        | "ins"
                        | "inst"
                        | "insta"
                        | "instal"
                ) | ("uv", "run" | "--with" | "--with-requirements")
                    | ("yarn" | "yarnpkg", "create" | "import")
                    | ("cargo", "fetch")
                    | ("conda", "create")
                    | ("deno", "add" | "cache")
            ) {
                return true;
            }
            if !tool.starts_with('-') || matches!(tool, "--version" | "-v" | "--help" | "-h") {
                implicit = false
            }
        }
        if matches!(
            tool,
            "pip"
                | "uv"
                | "npm"
                | "pnpm"
                | "yarn"
                | "yarnpkg"
                | "bun"
                | "cargo"
                | "poetry"
                | "pipenv"
                | "go"
                | "gem"
                | "bundle"
                | "bundler"
                | "composer"
                | "dotnet"
                | "nuget"
                | "pdm"
                | "conda"
                | "deno"
        ) || tool.strip_prefix("pip").is_some_and(|v| {
            v.starts_with(['2', '3']) && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        }) {
            manager = Some(tool);
            implicit = matches!(tool, "yarn" | "yarnpkg" | "pnpm" | "bundle" | "bundler");
        }
    }
    implicit
}

// Retain the highest-priority reason. A generic package review can arrive
// before source evidence. Only echo additional IDs from the compiled catalog.
fn related_source_checks(findings: &Value, primary: &str) -> String {
    let Some(rows) = findings.as_array() else {
        return String::new();
    };
    let mut ids = Vec::new();
    for row in rows {
        if row["decision"] != "REVIEW" {
            continue;
        }
        let Some(rule) = adg::signals::library::RULES
            .iter()
            .find(|r| r.id.starts_with("source.") && r.id != primary && row["rule"] == r.id)
        else {
            continue;
        };
        if !ids.contains(&rule.id) {
            ids.push(rule.id);
            if ids.len() == 3 {
                break;
            }
        }
    }
    if ids.is_empty() {
        String::new()
    } else {
        format!(" Also review {}.", ids.join(", "))
    }
}

fn assess(
    client: Client,
    cache: Option<&Path>,
    hold: bool,
    policy: &Policy,
) -> Result<Option<String>> {
    let mut bytes = Vec::new();
    std::io::stdin().take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "payload");
    let input: Value = crate::npm::object(&bytes)?;
    let raw = command(client, &input)?;
    let Some(pkg) = exact(raw) else {
        return Ok(installer(raw).then(|| UNRESOLVED.into()));
    };
    let (decision, result) = request::review(&pkg, policy, cache, false)?;
    if decision == Decision::Allow {
        return Ok(hold.then(||"ADG checks passed only for the reviewed input. Direct installation is on hold. Ask the operator to review the complete locked plan.".into()));
    }
    let reason = result["findings"]
        .as_array()
        .and_then(|fs| {
            fs.iter()
                .find(|f| f["decision"] == "BLOCK")
                .or_else(|| fs.iter().find(|f| f["decision"] == "REVIEW"))
                .or_else(|| fs.first())
        })
        .and_then(|f| f["rule"].as_str())
        .unwrap_or("missing evidence");
    let related = related_source_checks(&result["findings"], reason);
    let hint = match reason {
        "advisory.unavailable" | "advisory.stale" | "request.wheel" => {
            "Ask the developer to refresh evidence with adg request for this exact public pin, or review private inputs offline."
        }
        "import.reserved" => {
            "An unexpected package supplies a protected import. Check its configured owner before proposing a replacement."
        }
        _ => result["next_step"].as_str().unwrap_or(INVALID),
    };
    let alternative = result["owners_to_verify"]
        .as_array()
        .and_then(|items| items.first())
        .and_then(|o| o.as_str())
        .map(|owner| format!(" Configured owner to verify: {owner}."))
        .unwrap_or_default();
    Ok(Some(format!(
        "ADG {} ({reason}).{related} {hint}{alternative}",
        result["decision"].as_str().unwrap_or("UNKNOWN")
    )))
}

pub fn run(client: Client, cache: Option<&Path>, hold: bool, policy: Result<Policy>) -> u8 {
    let result = policy
        .and_then(|p| assess(client, cache, hold, &p))
        .unwrap_or_else(|_| Some(INVALID.into()));
    match (client, result) {
        (Client::Kiro, Some(reason)) => {
            eprintln!("{reason}");
            return 2;
        }
        (Client::Cursor, Some(reason)) => println!(
            "{}",
            json!({"permission":"deny","user_message":reason,"agent_message":reason})
        ),
        (Client::Cursor, None) => println!(r#"{{"permission":"allow"}}"#),
        (Client::Gemini, Some(reason)) => {
            println!("{}", json!({"decision":"deny","reason":reason}))
        }
        (_, Some(reason)) => println!(
            "{}",
            json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}})
        ),
        (Client::Kiro, None) => (),
        (_, None) => println!("{{}}"),
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_reasons_are_bounded_unique_catalog_ids() {
        let entries = json!([
            {"rule":"source.partial-path-guard", "decision":"REVIEW"},
            {"rule":"source.not-built-in", "decision":"REVIEW"},
            {"rule":"source.blob-header-reread", "decision":"REVIEW"},
            {"rule":"source.blob-header-reread", "decision":"REVIEW"},
            {"rule":"source.sensitive-log", "decision":"UNKNOWN"},
            {"rule":"source.sensitive-url", "decision":"REVIEW"},
            {"rule":"source.workflow-write", "decision":"REVIEW"},
            {"rule":"source.wasm-instantiation", "decision":"REVIEW"}
        ]);
        assert_eq!(
            related_source_checks(&entries, "source.partial-path-guard"),
            " Also review source.blob-header-reread, source.sensitive-url, source.workflow-write."
        );
    }
}
