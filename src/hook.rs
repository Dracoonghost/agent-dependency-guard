//! Inspect a shell event as bounded data. Never execute, interpolate, log or echo the command.
use crate::{
    allow,
    commands::{self, Verdict},
    connect::Client,
    install::{self, Listed, Seen},
    request,
};
use adg::{Decision, Policy};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{io::Read, path::Path};

// Refusals. The client gives these to the agent, so each one says what to do next.
const INVALID: &str = "ADG could not read this request, so it stopped the command without a check. Do not retry it. Ask the developer to check the ADG hook setup.";
const UNRESOLVED: &str = "ADG needs a single exact version, such as name==1.2.3 for pip or name@1.2.3 for npm. Check that version with check_dependency, then install only that package. Ask the developer to run a lockfile install, extra flags or a combined command.";
const RUNNER: &str = "ADG could not confirm that this tool is already installed in the project, so running it could download a package. For an installed Python tool, use uv run --no-sync. Otherwise check the package with check_dependency and ask the developer.";
const HOLD: &str = "ADG checks passed only for the reviewed input. Direct installation is on hold. Ask the operator to review the complete locked plan.";
const OWN: &str = "ADG BLOCK (allow.agent). Only a person can make an exception. Do not run adg allow or change its file. Tell the person which package you wanted and why. If they accept it, they run adg allow in their own terminal.";

const ASK_SOURCE: &str = "ADG REVIEW (install.source). ADG checks this version as the public registry publishes it. A setting or project file here can make the command fetch it from another place, or install more with it. Approve the install only if you know where your settings point.";
const SOURCE: &str = "ADG REVIEW (install.source). ADG checks this version as the public registry publishes it, and a setting or project file here can make the command fetch it from another place, or install more with it. Ask the developer to run this install.";

// Questions. Claude Code shows these to a person in its permission prompt. With
// nobody to answer it refuses and passes the text to the agent, so each one also
// says what ADG can check.
const ASK_INSTALL: &str = "ADG has not checked this command. It can install packages, and ADG checks only one package at an exact version, such as name@1.2.3. Approve it only if you expect this install.";
const ASK_RUNNER: &str = "ADG has not checked this command. The tool is not known to be installed in the project, so running it could download a package first. Approve it only if you expect that download.";
const FETCH: &str = "For a public package, run adg request with --public and the hook's cache outside the agent to fetch the missing evidence.";

/// What the hook tells the client.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Pass,
    /// The check did not finish and found nothing against the command.
    Ask(String),
    Refuse(String),
}

/// Whether to put an unfinished check to a person. Claude Code names its mode in
/// every event. In `default`, `acceptEdits` and `plan` a person approves each
/// shell command. In `auto` Claude Code approves most commands itself, but it
/// still shows a hook's question to the person and refuses the command when
/// nobody can answer. `dontAsk` and `bypassPermissions` are set up to run
/// without questions, so they keep the refusal. So do a mode ADG does not know
/// and every other client.
fn asks_a_person(client: Client, data: &Value) -> bool {
    client == Client::Claude
        && matches!(
            data["permission_mode"].as_str(),
            Some("default" | "acceptEdits" | "plan" | "auto")
        )
}

/// True when the check is incomplete only because evidence is missing or old,
/// and no finished part of it flagged the package. Evidence that is present but
/// invalid keeps the refusal. So does a long report, which can drop findings.
fn only_unfinished(result: &Value) -> bool {
    let a = &result["assessment"];
    let flagged = |v: &Value| matches!(v.as_str(), Some("REVIEW" | "BLOCK"));
    result["decision"] == "UNKNOWN"
        && a["local_review"] == false
        && a["findings_truncated"] == false
        && !flagged(&a["local"])
        && !flagged(&a["advisory_decision"])
        // Any other state means advisory data was there and only partly readable.
        && matches!(
            a["advisories"].as_str(),
            Some("FRESH" | "UNAVAILABLE" | "STALE")
        )
        && result["findings"].as_array().is_some_and(|fs| {
            !fs.is_empty()
                && fs.iter().all(|f| {
                    f["decision"] == "UNKNOWN"
                        && f["rule"].as_str().is_some_and(|r| !r.contains(".invalid"))
                })
        })
}

fn data_cwd(data: &Value) -> Option<&Path> {
    let path = Path::new(data["cwd"].as_str()?);
    path.is_absolute().then_some(path)
}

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

/// `registry` is set when the hook may use what the public registry says about
/// a name: true to ask it, false to use only answers already in the cache.
fn assess(
    client: Client,
    cache: Option<&Path>,
    hold: bool,
    registry: Option<bool>,
    policy: &Policy,
) -> Result<Answer> {
    let mut bytes = Vec::new();
    std::io::stdin().take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "payload");
    let input: Value = crate::npm::object(&bytes)?;
    let raw = command(client, &input)?;
    if allow::attempted(raw) {
        return Ok(Answer::Refuse(OWN.into()));
    }
    // A hold stops every recognized install, so nobody is asked to approve one.
    let ask = !hold && asks_a_person(client, &input);
    let unfinished = |question: &str, refusal: &str| {
        if ask {
            Answer::Ask(question.into())
        } else {
            Answer::Refuse(refusal.into())
        }
    };
    // Resolve relative commands only against a directory the client named.
    let cwd = data_cwd(&input);
    // The local malware list needs no network and no other evidence, so it
    // answers first and the same way in every mode. Where ADG cannot tell
    // whether a listed name is that package, the finding replaces only the
    // words of an answer that is not a pass.
    let doubt = match install::listed(raw, cwd, cache) {
        Some(Listed::Refuse(refusal)) => return Ok(Answer::Refuse(refusal)),
        Some(Listed::Doubt { ask, refuse }) => Some((ask, refuse)),
        None => None,
    };
    let seen = |names: bool| match registry {
        Some(online) => install::seen(raw, cwd, cache, online, names, policy),
        None => None,
    };
    // Nothing was found against the install and the check is complete.
    let clear = || {
        if hold {
            Answer::Refuse(HOLD.into())
        } else {
            Answer::Pass
        }
    };
    let Some(pkg) = install::exact(raw) else {
        return Ok(match (commands::judge(raw, cwd), doubt) {
            (Verdict::Pass, _) => Answer::Pass,
            (_, Some((ask, refuse))) => unfinished(&ask, &refuse),
            (Verdict::Install, None) => match seen(true) {
                Some(Seen::Refuse(refusal)) => Answer::Refuse(refusal),
                Some(Seen::New { ask, refuse } | Seen::Unlisted { ask, refuse }) => {
                    unfinished(&ask, &refuse)
                }
                Some(Seen::Clear) => clear(),
                Some(Seen::Known(found)) => unfinished(&found, UNRESOLVED),
                None => unfinished(ASK_INSTALL, UNRESOLVED),
            },
            (Verdict::Runner, None) => unfinished(ASK_RUNNER, RUNNER),
        });
    };
    let (decision, result) = request::review(&pkg, policy, cache, false)?;
    // The check of the one package passed, or only lacked evidence. A pass
    // stands whatever the registry says about the name. The registry can
    // still say what else the install would bring in, and for a check that
    // lacked evidence also that there is no such package, or one too new to
    // be the expected one.
    // A developer's own exception for this version counts as a pass.
    let passed = decision == Decision::Allow || result["exception"] == true;
    if passed || only_unfinished(&result) {
        match seen(!passed) {
            Some(Seen::Refuse(refusal)) => return Ok(Answer::Refuse(refusal)),
            Some(Seen::New { ask, refuse }) => return Ok(unfinished(&ask, &refuse)),
            Some(Seen::Clear) => return Ok(clear()),
            Some(Seen::Unlisted { .. } | Seen::Known(_)) | None => (),
        }
        if install::redirected(&pkg, cwd) {
            return Ok(unfinished(ASK_SOURCE, SOURCE));
        }
    }
    if passed {
        return Ok(clear());
    }
    let primary = result["findings"].as_array().and_then(|fs| {
        fs.iter()
            .find(|f| f["decision"] == "BLOCK")
            .or_else(|| fs.iter().find(|f| f["decision"] == "REVIEW"))
            .or_else(|| fs.first())
    });
    let reason = primary
        .and_then(|f| f["rule"].as_str())
        .unwrap_or("missing evidence");
    if ask && only_unfinished(&result) {
        // Name a step that can work. A fetch helps only with absent or old
        // advisories. Every other rule carries its own fixed remedy.
        let step = match reason {
            "advisory.unavailable" | "advisory.stale" => FETCH,
            _ => primary
                .and_then(|f| f["remedy"].as_str())
                .unwrap_or_default(),
        };
        return Ok(Answer::Ask(format!(
            "ADG could not finish its check of this package ({reason}), so it has no result. {step} Approve the install only if you trust this version."
        )));
    }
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
    let exception = if allow::NEVER.contains(&reason) {
        String::new()
    } else {
        format!(" {}", allow::HINT)
    };
    Ok(Answer::Refuse(format!(
        "ADG {} ({reason}).{related} {hint}{alternative}{exception}",
        result["decision"].as_str().unwrap_or("UNKNOWN")
    )))
}

pub fn run(
    client: Client,
    cache: Option<&Path>,
    hold: bool,
    registry: Option<bool>,
    policy: Result<Policy>,
) -> u8 {
    let answer = policy
        .and_then(|p| assess(client, cache, hold, registry, &p))
        .unwrap_or_else(|_| Answer::Refuse(INVALID.into()));
    let (decision, reason) = match answer {
        Answer::Pass => {
            match client {
                Client::Kiro => (),
                Client::Cursor => println!(r#"{{"permission":"allow"}}"#),
                _ => println!("{{}}"),
            }
            return 0;
        }
        // Any other client gets a refusal, whatever `assess` returned.
        Answer::Ask(question) if client == Client::Claude => ("ask", question),
        Answer::Ask(reason) | Answer::Refuse(reason) => ("deny", reason),
    };
    match client {
        Client::Kiro => {
            eprintln!("{reason}");
            return 2;
        }
        Client::Cursor => println!(
            "{}",
            json!({"permission":decision,"user_message":reason,"agent_message":reason})
        ),
        Client::Gemini => println!("{}", json!({"decision":decision,"reason":reason})),
        Client::Codex | Client::Claude => println!(
            "{}",
            json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":decision,"permissionDecisionReason":reason}})
        ),
    }
    0
}

#[cfg(test)]
mod tests;
