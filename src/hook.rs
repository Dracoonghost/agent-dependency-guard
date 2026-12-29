//! Inspect a shell event as bounded data. Never execute, interpolate, log or echo the command.
use crate::{
    commands::{self, Verdict},
    connect::Client,
    request::{self, Package},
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

fn assess(client: Client, cache: Option<&Path>, hold: bool, policy: &Policy) -> Result<Answer> {
    let mut bytes = Vec::new();
    std::io::stdin().take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "payload");
    let input: Value = crate::npm::object(&bytes)?;
    let raw = command(client, &input)?;
    // A hold stops every recognized install, so nobody is asked to approve one.
    let ask = !hold && asks_a_person(client, &input);
    let unfinished = |question: &str, refusal: &str| {
        if ask {
            Answer::Ask(question.into())
        } else {
            Answer::Refuse(refusal.into())
        }
    };
    let Some(pkg) = exact(raw) else {
        // Resolve relative commands only against a directory the client named.
        let cwd = data_cwd(&input);
        return Ok(match commands::judge(raw, cwd) {
            Verdict::Pass => Answer::Pass,
            Verdict::Install => unfinished(ASK_INSTALL, UNRESOLVED),
            Verdict::Runner => unfinished(ASK_RUNNER, RUNNER),
        });
    };
    let (decision, result) = request::review(&pkg, policy, cache, false)?;
    if decision == Decision::Allow {
        return Ok(if hold {
            Answer::Refuse(HOLD.into())
        } else {
            Answer::Pass
        });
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
    Ok(Answer::Refuse(format!(
        "ADG {} ({reason}).{related} {hint}{alternative}",
        result["decision"].as_str().unwrap_or("UNKNOWN")
    )))
}

pub fn run(client: Client, cache: Option<&Path>, hold: bool, policy: Result<Policy>) -> u8 {
    let answer = policy
        .and_then(|p| assess(client, cache, hold, &p))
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

    #[test]
    fn only_claude_code_asks_and_only_where_a_person_answers() {
        for mode in ["default", "acceptEdits", "plan", "auto"] {
            let event = json!({ "permission_mode": mode });
            assert!(asks_a_person(Client::Claude, &event), "{mode}");
            for other in [Client::Codex, Client::Cursor, Client::Gemini, Client::Kiro] {
                assert!(!asks_a_person(other, &event), "{other:?} {mode}");
            }
        }
        for event in [
            json!({}),
            json!({"permission_mode": "bypassPermissions"}),
            json!({"permission_mode": "dontAsk"}),
            json!({"permission_mode": "Auto"}),
            json!({"permission_mode": "Default"}),
            json!({"permission_mode": ["default"]}),
            json!({"tool_input": {"permission_mode": "default"}}),
        ] {
            assert!(!asks_a_person(Client::Claude, &event), "{event}");
        }
    }

    #[test]
    fn a_question_needs_an_unfinished_check_with_nothing_found() {
        let report = |decision: &str, assessment: Value, findings: Value| json!({"decision": decision, "assessment": assessment, "findings": findings});
        let clear = json!({"local": null, "local_review": false, "findings_truncated": false,
            "advisory_decision": "UNKNOWN", "advisories": "UNAVAILABLE"});
        let gap = json!([{"rule": "advisory.unavailable", "decision": "UNKNOWN"}]);
        assert!(only_unfinished(&report(
            "UNKNOWN",
            clear.clone(),
            gap.clone()
        )));
        // A finished decision is never a question.
        for decision in ["ALLOW", "REVIEW", "BLOCK", "", "unknown"] {
            assert!(!only_unfinished(&report(
                decision,
                clear.clone(),
                gap.clone()
            )));
        }
        // Any flag, a dropped finding or a missing field keeps the refusal.
        for (key, value) in [
            ("local_review", json!(true)),
            ("findings_truncated", json!(true)),
            ("local", json!("REVIEW")),
            ("local", json!("BLOCK")),
            ("advisory_decision", json!("REVIEW")),
            ("advisory_decision", json!("BLOCK")),
            ("local_review", Value::Null),
            ("findings_truncated", Value::Null),
            ("advisories", json!("INCOMPLETE")),
            ("advisories", json!("PARTIAL")),
            ("advisories", json!("NOT_CHECKED")),
            ("advisories", Value::Null),
        ] {
            let mut flagged = clear.clone();
            flagged[key] = value;
            assert!(
                !only_unfinished(&report("UNKNOWN", flagged, gap.clone())),
                "{key}"
            );
        }
        for findings in [
            json!([]),
            Value::Null,
            json!([{"rule": "advisory.unavailable", "decision": "UNKNOWN"},
                   {"rule": "name.similar", "decision": "REVIEW"}]),
        ] {
            assert!(!only_unfinished(&report(
                "UNKNOWN",
                clear.clone(),
                findings
            )));
        }
        assert!(!only_unfinished(
            &json!({"decision": "UNKNOWN", "findings": gap})
        ));
    }

    /// The report as `request::review` passes it on, built by the real collector.
    fn collected(findings: &[(Decision, &'static str)]) -> Value {
        let policy = Policy::parse(adg::DEFAULT_POLICY).unwrap();
        let mut r = adg::Report::new(&policy, 0);
        for (decision, rule) in findings {
            r.finding(*decision, rule, "subject", "evidence", "Remedy.");
        }
        json!({"decision": r.decision, "assessment": r.assessment, "findings": r.findings})
    }

    #[test]
    fn real_reports_ask_only_about_missing_or_old_evidence() {
        use Decision::{Review, Unknown};
        for gaps in [
            &[(Unknown, "advisory.unavailable")][..],
            &[(Unknown, "advisory.stale")],
            &[
                (Unknown, "advisory.unavailable"),
                (Unknown, "request.wheel"),
            ],
            &[
                (Unknown, "advisory.stale"),
                (Unknown, "request.dependencies"),
            ],
        ] {
            assert!(only_unfinished(&collected(gaps)), "{gaps:?}");
        }
        for stops in [
            // Present but invalid or partly read.
            &[(Unknown, "advisory.invalid-withdrawal")][..],
            &[(Unknown, "advisory.invalid-record")],
            &[(Unknown, "advisory.pagination")],
            &[
                (Unknown, "advisory.unavailable"),
                (Unknown, "advisory.pagination"),
            ],
            &[
                (Unknown, "advisory.unavailable"),
                (Unknown, "npm.invalid-cache-binding"),
            ],
            // A later gap raises the advisory result above an earlier finding.
            &[
                (Review, "advisory.vulnerability"),
                (Unknown, "advisory.pagination"),
            ],
            &[
                (Review, "advisory.vulnerability"),
                (Unknown, "advisory.unavailable"),
            ],
            &[(Unknown, "advisory.unavailable"), (Review, "name.similar")],
            &[
                (Unknown, "advisory.unavailable"),
                (Unknown, "source.finding-limit"),
            ],
        ] {
            assert!(!only_unfinished(&collected(stops)), "{stops:?}");
        }
        // Past the report limit a finding is counted but no longer listed.
        let mut long = vec![(Unknown, "advisory.unavailable"); 500];
        assert!(only_unfinished(&collected(&long)));
        long.push((Review, "name.similar"));
        let report = collected(&long);
        assert_eq!(report["findings"].as_array().unwrap().len(), 500);
        assert!(!only_unfinished(&report));
    }
}
