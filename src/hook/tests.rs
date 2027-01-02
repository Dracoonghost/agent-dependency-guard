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
