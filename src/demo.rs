//! Exercise the actual wheel parser, lock traversal and policy engine offline.
use adg::{Decision, Policy, Report};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::BTreeMap;

pub fn cases() -> Result<[Report; 3]> {
    let policy = Policy::parse(include_str!("../examples/demo.toml"))?;
    let bundle: BTreeMap<String, String> =
        serde_json::from_str(include_str!("../examples/demo.json"))?;
    let dir = tempfile::tempdir()?;
    // Fixed names only. The embedded data cannot choose a filesystem destination.
    for name in [
        "demo_sdk",
        "demo_helper",
        "sample_app",
        "part_one",
        "part_two",
        "review.json",
    ] {
        let file = if name == "review.json" {
            name.to_owned()
        } else {
            format!("{name}-1.0-py3-none-any.whl")
        };
        std::fs::write(
            dir.path().join(&file),
            STANDARD.decode(bundle.get(&file).context("missing demo file")?)?,
        )?;
    }
    let load = |stem: &str| adg::local(&dir.path().join(format!("{stem}-1.0-py3-none-any.whl")));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let mut reports = std::array::from_fn(|_| Report::new(&policy, now));
    reports[0].evaluate(&policy, vec![load("demo_sdk")?]);
    let deps = adg::lock::review(&dir.path().join("review.json"), &mut reports[1])?;
    reports[1].evaluate(&policy, deps);
    reports[2].evaluate(&policy, vec![load("part_one")?, load("part_two")?]);
    ensure!(
        reports[0].decision == Decision::Allow
            && reports[1].decision == Decision::Block
            && reports[1]
                .findings
                .iter()
                .any(|f| f.rule == "import.reserved" && f.subject == "demo-helper")
            && reports[2].decision == Decision::Allow,
        "demo regression"
    );
    dir.close()?;
    Ok(reports)
}
pub fn run(json: bool) -> Result<u8> {
    let reports = cases()?;
    if json {
        println!(
            "{}",
            serde_json::json!({"demo":true,"install_authorized":false,"cases":reports})
        );
    } else {
        println!("ADG offline demo · synthetic wheels · advisory queries disabled");
        println!("\n1  ALLOW   demo-sdk provides its reserved import demo_sdk.");
        let graph = reports[1].graph.as_ref().context("demo graph")?;
        for (parent, deps) in &graph.edges {
            for child in deps {
                println!("2  BLOCK   {parent} requires {child}");
            }
        }
        for f in &reports[1].findings {
            println!(
                "           {} — {}\n           {}",
                f.subject, f.evidence, f.remedy
            );
        }
        println!("3  ALLOW   part-one and part-two provide separate modules under demo_shared.");
        println!("\nAll three checks behaved as expected. No packages were installed.");
    }
    Ok(0)
}
