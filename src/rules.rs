//! Opt-in additive review rules. TOML is data only. Never echo contributor prose
//! into terminal findings or agent output.
use crate::{Decision, Report, Wheel, canonical, wheel::identifier};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pack {
    schema_version: u8,
    rules: Vec<Rule>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Predicate {
    Distribution,
    ImportPrefix,
    InstalledPath,
}
#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Confidence {
    Low,
    Medium,
    High,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    id: String,
    scope: String,
    predicate: Predicate,
    value: String,
    confidence: Confidence,
    rationale: String,
    remedy: String,
    positive: String,
    negative: String,
}

fn valid(kind: Predicate, s: &str) -> bool {
    (1..=256).contains(&s.len())
        && match kind {
            Predicate::Distribution => canonical(s).is_ok_and(|c| c == s),
            Predicate::ImportPrefix => s.split('.').all(identifier),
            Predicate::InstalledPath => s.split('/').all(|p| {
                !p.is_empty()
                    && !p.ends_with('.')
                    && p.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.+-".contains(&c))
            }),
        }
}
impl Rule {
    fn matches(&self, s: &str) -> bool {
        s == self.value
            || (matches!(self.predicate, Predicate::ImportPrefix)
                && s.strip_prefix(&self.value)
                    .is_some_and(|v| v.starts_with('.')))
    }
    pub(crate) fn evaluate(&self, w: &Wheel, r: &mut Report) {
        let matched = match self.predicate {
            Predicate::Distribution => self.matches(&w.name),
            Predicate::InstalledPath => w.files.contains(&self.value),
            Predicate::ImportPrefix => w
                .imports
                .range(self.value.clone()..)
                .take_while(|m| m.starts_with(&self.value))
                .any(|m| self.matches(m)),
        };
        if matched {
            let (kind, remedy) = match self.predicate {
                Predicate::Distribution => (
                    "distribution",
                    "Review the dependency origin and requesting package.",
                ),
                Predicate::ImportPrefix => (
                    "import prefix",
                    "Check expected import ownership against the wheel inventory.",
                ),
                Predicate::InstalledPath => (
                    "installed path",
                    "Compare the installed path with the approved inventory.",
                ),
            };
            r.finding(
                Decision::Review,
                "community.match",
                &w.name,
                &format!(
                    "{} matched {kind} {} ({:?} confidence)",
                    self.id, self.value, self.confidence
                ),
                remedy,
            );
        }
    }
}
pub fn parse(text: &str) -> Result<Vec<Rule>> {
    ensure!(text.len() <= 65536, "Rule pack exceeds 64 KiB.");
    let mut pack: Pack = toml::from_str(text).map_err(|e: toml::de::Error| {
        let line = e.span().map_or(1, |s| {
            1 + text.as_bytes()[..s.start.min(text.len())]
                .iter()
                .filter(|b| **b == b'\n')
                .count()
        });
        anyhow::anyhow!("Invalid rule schema near line {line}. Compare with rules/example.toml.")
    })?;
    ensure!(
        pack.schema_version == 1 && (1..=64).contains(&pack.rules.len()),
        "Expected schema v1 with 1 to 64 rules."
    );
    let mut ids = BTreeSet::new();
    for (idx, rule) in pack.rules.iter().enumerate() {
        let num = idx + 1;
        ensure!(
            rule.id
                .strip_prefix("ADG-PY-")
                .is_some_and(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
                && ids.insert(rule.id.clone()),
            "Rule {num} needs a unique ADG-PY-NNN ID."
        );
        ensure!(
            rule.scope == "pypi"
                && [&rule.rationale, &rule.remedy]
                    .iter()
                    .all(|s| !s.trim().is_empty()
                        && s.len() <= 256
                        && !s.chars().any(char::is_control)),
            "Check scope, rationale and remedy in rule {num}."
        );
        ensure!(
            [&rule.value, &rule.positive, &rule.negative]
                .iter()
                .all(|s| valid(rule.predicate, s)),
            "Invalid selector or fixture in rule {num}."
        );
        ensure!(
            rule.matches(&rule.positive) && !rule.matches(&rule.negative),
            "Fixture failed in rule {num}."
        );
    }
    pack.rules.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(pack.rules)
}
