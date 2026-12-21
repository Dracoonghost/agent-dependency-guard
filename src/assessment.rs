//! Separate evidence from the final policy decision. Never use a local result as authorization.
use crate::Decision;
use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, Default, Eq, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Availability {
    #[default]
    NotChecked,
    Fresh,
    Unavailable,
    Stale,
    Incomplete,
    Partial,
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct Signatures {
    pub files_scanned: usize,
    pub files_matched: usize,
    /// Retained raw matches on disjoint prose in standalone source.
    pub separated_dns_comments: usize,
    pub incomplete: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct Assessment {
    /// None if no local scan or policy finding was made (e.g. a registry-only query).
    pub local: Option<Decision>,
    pub local_incomplete: bool,
    pub local_review: bool,
    pub advisories: Availability,
    pub advisory_decision: Option<Decision>,
    pub signatures: Signatures,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threat_library_version: Option<&'static str>,
    pub findings_truncated: bool,
}

impl Assessment {
    pub fn scanned(&mut self, stats: Signatures) {
        self.threat_library_version = Some(crate::signals::library::VERSION);
        self.local.get_or_insert(Decision::Allow);
        self.signatures.files_scanned += stats.files_scanned;
        self.signatures.files_matched += stats.files_matched;
        self.signatures.separated_dns_comments += stats.separated_dns_comments;
        self.signatures.incomplete |= stats.incomplete;
    }
    pub(crate) fn availability(&mut self, status: Availability) {
        use Availability::*;
        self.advisories = match self.advisories {
            NotChecked => status,
            s if s == status => s,
            _ => Partial,
        };
        let result = if status == Fresh {
            Decision::Allow
        } else {
            Decision::Unknown
        };
        self.advisory_decision = self.advisory_decision.max(Some(result));
    }
    pub(crate) fn finding(&mut self, rule: &str, d: Decision) {
        // The source collector can omit locations before the report-wide limit.
        self.findings_truncated |= rule == "source.finding-limit";
        if rule.starts_with("advisory.") {
            self.advisory_decision = self.advisory_decision.max(Some(d));
            if d == Decision::Unknown {
                self.availability(match rule {
                    "advisory.stale" => Availability::Stale,
                    "advisory.missing" | "advisory.no-cache" | "advisory.unavailable" => {
                        Availability::Unavailable
                    }
                    _ => Availability::Incomplete,
                });
            }
        } else {
            self.local = self.local.max(Some(d));
            self.local_incomplete |= d == Decision::Unknown;
            self.local_review |= d == Decision::Review;
        }
    }
    pub fn summary(&self) -> String {
        format!(
            "Local checks {} · Advisory evidence {:?} {} · YARA-X {} files, {} matched{}{}",
            self.local
                .map(|v| format!("{v:?}"))
                .unwrap_or_else(|| "not checked".into()),
            self.advisories,
            self.advisory_decision
                .map(|d| format!("({d:?})"))
                .unwrap_or_default(),
            self.signatures.files_scanned,
            self.signatures.files_matched,
            if self.signatures.incomplete {
                " (incomplete)"
            } else {
                ""
            },
            if self.findings_truncated {
                " · Findings truncated"
            } else {
                ""
            }
        )
    }
}
