//! Match numeric release constraints against a supplied lock. No version search.
//! Unsupported forms are errors, even if another clause already failed.
use crate::{canonical, wheel::valid_version};
use anyhow::{Context, Result, ensure};
use std::cmp::Ordering;

fn compare(a: &[&str], b: &[&str]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let left = a.get(i).copied().unwrap_or("0");
        let right = b.get(i).copied().unwrap_or("0");
        let order = left.len().cmp(&right.len()).then(left.cmp(right));
        if !order.is_eq() {
            return order;
        }
    }
    Ordering::Equal
}

pub struct Requirement<'a> {
    pub name: String,
    clauses: Vec<(&'static str, Vec<&'a str>, bool)>,
}
impl<'a> Requirement<'a> {
    pub fn parse(text: &'a str) -> Result<Self> {
        ensure!(
            text.is_ascii() && text.len() <= 1024,
            "unsupported requirement"
        );
        let text = text.trim();
        let end = text
            .find(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c))
            .unwrap_or(text.len());
        let name = canonical(&text[..end])?;
        let mut spec = text[end..].trim();
        if let Some(group) = spec.strip_prefix('(') {
            spec = group.strip_suffix(')').context("group")?.trim();
            ensure!(!spec.is_empty(), "empty group");
        }
        let mut clauses = vec![];
        if !spec.is_empty() {
            for item in spec.split(',') {
                let item = item.trim();
                let op = ["==", "!=", ">=", "<=", "~=", ">", "<"]
                    .into_iter()
                    .find(|op| item.starts_with(op))
                    .context("unsupported operator")?;
                let version = item[op.len()..].trim();
                let prefix = version.ends_with(".*");
                ensure!(!prefix || matches!(op, "==" | "!="), "prefix operator");
                let release = version.strip_suffix(".*").unwrap_or(version);
                ensure!(
                    valid_version(release) && clauses.len() < 32,
                    "numeric constraints only"
                );
                let terms: Vec<_> = release.split('.').collect();
                ensure!(op != "~=" || terms.len() >= 2, "compatible release");
                clauses.push((op, terms, prefix));
            }
        }
        Ok(Self { name, clauses })
    }
    pub fn matches(&self, version: &str) -> bool {
        if !valid_version(version) {
            return false;
        }
        let parts: Vec<_> = version.split('.').collect();
        self.clauses.iter().all(|(op, bound, prefix)| {
            let order = compare(&parts, bound);
            let starts =
                |len: usize| compare(&parts[..parts.len().min(len)], &bound[..len]).is_eq();
            let equal = if *prefix {
                starts(bound.len())
            } else {
                order.is_eq()
            };
            match *op {
                "==" => equal,
                "!=" => !equal,
                ">=" => order.is_ge(),
                "<=" => order.is_le(),
                ">" => order.is_gt(),
                "<" => order.is_lt(),
                "~=" => order.is_ge() && starts(bound.len() - 1),
                _ => false,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numeric() {
        for (spec, version, want) in [
            ("lib", "99", true),
            ("Lib >=1.2, <2, !=1.4.*", "1.4.9", false),
            ("lib (>=1.9,<2)", "1.10", true),
            ("lib~=1.4", "1.99", true),
            ("lib~=1.4.0", "1.5", false),
            ("lib==1.0", "1", true),
            ("lib==1.0.*", "1", true),
            ("lib > 2", "2.0.0", false),
            ("lib<=2.0", "2.1", false),
        ] {
            assert_eq!(
                Requirement::parse(spec).unwrap().matches(version),
                want,
                "{spec}"
            );
        }
    }
    #[test]
    fn reject() {
        for invalid in [
            "pkg[extra]",
            "pkg; python_version>'3'",
            "pkg @ invalid",
            "pkg===2",
            "pkg>=1.*",
            "pkg==1rc1",
            "pkg~=1",
            "pkg,",
            "pkg()",
            "pkg>=2, invalid",
        ] {
            assert!(Requirement::parse(invalid).is_err(), "{invalid}");
        }
    }
}
