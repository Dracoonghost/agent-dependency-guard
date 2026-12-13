//! A deliberately small PEP 508 subset for already locked wheels.
//! Reject an entire expression if any part lacks evidence, even on a false branch.
use crate::{canonical, requirements::Requirement, wheel::valid_version};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub python_full_version: String,
    pub sys_platform: String,
}
impl Target {
    pub fn validate(&self) -> Result<()> {
        let v = &self.python_full_version;
        ensure!(
            valid_version(v) && v.starts_with("3.") && v.split('.').count() == 3,
            "expected Python 3.x.y"
        );
        ensure!(
            matches!(self.sys_platform.as_str(), "linux" | "darwin" | "win32"),
            "unsupported platform"
        );
        Ok(())
    }
}

pub fn split_extras(input: &str) -> Result<(String, BTreeSet<String>)> {
    let Some((name, tail)) = input.split_once('[') else {
        return Ok((input.to_owned(), BTreeSet::new()));
    };
    let name = canonical(name.trim())?;
    let (items, rest) = tail.split_once(']').context("unclosed extras")?;
    let mut extras = BTreeSet::new();
    for item in items.split(',') {
        extras.insert(canonical(item.trim())?);
        ensure!(extras.len() <= 16, "extra limit");
    }
    ensure!(
        rest.trim().is_empty() || rest.trim().starts_with(['=', '!', '<', '>', '~', '(']),
        "invalid specifier"
    );
    Ok((format!("{name}{rest}"), extras))
}

fn atom(s: &str, target: Option<&Target>, extra: &str) -> Result<bool> {
    let i = s.find(['=', '!', '<', '>']).context("operator")?;
    let (key, rest) = s.split_at(i);
    let op = ["==", "!=", ">=", "<=", ">", "<"]
        .into_iter()
        .find(|op| rest.starts_with(op))
        .context("operator")?;
    let literal = rest[op.len()..].trim();
    let quote = literal.chars().next().context("quoted value")?;
    ensure!(matches!(quote, '\'' | '"'), "quoted value");
    let value = literal[1..].strip_suffix(quote).context("missing quote")?;
    ensure!(
        value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "unsupported literal"
    );
    let equal = match key.trim() {
        "python_version" | "python_full_version" => {
            let full = &target.context("target required")?.python_full_version;
            let version = if key.trim() == "python_version" {
                full.rsplit_once('.').context("python version")?.0
            } else {
                full
            };
            ensure!(valid_version(value), "numeric marker");
            return Ok(Requirement::parse(&format!("python{op}{value}"))?.matches(version));
        }
        "sys_platform" => target.context("target required")?.sys_platform == value,
        "extra" => {
            if value.is_empty() {
                extra.is_empty()
            } else {
                canonical(value)? == extra
            }
        }
        _ => bail!("unsupported marker"),
    };
    match op {
        "==" => Ok(equal),
        "!=" => Ok(!equal),
        _ => bail!("unsupported string operator"),
    }
}
pub fn active(expression: &str, target: Option<&Target>, extra: &str) -> Result<bool> {
    ensure!(
        expression.len() <= 512 && expression.is_ascii(),
        "marker limit"
    );
    let mut result = false;
    for group in expression.split(" or ") {
        let mut all = true;
        for term in group.split(" and ") {
            all &= atom(term.trim(), target, extra)?;
        }
        result |= all;
    }
    Ok(result)
}
