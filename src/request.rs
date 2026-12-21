//! One package proposal. The caller supplies data, never a URL, path, policy or credential.
use adg::{Decision, Policy, Report, sources::Sources};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(serde::Deserialize, clap::Args, Debug)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Package {
    /// PyPI, npm, crates.io, Go, Maven, Packagist, RubyGems, or NuGet.
    #[arg(long, default_value = "PyPI")]
    pub ecosystem: String,
    /// Registry name only. No paths, URLs or package manager options.
    pub name: String,
    /// One exact version. Do not supply ranges or tags.
    pub version: String,
}

#[cfg(feature = "mcp")]
use rmcp::schemars;

pub fn npm_name(n: &str) -> bool {
    let part = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphanumeric())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    };
    n.len() <= 214
        && (part(n)
            || n.strip_prefix('@')
                .and_then(|s| s.split_once('/'))
                .is_some_and(|(scope, p)| part(scope) && part(p)))
}

pub fn release(v: &str) -> bool {
    let identifiers = |s: &str, prerelease: bool| {
        s.split('.').all(|item| {
            !item.is_empty()
                && item.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !(prerelease
                    && item.len() > 1
                    && item.starts_with('0')
                    && item.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    if v.len() > 128 {
        return false;
    }
    let core = if let Some((s, build)) = v.split_once('+') {
        if !identifiers(build, false) {
            return false;
        }
        s
    } else {
        v
    };
    let core = if let Some((s, pre)) = core.split_once('-') {
        if !identifiers(pre, true) {
            return false;
        }
        s
    } else {
        core
    };
    core.split('.').count() == 3 && adg::wheel::valid_version(core)
}
impl Package {
    pub fn normalized(&self) -> Result<(&'static str, String)> {
        let n = self.name.as_str();
        let v = self.version.as_str();
        ensure!(
            n.len() <= 214 && !n.is_empty() && v.len() <= 128 && !v.is_empty(),
            "coordinate length"
        );
        let part = |s: &str| {
            s.starts_with(|c: char| c.is_ascii_alphanumeric())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        let eco = match self.ecosystem.to_ascii_lowercase().as_str() {
            "pypi" => {
                ensure!(adg::wheel::valid_version(v), "numeric Python pin");
                return Ok(("PyPI", adg::canonical(n)?));
            }
            "npm" if npm_name(n) => "npm",
            "crates.io" if part(n) => "crates.io",
            "rubygems" if part(n) => "RubyGems",
            "nuget" if part(n) => "NuGet",
            "go" if n.contains('/') && n.split('/').all(part) && v.starts_with('v') => "Go",
            "maven" if n.split_once(':').is_some_and(|(g, a)| part(g) && part(a)) => "Maven",
            "packagist" if n.split_once('/').is_some_and(|(g, a)| part(g) && part(a)) => {
                "Packagist"
            }
            _ => anyhow::bail!("unsupported coordinate"),
        };
        let numeric = if eco == "Go" { &v[1..] } else { v };
        ensure!(
            numeric.starts_with(|c: char| c.is_ascii_digit())
                && numeric
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
                && !numeric.contains("..")
                && numeric.ends_with(|c: char| c.is_ascii_alphanumeric()),
            "invalid version"
        );
        if matches!(eco, "npm" | "crates.io" | "Go") {
            ensure!(release(numeric), "expected exact release");
        }
        Ok((eco, n.to_owned()))
    }
}

pub fn review(
    pkg: &Package,
    policy: &Policy,
    cache: Option<&Path>,
    public: bool,
) -> Result<(Decision, Value)> {
    let (eco, name) = pkg.normalized()?;
    let version = &pkg.version;
    ensure!(
        policy.require_advisories,
        "fresh advisories required for agent checks"
    );
    let mut r = Report::new(
        policy,
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    );
    let sources = Sources::new(public, cache.map(Path::to_path_buf))?.limit_requests(10);
    let python = eco == "PyPI";
    r.scope = if python {
        "single-python-wheel"
    } else {
        "advisories-only"
    };
    let mut artifact = None;
    if python && policy.deny.contains(&name) {
        r.finding(
            Decision::Block,
            "policy.denied",
            &name,
            "Distribution denied by policy.",
            "Remove the dependency.",
        );
    } else {
        sources.lookup(eco, &name, version, policy, &mut r);
        if eco == "npm"
            && let Some(dir) = cache
        {
            artifact = crate::npm::cache::inspect(dir, &name, version, &mut r);
        }
        if python && r.decision != Decision::Block {
            match sources.public(&name, version, &mut r) {
                Ok(wheel) => {
                    artifact = Some(wheel.sha256.clone());
                    if !wheel.requires.is_empty() {
                        r.finding(
                            Decision::Unknown,
                            "request.dependencies",
                            &name,
                            "Additional dependencies may be needed.",
                            "Review the complete wheel set with adg plan.",
                        );
                    }
                    r.evaluate(policy, vec![wheel]);
                }
                Err(_) => {
                    r.review_spelling(&name, policy);
                    r.finding(
                        Decision::Unknown, "request.wheel",&name,
                        "No verified pure wheel available.",
                        "Supply fresh trusted cache evidence or inspect the selected wheel locally.",
                    );
                }
            }
        }
    }
    let mut suggestions = std::collections::BTreeSet::new();
    if python {
        if r.findings.iter().any(|f| f.rule == "name.similar") {
            suggestions.extend(policy.similar_owners(&name));
        }
        for module in r.wheels.iter().flat_map(|w| &w.imports) {
            if let Some(owner) = policy.owner_of(module)
                && owner != name
            {
                suggestions.insert(owner);
            }
        }
    }
    let suggestions = suggestions
        .into_iter()
        .filter(|s| !policy.deny.contains(*s))
        .take(5)
        .collect::<Vec<_>>();
    let next = match r.decision {
        Decision::Block => {
            "Stop. Resolve the finding. Independently check any suggested owner before proposing a replacement."
        }
        Decision::Unknown => {
            "Collect missing evidence or review a complete lock. Never assume missing evidence is safe."
        }
        Decision::Review => {
            "Ask the developer to investigate the reported finding before proceeding."
        }
        Decision::Allow => {
            "Only the stated scope passed. Installation requires separate permissions."
        }
    };
    let value = json!({"schema_version":1,"snapshot":false,"scope":r.scope,"assessment":r.assessment,
        "ecosystem":eco,"name":name,"version":version,"decision":r.decision,"evaluated_at":r.evaluated_at,
        "policy_sha256":r.policy_sha256,"artifact_sha256":artifact,"checks":r.checks,"findings":r.findings,
        "owners_to_verify":suggestions,"next_step":next,"install_authorized":false});
    Ok((r.decision, value))
}

pub fn run(
    pkg: &Package,
    p: &Policy,
    cache: Option<&Path>,
    public: bool,
    as_json: bool,
) -> Result<u8> {
    let (decision, r) = review(pkg, p, cache, public)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        println!(
            "{} · {} {}@{} · {}",
            r["decision"].as_str().unwrap(),
            r["ecosystem"].as_str().unwrap(),
            r["name"].as_str().unwrap(),
            pkg.version,
            r["scope"].as_str().unwrap()
        );
        crate::check::display_assessment(&r);
        for f in r["findings"].as_array().unwrap().iter().take(12) {
            println!(
                "  [{}] {}  {}",
                f["rule"].as_str().unwrap(),
                f["evidence"].as_str().unwrap(),
                f["remedy"].as_str().unwrap()
            );
        }
        for owner in r["owners_to_verify"].as_array().unwrap() {
            println!("  Configured owner to verify: {}", owner.as_str().unwrap());
        }
        println!("{}", r["next_step"].as_str().unwrap());
    }
    Ok(decision.code())
}
