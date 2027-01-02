//! Explicit public queries only. No ambient proxies, redirects or package-provided endpoints.
use crate::{Decision, Policy, Report, bounded, digest, wheel};
use anyhow::{Context, Result, ensure};
use reqwest::{Url, blocking::Client};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
#[derive(Debug)]
struct Stale;
impl std::fmt::Display for Stale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stale evidence")
    }
}
impl std::error::Error for Stale {}
const JSON_MAX: usize = 4 * 1024 * 1024;
#[derive(Deserialize)]
struct Index {
    name: String,
    files: Vec<File>,
}
#[derive(Deserialize)]
struct File {
    filename: String,
    url: String,
    hashes: Hashes,
    yanked: serde_json::Value,
}
#[derive(Deserialize)]
struct Hashes {
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPage<'a> {
    #[serde(default, borrow)]
    vulns: Vec<&'a serde_json::value::RawValue>,
    #[serde(default, borrow, deserialize_with = "present_token")]
    next_page_token: Option<&'a serde_json::value::RawValue>,
}
fn present_token<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<&'de serde_json::value::RawValue>, D::Error> {
    Deserialize::deserialize(d).map(Some)
}
struct Page {
    vulns: Vec<Advisory>,
    next_page_token: Option<String>,
    incomplete: bool,
}
#[derive(Deserialize, Serialize)]
struct Advisory {
    id: String,
    modified: String,
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    severity: Vec<Severity>,
}
#[derive(Deserialize, Serialize)]
struct Severity {
    score: String,
}

impl Severity {
    fn critical(&self) -> bool {
        // Preserve numeric data and score standard OSV vectors locally.
        let raw = self.score.trim();
        raw.parse::<f64>().is_ok_and(|x| x >= 9.)
            || (raw.len() <= 512
                && raw.is_ascii()
                && raw.starts_with("CVSS:")
                && raw
                    .parse::<polycvss::Vector>()
                    .is_ok_and(|v| polycvss::Score::from(v) >= polycvss::Score::from(9.0)))
    }
}
#[derive(Deserialize, Serialize)]
struct Cached {
    key: String,
    at: u64,
    bytes: Vec<u8>,
    sha256: String,
}
mod platform;

pub struct Sources {
    remaining: Option<std::cell::Cell<usize>>,
    client: Option<Client>,
    cache: Option<PathBuf>,
}
impl Sources {
    pub fn new(online: bool, cache: Option<PathBuf>) -> Result<Self> {
        if let Some(dir) = &cache {
            if online && !dir.exists() {
                let mut b = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    b.mode(0o700);
                }
                b.create(dir)?;
            }
            ensure!(dir.symlink_metadata()?.is_dir(), "cache directory");
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    dir.metadata()?.uid() == rustix::process::geteuid().as_raw()
                        && dir.metadata()?.mode() & 0o077 == 0,
                    "private cache required"
                );
            }
        }
        let client = if online {
            Some(
                Client::builder()
                    .no_proxy()
                    .https_only(true)
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(15))
                    .connect_timeout(Duration::from_secs(5))
                    .user_agent(concat!("adg/", env!("CARGO_PKG_VERSION")))
                    .build()?,
            )
        } else {
            None
        };
        Ok(Self {
            client,
            cache,
            remaining: None,
        })
    }
    /// The way to the network, when this may use it.
    pub(crate) fn client(&self) -> Option<&Client> {
        self.client.as_ref()
    }

    pub(crate) fn offline(&self) -> bool {
        self.client.is_none()
    }
    /// The private cache folder, checked when this was made.
    pub(crate) fn dir(&self) -> Option<&Path> {
        self.cache.as_deref()
    }
    pub fn limit_requests(mut self, limit: usize) -> Self {
        self.remaining = Some(std::cell::Cell::new(limit));
        self
    }
    pub(crate) fn read(
        &self,
        key: &str,
        now: u64,
        ttl: u64,
        max: usize,
        fetch: impl FnOnce(&Client) -> Result<Vec<u8>>,
    ) -> Result<(Vec<u8>, u64)> {
        let path = self
            .cache
            .as_ref()
            .map(|dir| dir.join(digest(key.as_bytes())));
        if let Some(file) = &path
            && let Ok(raw) = cache_file(file, max * 4 + 1024)
            && let Ok(c) = serde_json::from_slice::<Cached>(&raw)
            && c.key == key
            && c.bytes.len() <= max
            && digest(&c.bytes) == c.sha256
        {
            if c.at <= now && now - c.at < ttl {
                return Ok((c.bytes, c.at));
            }
            if self.client.is_none() {
                return Err(Stale.into());
            }
        }
        if let Some(left) = &self.remaining {
            left.set(left.get().checked_sub(1).context("request limit")?);
        }
        let data = fetch(self.client.as_ref().context("offline cache miss")?)?;
        ensure!(data.len() <= max, "limit");
        if let Some(file) = path {
            let entry = Cached {
                key: key.into(),
                at: now,
                sha256: digest(&data),
                bytes: data,
            };
            store(&file, &serde_json::to_vec(&entry)?)?;
            return Ok((entry.bytes, now));
        }
        Ok((data, now))
    }
    pub fn advisory(&self, n: &str, v: &str, p: &Policy, r: &mut Report) {
        self.lookup("PyPI", n, v, p, r)
    }
    pub fn lookup(&self, ecosystem: &str, n: &str, v: &str, p: &Policy, r: &mut Report) {
        let key = if ecosystem == "PyPI" {
            format!("advisories:{n}=={v}")
        } else {
            format!("advisories:{ecosystem}:{n}=={v}")
        };
        let subject = if ecosystem == "PyPI" {
            n.to_owned()
        } else {
            format!("{n}@{v}")
        };
        // The local list needs no other evidence to stop a package.
        if let Some(hit) = crate::malware::listed(self, ecosystem, n, Some(v)) {
            let evidence = format!("{} in the local malware list of {}", hit.id, hit.day);
            let remedy = if hit.kind == crate::malware::Kind::Every {
                "OSV lists every version of this package as malware. Do not use it."
            } else {
                "Check the advisory and choose an unaffected release."
            };
            r.finding(
                Decision::Block,
                "advisory.malware",
                &subject,
                &evidence,
                remedy,
            );
            r.checks.insert(key, "local malware list".into());
            return;
        }
        let mut next: Option<String> = None;
        let mut seen = std::collections::BTreeSet::new();
        let mut retrieved = r.evaluated_at;
        let mut records = 0;
        let mut complete = true;
        for index in 0..8 {
            let mut body =
                serde_json::json!({"package":{"name":n,"ecosystem":ecosystem},"version":v});
            let page_key = if let Some(token) = next.take() {
                let part = format!("{key}:{retrieved}:{}", digest(token.as_bytes()));
                body["page_token"] = token.into();
                part
            } else {
                key.clone()
            };
            let query = self
                .read(
                    &page_key,
                    r.evaluated_at,
                    p.max_age_seconds,
                    JSON_MAX,
                    |client| {
                        let res = client
                            .post("https://api.osv.dev/v1/query")
                            .json(&body)
                            .send()?;
                        response(res, JSON_MAX, true)
                    },
                )
                .and_then(|(b, t)| Ok((parse_page(&b)?, t, digest(&b))));
            let (page, t, hash) = match query {
                Ok(value) => value,
                Err(error) => {
                    let stale = error.is::<Stale>();
                    let status = if stale {
                        "stale"
                    } else {
                        "unavailable or invalid"
                    };
                    r.checks
                        .insert(key, format!("{status} after {index} complete pages"));
                    if p.require_advisories || index > 0 {
                        r.incomplete(
                            if stale {
                                "advisory.stale"
                            } else if index > 0 {
                                "advisory.pagination"
                            } else {
                                "advisory.unavailable"
                            },
                            &subject,
                        );
                    } else {
                        r.assessment.availability(if stale {
                            crate::assessment::Availability::Stale
                        } else {
                            crate::assessment::Availability::Unavailable
                        });
                    }
                    return;
                }
            };
            r.checks
                .insert(format!("evidence:{key}:{index}"), format!("{t}:{hash}"));
            retrieved = retrieved.min(t);
            if page.incomplete {
                complete = false;
                r.incomplete("advisory.invalid-record", &subject);
            }
            records += page.vulns.len();
            for a in page.vulns {
                if let Some(when) = a.withdrawn {
                    // A withdrawal must already have happened when this page
                    // was retrieved. An arbitrary string cannot clear a pin.
                    if !time::OffsetDateTime::parse(
                        &when,
                        &time::format_description::well_known::Rfc3339,
                    )
                    .is_ok_and(|d| u64::try_from(d.unix_timestamp()).is_ok_and(|stamp| stamp <= t))
                    {
                        complete = false;
                        r.incomplete("advisory.invalid-withdrawal", &subject);
                        continue;
                    }
                    r.checks
                        .insert(format!("withdrawn:{}", a.id), "excluded".into());
                    continue;
                }
                let malware =
                    a.id.starts_with("MAL-") || a.aliases.iter().any(|id| id.starts_with("MAL-"));
                let critical = a.severity.iter().any(Severity::critical);
                r.finding(
                    if malware || critical {
                        Decision::Block
                    } else {
                        Decision::Review
                    },
                    if malware {
                        "advisory.malware"
                    } else {
                        "advisory.vulnerability"
                    },
                    &subject,
                    &a.id,
                    "Check the advisory and choose an unaffected release.",
                );
            }

            match page.next_page_token {
                None => {
                    if complete {
                        r.assessment
                            .availability(crate::assessment::Availability::Fresh);
                    }
                    r.checks.insert(
                        key,
                        format!(
                            "OSV retrieved {retrieved}, {records} records in {} page(s)",
                            index + 1
                        ),
                    );
                    return;
                }
                Some(token)
                    if (1..=2048).contains(&token.len())
                        && token.bytes().all(|c| c.is_ascii_graphic())
                        && seen.insert(token.clone()) =>
                {
                    next = Some(token);
                }
                _ => break,
            }
        }
        r.checks.insert(key, "incomplete pagination".into());
        r.incomplete("advisory.pagination", &subject);
    }
    pub fn public(&self, n: &str, v: &str, r: &mut Report) -> Result<wheel::Wheel> {
        ensure!(crate::canonical(n)? == n && wheel::valid_version(v), "pin");
        let file = select(&self.index(n, r)?, n, v)?;
        self.wheel(n, file, r).map(|(wheel, _)| wheel)
    }
    /// PyPI's list of the files of a project.
    fn index(&self, n: &str, r: &mut Report) -> Result<Vec<u8>> {
        let (raw, at) = self.read(&format!("pypi:{n}"), r.evaluated_at, 3600, JSON_MAX, |c| {
            response(
                c.get(format!("https://pypi.org/simple/{n}/"))
                    .header("Accept", "application/vnd.pypi.simple.v1+json")
                    .send()?,
                JSON_MAX,
                true,
            )
        })?;
        r.checks
            .insert(format!("pypi:{n}"), format!("retrieved {at}"));
        Ok(raw)
    }
    /// A listed file, from the cache or PyPI, read as a wheel, and its size.
    fn wheel(&self, n: &str, file: File, r: &mut Report) -> Result<(wheel::Wheel, usize)> {
        let url = artifact_url(&file)?;
        let max = wheel::max_bytes(&file.filename);
        if file.yanked != false {
            r.finding(
                Decision::Review,
                "registry.yanked",
                n,
                "yanked release",
                "Select a supported release.",
            );
        }
        // Cache binary artifacts separately, keyed by the expected registry digest.
        let path = self
            .cache
            .as_ref()
            .map(|dir| dir.join(format!("wheel-{}", file.hashes.sha256)));
        let data = if let Some(cache) = &path
            && let Ok(bytes) = cache_file(cache, max)
            && digest(&bytes) == file.hashes.sha256
        {
            bytes
        } else {
            let client = self.client.as_ref().context("offline")?;
            // A large library takes longer than a registry answer does.
            let request = client.get(url).timeout(Duration::from_secs(120));
            let bytes = response(request.send()?, max, false)?;
            if digest(&bytes) != file.hashes.sha256 {
                r.finding(
                    Decision::Block,
                    "registry.hash",
                    n,
                    "digest mismatch",
                    "Discard the artifact.",
                );
                anyhow::bail!("digest");
            }
            if let Some(path) = path {
                store(&path, &bytes)?;
            }
            bytes
        };
        Ok((wheel::parse(&file.filename, &data)?, data.len()))
    }
}
pub fn cache_file(path: &Path, max: usize) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_file()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.nlink() == 1
                && meta.mode() & 0o022 == 0,
            "unsafe evidence file"
        );
    }
    bounded(path, max)
}

fn store(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().context("cache")?)?;
    tmp.write_all(bytes)?;
    tmp.persist(path)?;
    Ok(())
}
fn parse_page(data: &[u8]) -> Result<Page> {
    // Decode records separately so a malformed sibling cannot discard an
    // otherwise valid advisory. Raw values preserve duplicate-field checks.
    let raw: RawPage<'_> = serde_json::from_slice(data)?;
    ensure!(
        raw.vulns.len() <= 1000 && data.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{'),
        "invalid page"
    );
    let mut page = Page {
        vulns: vec![],
        next_page_token: None,
        incomplete: false,
    };
    for row in raw.vulns {
        let valid = serde_json::from_str::<Advisory>(row.get())
            .ok()
            .filter(|a| {
                row.get().starts_with('{')
                    && !a.modified.is_empty()
                    && !a.id.is_empty()
                    && a.id.len() < 128
                    && a.id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            });
        if let Some(item) = valid {
            page.vulns.push(item)
        } else {
            page.incomplete = true
        }
    }
    ensure!(
        !page.incomplete || !page.vulns.is_empty(),
        "invalid records"
    );
    if let Some(value) = raw.next_page_token {
        match serde_json::from_str(value.get()) {
            Ok(token) => page.next_page_token = Some(token),
            Err(_) => page.incomplete = true,
        }
    }
    Ok(page)
}
fn accepted_type(ct: &str, json: bool) -> bool {
    if json {
        matches!(
            ct,
            "application/json" | "application/vnd.pypi.simple.v1+json"
        )
    } else {
        // Some PyPI artifacts carry the storage provider's binary/octet-stream.
        // Origin, filename, SHA-256 and wheel structure are checked independently.
        matches!(
            ct,
            "application/octet-stream" | "binary/octet-stream" | "application/zip"
        )
    }
}
fn response(res: reqwest::blocking::Response, max: usize, json: bool) -> Result<Vec<u8>> {
    ensure!(
        res.status().as_u16() == 200 && res.content_length().is_none_or(|l| l <= max as u64),
        "http"
    );
    let ct = res
        .headers()
        .get("content-type")
        .context("type")?
        .to_str()?
        .split(';')
        .next()
        .unwrap_or("");
    ensure!(accepted_type(ct, json), "unexpected response type");
    let mut buf = Vec::new();
    res.take(max as u64 + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() <= max, "size");
    Ok(buf)
}
fn artifact_url(file: &File) -> Result<Url> {
    let u = Url::parse(&file.url)?;
    ensure!(
        u.scheme() == "https"
            && u.host_str() == Some("files.pythonhosted.org")
            && u.port().is_none()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
            && u.path().starts_with("/packages/")
            && u.path().rsplit('/').next() == Some(&file.filename),
        "artifact origin"
    );
    Ok(u)
}
fn select(raw: &[u8], n: &str, v: &str) -> Result<File> {
    let idx: Index = serde_json::from_slice(raw)?;
    ensure!(crate::canonical(&idx.name)? == n, "registry mismatch");
    let suffix = format!("-{v}");
    let mut candidates = idx.files.into_iter().filter(|f| {
        wheel::pure_prefix(&f.filename)
            .and_then(|stem| stem.strip_suffix(&suffix))
            .is_some_and(|s| crate::canonical(s).is_ok_and(|name| name == n))
    });
    let file = candidates.next().context("wheel unavailable")?;
    ensure!(
        candidates.next().is_none()
            && file.hashes.sha256.len() == 64
            && file.hashes.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "artifact selection"
    );
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn artifact_media_types() {
        assert!(accepted_type("binary/octet-stream", false));
        assert!(!accepted_type("binary/octet-stream", true));
        assert!(!accepted_type("text/html", false));
        assert!(!accepted_type("application/json", false));
    }
    #[test]
    fn pages() {
        assert!(parse_page(b"{}").unwrap().vulns.is_empty());
        for b in [
            "null",
            "{\"error\":true}",
            "{\"vulns\":null}",
            "{\"vulns\":[{}]}",
        ] {
            assert!(parse_page(b.as_bytes()).is_err());
        }
    }
    #[test]
    fn registry() {
        let body = serde_json::json!({"name":"demo","files":[{"filename":"demo-1-py3-none-any.whl","hashes":{"sha256":"1".repeat(64)},"url":"https://files.pythonhosted.org/packages/demo-1-py3-none-any.whl","yanked":false}]});
        let mut f = select(body.to_string().as_bytes(), "demo", "1").unwrap();
        assert!(artifact_url(&f).is_ok());
        f.url = "https://localhost/packages/demo-1-py3-none-any.whl".into();
        assert!(artifact_url(&f).is_err());
    }
    #[test]
    fn cache() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let key = "advisories:demo==1";
        let data = br#"{"vulns":[{"id":"MAL-2026-1","modified":"2026-01-01"}]}"#;
        let c = Cached {
            key: key.into(),
            at: 10,
            bytes: data.to_vec(),
            sha256: digest(data),
        };
        store(
            &dir.path().join(digest(key.as_bytes())),
            &serde_json::to_vec(&c).unwrap(),
        )
        .unwrap();
        let s = Sources::new(false, Some(dir.path().into())).unwrap();
        let p = Policy::parse(crate::DEFAULT_POLICY).unwrap();
        for (now, d) in [
            (9, Decision::Unknown),
            (11, Decision::Block),
            (86410, Decision::Unknown),
        ] {
            let mut r = Report::new(&p, now);
            s.advisory("demo", "1", &p, &mut r);
            assert_eq!(r.decision, d);
        }
    }
}
