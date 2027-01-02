//! Ask a public registry two things about one name: whether a package with that
//! name exists, and when its oldest remaining release was published. The cache
//! keeps only those two facts. No credentials, proxies or redirects.
use crate::sources::Sources;
use anyhow::{Context, Result, bail, ensure};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use std::{
    collections::HashMap,
    io::{BufReader, Read},
    time::Duration,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// A name can be published or removed at any time, so an answer is kept a day.
const TTL: u64 = 86400;
// npm lists every version in one document. The largest are tens of megabytes.
const WIRE_MAX: u64 = 8 << 20;
const BODY_MAX: u64 = 64 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registry {
    Npm,
    PyPI,
}

impl Registry {
    pub fn host(self) -> &'static str {
        match self {
            Registry::Npm => "registry.npmjs.org",
            Registry::PyPI => "pypi.org",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fact {
    /// The registry has no package to install under this name.
    Missing,
    /// When the oldest release still on the registry was published, in seconds
    /// since 1970. A name that changed hands and lost its old releases is new.
    First(u64),
}

/// The cached form of a fact. Exactly one field is set.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    missing: bool,
}

#[derive(Deserialize)]
struct Packument {
    name: String,
    /// Absent once every version has been removed.
    #[serde(default)]
    versions: HashMap<String, IgnoredAny>,
    /// One date for each version, beside `created`, `modified` and `unpublished`.
    #[serde(default)]
    time: HashMap<String, serde_json::Value>,
}
#[derive(Deserialize)]
struct Simple {
    name: String,
    files: Vec<Upload>,
}
#[derive(Deserialize)]
struct Upload {
    #[serde(rename = "upload-time")]
    at: Option<String>,
}

/// A lowercase npm name with an optional scope. Safe to place in a URL path.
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

/// One answer, from the cache while it is fresh. Nothing when the name is not
/// in registry form, the registry was not reached or said something
/// unexpected, or `wait` ran out. The caller must not read that as "exists".
pub fn lookup(
    sources: &Sources,
    registry: Registry,
    name: &str,
    now: u64,
    wait: Duration,
) -> Option<Fact> {
    let (label, valid) = match registry {
        Registry::Npm => ("npm", npm_name(name)),
        Registry::PyPI => ("PyPI", crate::canonical(name).is_ok_and(|n| n == name)),
    };
    if !valid {
        return None;
    }
    let key = format!("registry:{label}:{name}");
    let read = |ttl| {
        let (raw, at) = sources
            .read(&key, now, ttl, 64, |client| {
                let (url, kind) = match registry {
                    Registry::Npm => (
                        format!("https://registry.npmjs.org/{}", name.replace('/', "%2f")),
                        "application/json",
                    ),
                    Registry::PyPI => (
                        format!("https://pypi.org/simple/{name}/"),
                        "application/vnd.pypi.simple.v1+json",
                    ),
                };
                let record = match fetch(client, &url, kind, registry, name, wait)? {
                    Fact::Missing => Record {
                        first: None,
                        missing: true,
                    },
                    Fact::First(at) => Record {
                        first: Some(at),
                        missing: false,
                    },
                };
                Ok(serde_json::to_vec(&record)?)
            })
            .ok()?;
        match serde_json::from_slice(&raw).ok()? {
            Record {
                first: Some(first),
                missing: false,
            } => Some((Fact::First(first), at)),
            Record {
                first: None,
                missing: true,
            } => Some((Fact::Missing, at)),
            _ => None,
        }
    };
    let (fact, at) = read(TTL)?;
    // "Missing" leads to a refusal that nobody can approve, and the name may
    // have been published since. Ask again whenever the registry can be asked.
    if fact == Fact::Missing && at != now && !sources.offline() {
        return Some(read(0)?.0);
    }
    Some(fact)
}

/// Ask for one document. Nothing when the registry plainly says "not found".
/// The body is read as it arrives, and a cut-off one does not parse.
pub(crate) fn open(
    client: &Client,
    url: &str,
    accept: &str,
    kinds: &[&str],
    wait: Duration,
) -> Result<Option<impl Read + use<>>> {
    ensure!(!wait.is_zero(), "time");
    let res = client
        .get(url)
        .header("Accept", accept)
        .header("Accept-Encoding", "gzip")
        .timeout(wait)
        .send()?;
    // Only a plain "not found" means missing. A limit, an error or a redirect
    // says nothing about the name.
    match res.status().as_u16() {
        200 => (),
        404 => return Ok(None),
        _ => bail!("http"),
    }
    let header = |key| {
        res.headers()
            .get(key)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    };
    let kind = header("content-type").split(';').next().unwrap_or_default();
    ensure!(kinds.contains(&kind), "type");
    let packed = match header("content-encoding") {
        "" | "identity" => false,
        "gzip" => true,
        _ => bail!("encoding"),
    };
    let wire = res.take(WIRE_MAX);
    let body: Box<dyn Read> = if packed {
        Box::new(flate2::read::GzDecoder::new(wire))
    } else {
        Box::new(wire)
    };
    Ok(Some(BufReader::new(body.take(BODY_MAX))))
}

fn fetch(
    client: &Client,
    url: &str,
    kind: &str,
    registry: Registry,
    name: &str,
    wait: Duration,
) -> Result<Fact> {
    match open(client, url, kind, &[kind], wait)? {
        Some(body) => first(registry, name, body),
        None => Ok(Fact::Missing),
    }
}

/// Read the fact out of a registry answer for `name`.
fn first(registry: Registry, name: &str, body: impl Read) -> Result<Fact> {
    let stamp = |text: &str| -> Result<u64> {
        Ok(u64::try_from(
            OffsetDateTime::parse(text, &Rfc3339)?.unix_timestamp(),
        )?)
    };
    let oldest = match registry {
        Registry::Npm => {
            let doc: Packument = serde_json::from_reader(body)?;
            ensure!(doc.name == name, "name");
            if doc.versions.is_empty() {
                return Ok(Fact::Missing);
            }
            doc.versions
                .keys()
                .filter_map(|version| doc.time.get(version)?.as_str())
                .map(stamp)
                .collect::<Result<Vec<_>>>()?
        }
        // A project whose files were all deleted gives no date, so no answer.
        Registry::PyPI => {
            let doc: Simple = serde_json::from_reader(body)?;
            ensure!(crate::canonical(&doc.name)? == name, "name");
            doc.files
                .iter()
                .filter_map(|file| file.at.as_deref())
                .map(stamp)
                .collect::<Result<Vec<_>>>()?
        }
    };
    Ok(Fact::First(oldest.into_iter().min().context("no date")?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const NPM: &str = r#"{"name":"x","versions":{"2.0.0":{"time":"no"},"1.0.0":{}},
        "time":{"created":"2010-01-01T00:00:00.000Z","modified":"2026-01-01T00:00:00.000Z",
        "0.9.0":"2011-01-01T00:00:00.000Z","1.0.0":"2013-08-03T00:21:08.123Z","2.0.0":"2014-01-01T00:00:00.000Z"}}"#;

    #[test]
    fn the_oldest_remaining_release_is_read_from_each_registry() {
        let read = |registry, body: &str| first(registry, "x", body.as_bytes());
        // 0.9.0 was removed, so 1.0.0 is the oldest release left.
        assert_eq!(read(Registry::Npm, NPM).unwrap(), Fact::First(1375489268));
        let gone = r#"{"name":"x","time":{"created":"2013-08-03T00:21:08.123Z","unpublished":{"time":"2020-01-01T00:00:00.000Z"}}}"#;
        assert_eq!(read(Registry::Npm, gone).unwrap(), Fact::Missing);
        let pypi = r#"{"meta":{"api-version":"1.4"},"name":"X","files":[
            {"filename":"x-2.whl","upload-time":"2025-02-13T10:25:04.294280Z"},
            {"filename":"x-1.whl","upload-time":"2024-02-13T10:25:04Z"},
            {"filename":"x-0.whl"}]}"#;
        assert_eq!(read(Registry::PyPI, pypi).unwrap(), Fact::First(1707819904));
        for (registry, body) in [
            (
                Registry::Npm,
                r#"{"name":"y","versions":{"1.0.0":{}},"time":{"1.0.0":"2014-01-01T00:00:00Z"}}"#,
            ),
            (
                Registry::Npm,
                r#"{"name":"x","versions":{"1.0.0":{}},"time":{"created":"2014-01-01T00:00:00Z"}}"#,
            ),
            (
                Registry::Npm,
                r#"{"name":"x","versions":{"1.0.0":{}},"time":{"1.0.0":"yesterday"}}"#,
            ),
            (
                Registry::Npm,
                r#"{"name":"x","versions":{"1.0.0":{}},"time":{"1.0.0":"1960-01-01T00:00:00Z"}}"#,
            ),
            (
                Registry::Npm,
                r#"{"name":"x","versions":{"1.0.0":{}},"time":{"1.0.0":"2014-01-01T00:00:00Z"}} x"#,
            ),
            (Registry::Npm, r#"{"versions":{}}"#),
            (
                Registry::PyPI,
                r#"{"name":"y","files":[{"upload-time":"2024-02-13T10:25:04Z"}]}"#,
            ),
            (Registry::PyPI, r#"{"name":"x","files":[]}"#),
            (
                Registry::PyPI,
                r#"{"name":"x","files":[{"filename":"x-0.whl"}]}"#,
            ),
            (
                Registry::PyPI,
                r#"{"name":"x","files":[{"upload-time":"soon"}]}"#,
            ),
            (Registry::PyPI, "<html>"),
        ] {
            assert!(read(registry, body).is_err(), "{body}");
        }
    }

    /// Answer one request on this machine with the given bytes, after a delay.
    fn serve(reply: Vec<u8>, delay: Duration) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 4096]);
            std::thread::sleep(delay);
            let _ = stream.write_all(&reply);
        });
        url
    }

    fn reply(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
            body.len()
        )
        .into_bytes();
        out.extend(body);
        out
    }

    #[test]
    fn only_a_plain_answer_becomes_a_fact() {
        const JSON: &str = "Content-Type: application/json\r\n";
        // As `Sources` builds it, but for a server on this machine.
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let ask = |reply: Vec<u8>, delay: u64, wait: u64| {
            fetch(
                &client,
                &serve(reply, Duration::from_millis(delay)),
                "application/json",
                Registry::Npm,
                "x",
                Duration::from_millis(wait),
            )
        };
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        packed.write_all(NPM.as_bytes()).unwrap();
        let packed = packed.finish().unwrap();
        let gzip = format!("{JSON}Content-Encoding: gzip\r\n");
        let found = Fact::First(1375489268);
        assert_eq!(
            ask(reply("200 OK", JSON, NPM.as_bytes()), 0, 5000).unwrap(),
            found
        );
        assert_eq!(
            ask(reply("200 OK", &gzip, &packed), 0, 5000).unwrap(),
            found
        );
        let charset = "Content-Type: application/json; charset=utf-8\r\n";
        assert_eq!(
            ask(reply("200 OK", charset, NPM.as_bytes()), 0, 5000).unwrap(),
            found
        );
        let missing = reply("404 Not Found", JSON, br#"{"error":"Not found"}"#);
        assert_eq!(ask(missing, 0, 5000).unwrap(), Fact::Missing);
        // Nothing else is an answer, and above all nothing else means "missing".
        let moved = format!("{JSON}Location: /y\r\n");
        for (what, bytes) in [
            ("limit", reply("429 Too Many Requests", JSON, b"{}")),
            ("error", reply("500 Internal Server Error", JSON, b"{}")),
            ("denied", reply("403 Forbidden", JSON, b"{}")),
            ("gone", reply("410 Gone", JSON, b"{}")),
            ("moved", reply("301 Moved Permanently", &moved, b"")),
            (
                "page",
                reply("200 OK", "Content-Type: text/html\r\n", NPM.as_bytes()),
            ),
            ("untyped", reply("200 OK", "", NPM.as_bytes())),
            (
                "encoding",
                reply(
                    "200 OK",
                    &format!("{JSON}Content-Encoding: br\r\n"),
                    NPM.as_bytes(),
                ),
            ),
            (
                "cut gzip",
                reply("200 OK", &gzip, &packed[..packed.len() - 9]),
            ),
            (
                "cut text",
                reply("200 OK", JSON, &NPM.as_bytes()[..NPM.len() - 2]),
            ),
            ("not gzip", reply("200 OK", &gzip, NPM.as_bytes())),
            ("empty", reply("200 OK", JSON, b"")),
        ] {
            assert!(ask(bytes, 0, 5000).is_err(), "{what}");
        }
        // A slow answer is given up on, and no time at all asks nothing.
        let begun = std::time::Instant::now();
        assert!(ask(reply("200 OK", JSON, NPM.as_bytes()), 3000, 200).is_err());
        assert!(begun.elapsed() < Duration::from_millis(2000));
        assert!(
            fetch(
                &client,
                "http://127.0.0.1:9/x",
                "",
                Registry::Npm,
                "x",
                Duration::ZERO
            )
            .is_err()
        );
    }

    /// Put an answer in a cache folder the way `Sources` stores it.
    fn record(cache: &std::path::Path, key: &str, body: &str, at: u64) {
        let entry = serde_json::json!({"key": key, "at": at, "bytes": body.as_bytes(),
            "sha256": crate::digest(body.as_bytes())});
        std::fs::write(cache.join(crate::digest(key.as_bytes())), entry.to_string()).unwrap();
    }

    #[test]
    fn the_cache_answers_only_for_registry_names() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let offline = Sources::new(false, Some(dir.path().to_owned())).unwrap();
        let wait = Duration::from_secs(1);
        let ask = |registry, name| lookup(&offline, registry, name, 1000, wait);
        record(dir.path(), "registry:npm:left-pad", r#"{"first":7}"#, 1000);
        record(dir.path(), "registry:npm:@a/b", r#"{"missing":true}"#, 1000);
        record(
            dir.path(),
            "registry:PyPI:flask-login",
            r#"{"first":8}"#,
            1000,
        );
        assert_eq!(ask(Registry::Npm, "left-pad"), Some(Fact::First(7)));
        assert_eq!(ask(Registry::Npm, "@a/b"), Some(Fact::Missing));
        assert_eq!(ask(Registry::PyPI, "flask-login"), Some(Fact::First(8)));
        // An answer stored for the other registry, or nothing stored, is no answer.
        assert_eq!(ask(Registry::PyPI, "left-pad"), None);
        assert_eq!(ask(Registry::Npm, "unseen"), None);
        // A name that is not in registry form is never looked up, even if a
        // record sits in the cache under it.
        for (registry, label, name) in [
            (Registry::Npm, "npm", "../etc"),
            (Registry::Npm, "npm", "a/b"),
            (Registry::Npm, "npm", "@a/b/c"),
            (Registry::Npm, "npm", "Upper"),
            (Registry::Npm, "npm", "a?b=c"),
            (Registry::Npm, "npm", ""),
            (Registry::PyPI, "PyPI", "Flask_Login"),
            (Registry::PyPI, "PyPI", "a/b"),
            (Registry::PyPI, "PyPI", "."),
        ] {
            record(
                dir.path(),
                &format!("registry:{label}:{name}"),
                r#"{"missing":true}"#,
                1000,
            );
            assert_eq!(ask(registry, name), None, "{name}");
        }
        // Stored answers that are not exactly one fact, or are a day old.
        for body in [
            r#"{}"#,
            r#"{"first":1,"missing":true}"#,
            r#"{"missing":false}"#,
            r#"{"first":"1"}"#,
        ] {
            record(dir.path(), "registry:npm:odd", body, 1000);
            assert_eq!(ask(Registry::Npm, "odd"), None, "{body}");
        }
        record(dir.path(), "registry:npm:old", r#"{"first":7}"#, 1000);
        assert_eq!(
            lookup(&offline, Registry::Npm, "old", 1000 + TTL, wait),
            None
        );
        assert!(npm_name("@scope/name.js") && npm_name("left-pad"));
    }
}
