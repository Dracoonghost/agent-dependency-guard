//! Static discovery and advisory-only reviews. Never run a package manager.
use adg::{Policy, Report, bounded, sources::Sources};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const LOCKS: &[(&str, &str)] = &[
    ("package-lock.json", "npm"),
    ("pnpm-lock.yaml", "npm"),
    ("yarn.lock", "npm"),
    ("Gemfile.lock", "RubyGems"),
    ("gradle.lockfile", "Maven"),
    ("dependency-tree.json", "Maven"),
    ("npm-shrinkwrap.json", "npm"),
    ("Cargo.lock", "crates.io"),
    ("go.sum", "Go"),
    ("composer.lock", "Packagist"),
    ("packages.lock.json", "NuGet"),
];
const SIGNS: &[(&str, &str)] = &[
    ("bun.lock", "Bun"),
    ("Cargo.toml", "Rust"),
    ("go.mod", "Go"),
    ("composer.json", "PHP"),
    ("pom.xml", "Maven"),
    ("build.gradle", "Gradle"),
    ("build.gradle.kts", "Kotlin / Gradle"),
    ("global.json", ".NET"),
    ("pubspec.yaml", "Dart / Flutter"),
    ("Package.swift", "Swift"),
    ("mix.exs", "Elixir"),
    ("Pipfile.lock", "Pipenv"),
    ("manage.py", "Django"),
    ("next.config.js", "Next.js"),
    ("next.config.ts", "Next.js"),
    ("angular.json", "Angular"),
    ("artisan", "Laravel"),
    ("vite.config.ts", "Vite"),
    ("Dockerfile", "Docker"),
    ("compose.yaml", "Docker Compose"),
    ("vercel.json", "Vercel"),
    ("netlify.toml", "Netlify"),
    ("serverless.yml", "Serverless"),
    ("Jenkinsfile", "Jenkins"),
    (".gitlab-ci.yml", "GitLab CI"),
    (".mcp.json", "MCP"),
    ("CLAUDE.md", "Claude Code"),
    ("AGENTS.md", "Agent instructions"),
];

pub fn single_lock() -> Result<PathBuf> {
    let mut files = vec![];
    for &(file, _) in LOCKS {
        match Path::new(file).symlink_metadata() {
            Ok(meta) if meta.is_file() => files.push(PathBuf::from(file)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
            _ => bail!("ambiguous lock"),
        }
    }
    if files.len() != 1 {
        eprintln!(
            "Found {} audit inputs. Run adg init and choose a file explicitly.",
            files.len()
        );
        bail!("expected one lock")
    }
    Ok(files.remove(0))
}
pub fn discover(dir: &Path) -> Result<(Vec<Value>, Vec<String>)> {
    ensure!(dir.symlink_metadata()?.is_dir(), "directory required");
    let mut items = vec![];
    let mut commands = vec![];
    let mut add = |name: &str, stack: &str, scope: &str, cmd: Option<String>| -> Result<()> {
        match dir.join(name).symlink_metadata() {
            Ok(m) if m.is_file() => {}
            Ok(_) => {
                items.push(json!({"file":name,"stack":stack,"scope":"skipped non-regular file"}));
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        items.push(json!({"file":name,"stack":stack,"scope":scope}));
        if let Some(c) = cmd {
            commands.push(c)
        }
        Ok(())
    };
    for file in adg::project::FILES {
        add(
            file,
            "Python",
            "declarations",
            Some(format!("adg scan {file}")),
        )?;
    }
    for &(file, eco) in LOCKS {
        add(file, eco, "advisories", Some(format!("adg audit {file}")))?;
    }
    for name in [
        "package.json",
        "binding.gyp",
        "setup.py",
        "sitecustomize.py",
        "usercustomize.py",
    ] {
        let stack = if name.ends_with(".py") {
            "Python"
        } else {
            "npm"
        };
        add(
            name,
            stack,
            "static indicators",
            Some(format!("adg check {name}")),
        )?;
    }
    for &(file, stack) in SIGNS {
        add(file, stack, "detected only", None)?
    }
    // Use a fixed vocabulary. Never display repository-controlled scripts or values.
    if let Ok(bytes) = bounded(&dir.join("package.json"), 1024 * 1024)
        && let Ok(pkg) = serde_json::from_slice::<Value>(&bytes)
    {
        for (dep, stack) in [
            ("react", "React"),
            ("next", "Next.js"),
            ("vue", "Vue"),
            ("nuxt", "Nuxt"),
            ("express", "Express"),
            ("svelte", "Svelte"),
            ("@angular/core", "Angular"),
            ("@nestjs/core", "NestJS"),
            ("react-native", "React Native"),
            ("typescript", "TypeScript"),
            ("vite", "Vite"),
            ("firebase", "Firebase"),
            ("@supabase/supabase-js", "Supabase"),
            ("@aws-sdk/client-s3", "Amazon S3"),
            ("openai", "OpenAI SDK"),
            ("@anthropic-ai/sdk", "Anthropic SDK"),
        ] {
            if ["dependencies", "devDependencies"]
                .iter()
                .any(|section| pkg[*section].get(dep).is_some())
                && !items.iter().any(|item| item["stack"] == stack)
            {
                items.push(json!({"file":"package.json","stack":stack,"scope":"declared only"}));
            }
        }
    }
    if commands.is_empty() {
        commands.push("adg demo".into())
    }
    Ok((items, commands))
}
pub fn init(dir: &Path, json_output: bool) -> Result<u8> {
    let (items, commands) = discover(dir)?;
    if json_output {
        println!(
            "{}",
            json!({"schema_version":1,"scope":"discovery","files":items,"commands_from_project_root":commands,"writes":false,"network":false,"install_authorized":false})
        );
    } else {
        println!("ADG  ·  Offline discovery  ·  No files changed");
        for i in &items {
            println!(
                "  {:24} {:24} {}",
                i["file"].as_str().unwrap(),
                i["stack"].as_str().unwrap(),
                i["scope"].as_str().unwrap()
            )
        }
        if commands == ["adg demo"] {
            println!("No reviewable files here. Discovery checks only this directory.");
            println!("  adg demo          Try three fictional reviews in the terminal");
            println!("  adg ui --demo     Explore the same examples in your browser");
            println!("  adg check PATH    Choose a service directory, lockfile or source file");
        } else {
            println!("\nFrom that project directory");
            println!("  adg check         Review recognized inputs offline");
            println!("  adg ui            Open a private browser report");
            println!("\nTo review a single input");
            for c in &commands {
                println!("  {c}")
            }
            if commands.iter().any(|c| c.starts_with("adg audit")) {
                println!(
                    "Lockfile checks need fresh advisory evidence. With a trusted private cache, add --cache DIR. Missing evidence stays UNKNOWN."
                );
            }
        }
        println!("\n  adg doctor        Test the offline scanner");
        #[cfg(feature = "mcp")]
        println!("  adg sync --strict Preview agent and pre-push hooks in a trusted Git root");
        println!("Discovery does not scan dependencies, install packages or enable hooks.");
    }
    Ok(0)
}

type Pins = BTreeSet<(String, String)>;
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(Value::as_str).context("missing field")
}
pub(crate) fn parse(file: &str, bytes: &[u8]) -> Result<Pins> {
    let mut incomplete = false;
    let pins = parse_available(file, bytes, &mut incomplete)?;
    ensure!(!incomplete, "unsupported entries");
    Ok(pins)
}

fn parse_available(file: &str, bytes: &[u8], incomplete: &mut bool) -> Result<Pins> {
    let mut pins = Pins::new();
    let mut push = |name: &str, version: &str| -> Result<()> {
        let maven = matches!(file, "gradle.lockfile" | "dependency-tree.json");
        let valid_part = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        ensure!(
            (1..=214).contains(&name.len())
                && (if maven {
                    name.split_once(':')
                        .is_some_and(|(g, a)| valid_part(g) && valid_part(a))
                } else {
                    !name.contains(':')
                })
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@._-/:".contains(&b))
                && version.len() <= 128
                && version
                    .trim_start_matches('v')
                    .starts_with(|c: char| c.is_ascii_digit())
                && version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b)),
            "unsupported pin"
        );
        if file == "package-lock.json" || file == "npm-shrinkwrap.json" {
            crate::request::Package {
                ecosystem: "npm".into(),
                name: name.into(),
                version: version.into(),
            }
            .normalized()?;
        }
        pins.insert((name.into(), version.into()));
        ensure!(pins.len() <= 5000, "inventory too large");
        Ok(())
    };
    match file {
        "gradle.lockfile"
        | "dependency-tree.json"
        | "pnpm-lock.yaml"
        | "yarn.lock"
        | "Gemfile.lock" => crate::locks::parse(file, bytes, push)?,
        "Cargo.lock" => {
            let data: toml::Value = toml::from_str(std::str::from_utf8(bytes)?)?;
            ensure!(
                matches!(
                    data.get("version").and_then(|v| v.as_integer()),
                    Some(3 | 4)
                ),
                "lock version"
            );
            for item in data
                .get("package")
                .and_then(|p| p.as_array())
                .context("packages")?
            {
                let Some(src) = item.get("source") else {
                    continue;
                };
                ensure!(
                    src.as_str() == Some("registry+https://github.com/rust-lang/crates.io-index"),
                    "non-registry"
                );
                let get = |k: &str| item.get(k).and_then(|v| v.as_str()).context("package");
                push(get("name")?, get("version")?)?;
            }
        }
        "go.sum" => {
            for line in std::str::from_utf8(bytes)?.lines() {
                let cols = line.split_whitespace().collect::<Vec<_>>();
                ensure!(
                    cols.len() == 3 && cols[1].starts_with('v') && cols[2].starts_with("h1:"),
                    "go.sum"
                );
                push(cols[0], cols[1].strip_suffix("/go.mod").unwrap_or(cols[1]))?;
            }
        }
        _ => {
            let data = crate::npm::object(bytes)?;
            match file {
                "composer.lock" => {
                    for k in ["packages", "packages-dev"] {
                        for item in data[k].as_array().context("packages")? {
                            push(
                                field(item, "name")?,
                                field(item, "version")?.trim_start_matches('v'),
                            )?;
                        }
                    }
                }
                "packages.lock.json" => {
                    ensure!(matches!(data["version"].as_u64(), Some(1 | 2)), "version");
                    for group in data["dependencies"]
                        .as_object()
                        .context("dependencies")?
                        .values()
                    {
                        for (name, dep) in group.as_object().context("target")? {
                            match field(dep, "type")? {
                                "Project" => continue,
                                "Direct" | "Transitive" | "CentralTransitive" => {
                                    push(name, field(dep, "resolved")?)?
                                }
                                _ => bail!("unsupported dependency"),
                            }
                        }
                    }
                }
                _ => {
                    ensure!(
                        matches!(data["lockfileVersion"].as_u64(), Some(2 | 3)),
                        "lock version"
                    );
                    for (path, item) in data["packages"].as_object().context("packages")? {
                        if path.is_empty() {
                            continue;
                        }
                        // Keep checking supported pins offline even if a sibling is
                        // unscannable. Public queries still reject partial input.
                        let mut add = || -> Result<()> {
                            let name = crate::npm::installed_name(path).context("workspace")?;
                            ensure!(
                                crate::npm::registry(field(item, "resolved")?)
                                    && item.get("link").is_none(),
                                "non-registry"
                            );
                            let actual = match item.get("name") {
                                Some(v) => v.as_str().context("alias")?,
                                None => name,
                            };
                            let version = field(item, "version")?;
                            if !crate::npm::artifact_matches(
                                field(item, "resolved")?,
                                actual,
                                version,
                            ) {
                                *incomplete = true;
                            }
                            push(actual, version)
                        };
                        if add().is_err() {
                            *incomplete = true;
                        }
                    }
                }
            }
        }
    }
    ensure!(
        !pins.is_empty() && pins.len() <= 5000,
        "empty or oversized inventory"
    );
    Ok(pins)
}

pub fn review(path: &Path, public: bool, cache: Option<PathBuf>) -> Result<(Report, Value)> {
    let file = path.file_name().and_then(|s| s.to_str()).context("lock")?;
    let data = bounded(path, 8 * 1024 * 1024)?;
    let policy = Policy::parse(adg::DEFAULT_POLICY)?;
    review_data(file, &data, public, cache, &policy)
}

pub fn review_data(
    file: &str,
    data: &[u8],
    public: bool,
    cache: Option<PathBuf>,
    policy: &Policy,
) -> Result<(Report, Value)> {
    let eco = LOCKS
        .iter()
        .find(|(f, _)| *f == file)
        .context("unsupported file")?
        .1;
    let mut incomplete = false;
    let pins = parse_available(file, data, &mut incomplete)?;
    ensure!(!public || !incomplete, "unsupported public inventory");
    let mut report = Report::new(
        policy,
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    );
    report.scope = "advisories-only";
    report.checks.clear();
    if incomplete {
        report.incomplete("npm.inventory-incomplete", file);
    }
    if !public && cache.is_none() {
        report.finding(
            adg::Decision::Unknown,
            "advisory.no-cache",
            "offline inventory",
            "Versions were read. No advisory cache was selected.",
            "Use --cache DIR with fresh evidence. Keep private package names offline.",
        );
    } else if public && cache.is_none() && pins.len() > 100 {
        report.incomplete(
            "advisory.public-limit",
            "Over 100 versions. Add --cache DIR and repeat to resume. No queries sent.",
        );
    } else {
        let sources = Sources::new(public, cache)?.limit_requests(100);
        for (name, version) in &pins {
            sources.lookup(eco, name, version, policy, &mut report)
        }
    }
    let value = json!({"schema_version":1,"scope":report.scope,"ecosystem":eco,"manifest":file,"input_sha256":adg::digest(data),"evaluated_at":report.evaluated_at,"versions":pins,"checks":report.checks,"assessment":report.assessment,"findings":report.findings,"decision":report.decision,"install_authorized":false});
    Ok((report, value))
}
pub fn audit(path: &Path, public: bool, cache: Option<PathBuf>, json_output: bool) -> Result<u8> {
    let (report, value) = review(path, public, cache)?;
    if json_output {
        println!("{value}");
    } else {
        let pins = value["versions"].as_array().context("versions")?;
        let eco = value["ecosystem"].as_str().context("ecosystem")?;
        println!(
            "{:?} · {} {} versions · advisory evidence only",
            report.decision,
            pins.len(),
            eco
        );
        crate::check::display_assessment(&value);
        for pin in pins.iter().take(30) {
            println!(
                "  {}  {}",
                pin[0].as_str().context("name")?,
                pin[1].as_str().context("version")?
            )
        }
        if pins.len() > 30 {
            println!("Use --json for the complete inventory.")
        }
        for f in report.findings.iter().take(30) {
            println!("  [{}] {} {}", f.rule, f.subject, f.evidence)
        }
        if public && pins.len() > 100 {
            println!(
                "Up to 100 new requests per run. Repeat with the same private --cache DIR for missing evidence."
            );
        }
        if !public {
            println!(
                "Supply --cache DIR for offline evidence. For public dependencies only, --public sends names and versions to OSV."
            )
        }
    }
    Ok(report.decision.code())
}
