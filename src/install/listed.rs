//! Look the packages of a command up in the local malware list. This reading
//! is wider than the one for registry questions: nothing leaves the machine,
//! and a word that is not on the list changes nothing.
use super::{NPM_FLAGS, PYPI_FLAGS, project, pypi_spec, settings};
use crate::{
    commands,
    request::Package,
    shell::{self, Word},
};
use adg::{
    malware::{self, Kind},
    registry::Registry,
    sources::Sources,
};
use std::path::{Path, PathBuf};

/// More flags that take no value and cannot change where a package comes from.
const MORE_FLAGS: &str = "-qq -qqq -vv -vvv -d -dd -D -y --yes --no --production --no-optional \
    --no-progress --frozen --locked --no-sync --lock --dry-run --workspace-root -W \
    --ignore-workspace-root-check -B --save-bundle -T --save-tilde --prefer-online --no-shrinkwrap \
    --no-warn-script-location --no-python-version-warning --no-color --no-install --isolated";
/// Settings written as `--key=value` that cannot change it either.
const SETTINGS: &str =
    "--loglevel= --omit= --progress= --color= --fund= --audit= --root-user-action= --progress-bar=";

/// What the list says about a command.
#[derive(Debug, PartialEq, Eq)]
pub enum Listed {
    /// The command installs a listed package. A refusal in every mode.
    Refuse(String),
    /// A word in the command is the name of a listed package, and ADG cannot
    /// tell whether the command would take that package. A question for a
    /// person, and a refusal without one.
    Doubt { ask: String, refuse: String },
}

/// The names in one command that installs or runs packages.
struct Read {
    registry: Registry,
    /// Each name with what the command wrote after it as a version.
    specs: Vec<(String, String)>,
    /// Nothing in the command can change what a name stands for.
    plain: bool,
}

/// A word as the command would receive it. The shell passes a word with `[`,
/// `*` or `~` on as written when no file matches it. A substitution is unknown.
fn written(word: &Word) -> Option<&str> {
    (!word.dynamic || !word.text.contains('$')).then_some(word.text.as_str())
}

/// The words after shell keywords, variables, `time`, `timeout N` and `sudo`.
fn lead(mut words: &[Word]) -> &[Word] {
    while let Some(first) = words.first() {
        let text = first.text.as_str();
        let keyword = !first.quoted
            && matches!(
                text,
                "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "{" | "!" | "time"
            );
        let variable = text.split_once('=').is_some_and(|(key, _)| {
            !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
        let skip = if keyword || variable {
            1
        } else if text == "timeout" && words.len() > 2 {
            2
        } else if text == "sudo" {
            let flags = words[1..].iter();
            1 + flags
                .take_while(|w| matches!(w.text.as_str(), "-H" | "-E" | "-n"))
                .count()
        } else {
            return words;
        };
        words = &words[skip..];
    }
    words
}

/// The program's own name: without its folder, and without the version that
/// Python and pip can carry, as in `.venv/bin/pip3.12`.
fn tool(word: &str) -> &str {
    let base = word.rsplit('/').next().unwrap_or(word);
    ["python", "pip"]
        .into_iter()
        .find(|name| {
            base.strip_prefix(name)
                .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
        })
        .unwrap_or(base)
}

/// A package name with what follows `@`, as npm reads it. Not a path, a URL,
/// an archive or a repository. Old names with capital letters still install.
fn npm(arg: &str) -> Option<(String, String)> {
    let (name, version) = match arg.char_indices().skip(1).find(|(_, c)| *c == '@') {
        Some((at, _)) => (&arg[..at], &arg[at + 1..]),
        None => (arg, ""),
    };
    let part = |text: &str| {
        !text.is_empty()
            && !text.starts_with('.')
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    };
    let named = match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, name)| part(scope) && part(name)),
        None => part(name),
    };
    let lower = name.to_ascii_lowercase();
    let archive = [".tgz", ".tar.gz", ".tar"]
        .iter()
        .any(|end| lower.ends_with(end));
    // npm reads `true` and `false` after a flag as the flag's value.
    (named && !archive && !matches!(arg, "true" | "false") && project::plain(version))
        .then(|| (name.to_owned(), version.to_owned()))
}

/// A requirement as pip reads it, or `name@version` as Poetry and uvx write it.
fn pypi(arg: &str) -> Option<(String, String)> {
    if let Some((name, version)) = arg.split_once('@')
        && !version.contains([':', '/'])
        && let Some((name, _)) = pypi_spec(name)
    {
        return Some((name, version.trim_start_matches('=').to_owned()));
    }
    pypi_spec(arg)
}

fn read(words: &[Word]) -> Option<Read> {
    let words = lead(words);
    let at = |i: usize| words.get(i).and_then(written).unwrap_or_default();
    let (registry, skip, runner) = match (tool(at(0)), at(1), at(2), at(3)) {
        ("npm", "install" | "i" | "add", ..)
        | ("pnpm" | "bun", "add" | "install" | "i", ..)
        | ("yarn", "add", ..) => (Registry::Npm, 2, false),
        ("yarn", "global", "add", _) => (Registry::Npm, 3, false),
        ("pip" | "pipx", "install", ..) | ("uv" | "poetry", "add", ..) => {
            (Registry::PyPI, 2, false)
        }
        ("uv", "pip" | "tool", "install", _) => (Registry::PyPI, 3, false),
        ("python", "-m", "pip", "install") => (Registry::PyPI, 4, false),
        // A runner takes its first word as a package when the project has no
        // tool of that name. What follows belongs to the tool.
        ("npx" | "bunx", ..) => (Registry::Npm, 1, true),
        ("pnpm" | "yarn", "dlx", ..) | ("npm", "exec" | "x", ..) => (Registry::Npm, 2, true),
        ("uvx", ..) => (Registry::PyPI, 1, true),
        ("uv", "tool", "run", _) => (Registry::PyPI, 3, true),
        ("pipx", "run", ..) => (Registry::PyPI, 2, true),
        _ => return None,
    };
    let flags = match registry {
        Registry::Npm => NPM_FLAGS,
        Registry::PyPI => PYPI_FLAGS,
    };
    // pnpm's `-w` is the workspace root. npm's takes the name of a workspace.
    let pnpm = tool(at(0)) == "pnpm";
    let known = |flag: &str| {
        flag == "--"
            || pnpm && flag == "-w"
            || [flags, MORE_FLAGS]
                .iter()
                .any(|list| list.split_ascii_whitespace().any(|f| f == flag))
            || SETTINGS
                .split_ascii_whitespace()
                .any(|key| flag.starts_with(key))
    };
    let mut specs = Vec::new();
    let mut plain = !runner;
    let mut args = words.get(skip..)?.iter().peekable();
    while let Some(word) = args.next() {
        let Some(arg) = written(word) else {
            // A word that the shell fills in could be anything.
            plain = false;
            if runner {
                break;
            }
            continue;
        };
        if arg.len() > 1 && arg.starts_with('-') {
            if !known(arg) {
                plain = false;
                // An option ADG does not know may take the next word as its value.
                if !arg.contains('=') {
                    args.next_if(|next| !next.text.starts_with('-'));
                }
            }
            continue;
        }
        specs.extend(match registry {
            Registry::Npm => npm(arg),
            Registry::PyPI => pypi(arg),
        });
        if runner {
            break;
        }
    }
    Some(Read {
        registry,
        specs,
        plain,
    })
}

/// Whether a name can only stand for the package on the public registry, as
/// far as the settings and package files in and above `dir` show.
fn public(registry: Registry, dir: &Path, name: &str) -> bool {
    settings::public_only(registry, dir).is_some_and(|found| under(registry, dir, name, found))
}

/// Whether neither a scope nor a package file takes this name elsewhere.
fn under(registry: Registry, dir: &Path, name: &str, found: settings::Public) -> bool {
    registry != Registry::Npm
        || !(found.scopes && name.starts_with('@') || project::local(dir, &[name.to_owned()]))
}

/// Whether the command can get this exact version from another place than the
/// public registry that ADG checks it against, or bring more along, as far as
/// the settings show. Only settings of npm's family and of Python are read.
pub fn redirected(package: &Package, cwd: Option<&Path>) -> bool {
    let registry = match package.ecosystem.as_str() {
        "npm" => Registry::Npm,
        "PyPI" => Registry::PyPI,
        _ => return false,
    };
    // Without a folder the settings for the person and the system still count.
    let dir = cwd.unwrap_or(Path::new("/"));
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_owned());
    !settings::public_only(registry, &dir)
        .is_some_and(|found| !found.moves && under(registry, &dir, &package.name, found))
}

/// What the local malware list says about the packages this command would
/// install. Every command in the line is read, and `cd` is followed as the
/// command check follows it. The list is a file in the cache, so this asks
/// nobody. The text names the OSV record and never the package, because the
/// command stays private.
pub fn listed(raw: &str, cwd: Option<&Path>, cache: Option<&Path>) -> Option<Listed> {
    let script = shell::parse(raw).ok()?;
    let mut place = cwd.map(Path::to_owned);
    let mut found: Vec<(Registry, String, String, bool, Option<PathBuf>)> = Vec::new();
    let mut count = 0;
    for cmd in &script.commands {
        let stripped = commands::strip(&cmd.words);
        // A branch or subshell makes the current directory uncertain. So does
        // a variable ADG does not know, which can also name another registry.
        if stripped.is_none_or(|(_, plain)| !plain) || script.nested {
            place = None;
        }
        if let Some((words, _)) = stripped
            && words.first().is_some_and(|w| !w.dynamic && w.text == "cd")
        {
            place = place.and_then(|dir| commands::enter(&dir, cmd, words));
            continue;
        }
        count += 1;
        let Some(read) = read(&cmd.words) else {
            continue;
        };
        for (name, version) in read.specs {
            found.push((read.registry, name, version, read.plain, place.clone()));
        }
    }
    if found.is_empty() {
        return None;
    }
    let sources = Sources::new(false, Some(cache?.to_owned())).ok()?;
    let mut hits = Vec::new();
    for (at, (registry, name, version, plain, place)) in found.iter().enumerate() {
        let ecosystem = match registry {
            Registry::Npm => "npm",
            Registry::PyPI => "PyPI",
        };
        let pin = Some(version.as_str()).filter(|v| !v.is_empty());
        if let Some(hit) = malware::listed(&sources, ecosystem, name, pin) {
            let sure = *plain
                && place
                    .as_deref()
                    .is_some_and(|dir| public(*registry, dir, name));
            hits.push((!sure, hit.kind, at, hit));
        }
    }
    // The clearest finding first: one that is sure, then the widest.
    hits.sort_by_key(|(doubt, kind, at, _)| (*doubt, *kind, *at));
    let (doubt, kind, at, hit) = hits.first()?;
    let source = format!("({}, list of {})", hit.id, hit.day);
    if *doubt {
        let lead = format!(
            "ADG REVIEW (advisory.malware). OSV lists a public package with a name in this command as malware {source}. ADG could not tell whether this command would take that package, because of an option, a variable, a tool runner or the project's registry settings."
        );
        return Some(Listed::Doubt {
            ask: format!(
                "{lead} Approve it only if you know that the name means something else here, such as a package of your own."
            ),
            refuse: format!(
                "{lead} Do not run it. Tell the person which package you wanted and why."
            ),
        });
    }
    let total = found.len();
    let which = match (total, count) {
        (1, 1) => "the package in this command".to_owned(),
        (1, _) => "a package in this command".to_owned(),
        _ => format!("package {} of the {total} in this command", at + 1),
    };
    let more = match hits.len() - 1 {
        0 => String::new(),
        1 => format!(" 1 more of the {total} is listed too."),
        n => format!(" {n} more of the {total} are listed too."),
    };
    let step =
        "Ask the person which release to use, then check that exact version with check_dependency.";
    Some(Listed::Refuse(match kind {
        Kind::Every => format!(
            "ADG BLOCK (advisory.malware). OSV lists every version of {which} as malware {source}.{more} Do not install it, and do not try another version or a similar name. Tell the person which package you wanted and why."
        ),
        Kind::Onward => format!(
            "ADG BLOCK (advisory.malware). OSV lists every version of {which} from one release onward as malware {source}, and the command names no exact version.{more} Do not install it as written. {step}"
        ),
        Kind::Version => format!(
            "ADG BLOCK (advisory.malware). OSV lists this version of {which} as malware {source}.{more} Do not install it. {step}"
        ),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_a_command_could_install_is_read() {
        // A `?` marks a command in which a name may stand for something else.
        let seen = |raw: &str| {
            let script = shell::parse(raw).unwrap();
            let commands = script.commands.iter().filter_map(|cmd| read(&cmd.words));
            commands
                .map(|read| {
                    let names = read.specs.iter().map(|(name, version)| {
                        if version.is_empty() {
                            name.clone()
                        } else {
                            format!("{name}@{version}")
                        }
                    });
                    let doubt = if read.plain { "" } else { "?" };
                    format!("{doubt}{}", names.collect::<Vec<_>>().join(" "))
                })
                .collect::<Vec<_>>()
                .join(" | ")
        };
        for (raw, expected) in [
            ("npm install a", "a"),
            ("npm i -D a@1.0.0 @s/b@^2 C", "a@1.0.0 @s/b@^2 C"),
            ("npm install a b c d e f g h i j", "a b c d e f g h i j"),
            ("cd web && pnpm add a; yarn add b", "a | b"),
            ("sudo npm install -g a", "a"),
            ("sudo -H pip3 install a", "a"),
            ("CI=true npm install a", "a"),
            ("time npm install a", "a"),
            ("timeout 60 npm install a", "a"),
            ("if true; then npm install a; fi", "a"),
            (".venv/bin/pip install a==1.0", "a@1.0"),
            ("/usr/bin/python3.12 -m pip install A_b", "a-b"),
            ("pip install a[x]==1.0 b[y,z]", "a@1.0 b"),
            ("pip install 'a>=1,<2' b==2.0rc1", "a b@2.0rc1"),
            ("pip install -qq a", "a"),
            ("poetry add a@1.2.3 b@^2 c==3", "a@1.2.3 b@^2 c@3"),
            ("uv add -D a", "a"),
            ("uv tool install a", "a"),
            ("pipx install a", "a"),
            ("yarn global add a", "a"),
            (
                "npm install a@v1.0.0 b@=1.0.0 c@latest d@*",
                "a@v1.0.0 b@=1.0.0 c@latest d@*",
            ),
            ("npm install a > log.txt 2>&1", "a"),
            ("npm install --loglevel=error a", "a"),
            // A runner: only the first word can be a package.
            ("npx a b c", "?a"),
            ("npx -y a@1.0.0 --flag x", "?a@1.0.0"),
            ("bunx a", "?a"),
            ("pnpm dlx a", "?a"),
            ("npm exec -- a b", "?a"),
            ("uvx a@1.0", "?a@1.0"),
            ("uv tool run a", "?a"),
            ("npx ./a.js b", "?"),
            ("npx $TOOL a", "?"),
            // An option ADG does not know hides the word after it.
            ("npm install --registry https://r.example a", "?a"),
            ("npm install --registry=https://r.example a", "?a"),
            ("npm install -w web a", "?a"),
            ("pnpm add -w a", "a"),
            ("pip install -r requirements.txt a", "?a"),
            ("pip install -i https://r.example/simple a", "?a"),
            ("pip install --tag a", "?"),
            ("uv add --group dev a", "?a"),
            ("npm install $PKG a", "?a"),
            // Not package names.
            (
                "npm install ./a ../b /c ~/d a/b a.tgz git+https://x/y.git",
                "",
            ),
            ("npm install a@npm:b@1 a@file:../b true", ""),
            (
                "pip install ./a a.whl https://x/y.zip 'a @ https://x/y.zip' -e .",
                "?",
            ),
            ("npm install", ""),
        ] {
            assert_eq!(seen(raw), expected, "{raw}");
        }
        for raw in [
            "npm uninstall a",
            "npm view a",
            "npm ci",
            "pnpm exec a",
            "echo npm install a",
            "cargo add a",
            "pip download a",
            "python -m venv a",
            "sudo -u root npm install a",
            "'npm install a'",
        ] {
            assert_eq!(seen(raw), "", "{raw}");
            let script = shell::parse(raw).unwrap();
            assert!(
                script.commands.iter().all(|c| read(&c.words).is_none()),
                "{raw}"
            );
        }
        // A variable ADG does not know is not part of the program's name.
        assert_eq!(
            seen("NPM_CONFIG_REGISTRY=https://r.example npm install a"),
            "a"
        );
    }
}
