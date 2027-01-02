//! Decide whether a shell command could install a package. Never run it.
//!
//! `mentions` matches words anywhere in the text and is deliberately broad.
//! `judge` only narrows that answer. It lets a command through when every part
//! was parsed and understood, and keeps the stop in every other case.
use crate::{
    installed,
    shell::{self, Command, Join, Word},
};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Install,
    /// `uv run` or `npx` for a tool that is not known to be installed.
    Runner,
}

enum Kind {
    /// Prints, searches or records text.
    Text,
    /// Runs project code or another program.
    Program,
    /// As `Program`, but could also change files that decide what is installed.
    Changes,
    /// Runs a tool that is already installed.
    Installed,
    Unproven,
    Stop,
}

pub fn judge(raw: &str, cwd: Option<&Path>) -> Verdict {
    if !mentions(raw) {
        return Verdict::Pass;
    }
    let Ok(script) = shell::parse(raw) else {
        return Verdict::Install;
    };
    let mut cwd = cwd.map(Path::to_owned);
    let mut programs = false;
    let mut changed = false;
    let mut runner = false;
    let commands = &script.commands;
    for (i, cmd) in commands.iter().enumerate() {
        let Some((words, plain)) = strip(&cmd.words) else {
            return Verdict::Install;
        };
        if !plain || script.nested {
            // A branch or subshell makes the current directory uncertain.
            cwd = None;
        }
        if name(words) == Some("cd") {
            cwd = cwd.and_then(|d| enter(&d, cmd, words));
            continue;
        }
        // Commands joined by a pipe or `&` run at the same time.
        let concurrent = commands[i + 1..]
            .iter()
            .take_while(|c| matches!(c.before, Join::Pipe | Join::Background))
            .any(changes);
        let place = cwd
            .as_deref()
            .filter(|_| !changed && !cmd.writes && !concurrent);
        match kind(cmd, words, place) {
            Kind::Text => (),
            Kind::Program => programs = true,
            Kind::Installed => programs = true,
            Kind::Changes => {
                programs = true;
                changed = true;
            }
            Kind::Unproven => runner = true,
            Kind::Stop => return Verdict::Install,
        }
        changed |= cmd.writes;
    }
    // Text can become a command when it reaches a file or another program.
    let reused = programs
        && commands.iter().any(|c| {
            (c.writes || c.after == Join::Pipe)
                && (mentions(&c.source) || mentions(&c.input))
                && strip(&c.words).is_some_and(|(w, _)| is_text(w))
        });
    if reused {
        Verdict::Install
    } else if runner {
        Verdict::Runner
    } else {
        Verdict::Pass
    }
}

fn changes(cmd: &Command) -> bool {
    cmd.writes || strip(&cmd.words).is_none_or(|(w, _)| !is_text(w))
}

fn literal(word: &Word) -> Option<&str> {
    (!word.dynamic).then_some(word.text.as_str())
}

fn name(words: &[Word]) -> Option<&str> {
    words.first().and_then(literal)
}

/// Remove keywords, harmless variables and `timeout`. The flag is false after
/// a keyword. Return nothing for syntax or variables that need a stop.
pub fn strip(mut words: &[Word]) -> Option<(&[Word], bool)> {
    let mut plain = true;
    while let Some(first) = words.first() {
        let text = first.text.as_str();
        if !first.quoted {
            match text {
                "if" | "then" | "else" | "elif" | "fi" | "{" | "}" | "!" => {
                    plain = false;
                    words = &words[1..];
                    continue;
                }
                "time" => {
                    words = &words[1..];
                    continue;
                }
                "while" | "until" | "for" | "do" | "done" | "case" | "select" | "function"
                | "coproc" => return None,
                _ => (),
            }
        }
        if let Some((key, _)) = text.split_once('=')
            && !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_+".contains(&b))
        {
            // Other variables can change which program or package is used.
            if !matches!(
                key,
                "CI" | "DEBUG"
                    | "NODE_ENV"
                    | "FORCE_COLOR"
                    | "NO_COLOR"
                    | "LOG_LEVEL"
                    | "TZ"
                    | "LANG"
                    | "LC_ALL"
                    | "PYTHONPATH"
                    | "PYTHONUNBUFFERED"
                    | "PYTHONDONTWRITEBYTECODE"
            ) {
                return None;
            }
            words = &words[1..];
            continue;
        }
        if text == "timeout"
            && words
                .get(1)
                .is_some_and(|w| !w.dynamic && w.text.starts_with(|c: char| c.is_ascii_digit()))
        {
            words = &words[2..];
            continue;
        }
        break;
    }
    Some((words, plain))
}

pub fn enter(from: &Path, cmd: &Command, words: &[Word]) -> Option<PathBuf> {
    let [_, target] = words else { return None };
    let target = literal(target)?;
    if cmd.after != Join::And
        || !matches!(cmd.before, Join::Start | Join::And | Join::Then)
        || target.is_empty()
        || target.starts_with('-')
        || cmd.writes
    {
        return None;
    }
    // With a symlink on the way, `..` can differ from what the shell uses.
    if target.split('/').any(|p| p == "..") && from.canonicalize().ok()? != from {
        return None;
    }
    let path = from.join(target);
    if target.split('/').any(|p| p == "..") {
        path.canonicalize().ok()
    } else {
        Some(path)
    }
}

/// Programs that only print, search or record their arguments.
pub fn is_text(words: &[Word]) -> bool {
    let Some(program) = name(words) else {
        return words.is_empty();
    };
    let args = &words[1..];
    let has = |bad: &[&str]| {
        args.iter()
            .any(|w| bad.iter().any(|b| w.text.starts_with(b)))
    };
    match program {
        "echo" | "printf" | "cat" | "grep" | "egrep" | "fgrep" | "head" | "tail" | "wc" | "ls"
        | "pwd" | "cut" | "tr" | "nl" | "diff" | "jq" | "true" | "false" | ":" | "test" | "["
        | "sleep" | "date" | "which" | "type" | "basename" | "dirname" | "realpath" | "cd" => true,
        "rg" => !has(&["$", "--pre", "--hostname-bin"]),
        "sort" => !has(&["$", "-o", "--o", "--c", "-T"]),
        "tee" => args
            .iter()
            .all(|w| w.text == "-a" || shell::harmless_target(w)),
        "git" => {
            let mut args = args;
            loop {
                match args.first().and_then(literal) {
                    Some("--no-pager") => args = &args[1..],
                    Some("-C") if args.len() > 1 => args = &args[2..],
                    _ => break,
                }
            }
            // These options write a file or start another program.
            matches!(
                name(args),
                Some("commit" | "tag" | "log" | "show" | "grep" | "status" | "add" | "diff")
            ) && !args.iter().any(|w| {
                ["--ou", "--op", "--ext", "-O"]
                    .iter()
                    .any(|b| w.text.starts_with(b))
            })
        }
        "gh" => {
            matches!(name(args), Some("pr" | "issue"))
                && matches!(
                    args.get(1).and_then(literal),
                    Some("create" | "comment" | "edit" | "view" | "list")
                )
        }
        _ => false,
    }
}

fn join(words: &[Word]) -> String {
    words
        .iter()
        .map(|w| w.text.as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

fn kind(cmd: &Command, words: &[Word], cwd: Option<&Path>) -> Kind {
    if is_text(words) {
        return Kind::Text;
    }
    let Some(program) = name(words) else {
        return Kind::Stop;
    };
    if let Some(tool) = runner(words) {
        let (words, wanted) = match tool {
            Some(found) => found,
            None => return Kind::Unproven,
        };
        // The tool itself can be an installer or a shell. Python is allowed
        // when every argument is visible, as it is without the runner.
        let python = name(words).is_some_and(|n| n.starts_with("python"))
            && words.iter().all(|w| !w.dynamic);
        if mentions(&join(words))
            || mentions(&cmd.input)
            || name(words).is_none_or(|n| interprets(n) && !python)
        {
            return Kind::Stop;
        }
        let proven = cwd.is_some_and(|d| match wanted {
            Wanted::Node => installed::node_tool(d, &words[0].text),
            Wanted::Python { sync } => {
                installed::not_a_script(d, &words[0].text) && (!sync || installed::python_synced(d))
            }
        });
        return if proven {
            Kind::Installed
        } else {
            Kind::Unproven
        };
    }
    let verb = words.get(1).and_then(literal).unwrap_or_default();
    let project_code = match program {
        "npm" | "pnpm" | "yarn" => matches!(verb, "run" | "run-script" | "test" | "t" | "ls"),
        "cargo" => matches!(
            verb,
            "build" | "test" | "run" | "check" | "clippy" | "fmt" | "doc" | "bench"
        ),
        "go" => matches!(verb, "build" | "test" | "vet" | "fmt"),
        _ => false,
    };
    if project_code {
        // `npm run update` runs a script of that name. Check what follows it.
        return if mentions(&join(&words[2..])) {
            Kind::Stop
        } else {
            Kind::Program
        };
    }
    if mentions(&cmd.source) || mentions(&cmd.input) || interprets(program) {
        return Kind::Stop;
    }
    match program {
        "pytest" | "ruff" | "mypy" | "black" | "tsc" | "eslint" | "vitest" | "jest"
        | "prettier" => Kind::Program,
        // Input can supply the missing half, as in `echo "install x" | xargs npm`.
        _ if !is_manager(program)
            && words
                .iter()
                .any(|w| w.text.split_whitespace().any(is_manager)) =>
        {
            Kind::Stop
        }
        _ => Kind::Changes,
    }
}

/// Programs that run text they are given.
fn interprets(program: &str) -> bool {
    let base = program.rsplit('/').next().unwrap_or(program);
    base.ends_with("sh")
        || base.starts_with("python")
        || matches!(
            base,
            "eval"
                | "source"
                | "."
                | "xargs"
                | "parallel"
                | "env"
                | "sudo"
                | "doas"
                | "exec"
                | "command"
                | "builtin"
                | "alias"
                | "export"
                | "declare"
                | "typeset"
                | "set"
                | "shopt"
                | "trap"
                | "node"
                | "ruby"
                | "perl"
                | "awk"
                | "sed"
                | "find"
                | "tmux"
                | "pushd"
                | "popd"
                | "cmd"
                | "nohup"
                | "busybox"
        )
}

enum Wanted {
    Node,
    Python { sync: bool },
}

/// Recognise `uv run` and `npx` forms. The inner option is empty when an option
/// is not on the short list of ones that never add a package.
#[allow(clippy::type_complexity)]
fn runner(words: &[Word]) -> Option<Option<(&[Word], Wanted)>> {
    let at = |i: usize| words.get(i).and_then(literal);
    let mut rest;
    let mut wanted;
    match (at(0)?, at(1)) {
        ("npx", _) => {
            rest = &words[1..];
            wanted = Wanted::Node;
        }
        ("npm" | "pnpm", Some("exec")) => {
            // npm reads its own options after the tool unless `--` comes first.
            rest = &words[2..];
            if at(0) == Some("npm") && at(2) != Some("--") {
                return Some(None);
            }
            if at(2) == Some("--") {
                rest = &rest[1..];
            }
            wanted = Wanted::Node;
            return Some((!rest.is_empty()).then_some((rest, wanted)));
        }
        ("uv", Some("run")) => {
            rest = &words[2..];
            wanted = Wanted::Python { sync: true };
        }
        _ => return None,
    }
    while let Some(first) = rest.first() {
        let Some(option) = literal(first) else {
            return Some(None);
        };
        if !option.starts_with('-') {
            return Some(Some((rest, wanted)));
        }
        match (&mut wanted, option) {
            (Wanted::Node, "-y" | "--yes" | "--no" | "--no-install") => (),
            (Wanted::Python { sync }, "--no-sync") => *sync = false,
            (
                Wanted::Python { .. },
                "--frozen" | "--locked" | "--offline" | "-q" | "--quiet" | "-v" | "--verbose"
                | "--no-progress",
            ) => (),
            _ => return Some(None),
        }
        rest = &rest[1..];
    }
    Some(None)
}

fn mentions(raw: &str) -> bool {
    let text = raw
        .replace("\\\r\n", "")
        .replace("\\\n", "")
        .replace(['\'', '"'], "")
        .to_ascii_lowercase();
    let joined = text.replace('\\', "");
    [text.as_str(), joined.as_str()].into_iter().any(|s| {
        segment(s)
            || s.split([';', '|', '&', '\n', '\r', '(', ')', '\u{60}'])
                .any(segment)
    })
}

fn segment(s: &str) -> bool {
    let mut manager = None;
    let mut implicit = false;
    for word in s
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
        .filter(|s| !s.is_empty())
    {
        let tool = word
            .strip_suffix(".exe")
            .or_else(|| word.strip_suffix(".cmd"))
            .unwrap_or(word);
        if matches!(tool, "npx" | "pipx" | "uvx" | "bunx") {
            return true;
        }
        if let Some(active) = manager {
            if matches!(
                tool,
                "install"
                    | "i"
                    | "in"
                    | "ci"
                    | "add"
                    | "sync"
                    | "update"
                    | "upgrade"
                    | "require"
                    | "get"
                    | "restore"
                    | "download"
                    | "install-dev"
                    | "install-test"
                    | "rebuild"
                    | "isntall"
                    | "up"
                    | "dlx"
            ) || matches!(
                (active, tool),
                (
                    "npm" | "pnpm" | "bun",
                    "exec"
                        | "x"
                        | "create"
                        | "clean-install"
                        | "install-ci-test"
                        | "it"
                        | "cit"
                        | "ins"
                        | "inst"
                        | "insta"
                        | "instal"
                ) | ("uv", "run" | "--with" | "--with-requirements")
                    | ("yarn" | "yarnpkg", "create" | "import")
                    | ("cargo", "fetch")
                    | ("conda", "create")
                    | ("deno", "add" | "cache")
            ) {
                return true;
            }
            if !tool.starts_with('-') || matches!(tool, "--version" | "-v" | "--help" | "-h") {
                implicit = false
            }
        }
        if is_manager(tool) {
            manager = Some(tool);
            implicit = matches!(tool, "yarn" | "yarnpkg" | "pnpm" | "bundle" | "bundler");
        }
    }
    implicit
}

fn is_manager(tool: &str) -> bool {
    matches!(
        tool,
        "pip"
            | "uv"
            | "npm"
            | "pnpm"
            | "yarn"
            | "yarnpkg"
            | "bun"
            | "cargo"
            | "poetry"
            | "pipenv"
            | "go"
            | "gem"
            | "bundle"
            | "bundler"
            | "composer"
            | "dotnet"
            | "nuget"
            | "pdm"
            | "conda"
            | "deno"
    ) || tool.strip_prefix("pip").is_some_and(|v| {
        v.starts_with(['2', '3']) && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })
}
