//! Decide whether an install would use the public registry, from the settings
//! ADG can see. Read settings files only for that. Never use what they hold.
use adg::registry::Registry;
use picks::{env_moves, moves, npm_pick, picks, pip_pick};
use std::{
    collections::BTreeSet,
    io::Read,
    path::{Path, PathBuf},
};

mod picks;

/// The syntax of a settings file.
#[derive(Clone, Copy)]
enum Kind {
    /// `key=value` lines: `.npmrc` and pnpm's own copies of it.
    Npmrc,
    Yarn,
    /// pnpm's YAML settings.
    Pnpm,
    Bun,
    Pip,
    /// `uv.toml`, whose keys are those of `[tool.uv]`.
    Uv,
    Pyproject,
    Poetry,
    /// A file through which a project changes what an install brings in.
    /// Being there is enough.
    Own,
}

/// What the settings leave open for an install from the public registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Public {
    /// Names under a scope may still be private.
    pub scopes: bool,
    /// A setting can make the package manager take another version than the
    /// registry's newest, or add a package of its own.
    pub picks: bool,
    /// A setting can add a package to any install, or change where even an
    /// exact version comes from, without naming a registry.
    pub moves: bool,
}

/// What one setting says about where packages come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Says {
    Nothing,
    /// Some packages under a scope come from elsewhere, or need a login.
    Scopes,
    /// Any package could come from another place.
    Elsewhere,
}

// Looked for in the command's folder and in every folder above it.
const NPM_TREE: &[(&str, Kind)] = &[
    (".npmrc", Kind::Npmrc),
    (".yarnrc.yml", Kind::Yarn),
    (".yarnrc", Kind::Yarn),
    ("bunfig.toml", Kind::Bun),
    ("pnpm-workspace.yaml", Kind::Pnpm),
    (".pnpmfile.cjs", Kind::Own),
    (".pnpmfile.mjs", Kind::Own),
    ("package.yaml", Kind::Own),
    ("package.json5", Kind::Own),
];
const PYPI_TREE: &[(&str, Kind)] = &[
    ("pyproject.toml", Kind::Pyproject),
    ("uv.toml", Kind::Uv),
    ("poetry.toml", Kind::Poetry),
    ("pip.conf", Kind::Pip),
    (".venv/pip.conf", Kind::Pip),
];
// Looked for under the home folder. `.config` also stands for XDG_CONFIG_HOME.
const NPM_HOME: &[(&str, Kind)] = &[
    (".npmrc", Kind::Npmrc),
    (".yarnrc.yml", Kind::Yarn),
    (".yarnrc", Kind::Yarn),
    (".config/yarn/config", Kind::Yarn),
    (".bunfig.toml", Kind::Bun),
    (".config/.bunfig.toml", Kind::Bun),
    (".config/pnpm/rc", Kind::Npmrc),
    (".config/pnpm/auth.ini", Kind::Npmrc),
    (".config/pnpm/config.yaml", Kind::Pnpm),
    ("Library/Preferences/pnpm/rc", Kind::Npmrc),
    ("Library/Preferences/pnpm/auth.ini", Kind::Npmrc),
    ("Library/Preferences/pnpm/config.yaml", Kind::Pnpm),
];
const PYPI_HOME: &[(&str, Kind)] = &[
    (".pip/pip.conf", Kind::Pip),
    (".config/pip/pip.conf", Kind::Pip),
    ("Library/Application Support/pip/pip.conf", Kind::Pip),
    (".config/uv/uv.toml", Kind::Uv),
    (".config/pypoetry/config.toml", Kind::Poetry),
    (
        "Library/Application Support/pypoetry/config.toml",
        Kind::Poetry,
    ),
];
const NPM_SYSTEM: &[(&str, Kind)] = &[("/etc/npmrc", Kind::Npmrc)];
const PYPI_SYSTEM: &[(&str, Kind)] = &[
    ("/etc/pip.conf", Kind::Pip),
    ("/etc/xdg/pip/pip.conf", Kind::Pip),
    ("/Library/Application Support/pip/pip.conf", Kind::Pip),
    ("/opt/homebrew/share/pip/pip.conf", Kind::Pip),
    ("/usr/local/share/pip/pip.conf", Kind::Pip),
    ("/etc/uv/uv.toml", Kind::Uv),
];
// Keys of `[tool.uv]` that can change where a package comes from.
const UV_KEYS: &str = "index index-url extra-index-url default-index find-links no-index sources \
    workspace override-dependencies constraint-dependencies pip";
// Parts of a pip, uv or Poetry variable that can do the same.
const PYPI_ENV: &str = "INDEX PYPI_URL FIND_LINKS CONFIG_FILE CONFIG_DIR REPOSITOR SOURCE MIRROR \
    CONSTRAINT REQUIREMENT OVERRIDE UV_PROJECT WORKING_DIR";

/// The text of a small settings file. `Ok(None)` when there is no such file,
/// and an error when one is there that cannot be read.
pub fn text(path: &Path) -> Result<Option<String>, ()> {
    const MAX: u64 = 256 * 1024;
    let file = match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(meta) if meta.is_file() => std::fs::File::open(path),
        _ => return Err(()),
    };
    let mut bytes = Vec::new();
    if !file.is_ok_and(|f| f.take(MAX + 1).read_to_end(&mut bytes).is_ok())
        || bytes.len() as u64 > MAX
    {
        return Err(());
    }
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

/// True for the address of the public registry, as a setting would write it.
fn public(registry: Registry, value: &str) -> bool {
    let value = value.trim().trim_matches(['"', '\'']).trim_end_matches('/');
    match registry {
        // Yarn 1 calls the same registry by a name of its own.
        Registry::Npm => {
            matches!(
                value,
                "https://registry.npmjs.org" | "https://registry.yarnpkg.com"
            )
        }
        Registry::PyPI => value == "https://pypi.org/simple",
    }
}

/// A word of a settings file without the space and quotes around it, as npm
/// reads it: the byte order mark counts as space there.
fn unquoted(word: &str) -> &str {
    word.trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\u{feff}'))
}

/// One `key=value` or `key: value` setting of the npm family, in lower case.
fn npm_setting(key: &str, value: &str) -> Says {
    let key = unquoted(key);
    let has = |parts: &str| parts.split(' ').any(|part| key.contains(part));
    if key.starts_with(['#', ';']) {
        Says::Nothing
    // npm fills `${NAME}` into a name and reads escapes in one, so such a
    // name can be any name. Two more point at other settings files.
    } else if key.contains("${")
        || key.contains('\\')
        || matches!(key, "userconfig" | "globalconfig")
    {
        Says::Elsewhere
    } else if matches!(key, "registry" | "npmregistryserver") {
        if public(Registry::Npm, value) {
            Says::Nothing
        } else {
            Says::Elsewhere
        }
    } else if key.starts_with(['@', '/']) || has("_auth npmauth npmscopes npmregistries _password")
    {
        // A registry for one scope, or a login. npm keeps private packages
        // under a scope and hides them from a request without the login.
        Says::Scopes
    } else if has("registr") {
        // `registries`, or a registry key in a form ADG does not know.
        Says::Elsewhere
    } else {
        Says::Nothing
    }
}

/// The key and the value of one line of YAML, or of Yarn 1's `key "value"`.
fn setting(line: &str) -> (&str, &str) {
    let setting = line.trim();
    setting
        .split_once(':')
        .filter(|(key, _)| !key.contains(' '))
        .or_else(|| setting.split_once(' '))
        .unwrap_or((setting, ""))
}

/// Read one settings file. A file that does not parse says "elsewhere".
fn says(kind: Kind, text: &str) -> Says {
    let text = text.trim_start_matches('\u{feff}').to_ascii_lowercase();
    let worst = |all: &mut dyn Iterator<Item = Says>| {
        all.fold(Says::Nothing, |a, b| match (a, b) {
            (Says::Elsewhere, _) | (_, Says::Elsewhere) => Says::Elsewhere,
            (Says::Scopes, _) | (_, Says::Scopes) => Says::Scopes,
            _ => Says::Nothing,
        })
    };
    let has = |parts: &str| parts.split(' ').any(|part| text.contains(part));
    let table = || text.parse::<toml::Table>();
    match kind {
        Kind::Npmrc => worst(&mut text.split(['\n', '\r']).map(|line| {
            line.split_once('=')
                .map_or(Says::Nothing, |(key, value)| npm_setting(key, value))
        })),
        // YAML, or the `key "value"` lines of Yarn 1. A key that is set back
        // from the margin belongs to a scope or to one registry.
        Kind::Yarn | Kind::Pnpm => worst(&mut text.lines().map(|line| {
            let (key, value) = setting(line);
            match npm_setting(key, value) {
                Says::Elsewhere if line.starts_with([' ', '\t']) => Says::Scopes,
                said => said,
            }
        })),
        Kind::Bun => match table() {
            Ok(file) => match file.get("install") {
                Some(install)
                    if install.get("registry").is_some_and(|r| {
                        !r.as_str().is_some_and(|url| public(Registry::Npm, url))
                    }) =>
                {
                    Says::Elsewhere
                }
                Some(install) if install.get("scopes").is_some() => Says::Scopes,
                _ => Says::Nothing,
            },
            Err(_) => Says::Elsewhere,
        },
        Kind::Pip
            if has("index pypi-url pypi_url find-links find_links constraint requirement") =>
        {
            Says::Elsewhere
        }
        Kind::Poetry if has("repositories mirror") => Says::Elsewhere,
        Kind::Pip | Kind::Poetry | Kind::Own => Says::Nothing,
        Kind::Uv | Kind::Pyproject => {
            let Ok(file) = table() else {
                return Says::Elsewhere;
            };
            let tool = |name: &str| file.get("tool").and_then(|tool| tool.get(name));
            let uv = match kind {
                Kind::Uv => Some(&toml::Value::Table(file.clone())),
                _ => tool("uv"),
            };
            let uv = uv.is_some_and(|uv| {
                UV_KEYS
                    .split_ascii_whitespace()
                    .any(|key| uv.get(key).is_some())
            });
            let other = ["poetry", "pdm"]
                .iter()
                .any(|name| tool(name).is_some_and(|t| t.get("source").is_some()));
            if uv || other {
                Says::Elsewhere
            } else {
                Says::Nothing
            }
        }
    }
}

/// The settings files for every user under the folders that `prefix` lines
/// name. npm reads them, and they can name another registry. Nothing when such
/// a folder cannot be told.
fn prefixed(text: &str, home: &Path, bases: [&Path; 2]) -> Option<Vec<PathBuf>> {
    let mut files = Vec::new();
    for line in text.split(['\n', '\r']) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !unquoted(key).eq_ignore_ascii_case("prefix") {
            continue;
        }
        let value = unquoted(value.split([';', '#']).next().unwrap_or_default());
        if value.contains("${") || value.contains('\\') {
            return None;
        }
        for base in bases {
            let folder = match value.strip_prefix("~/") {
                Some(rest) => home.join(rest),
                None => base.join(value),
            };
            files.push(folder.join("etc/npmrc"));
        }
    }
    Some(files)
}

/// The Python that a pip script runs in: the one its first line names, or the
/// one it starts from a shell, as pip writes it for a long path or one with a
/// space.
fn shebang(script: &Path) -> Option<PathBuf> {
    let file = std::fs::File::open(script)
        .ok()
        .filter(|_| script.is_file())?;
    let mut start = Vec::new();
    file.take(4096).read_to_end(&mut start).ok()?;
    let text = String::from_utf8_lossy(&start);
    let mut lines = text.lines();
    let named = lines.next()?.strip_prefix("#!")?;
    let shell = lines.next().and_then(|line| line.strip_prefix("'''exec' "));
    match shell.and_then(|command| command.strip_prefix('"')) {
        Some(quoted) => quoted.split_once('"').map(|(path, _)| path.into()),
        None => shell
            .unwrap_or(named)
            .split_ascii_whitespace()
            .next()
            .map(PathBuf::from),
    }
}

/// pip also reads `pip.conf` in the folder of the Python it runs in: the
/// folders beside each Python and pip on the PATH, and those of pyenv.
fn beside_python(cwd: &Path, home: &Path) -> Vec<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut programs = Vec::new();
    for dir in std::env::split_paths(&path) {
        for name in ["python", "python3", "pip", "pip3"] {
            let program = cwd.join(&dir).join(name);
            let Ok(real) = program.canonicalize() else {
                continue;
            };
            if name.starts_with("pip")
                && let Some(python) = shebang(&real)
            {
                programs.extend(python.canonicalize());
                programs.push(python);
            }
            programs.extend([program, real]);
        }
    }
    let mut folders: BTreeSet<PathBuf> = programs
        .iter()
        .filter_map(|program| Some(program.parent()?.parent()?.to_owned()))
        .collect();
    let pyenv = std::env::var_os("PYENV_ROOT").map(PathBuf::from);
    let versions = pyenv
        .unwrap_or_else(|| home.join(".pyenv"))
        .join("versions");
    let versions = std::fs::read_dir(versions).into_iter().flatten().flatten();
    folders.extend(versions.map(|entry| entry.path()));
    folders
        .into_iter()
        .filter(|folder| folder.is_dir())
        .map(|folder| folder.join("pip.conf"))
        .collect()
}

/// Whether the public registry is the one this install would use, as far as
/// ADG can see. Nothing when anything points at another registry or a settings
/// file cannot be read: ADG asks the public registry only where the package
/// manager would ask it too, so the name of a private package stays on the
/// machine. Otherwise what the settings still leave open.
pub fn public_only(registry: Registry, cwd: &Path) -> Option<Public> {
    let folder = |key: &str| {
        std::env::var_os(key)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let home = folder("HOME").filter(|_| cfg!(unix))?;
    let (tree, under_home, system) = match registry {
        Registry::Npm => (NPM_TREE, NPM_HOME, NPM_SYSTEM),
        Registry::PyPI => (PYPI_TREE, PYPI_HOME, PYPI_SYSTEM),
    };
    let (mut scopes, mut other, mut moved) = (false, false, false);
    let mut files: Vec<(PathBuf, Kind)> = Vec::new();
    for (key, value) in std::env::vars_os() {
        let key = key.to_string_lossy().to_ascii_uppercase();
        let value = value.to_string_lossy();
        moved |= env_moves(registry, &key, &value);
        let path = Some(PathBuf::from(&*value)).filter(|p| p.is_absolute());
        let has = |parts: &str| {
            parts
                .split_ascii_whitespace()
                .any(|part| key.contains(part))
        };
        let starts = |parts: &str| parts.split(' ').any(|part| key.starts_with(part));
        match (registry, key.as_str()) {
            // npm sets these for the programs it starts. They name its own files.
            (Registry::Npm, "NPM_CONFIG_USERCONFIG" | "NPM_CONFIG_GLOBALCONFIG") => {
                files.push((path?, Kind::Npmrc));
            }
            (Registry::Npm, "NPM_CONFIG_PREFIX") => {
                files.push((path?.join("etc/npmrc"), Kind::Npmrc));
            }
            (Registry::Npm, "NPM_TOKEN" | "NODE_AUTH_TOKEN") => scopes = true,
            (Registry::Npm, _) => {
                let prefixes = ["NPM_CONFIG_", "YARN_", "BUN_", "PNPM_"];
                let Some(rest) = prefixes.iter().find_map(|p| key.strip_prefix(p)) else {
                    continue;
                };
                other |= npm_pick(&rest.to_ascii_lowercase(), "");
                if has("CONFIG_HOME AUTH_FILE RC_FILENAME") {
                    return None;
                }
                if has("_AUTH @ SCOPE") {
                    scopes = true;
                } else if has("REGISTRY") && !public(registry, &value) {
                    return None;
                }
            }
            // pip also reads the settings file of the Python it runs in.
            (Registry::PyPI, "VIRTUAL_ENV" | "CONDA_PREFIX") => {
                files.push((path?.join("pip.conf"), Kind::Pip));
            }
            (Registry::PyPI, "XDG_CONFIG_DIRS") => {
                for dir in std::env::split_paths(&*value).filter(|p| p.is_absolute()) {
                    files.push((dir.join("pip/pip.conf"), Kind::Pip));
                }
            }
            (Registry::PyPI, _) => {
                let index = key.ends_with("INDEX_URL")
                    || matches!(key.as_str(), "UV_DEFAULT_INDEX" | "PIP_PYPI_URL");
                if starts("PIP_ UV_ POETRY_")
                    && !(index && public(registry, &value))
                    && key != "UV_PROJECT_ENVIRONMENT"
                    && has(PYPI_ENV)
                {
                    return None;
                }
                // pip leaves a variable that is empty alone.
                let pip = key.strip_prefix("PIP_").filter(|_| !value.is_empty());
                other |= pip.is_some_and(|rest| pip_pick(&rest.to_ascii_lowercase(), value.trim()));
            }
        }
    }
    for dir in cwd.ancestors() {
        files.extend(tree.iter().map(|(name, kind)| (dir.join(name), *kind)));
    }
    let xdg = folder("XDG_CONFIG_HOME");
    for (name, kind) in under_home {
        files.push((home.join(name), *kind));
        if let (Some(base), Some(rest)) = (&xdg, name.strip_prefix(".config/")) {
            files.push((base.join(rest), *kind));
        }
    }
    files.extend(system.iter().map(|(name, kind)| (name.into(), *kind)));
    if registry == Registry::Npm {
        // npm keeps settings for every user, and its own, near the folder
        // that holds `node`.
        let path = std::env::var_os("PATH").unwrap_or_default();
        for dir in std::env::split_paths(&path).filter(|p| p.is_absolute()) {
            if let Some(above) = dir.parent() {
                files.push((above.join("etc/npmrc"), Kind::Npmrc));
                files.push((above.join("lib/node_modules/npm/npmrc"), Kind::Npmrc));
            }
        }
    } else {
        let beside = beside_python(cwd, &home);
        files.extend(beside.into_iter().map(|path| (path, Kind::Pip)));
    }
    // A settings file of npm can name a folder that holds one more.
    let mut at = 0;
    while let Some((path, kind)) = files.get(at).cloned() {
        at += 1;
        let Some(found) = text(&path).ok()? else {
            continue;
        };
        other |= picks(kind, &found);
        moved |= moves(kind, &found, path.parent() == Some(&home));
        match says(kind, &found) {
            Says::Nothing => (),
            Says::Scopes => scopes = true,
            Says::Elsewhere => return None,
        }
        if matches!(kind, Kind::Npmrc) {
            for more in prefixed(&found, &home, [path.parent()?, cwd])? {
                if !files.iter().any(|(known, _)| *known == more) {
                    files.push((more, Kind::Npmrc));
                }
            }
            if files.len() > 4096 {
                return None;
            }
        }
    }
    Some(Public {
        scopes,
        picks: other || moved,
        moves: moved,
    })
}

#[cfg(test)]
mod tests;
