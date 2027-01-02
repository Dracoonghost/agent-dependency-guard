//! Settings that leave the source alone and can still change what an install
//! brings in.
use super::{Kind, public, setting};
use adg::registry::Registry;

// Settings of pip that change neither where a package comes from nor which
// version is taken, and add no package. Any other setting may.
const PIP_HARMLESS: &str = "break-system-packages cache-dir cert check-build-dependencies \
    client-cert compile debug default-timeout disable-pip-version-check download-cache dry-run \
    exists-action force-reinstall ignore-installed isolated keyring-provider local-log log log-file \
    no-build-isolation no-cache-dir no-clean no-color no-compile no-dependencies no-deps no-input \
    no-python-version-warning no-user no-warn-conflicts no-warn-script-location progress-bar proxy \
    quiet report require-hashes require-venv require-virtualenv respect-virtualenv resume-retries \
    retries root-user-action timeout upgrade upgrade-strategy use-pep517 user verbose version \
    virtualenv-base";
// Sections of `pip.conf` that `pip install` does not read.
const PIP_OTHER: &str = "cache check completion config debug download freeze hash help index \
    inspect list lock search show uninstall wheel";
// Settings of pip that add packages, or change where even a named version
// comes from: another Python brings its own settings.
const PIP_MOVES: &str = "editable group python trusted-host";

/// A setting's name without its quotes, `-` and `_`.
fn bare(key: &str) -> String {
    let key = key.trim().trim_matches(['"', '\'']);
    key.chars().filter(|c| !"-_".contains(*c)).collect()
}

/// True for a setting of the npm family, in lower case, that can make the
/// package manager take another version than the registry's newest, or add a
/// package: a tag, an age limit, its own cache or the versions it has first,
/// another way to pick, a stated Node.js or npm, a catalog, or additions to
/// other packages.
pub(super) fn npm_pick(key: &str, value: &str) -> bool {
    let key = bare(key);
    let has = |parts: &str| parts.split(' ').any(|part| key.contains(part));
    !key.starts_with(['#', ';'])
        && (matches!(key.as_str(), "tag" | "before" | "plugins")
            || has(
                "offline releaseage agegate resolutionmode pnpmfile nodeversion npmversion \
                 catalog packageextensions configdependencies cachemin dedupe",
            )
            // Overrides on one line. `project` reads the ones that are listed.
            || key == "overrides" && !value.trim().is_empty())
}

/// True for a line of `.npmrc` that changes what npm believes: a cache of its
/// own, another authority for certificates, or no check of them.
fn npm_trust(key: &str, value: &str) -> bool {
    let key = bare(key);
    matches!(key.as_str(), "cache" | "ca" | "ca[]" | "cafile")
        || key == "strictssl" && value.trim() != "true"
}

/// A setting's name as pip reads it.
fn pip_name(key: &str) -> String {
    let key = key.trim().replace('_', "-");
    key.strip_prefix("--").unwrap_or(&key).to_owned()
}

/// True for a setting of pip, in lower case, that may change what is installed.
pub(super) fn pip_pick(key: &str, value: &str) -> bool {
    let key = pip_name(key);
    let key = key.as_str();
    let index = matches!(key, "index-url" | "pypi-url" | "extra-index-url");
    !(PIP_HARMLESS
        .split_ascii_whitespace()
        .any(|name| name == key)
        || index && public(Registry::PyPI, value))
}

/// Whether a line of `pip.conf` that `pip install` reads is one of those.
fn pip_lines(text: &str, is: impl Fn(&str, &str) -> bool) -> bool {
    let mut other = false;
    text.split(['\n', '\r']).any(|line| {
        if line.trim_start().starts_with('[') {
            let name = line.strip_prefix('[').and_then(|rest| rest.split_once(']'));
            other =
                name.is_some_and(|(name, _)| PIP_OTHER.split_ascii_whitespace().any(|c| c == name));
            return false;
        }
        let line = line.trim_start();
        !other
            && !line.starts_with(['#', ';'])
            && line
                .split_once(['=', ':'])
                .is_some_and(|(key, value)| is(key, value.trim()))
    })
}

/// True when a settings file can change which versions an install takes. uv
/// and Poetry are left out: no command of theirs is cleared.
pub(super) fn picks(kind: Kind, text: &str) -> bool {
    let text = text.trim_start_matches('\u{feff}').to_ascii_lowercase();
    match kind {
        Kind::Own => true,
        Kind::Npmrc => text.split(['\n', '\r']).any(|line| {
            line.split_once('=')
                .is_some_and(|(key, value)| npm_pick(key, value) || npm_trust(key, value))
        }),
        Kind::Yarn | Kind::Pnpm => text.lines().any(|line| {
            let (key, value) = setting(line);
            npm_pick(key, value)
        }),
        Kind::Bun => text.parse::<toml::Table>().is_ok_and(|file| {
            file.get("install")
                .and_then(toml::Value::as_table)
                .is_some_and(|install| install.keys().any(|k| k == "prefer" || npm_pick(k, "")))
        }),
        Kind::Pip => pip_lines(&text, pip_pick),
        Kind::Uv | Kind::Pyproject | Kind::Poetry => false,
    }
}

/// True for a variable, by its name in capitals, that can add a package to an
/// install or change where a named version comes from.
pub(super) fn env_moves(registry: Registry, key: &str, value: &str) -> bool {
    match registry {
        Registry::Npm => key == "NPM_CONFIG_STRICT_SSL" && value.trim() != "true",
        Registry::PyPI => key.strip_prefix("PIP_").is_some_and(|rest| {
            let name = pip_name(&rest.to_ascii_lowercase());
            !value.is_empty() && PIP_MOVES.split(' ').any(|moves| moves == name)
        }),
    }
}

/// The same for a settings file. `mine` is set for a file in the home folder,
/// where a cache is the person's own choice. A project's own cache can hold
/// anything under any name.
pub(super) fn moves(kind: Kind, text: &str, mine: bool) -> bool {
    let text = text.trim_start_matches('\u{feff}').to_ascii_lowercase();
    match kind {
        Kind::Npmrc => text.split(['\n', '\r']).any(|line| {
            line.split_once('=').is_some_and(|(key, value)| {
                let key = bare(key);
                key == "strictssl" && value.trim() != "true" || key == "cache" && !mine
            })
        }),
        Kind::Pip => pip_lines(&text, |key, _| {
            let name = pip_name(key);
            PIP_MOVES.split(' ').any(|moves| moves == name)
        }),
        _ => false,
    }
}
