//! Validate common non-source members of an npm archive without executing tools.
use super::{Decision, Result, Scan, Value, documents, object, release};

pub(super) fn dollar_source(path: &str, leaf: &str) -> bool {
    let Some((dir, _)) = path.rsplit_once('/') else {
        return false;
    };
    let Some(stem) = leaf.strip_suffix(".js") else {
        return false;
    };
    dir.bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"_.-+ /@()".contains(&c))
        && stem.contains('$')
        && stem.split('$').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        })
}

// A small, positive grammar for common non-executable project metadata.
// Do not load configs, resolve plugins, or treat arbitrary dotfiles as data.
fn pattern(s: &str) -> bool {
    !s.is_empty()
        && !s.split('/').any(|p| p == "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-./*?+!@[]{},".contains(&b))
}

fn editor_setting(line: &str) -> bool {
    if let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !section.trim().is_empty() && pattern(&section.replace(", ", ","));
    }
    let Some((key, value)) = line.split_once('=') else {
        return false;
    };
    let value = value.trim().strip_suffix(';').unwrap_or(value.trim());
    match key.trim() {
        "root"
        | "insert_final_newline"
        | "trim_trailing_whitespace"
        | "space_after_anonymous_functions"
        | "space_after_control_statements"
        | "spaces_around_operators"
        | "spaces_in_brackets" => {
            matches!(value, "true" | "false")
        }
        "block_comment_start" => value == "/*",
        "block_comment" => value == "*",
        "block_comment_end" => value == "*/",
        "quote_type" => matches!(value, "auto" | "single" | "double"),
        "indent_style" => matches!(value, "space" | "tab" | "off"),
        "indent" => value == "off",
        "charset" => matches!(
            value,
            "utf-8" | "utf-8-bom" | "utf-16be" | "utf-16le" | "latin1"
        ),
        "end_of_line" => matches!(value, "lf" | "crlf" | "cr"),
        "indent_size" | "tab_width" | "max_line_length" => {
            matches!(value, "tab" | "off") || value.parse::<u16>().is_ok()
        }
        _ => false,
    }
}

fn attributes(line: &str) -> bool {
    let mut words = line.split_ascii_whitespace();
    if line.starts_with("[attr]")
        || !words.next().is_some_and(pattern)
        || words.clone().next().is_none()
    {
        return false;
    }
    // No filter, diff, merge driver or custom attribute macros.
    words.all(|s| {
        matches!(
            s,
            "text" | "-text" | "text=auto" | "binary" | "eol=lf" | "eol=crlf" | "-crlf"
        )
    })
}

// Limited extensions for lint and Babel configs. Strict JSON validation,
// including duplicate keys, still follows.
fn lint_object(bytes: &[u8], eslint: bool) -> Result<(Value, bool)> {
    let mut clean = bytes.to_vec();
    let mut inline_comment = false;
    // Keep all line boundaries. Only ESLint can add a line comment after
    // an actual comma outside quoted text. Never join tokens across lines.
    for line in clean.split_mut(|&b| b == b'\n') {
        if line.trim_ascii_start().starts_with(b"//") {
            line.fill(b' ');
        } else if eslint {
            let mut quoted = false;
            let mut escaped = false;
            for i in 0..line.len() {
                if escaped {
                    escaped = false;
                } else if quoted && line[i] == b'\\' {
                    escaped = true;
                } else if line[i] == b'"' {
                    quoted = !quoted;
                } else if !quoted && line[i..].starts_with(b"//") {
                    if line[..i].trim_ascii_end().ends_with(b",") {
                        line[i..].fill(b' ');
                        inline_comment = true;
                    }
                    break;
                }
            }
        }
    }
    let mut quoted = false;
    let mut escaped = false;
    let mut prev = None;
    let mut normalized = Vec::with_capacity(bytes.len());
    let mut copied = 0;
    for i in 0..clean.len() {
        let b = clean[i];
        if escaped {
            escaped = false;
        } else if quoted && b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            quoted = !quoted;
        } else if !quoted && matches!(prev, Some(b'{' | b',')) && b.is_ascii_alphabetic() {
            // Only quote bare ASCII keys, never values or JS expressions.
            // The duplicate-key check runs on the complete normalized object.
            let end = i + clean[i..]
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
                .count();
            if clean[end..].trim_ascii_start().starts_with(b":") {
                normalized.extend_from_slice(&clean[copied..i]);
                normalized.push(b'"');
                normalized.extend_from_slice(&clean[i..end]);
                normalized.push(b'"');
                copied = end;
            }
        } else if !quoted
            && b == b','
            && !matches!(prev, None | Some(b'{' | b'[' | b','))
            && matches!(
                clean[i + 1..].iter().find(|v| !v.is_ascii_whitespace()),
                Some(b']' | b'}')
            )
        {
            clean[i] = b' ';
        }
        if !b.is_ascii_whitespace() {
            prev = Some(b);
        }
    }
    normalized.extend_from_slice(&clean[copied..]);
    Ok((object(&normalized)?, copied != 0 || inline_comment))
}

fn config_value(key: &str, value: &Value) -> bool {
    let strings = || {
        value
            .as_array()
            .is_some_and(|v| v.iter().all(Value::is_string))
    };
    match key {
        "env" | "globals" | "parserOptions" | "rules" | "settings" => value.is_object(),
        "overrides" => value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_object)),
        "extends" | "ignorePatterns" | "reporter" | "exclude" | "extension" => {
            value.is_string() || strings()
        }
        "parser" => value.is_string(),
        "plugins" | "presets" => value.as_array().is_some_and(|items| {
            items.iter().all(|item| {
                item.is_string()
                    || item
                        .as_array()
                        .is_some_and(|args| args.first().is_some_and(Value::is_string))
            })
        }),
        "branches" | "functions" | "lines" | "statements" => value.is_number(),
        _ => value.is_boolean(),
    }
}

// Apply the same textual indicators as lifecycle scripts. No shell grammar
// or transitive script analysis is implied. The caller still reports a gap.
pub(super) fn shell_text(data: &[u8]) -> Option<&str> {
    if data.len() > 65536 || data.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(data).ok()?;
    match text.lines().next()? {
        "#!/bin/sh" | "#!/bin/bash" | "#!/usr/bin/env sh" | "#!/usr/bin/env bash" => Some(text),
        _ => None,
    }
}

// Only literal targets and one-line recipes, without expansions, includes,
// conditionals, continuations, shell substitution or custom interpreters.
fn make_recipe(text: &str) -> bool {
    if text.len() > 65536 {
        return false;
    }
    let mut target = false;
    let mut recipes = 0;
    for raw in text.lines() {
        if raw.len() > 4096 || raw.contains(['\\', '$']) {
            return false;
        }
        if let Some(command) = raw.strip_prefix('\t') {
            if !target
                || command.trim().is_empty()
                || !command
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" ./_-@=>".contains(&b))
            {
                return false;
            }
            recipes += 1;
        } else if !raw.is_empty() && !raw.starts_with('#') {
            if !target && matches!(raw, "SHELL := /bin/sh" | "SHELL := /bin/bash") {
                continue;
            }
            let Some((name, deps)) = raw.split_once(':') else {
                return false;
            };
            if !pattern(name) || !deps.split_ascii_whitespace().all(pattern) {
                return false;
            }
            target = true;
        }
    }
    recipes > 0
}

// A small literal subset of mdoc. Never pass package text to man or roff.
fn manual(text: &str) -> bool {
    if !text.starts_with(".Dd ") || !text.lines().any(|l| l.starts_with(".Dt ")) {
        return false;
    }
    text.lines().all(|line| {
        if line.len() > 4096 || line.trim_start().starts_with('\'') {
            return false;
        }
        let mut bytes = line.bytes();
        while let Some(b) = bytes.next() {
            if b == b'\\' && !matches!(bytes.next(), Some(b' ' | b'\\')) {
                return false;
            }
        }
        !line.trim_start().starts_with('.')
            || matches!(
                line.split_ascii_whitespace().next(),
                Some(
                    ".Dd"
                        | ".Dt"
                        | ".Os"
                        | ".Sh"
                        | ".Nm"
                        | ".Nd"
                        | ".Op"
                        | ".Ar"
                        | ".It"
                        | ".Bl"
                        | ".El"
                        | ".Pp"
                        | ".br"
                )
            )
    })
}

fn codeowners(text: &str) -> bool {
    text.lines().all(|line| {
        if line.trim().is_empty() || line.starts_with('#') {
            return true;
        }
        let mut fields = line.split_ascii_whitespace();
        fields.next().is_some_and(pattern)
            && fields.clone().next().is_some()
            && fields.all(|owner| {
                owner.strip_prefix('@').is_some_and(|s| {
                    s.split('/').all(|part| {
                        !part.is_empty()
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                    })
                })
            })
    })
}

fn tool_versions(text: &str) -> bool {
    if text.len() > 4096 || text.contains(['[', ']', '{', '}']) {
        return false;
    }
    text.parse::<toml::Table>().is_ok_and(|table| {
        !table.is_empty()
            && table.iter().all(|(k, v)| {
                matches!(k.as_str(), "node" | "npm" | "pnpm" | "yarn")
                    && v.as_str().is_some_and(|s| {
                        adg::wheel::valid_version(s.strip_prefix('~').unwrap_or(s))
                    })
            })
    })
}

fn extra_config(leaf: &str, bytes: &[u8]) -> bool {
    if bytes.len() > 65536 {
        return false;
    }
    let Ok(Value::Object(fields)) = object(bytes) else {
        return false;
    };
    !fields.is_empty()
        && fields.iter().all(|(k, v)| match (leaf, k.as_str()) {
            (".auto-changelog", "output" | "template") => v.is_string(),
            (".auto-changelog", "unreleased") => v.is_boolean(),
            (".auto-changelog", "commitLimit") => v.is_u64() || v == false,
            (
                ".prettierrc",
                "singleQuote"
                | "semi"
                | "useTabs"
                | "importOrderSeparation"
                | "importOrderSortSpecifiers"
                | "importOrderCaseInsensitive",
            ) => v.is_boolean(),
            (".prettierrc", "tabWidth" | "printWidth") => v.is_u64(),
            (".prettierrc", "trailingComma") => matches!(v.as_str(), Some("none" | "es5" | "all")),
            (".prettierrc", "arrowParens") => matches!(v.as_str(), Some("avoid" | "always")),
            (".prettierrc", "importOrder" | "plugins") => {
                v.as_array().is_some_and(|a| a.iter().all(Value::is_string))
            }
            _ => false,
        })
}

// Only literal scalar settings and flat lists. Do not interpret YAML tags,
// merges, aliases, inline expressions, configuration paths or nested objects.
fn tap(text: &str) -> bool {
    if text.len() > 16384 || text.contains('\t') {
        return false;
    }
    let mut keys = std::collections::BTreeSet::new();
    let mut list = false;
    let mut empty = false;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        if list && let Some(item) = line.strip_prefix("  - ") {
            let item = item
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(item);
            if item.starts_with(['!', '*', '&']) && !line.starts_with("  - \"") || !pattern(item) {
                return false;
            }
            empty = false;
            continue;
        }
        if empty {
            return false;
        }
        let Some((key, v)) = line.split_once(':') else {
            return false;
        };
        if !keys.insert(key) || (!v.is_empty() && !v.starts_with(' ')) {
            return false;
        }
        list = false;
        let value = v.trim();
        match key {
            "timeout" if value.parse::<u32>().is_ok() => {}
            "reporter"
                if !value.is_empty()
                    && value
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)) => {}
            "allow-incomplete-coverage" | "disable-coverage"
                if matches!(value, "true" | "false") => {}
            "plugin" | "files" if value.is_empty() => {
                list = true;
                empty = true;
            }
            _ => return false,
        }
    }
    !keys.is_empty() && !empty
}

// Read only the embedded lock's declaration metadata. Keep the archive
// incomplete: an outer digest does not bind the dependency artifacts.
pub(super) fn yarn(scan: &mut Scan, path: &str, bytes: &[u8]) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    if bytes.len() > 512 * 1024 || text.contains('\0') {
        return;
    }
    let mut entries = 0;
    let parsed = crate::locks::parse("yarn.lock", bytes, |name, version| {
        entries += 1;
        anyhow::ensure!(
            entries <= 5000 && super::npm_name(name) && super::release(version),
            "embedded pin"
        );
        Ok(())
    });
    if parsed.is_err() || entries == 0 {
        return;
    }
    let mut strong = 0;
    let mut has_integrity = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() && !line.starts_with('#') {
            has_integrity = false;
        }
        if let Some(value) = line.strip_prefix("  integrity ") {
            if has_integrity {
                return;
            }
            has_integrity = true;
            strong += usize::from(super::sri(value).is_some());
        }
    }
    if strong > entries {
        return;
    }
    scan.add(
        Decision::Review,
        "npm.embedded-yarn",
        path,
        &format!(
            "Yarn Classic declares {entries} pins. {} lack a supported strong integrity value.",
            entries - strong
        ),
        "Review this lock separately. Referenced bytes and advisories were not verified.",
    );
}

// Evidence for the remaining unsupported members is deliberately partial.
// Never copy values, commands, host names, keys or arbitrary input into reports.
pub(super) fn incomplete(scan: &mut Scan, path: &str, leaf: &str, bytes: &[u8], executable: bool) {
    let ext = leaf.rsplit('.').next().unwrap_or("");
    let text = if bytes.len() <= 512 * 1024 && !bytes.contains(&0) {
        std::str::from_utf8(bytes).ok()
    } else {
        None
    };
    let (reason, next) = match leaf {
        "yarn.lock" => (
            "Embedded Yarn lock.",
            "Verify the graph, integrity and advisory evidence separately.",
        ),
        ".gitmodules" => {
            if let Some(text) = text {
                let urls = text
                    .lines()
                    .filter(|l| {
                        l.split_once('=')
                            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("url"))
                    })
                    .count();
                if urls > 0 {
                    scan.add(Decision::Review,"npm.embedded-submodules",path,
                        &format!("Git configuration contains {urls} submodule URL settings."),
                        "Review the referenced destinations and pin each submodule before initialization.");
                }
            }
            (
                "Submodule configuration.",
                "Verify declared repositories and update commands separately.",
            )
        }
        _ if leaf == ".env" || leaf.ends_with(".env") || leaf.starts_with(".env.") => {
            if let Some(text) = text {
                let entries = text
                    .lines()
                    .filter(|line| {
                        let field = line.trim_start();
                        let field = field.strip_prefix("export ").unwrap_or(field);
                        field
                            .split_once('=')
                            .is_some_and(|(k, _)| adg::wheel::identifier(k.trim()))
                    })
                    .count();
                if entries > 0 {
                    scan.add(Decision::Review,"npm.embedded-environment",path,
                        &format!("Environment file contains {entries} assignment lines."),
                        "Check for unintended secrets or runtime configuration before distribution.");
                }
            }
            (
                "Environment file.",
                "Review its contents locally. Do not share secret values.",
            )
        }
        _ if matches!(ext, "gyp" | "gypi") => {
            if let Some(text) = text {
                let actions =
                    text.matches("'actions'").count() + text.matches("\"actions\"").count();
                let substitutions = text.matches("<!").count();
                if actions + substitutions > 0 {
                    scan.add(Decision::Review,"npm.gyp-directives",path,
                        &format!("Text contains {actions} action markers and {substitutions} command substitution markers."),
                        "Review the native build configuration and any generated commands.");
                }
            }
            (
                "Native build configuration.",
                "Review all conditional build actions separately.",
            )
        }
        _ if matches!(ext, "rs" | "h" | "c" | "cc" | "cpp" | "hpp" | "go") => (
            "Native source or header.",
            "Inspect the source, compilation inputs and loader behavior separately.",
        ),
        _ if matches!(ext, "zip" | "tar" | "tgz" | "gz" | "xz") => (
            "Nested archive left unopened.",
            "Obtain independent integrity evidence and review separately.",
        ),
        "Makefile" | "Dockerfile" => (
            "Unsupported build instructions.",
            "Review expansion, includes and commands before building.",
        ),
        _ if matches!(ext, "sh" | "bat" | "cmd" | "ps1") || bytes.starts_with(b"#!") => (
            "Unsupported command interpreter or script.",
            "Verify the interpreter and review the complete script.",
        ),
        _ if executable => (
            "Unverified executable member.",
            "Identify its format and confirm why it needs execute permission.",
        ),
        _ if matches!(
            ext,
            "sql" | "xslt" | "php" | "coffee" | "mdx" | "dart" | "template"
        ) =>
        {
            (
                "Source or template outside the supported grammars.",
                "Inspect it with the appropriate language tools.",
            )
        }
        _ => (
            "Unsupported member or unrecognized format.",
            "Check its type, contents and role in the package.",
        ),
    };
    scan.add(
        Decision::Unknown,
        "package.uninspected-members",
        path,
        &format!("{reason} {} bytes.", bytes.len()),
        next,
    );
}

pub(super) fn project_metadata(scan: &mut Scan, path: &str, leaf: &str, bytes: &[u8]) -> bool {
    if bytes.len() > 512 * 1024 || bytes.starts_with(b"#!") || bytes.starts_with(b"\xef\xbb\xbf") {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    // A comment ending at a different separator must never mask a field.
    if text.contains(['\u{2028}', '\u{2029}'])
        || text
            .match_indices('\r')
            .any(|(at, _)| bytes.get(at + 1) != Some(&b'\n'))
    {
        return false;
    }
    if text
        .chars()
        .any(|c| (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || c == '\u{fffd}')
    {
        return false;
    }
    match leaf {
        "Makefile" if make_recipe(text) => {
            scan.add(
                Decision::Review,
                "npm.make-recipe",
                path,
                "Build file defines literal command recipes.",
                "Check all build steps before invoking make.",
            );
            scan.script(path, text);
            true
        }
        ".taprc" if tap(text) => {
            scan.add(
                Decision::Review,
                "npm.tool-configuration",
                path,
                "Test configuration can change plugins, coverage or file selection.",
                "Verify test settings and module sources before running the test suite.",
            );
            true
        }
        "CODEOWNERS" => codeowners(text),
        ".prototools" => tool_versions(text),
        ".auto-changelog" | ".prettierrc" if extra_config(leaf, bytes) => {
            scan.add(
                Decision::Review,
                "npm.tool-configuration",
                path,
                "Development tool configuration can affect project files or module selection.",
                "Verify settings and tool sources before running development tools.",
            );
            true
        }
        _ if leaf.ends_with(".1") => manual(text) || documents::man(text),
        ".gitkeep" | ".keep" | ".npmkeep" => bytes.is_empty(),
        "ChangeLog" => documents::changelog(text),
        _ if leaf.ends_with(".jsdoc") => documents::jsdoc(text),
        _ if leaf.ends_with(".bnf") => documents::grammar(text),
        _ if leaf.ends_with(".proto") => super::schema::review(scan, path, text),
        _ if leaf.ends_with(".plist") => {
            let Some((enabled, code)) = documents::entitlements(text) else {
                return false;
            };
            scan.add(Decision::Review, "npm.apple-entitlements", path,
                &format!("Apple entitlement declarations enable {enabled} settings, including {code} code-signing settings."),
                "Verify the capabilities requested by the application before signing or using it.");
            true
        }
        ".nvmrc" | ".node-version" if bytes.len() <= 64 => {
            let v = text.trim();
            matches!(v, "node" | "stable")
                || adg::wheel::valid_version(v.strip_prefix('v').unwrap_or(v))
        }
        ".prettierignore" | ".npmignore" | ".eslintignore" | ".gitignore" | "_gitignore"
        | ".gitattributes" | ".editorconfig" => {
            let mut nonstandard_indent = false;
            let supported = text.lines().all(|raw| {
                let line = raw.trim();
                raw.len() <= 4096
                    && !line.starts_with("#!")
                    && (line.is_empty()
                        || line.starts_with('#')
                        || match leaf {
                            ".editorconfig" => {
                                nonstandard_indent |= line
                                    .split_once('=')
                                    .is_some_and(|(key, _)| key.trim() == "indent");
                                editor_setting(line)
                            }
                            ".gitattributes" => attributes(line),
                            _ => pattern(line),
                        })
            });
            if supported && nonstandard_indent {
                scan.add(
                    Decision::Review,
                    "npm.tool-configuration",
                    path,
                    "EditorConfig includes the nonstandard indent setting disabled with off.",
                    "Check how the editor handles this setting.",
                );
            }
            supported
        }
        ".jshintrc" if bytes.len() <= 65536 => object(bytes).is_ok_and(|doc| {
            doc.as_object().is_some_and(|map| {
                map.iter().all(|(k, v)| match k.as_str() {
                    "globals" => v
                        .as_object()
                        .is_some_and(|g| g.values().all(Value::is_boolean)),
                    "quotmark" => v.is_boolean() || matches!(v.as_str(), Some("single" | "double")),
                    "predef" => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
                    _ => {
                        k.bytes().all(|b| b.is_ascii_alphanumeric())
                            && (v.is_boolean() || v.is_u64())
                    }
                })
            })
        }),
        ".eslintrc" | ".nycrc" | ".babelrc" => {
            if bytes.len() > 65536 {
                return false;
            }
            let doc = if matches!(leaf, ".eslintrc" | ".babelrc") {
                lint_object(bytes, leaf == ".eslintrc")
            } else {
                object(bytes).map(|doc| (doc, false))
            };
            let Ok((Value::Object(fields), extended_syntax)) = doc else {
                return false;
            };
            if !fields.iter().all(|(k, v)| {
                config_value(k, v)
                    && match leaf {
                        ".eslintrc" => matches!(
                            k.as_str(),
                            "root"
                                | "env"
                                | "extends"
                                | "globals"
                                | "ignorePatterns"
                                | "overrides"
                                | "parser"
                                | "parserOptions"
                                | "plugins"
                                | "rules"
                                | "settings"
                        ),
                        ".nycrc" => matches!(
                            k.as_str(),
                            "all"
                                | "branches"
                                | "check-coverage"
                                | "exclude"
                                | "extension"
                                | "functions"
                                | "instrument"
                                | "instrumentation"
                                | "lines"
                                | "reporter"
                                | "sourceMap"
                                | "statements"
                        ),
                        _ => matches!(k.as_str(), "presets" | "plugins"),
                    }
            }) {
                return false;
            }
            if extended_syntax
                || fields.contains_key("instrumentation")
                || fields.keys().any(|k| {
                    matches!(
                        k.as_str(),
                        "extends"
                            | "overrides"
                            | "parser"
                            | "parserOptions"
                            | "plugins"
                            | "presets"
                            | "reporter"
                            | "settings"
                    )
                })
            {
                scan.add(Decision::Review, "npm.tool-configuration", path,
                    "Tool configuration uses extended syntax, instrumentation settings or module selection.",
                    "Check configured plugins, parsers, presets and reporters before running development tools.");
            }
            true
        }
        _ if leaf.ends_with(".tsbuildinfo") => object(bytes).is_ok_and(|doc| {
            doc.as_object().is_some_and(|fields| {
                fields.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "fileIdsList"
                            | "fileInfos"
                            | "fileNames"
                            | "options"
                            | "referencedMap"
                            | "root"
                            | "version"
                            | "program"
                            | "latestChangedDtsFile"
                            | "affectedFilesPendingEmit"
                            | "semanticDiagnosticsPerFile"
                            | "errors"
                    )
                })
            }) && doc["version"].as_str().is_some_and(release)
                && (doc["root"].is_array() || doc["program"].is_object())
        }),
        _ if matches!(
            leaf.to_ascii_lowercase().as_str(),
            "license.bsd"
                | "license.mit"
                | "mit.license"
                | "license.apache"
                | "license.apache2"
                | "license.spdx"
                | "third_party_licenses"
                | "third-party-license"
        ) =>
        {
            let lower = text.to_ascii_lowercase();
            lower.contains("copyright")
                && (lower.contains("license") || lower.contains("redistribution and use"))
        }
        _ => false,
    }
}
