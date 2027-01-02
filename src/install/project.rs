//! Reasons inside a project why a name would not come from the registry: it
//! is a package of the workspace, or the project already takes it from
//! somewhere else. Read package files only for that.
use super::settings::text;
use serde_json::Value;
use std::path::Path;

/// A version, range or tag. npm reads anything else as a path, a URL or
/// another package.
pub fn plain(version: &str) -> bool {
    let lower = version.to_ascii_lowercase();
    !version.starts_with('.')
        && ![".tgz", ".tar.gz", ".tar"]
            .iter()
            .any(|end| lower.ends_with(end))
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" .-+~^<>=|*".contains(&b))
}

/// True when any key of the table, at any depth, is one that `named` accepts.
fn any_key(value: &Value, named: &dyn Fn(&str) -> bool) -> bool {
    value.as_object().is_some_and(|table| {
        table
            .iter()
            .any(|(key, inner)| named(key) || any_key(inner, named))
    })
}

/// True when the package file gives one of the names a source of its own: a
/// folder, a repository, another package, or an override. The package manager
/// keeps that source when the command names the package again.
fn sourced(manifest: &Value, names: &[String]) -> bool {
    // An override names a package alone, with a version, or below another.
    let named = |key: &str| {
        names.iter().any(|name| {
            key.split(['>', ' ']).any(|part| {
                let before = part.strip_suffix(name.as_str());
                let after = part.strip_prefix(name.as_str());
                part == name
                    || before.is_some_and(|rest| rest.ends_with('/'))
                    || after.is_some_and(|rest| rest.starts_with('@'))
            })
        })
    };
    let kept = [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ]
    .iter()
    .filter_map(|table| manifest.get(table)?.as_object())
    .flatten()
    .any(|(name, spec)| names.contains(name) && !spec.as_str().is_some_and(plain));
    let tables = [
        manifest.get("overrides"),
        manifest.get("resolutions"),
        manifest.pointer("/pnpm/overrides"),
        manifest.pointer("/pnpm/packageExtensions"),
    ];
    kept || tables.into_iter().flatten().any(|t| any_key(t, &named))
}

/// True when a line of pnpm's settings has the name as its key, as an
/// override or a catalog entry does.
fn yaml_key(yaml: &str, name: &str) -> bool {
    yaml.lines().any(|line| {
        let key = line.trim_start().trim_start_matches(['"', '\'']);
        key.strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(['"', '\'', ':', '@']))
    })
}

/// The folders a workspace is made of, as its settings write them. Nothing
/// when no workspace starts here, and an error when the list cannot be read.
pub fn members(manifest: Option<&Value>, pnpm: Option<&str>) -> Result<Option<Vec<String>>, ()> {
    let mut all = Vec::new();
    let listed = manifest.and_then(|m| m.get("workspaces"));
    if let Some(list) = listed {
        for item in list.get("packages").unwrap_or(list).as_array().ok_or(())? {
            all.push(item.as_str().ok_or(())?.to_owned());
        }
    }
    if let Some(yaml) = pnpm {
        let mut lines = yaml.lines().skip_while(|l| !l.starts_with("packages:"));
        let same_line = lines.next().map(|l| {
            l["packages:".len()..]
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
        });
        match same_line {
            // Without a list, every folder below can hold a package.
            None => all.push("**".into()),
            Some("") => {
                for line in lines.map(str::trim) {
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let Some(item) = line.strip_prefix('-') else {
                        break;
                    };
                    let item = item.split(" #").next().unwrap_or("").trim();
                    all.push(item.trim_matches(['"', '\'']).to_owned());
                }
            }
            Some(_) => return Err(()),
        }
    }
    Ok((listed.is_some() || pnpm.is_some()).then_some(all))
}

/// True when the parts of a folder's path fit one entry of a workspace list.
/// `*` stands for one folder and `**` for any number of them.
fn fits(want: &[&str], parts: &[&str]) -> bool {
    match (want.split_first(), parts.split_first()) {
        (None, None) => true,
        (Some((&"**", rest)), _) => {
            fits(rest, parts)
                || parts
                    .split_first()
                    .is_some_and(|(_, more)| fits(want, more))
        }
        (Some((name, rest)), Some((part, more))) => {
            (*name == "*" || name == part) && fits(rest, more)
        }
        _ => false,
    }
}

/// True when a workspace made of these folders surely has the folder
/// `inside` as one of its packages. A list with an entry that this cannot
/// follow, such as one that takes folders out again, has no such folder.
pub fn includes(patterns: &[String], inside: &Path) -> bool {
    let Some(path) = inside.to_str().filter(|path| !path.is_empty()) else {
        return false;
    };
    let parts: Vec<&str> = path.split('/').collect();
    let plain = |pattern: &String| {
        pattern
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-*@".contains(&b))
    };
    patterns.iter().all(plain)
        && patterns.iter().take(64).any(|pattern| {
            let want: Vec<&str> = pattern
                .split('/')
                .filter(|p| !p.is_empty() && *p != ".")
                .collect();
            want.len() <= 8 && fits(&want, &parts)
        })
}

/// True when a package of the workspace at `root` could have one of the
/// names. Search only as deep as the listed folders go, and give up as
/// "could be" on what cannot be searched: a folder outside the root, a hidden
/// or linked one, an unreadable package file, or a tree that is too large.
fn member(root: &Path, patterns: &[String], names: &[String]) -> bool {
    const ENTRIES: usize = 20_000;
    let mut deepest = 0;
    for pattern in patterns {
        let parts: Vec<_> = pattern
            .trim_start_matches('!')
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect();
        if parts.iter().any(|part| part.starts_with('.')) {
            return true;
        }
        let depth = if parts.iter().any(|part| part.contains("**")) {
            usize::MAX
        } else {
            parts.len()
        };
        deepest = deepest.max(depth);
    }
    let mut left = ENTRIES;
    let mut folders = vec![(root.to_owned(), 0)];
    while let Some((dir, depth)) = folders.pop() {
        let manifest = text(&dir.join("package.json"))
            .map(|found| found.map(|m| serde_json::from_str::<Value>(&m)));
        match manifest {
            Ok(None) => (),
            Ok(Some(Ok(manifest))) => {
                let name = manifest.get("name").and_then(Value::as_str);
                if name.is_some_and(|name| names.iter().any(|n| n == name)) {
                    return true;
                }
            }
            _ => return true,
        }
        if depth == deepest {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return true;
        };
        for entry in entries {
            let Some(entry) = entry.ok().filter(|_| left > 0) else {
                return true;
            };
            left -= 1;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') || name == "node_modules" {
                continue;
            }
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => folders.push((entry.path(), depth + 1)),
                // A link is not followed, so a loop cannot keep the search going.
                Ok(kind) if kind.is_symlink() && entry.path().is_dir() => return true,
                Ok(_) => (),
                Err(_) => return true,
            }
        }
    }
    false
}

/// True when npm, pnpm, Yarn or Bun might take one of the names from the
/// project and not from the registry, as far as the package files in `cwd`
/// and above it show. A package file that cannot be read could say anything.
pub fn local(cwd: &Path, names: &[String]) -> bool {
    for dir in cwd.ancestors() {
        let (Ok(manifest), Ok(pnpm)) = (
            text(&dir.join("package.json")),
            text(&dir.join("pnpm-workspace.yaml")),
        ) else {
            return true;
        };
        let manifest = match manifest.map(|m| serde_json::from_str::<Value>(&m)) {
            Some(Err(_)) => return true,
            Some(Ok(manifest)) => Some(manifest),
            None => None,
        };
        let pnpm = pnpm.as_deref();
        if manifest.as_ref().is_some_and(|m| sourced(m, names))
            || pnpm.is_some_and(|yaml| names.iter().any(|name| yaml_key(yaml, name)))
        {
            return true;
        }
        match members(manifest.as_ref(), pnpm) {
            Ok(None) => (),
            Ok(Some(patterns)) if !member(dir, &patterns, names) => (),
            _ => return true,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_version_is_plain_unless_npm_reads_it_as_something_else() {
        for version in [
            "",
            "1.2.3",
            "^1 || >=2 <3",
            "latest",
            "~1",
            "1.x",
            "*",
            "next-13",
        ] {
            assert!(plain(version), "{version}");
        }
        for version in [
            ".",
            "..",
            "./a",
            "lib-1.0.0.tgz",
            "1.0.TAR",
            "a.tar.gz",
            "file:../a",
            "npm:b@1",
            "github:a/b",
            "a/b",
            "workspace:*",
            "catalog:",
            "link:../a",
            "https://x/a.tgz",
            "~/a",
        ] {
            assert!(!plain(version), "{version}");
        }
    }

    #[test]
    fn a_package_file_can_give_a_name_its_own_source() {
        let names = ["ui-kit".to_owned(), "@team/lib".to_owned()];
        for manifest in [
            json!({}),
            json!({"dependencies": {"ui-kit": "^1.0.0", "@team/lib": "latest", "other": "file:../o"}}),
            json!({"overrides": {"ui-kit-extra": "1", "@team/library": "1", "x": {"y": "file:../y"}}}),
            json!({"name": "ui-kit", "scripts": {"ui-kit": "file:../ui-kit"}}),
        ] {
            assert!(!sourced(&manifest, &names), "{manifest}");
        }
        for manifest in [
            json!({"dependencies": {"ui-kit": "file:../ui-kit"}}),
            json!({"devDependencies": {"@team/lib": "github:team/lib"}}),
            json!({"optionalDependencies": {"ui-kit": "npm:@corp/ui@^1"}}),
            json!({"peerDependencies": {"ui-kit": "workspace:*"}}),
            json!({"dependencies": {"ui-kit": {"version": "1"}}}),
            json!({"overrides": {"ui-kit": "1.0.0"}}),
            json!({"overrides": {"x": {"ui-kit@^1": "link:../ui-kit"}}}),
            json!({"resolutions": {"**/@team/lib": "1.0.0"}}),
            json!({"resolutions": {"x/ui-kit": "1.0.0"}}),
            json!({"pnpm": {"overrides": {"x>@team/lib": "link:../lib"}}}),
            json!({"pnpm": {"packageExtensions": {"ui-kit@1": {"dependencies": {"more": "*"}}}}}),
        ] {
            assert!(sourced(&manifest, &names), "{manifest}");
        }
        let yaml =
            "packages:\n  - apps/*\noverrides:\n  '@team/lib': link:../lib\n  ui-kit-extra: 1\n";
        assert!(
            yaml_key(yaml, "@team/lib") && !yaml_key(yaml, "ui-kit") && !yaml_key(yaml, "apps")
        );
        assert!(yaml_key("catalog:\n  ui-kit: ^1\n", "ui-kit"));
    }

    #[test]
    fn workspace_folders_are_read_from_both_kinds_of_settings() {
        let list = |manifest: Value, pnpm: Option<&str>| members(Some(&manifest), pnpm);
        assert_eq!(list(json!({"name": "x"}), None), Ok(None));
        assert_eq!(
            list(json!({"workspaces": ["apps/*", "./libs/**"]}), None),
            Ok(Some(vec!["apps/*".into(), "./libs/**".into()]))
        );
        assert_eq!(
            list(
                json!({"workspaces": {"packages": ["a"], "nohoist": ["**"]}}),
                None
            ),
            Ok(Some(vec!["a".into()]))
        );
        assert_eq!(
            list(json!({"workspaces": {"nohoist": ["**"]}}), None),
            Err(())
        );
        assert_eq!(list(json!({"workspaces": [1]}), None), Err(()));
        let yaml = "# x\npackages:   # all\n  - 'apps/*'\n\n  # more\n  - \"libs/a/*\" # deep\n  - '!**/test/**'\ncatalog:\n  - x\n";
        assert_eq!(
            members(None, Some(yaml)),
            Ok(Some(vec![
                "apps/*".into(),
                "libs/a/*".into(),
                "!**/test/**".into()
            ]))
        );
        assert_eq!(
            members(None, Some("overrides:\n  a: 1\n")),
            Ok(Some(vec!["**".into()]))
        );
        assert_eq!(members(None, Some("packages: ['apps/*']\n")), Err(()));
        assert_eq!(members(None, None), Ok(None));
    }

    #[test]
    fn a_workspace_has_a_folder_only_when_its_list_says_so() {
        let has = |patterns: &[&str], inside: &str| {
            let patterns: Vec<String> = patterns.iter().map(|p| (*p).to_owned()).collect();
            includes(&patterns, Path::new(inside))
        };
        for (patterns, inside) in [
            (&["packages/*"][..], "packages/app"),
            (&["tools", "./apps/*/"], "apps/web"),
            (&["tools"], "tools"),
            (&["**"], "a/b/c"),
            (&["libs/**"], "libs/a/b"),
            (&["libs/**/ui"], "libs/ui"),
            (&["*/*"], "a/b"),
        ] {
            assert!(has(patterns, inside), "{patterns:?} {inside}");
        }
        for (patterns, inside) in [
            (&["packages/*"][..], "packages"),
            (&["packages/*"], "packages/app/inner"),
            (&["packages/*"], "examples/app"),
            (&["packages/app-*"], "packages/app-one"),
            (&["packages/*", "!packages/app"], "packages/app"),
            (&["packages/{app,web}"], "packages/app"),
            (&["libs/**/ui"], "libs/ui/more"),
            (&["**"], ""),
            (&[], "packages/app"),
        ] {
            assert!(!has(patterns, inside), "{patterns:?} {inside}");
        }
    }
}
