//! Whether a project already holds the packages that its package files ask
//! for. `npm install NAME` installs every missing package of the project, not
//! only NAME, so a check of what NAME brings in says nothing about the rest.
use super::{project, settings::text};
use crate::request;
use serde_json::Value;
use std::path::Path;

const ASKED: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];

/// The package file of a folder. Nothing when it has none, and an error when
/// it cannot be read.
fn manifest(dir: &Path) -> Result<Option<Value>, ()> {
    match text(&dir.join("package.json"))? {
        Some(found) => serde_json::from_str(&found).map(Some).map_err(|_| ()),
        None => Ok(None),
    }
}

/// True when the package file asks for a package that is in the
/// `node_modules` of none of the `homes`, or that is there at a version that
/// does not fit. A package that is asked for from a folder, a repository or
/// under a tag only has to be there.
fn lacks(homes: &[&Path], manifest: &Value) -> bool {
    let table = |name: &str| manifest.get(name).and_then(Value::as_object);
    let mut all: Vec<(&String, &Value)> = ASKED.iter().filter_map(|t| table(t)).flatten().collect();
    // npm installs what the project expects beside it, unless that is optional.
    let optional = |name: &str| manifest["peerDependenciesMeta"][name]["optional"] == true;
    let peers = table("peerDependencies").into_iter().flatten();
    all.extend(peers.filter(|(name, _)| !optional(name)));
    all.into_iter().any(|(name, spec)| {
        // The name becomes part of a path.
        if !request::npm_name(name) {
            return true;
        }
        let inside = Path::new("node_modules").join(name).join("package.json");
        let found = homes
            .iter()
            .find_map(|home| text(&home.join(&inside)).transpose());
        let installed = match found {
            Some(Ok(found)) => serde_json::from_str::<Value>(&found).ok(),
            _ => None,
        };
        let version = installed
            .as_ref()
            .and_then(|found| found["version"].as_str());
        match (spec.as_str(), version) {
            (Some(spec), Some(version)) => adg::closure::fits(spec, version) == Some(false),
            _ => true,
        }
    })
}

/// The root of the npm workspace that has the project in `dir` as one of its
/// packages, if any.
fn workspace(dir: &Path) -> Option<&Path> {
    dir.ancestors().skip(1).find(|above| {
        let listed = manifest(above).ok().flatten();
        match (
            project::members(listed.as_ref(), None),
            dir.strip_prefix(above),
        ) {
            (Ok(Some(patterns)), Ok(inside)) => project::includes(&patterns, inside),
            _ => false,
        }
    })
}

/// True when npm would install nothing but what the command names, as far as
/// the package file of the project around `cwd` shows, and that of the
/// workspace it is a part of. npm keeps a project's packages in its own
/// folder, or in a folder between it and the root of its workspace. `again`
/// holds the names that the command gives without a version: for one that
/// the project asks for already, npm keeps the project's range. A package
/// file that cannot be read could ask for anything. The other packages of a
/// workspace are not looked at.
pub fn node(cwd: &Path, again: &[&str]) -> bool {
    let Some(dir) = cwd.ancestors().find(|dir| manifest(dir) != Ok(None)) else {
        return true;
    };
    let Ok(Some(own)) = manifest(dir) else {
        return false;
    };
    let asked = |table: &&str| own.get(*table).and_then(Value::as_object);
    let tables = ASKED.iter().chain(&["peerDependencies"]);
    let mut names = tables.filter_map(asked).flatten().map(|(name, _)| name);
    if names.any(|name| again.contains(&name.as_str())) {
        return false;
    }
    let root = workspace(dir);
    let top = root.unwrap_or(dir);
    let homes: Vec<&Path> = dir
        .ancestors()
        .take_while(|home| home.starts_with(top))
        .collect();
    !lacks(&homes, &own)
        && root.is_none_or(|root| match manifest(root) {
            Ok(Some(top)) => !lacks(&[root], &top),
            _ => false,
        })
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    #[test]
    fn a_project_holds_what_it_asks_for_or_not() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let below = root.join("packages/app");
        fs::create_dir_all(below.join("src/deep")).unwrap();
        let ask = |dir: &Path, text: &str| fs::write(dir.join("package.json"), text).unwrap();
        let hold = |dir: &Path, name: &str, version: &str| {
            let folder = dir.join("node_modules").join(name);
            fs::create_dir_all(&folder).unwrap();
            fs::write(
                folder.join("package.json"),
                format!(r#"{{"version":"{version}"}}"#),
            )
            .unwrap();
        };
        let node = |dir: &Path| super::node(dir, &[]);
        // No package file, or one that asks for nothing.
        assert!(node(&below));
        ask(&below, r#"{"name":"app","scripts":{"test":"x"}}"#);
        assert!(node(&below));
        // Each package has to be there at a version that fits.
        ask(
            &below,
            r#"{"dependencies":{"left":"^1.2.0"},"devDependencies":{"@types/right":"~2.0.0"}}"#,
        );
        assert!(!node(&below));
        hold(&below, "left", "1.4.0");
        assert!(!node(&below));
        // The folder above counts only as the root of a workspace that has
        // this folder in it.
        hold(&root, "@types/right", "2.0.9");
        assert!(!node(&below));
        ask(&root, r#"{"workspaces":["tools/*"]}"#);
        assert!(!node(&below));
        ask(&root, r#"{"workspaces":["packages/*"]}"#);
        assert!(node(&below) && node(&below.join("src/deep")));
        hold(&below, "left", "2.0.0");
        assert!(!node(&below));
        hold(&below, "left", "1.2.0");
        // A name without a version keeps the range that the project has.
        assert!(!super::node(&below, &["left"]) && super::node(&below, &["other"]));
        // The root's own packages have to be at the root.
        let workspace = r#""workspaces":{"packages":["packages/*"]}"#;
        ask(
            &root,
            &format!(r#"{{{workspace},"optionalDependencies":{{"native":"*"}}}}"#),
        );
        assert!(!node(&below) && !node(&root));
        hold(&below, "native", "0.1.0");
        assert!(!node(&below));
        hold(&root, "native", "0.1.0");
        assert!(node(&below) && node(&root));
        // A source that is no version only has to be there.
        for (spec, there) in [
            ("workspace:*", true),
            ("github:a/b", true),
            ("latest", true),
            ("^3", false),
        ] {
            ask(
                &root,
                &format!(r#"{{{workspace},"dependencies":{{"native":"{spec}"}}}}"#),
            );
            assert_eq!(node(&below), there, "{spec}");
        }
        // What the project expects beside it is installed, unless optional.
        ask(
            &root,
            &format!(
                r#"{{{workspace},"peerDependencies":{{"host":">=1","extra":"*"}},"peerDependenciesMeta":{{"extra":{{"optional":true}}}}}}"#
            ),
        );
        assert!(!node(&below));
        hold(&root, "host", "1.0.0");
        assert!(node(&below));
        // A name that is no package name, and a version that is no text.
        ask(
            &root,
            &format!(r#"{{{workspace},"dependencies":{{"../../x":"1"}}}}"#),
        );
        assert!(!node(&below));
        ask(
            &root,
            &format!(r#"{{{workspace},"dependencies":{{"host":1}}}}"#),
        );
        assert!(!node(&below));
        // A package file that cannot be read could ask for anything.
        ask(&root, "{");
        assert!(!node(&below) && !node(&root));
        ask(&root, r#"{"name":"tools"}"#);
        ask(&below, "{");
        assert!(!node(&below) && node(&root));
    }
}
