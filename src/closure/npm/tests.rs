//! Tests of the npm registry reader: what is picked and what comes with it.
use super::*;

fn doc_from(body: &str) -> Doc {
    read("x", body.as_bytes()).unwrap()
}

/// Every version that could be picked, the pick of the newest Node.js first.
fn by_any_tool(doc: &Doc, spec: &str) -> String {
    match answer(doc, spec) {
        Ok(Answer::Fit { picks, .. }) => {
            let versions: Vec<_> = picks.into_iter().map(|pick| pick.version).collect();
            versions.join(" ")
        }
        Ok(Answer::NoFit { .. }) => "none".into(),
        Ok(Answer::Missing) => "missing".into(),
        Err(_) => "unread".into(),
    }
}

/// The same for npm alone.
fn picked(doc: &Doc, spec: &str) -> String {
    match (by_any_tool(doc, spec), wanted(spec)) {
        (other, Some(wanted)) if other.contains('.') => {
            let versions = doc.all_picks(&wanted, false).unwrap();
            Some(versions.join(" "))
                .filter(|all| !all.is_empty())
                .unwrap_or("none".into())
        }
        (other, _) => other,
    }
}

#[test]
fn other_tools_can_take_another_release() {
    // pnpm, Yarn and Bun take `latest` while it fits, or the highest that
    // fits. pnpm and newer Yarn first leave out what is deprecated.
    let doc = doc_from(X);
    for (spec, npm, all) in [
        // Asked for anything, newer Yarn takes the highest release.
        ("", "2.1.0", "2.1.0 2.2.0"),
        ("*", "2.1.0", "2.1.0 2.2.0"),
        ("latest", "2.1.0", "2.1.0"),
        ("^2.0.0", "2.1.0", "2.1.0 2.2.0"),
        (">=1", "2.1.0", "2.1.0 2.2.0"),
        ("^2.2.0", "2.2.0", "2.2.0"),
        ("^1.0.0", "1.0.0", "1.0.0 1.5.0"),
        ("1.5.0", "1.5.0", "1.5.0"),
        ("^3.0.0", "none", "none"),
    ] {
        assert_eq!(
            (
                picked(&doc, spec).as_str(),
                by_any_tool(&doc, spec).as_str()
            ),
            (npm, all),
            "{spec:?}"
        );
    }
    // npm leaves a deprecated `latest` for a release that is not. Yarn and Bun take it.
    let old = doc_from(
        r#"{"name":"x","dist-tags":{"latest":"1.1.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},
        "versions":{"1.0.0":{},"1.1.0":{"deprecated":"moved"},"1.2.0":{"deprecated":"moved"}}}"#,
    );
    assert_eq!(
        (
            picked(&old, "^1").as_str(),
            by_any_tool(&old, "^1").as_str()
        ),
        ("1.0.0", "1.0.0 1.1.0 1.2.0")
    );
}

#[test]
fn an_older_node_can_get_an_older_release() {
    // Each row is what npm-pick-manifest 11.0 picks under Node.js 20 to 28.
    let doc = doc_from(
        r#"{"name":"x","dist-tags":{"latest":"7.0.0","next":"8.0.0-rc.1"},
        "time":{"4.0.0":"2020-01-01T00:00:00Z"},
        "versions":{
          "4.0.0":{"engines":{"node":"^16.13.0 || >=18.0.0"}},
          "5.0.0":{"engines":{"node":"^18.17.0 || >=20.5.0"}},
          "5.1.0":{"engines":{"node":"^18.17.0 || >=20.5.0"},"deprecated":"no"},
          "6.0.0":{"engines":{"node":"^20.17.0 || >=22.9.0"}},
          "6.0.1":{"engines":{"node":"^20.17.0 || >=22.9.0"}},
          "7.0.0":{"engines":{"node":"^22.22.2 || ^24.15.0 || >=26.0.0"}},
          "7.1.0":{"engines":{"node":"^22.22.2 || ^24.15.0 || >=26.0.0"}},
          "8.0.0-rc.1":{"engines":{"node":">=28"}}}}"#,
    );
    for (spec, versions) in [
        // 28 and 26 take `latest`. 25 and 23 take 6.0.1, 20.0 takes 4.0.0.
        ("", "7.0.0 6.0.1 5.0.0 4.0.0"),
        ("*", "7.0.0 6.0.1 5.0.0 4.0.0"),
        // Under 20.0 nothing that fits runs, and npm then takes the highest.
        (">=6", "7.0.0 6.0.1 7.1.0"),
        (">=5 <7", "6.0.1 5.0.0"),
        ("<5", "4.0.0"),
        // `latest` does not fit, so the highest that runs wins.
        ("^7.1", "7.1.0"),
        (">=7.1 || 6.0.0", "7.1.0 6.0.0"),
        ("^5", "5.0.0"),
        ("~5.1", "5.1.0"),
        // Nothing that fits runs under an older Node.js. npm takes the highest.
        ("^6.0.0", "6.0.1"),
        ("next", "8.0.0-rc.1"),
        ("7.0.0", "7.0.0"),
    ] {
        assert_eq!(picked(&doc, spec), versions, "{spec:?}");
    }
    // npm reads these words strictly, and a release whose words it cannot
    // read does not count as running. ADG reads fewer forms, so a release
    // with words that it does not read is taken as a pick that may happen.
    // Under npm the three rows give 1.0.0, 2.0.0 and 1.0.0.
    let odd = doc_from(
        r#"{"name":"x","dist-tags":{"latest":"2.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},
        "versions":{"1.0.0":{"engines":["node >= 0.4"]},"1.5.0":{"engines":{"node":"node 22"}},
                    "1.6.0":{"engines":{"node":["22"]}},"1.7.0":{"engines":{"node":">=08"}},
                    "2.0.0":{"engines":{"node":"twenty"}}}}"#,
    );
    assert_eq!(picked(&odd, ""), "1.0.0 2.0.0 1.7.0 1.5.0");
    assert_eq!(picked(&odd, ">=1.5"), "1.6.0 2.0.0 1.7.0 1.5.0");
    assert_eq!(picked(&odd, "<2"), "1.0.0 1.7.0 1.5.0");
}

#[test]
fn the_pick_changes_where_a_limit_on_node_or_npm_starts() {
    // Each row is what npm-pick-manifest 11.0 picks over Node.js 20 to 28 and
    // npm 9 to 13, tried at every limit that a release names.
    let doc = doc_from(
        r#"{"name":"x","dist-tags":{"latest":"4.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},
        "versions":{
          "1.0.0":{"name":"x","version":"1.0.0","engines":{"node":">=18"}},
          "2.0.0":{"engines":{"node":">=20.3.0"}},
          "2.5.0":{"engines":{"node":">=20.3.0","npm":">=11.2"}},
          "3.0.0":{"engines":{"node":">=22.12.0"}},
          "4.0.0":{"engines":{"node":"^20.19.0 || >=22.12.0","npm":">=10"}}}}"#,
    );
    for (spec, versions) in [
        ("", "4.0.0 3.0.0 2.5.0 2.0.0 1.0.0"),
        (">=2", "4.0.0 3.0.0 2.5.0 2.0.0"),
        ("^2", "2.5.0 2.0.0"),
        (">=3", "4.0.0 3.0.0"),
        ("<3", "2.5.0 2.0.0 1.0.0"),
        ("4.0.0", "4.0.0"),
        ("latest", "4.0.0"),
    ] {
        assert_eq!(picked(&doc, spec), versions, "{spec:?}");
    }
}

#[test]
fn words_that_npm_reads_another_way_are_not_read() {
    // Each row is what npm-pick-manifest 11.0 picks, or `unread` where npm
    // reads the words more loosely than ADG does.
    let doc = doc_from(
        r#"{"name":"x","dist-tags":{"latest":"2.0.0-rc.1"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},
        "versions":{"1.0.0":{},"2.0.0-rc.1":{}}}"#,
    );
    for (spec, version) in [
        // Only nothing and a lone star take a pre-release that `latest` names.
        ("", "2.0.0-rc.1"),
        ("*", "2.0.0-rc.1"),
        (" * ", "1.0.0"),
        (" ", "1.0.0"),
        ("x", "1.0.0"),
        (">=0.0.0", "1.0.0"),
        ("<=*", "1.0.0"),
        ("* - *", "1.0.0"),
        ("1.0.0 - *", "1.0.0"),
        ("v1", "1.0.0"),
        ("=v1.0.0", "1.0.0"),
        // One part that takes any version makes the whole range do so.
        ("* || 2.0.0-rc.1", "1.0.0"),
        (">=0 || 2.0.0-rc.1", "1.0.0"),
        ("^2.0.0-rc.0 || *", "1.0.0"),
        ("1 || 2.0.0-rc.1", "2.0.0-rc.1"),
        ("foo", "none"),
        // npm drops the part it cannot read and takes 1.0.0, or the
        // pre-release in the fourth row.
        (">=1.0.0 <3.0.0+", "unread"),
        ("1.0.0 -2.0.0", "unread"),
        ("~=1.0.0", "unread"),
        (">>1 || 2.0.0-rc.1", "unread"),
        // npm reads each of these as a range that takes 1.0.0.
        ("x.1", "unread"),
        ("1.0.x-beta", "unread"),
        ("vv1", "unread"),
        ("v=1.0.0", "unread"),
        ("1.0.0beta", "unread"),
        ("01.0.0", "unread"),
        ("2-latest", "unread"),
        ("v", "unread"),
        // A file, not a tag.
        ("foo.tgz", "unread"),
    ] {
        assert_eq!(picked(&doc, spec), version, "{spec:?}");
    }
    for (spec, elsewhere) in [("github:a/x", true), ("a/x", true), ("vv1", false)] {
        assert_eq!(super::elsewhere(spec), elsewhere, "{spec}");
    }
    // A version that npm may read and ADG does not, a second name for one
    // version, and a release that says it is another.
    for versions in [
        r#"{"1.0.0":{},"1.0.0beta":{}}"#,
        r#"{"1.0.0":{},"1.0.0+b":{}}"#,
        r#"{"1.0.0":{},"1.0.9007199254740993":{}}"#,
        r#"{"1.0.0":{"version":"1.0.1"}}"#,
        r#"{"1.0.0":{"name":"y"}}"#,
    ] {
        let odd = doc_from(&format!(
            r#"{{"name":"x","time":{{"1.0.0":"2020-01-01T00:00:00Z"}},"versions":{versions}}}"#
        ));
        assert!(answer(&odd, "").is_err(), "{versions}");
    }
    let held = doc_from(
        r#"{"name":"x","time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{}},
        "stagedVersions":{"versions":{"2.0.0":{}}}}"#,
    );
    assert!(answer(&held, "").is_err());
}

const X: &str = r#"{"name":"x","dist-tags":{"latest":"2.1.0","next":"3.0.0-rc.1","old":"0.9.0"},
    "time":{"created":"2010-01-01T00:00:00Z","1.0.0":"2012-01-01T00:00:00Z","1.5.0":"2013-01-01T00:00:00Z",
            "2.0.0":"2014-01-01T00:00:00Z","2.1.0":"2015-01-01T00:00:00Z","2.2.0":"2016-01-01T00:00:00Z",
            "3.0.0-rc.1":"2017-01-01T00:00:00Z","0.9.0":"2011-01-01T00:00:00Z"},
    "versions":{"1.0.0":{},"1.5.0":{"deprecated":"use 2"},"2.0.0":{},"2.1.0":{},"2.2.0":{"deprecated":false},
                "3.0.0-rc.1":{}}}"#;

#[test]
fn the_pick_follows_npm() {
    let doc = doc_from(X);
    let pick = |spec: &str| picked(&doc, spec);
    for (spec, version) in [
        // `latest` wins while it fits, even below a higher release.
        ("", "2.1.0"),
        ("*", "2.1.0"),
        ("x", "2.1.0"),
        ("latest", "2.1.0"),
        ("^2.0.0", "2.1.0"),
        (">=1", "2.1.0"),
        ("2.x", "2.1.0"),
        // Where it does not fit, the highest that does.
        ("^2.2.0", "2.2.0"),
        (">2.1.0", "2.2.0"),
        // A deprecated release only when nothing else fits.
        ("^1.0.0", "1.0.0"),
        ("^1.5.0", "1.5.0"),
        ("1.5.0", "1.5.0"),
        ("=v1.0.0", "1.0.0"),
        ("next", "3.0.0-rc.1"),
        ("^3.0.0-rc.0", "3.0.0-rc.1"),
        ("^3.0.0", "none"),
        ("9.9.9", "none"),
        ("beta", "none"),
        // The tag names a release that is gone.
        ("old", "none"),
        ("github:a/x", "unread"),
        ("file:../x", "unread"),
        ("npm:y@1", "unread"),
        ("https://example.com/x.tgz", "unread"),
        ("a b", "unread"),
    ] {
        assert_eq!(pick(spec), version, "{spec:?}");
    }
    assert_eq!(doc.first().unwrap(), 1325376000);
    let gone = doc_from(r#"{"name":"x","time":{"created":"2010-01-01T00:00:00Z"}}"#);
    assert!(matches!(answer(&gone, ""), Ok(Answer::Missing)));
    // With `latest` deprecated the highest other release is taken.
    let dep = doc_from(
        r#"{"name":"x","dist-tags":{"latest":"2.0.0"},"time":{"1.0.0":"2012-01-01T00:00:00Z","2.0.0":"2014-01-01T00:00:00Z"},
        "versions":{"1.0.0":{},"2.0.0":{"deprecated":"no"}}}"#,
    );
    assert_eq!(picked(&dep, ""), "1.0.0");
    // Only a pre-release: a search for anything takes what `latest`
    // names, unless that is deprecated. An empty note is no deprecation.
    for (note, any, tag, range) in [
        (r#""""#, "1.0.0-beta.2", "1.0.0-beta.2", "none"),
        (r#""old""#, "none", "1.0.0-beta.2", "none"),
    ] {
        let pre = doc_from(&format!(
            r#"{{"name":"x","dist-tags":{{"latest":"1.0.0-beta.2"}},"time":{{"1.0.0-beta.2":"2012-01-01T00:00:00Z"}},
            "versions":{{"1.0.0-beta.2":{{"deprecated":{note}}}}}}}"#
        ));
        assert_eq!(
            (picked(&pre, "*"), picked(&pre, "latest"), picked(&pre, "x")),
            (any.to_owned(), tag.to_owned(), range.to_owned()),
            "{note}"
        );
    }
    for bad in [
        r#"{"name":"y","versions":{"1.0.0":{}},"time":{"1.0.0":"2012-01-01T00:00:00Z"}}"#,
        r#"{"versions":{"1.0.0":{}}}"#,
        "<html>",
    ] {
        assert!(read("x", bad.as_bytes()).is_err(), "{bad}");
    }
    let undated = doc_from(r#"{"name":"x","versions":{"1.0.0":{}},"time":{}}"#);
    assert!(answer(&undated, "").is_err());
}

#[test]
fn every_package_that_comes_with_a_version_is_named() {
    let manifest: Manifest = serde_json::from_str(
        r#"{"dependencies":{"a":"^1","b":"npm:real-b@~2","inside":"1","both":"1"},
            "optionalDependencies":{"both":"2","opt":"*"},
            "peerDependencies":{"peer":">=3","quiet":"*","a":"*"},
            "peerDependenciesMeta":{"quiet":{"optional":true}},
            "devDependencies":{"dev":"1"},
            "bundleDependencies":["inside"]}"#,
    )
    .unwrap();
    let mut seen: Vec<_> = needs(&manifest)
        .unwrap()
        .into_iter()
        .map(|n| format!("{}@{}{}", n.name, n.spec, if n.optional { "?" } else { "" }))
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        ["a@^1", "b@npm:real-b@~2", "both@2?", "opt@*?", "peer@>=3?"]
    );
    let all: Manifest =
        serde_json::from_str(r#"{"dependencies":{"a":"1"},"bundledDependencies":true}"#).unwrap();
    assert!(needs(&all).unwrap().is_empty());
    // npm reads the second spelling of the bundle list only without the first.
    let names = |text: &str| -> Vec<String> {
        let manifest: Manifest = serde_json::from_str(text).unwrap();
        let needs = needs(&manifest).unwrap();
        needs.into_iter().map(|need| need.name).collect()
    };
    for (lists, left) in [
        (
            r#""bundleDependencies":["a"],"bundledDependencies":["b"]"#,
            "b",
        ),
        (
            r#""bundleDependencies":null,"bundledDependencies":["b"]"#,
            "a b",
        ),
        (
            r#""bundleDependencies":false,"bundledDependencies":true"#,
            "a b",
        ),
        (r#""bundledDependencies":["b"]"#, "a"),
    ] {
        let text = format!(r#"{{"dependencies":{{"a":"1","b":"1"}},{lists}}}"#);
        assert_eq!(names(&text).join(" "), left, "{lists}");
    }
    assert!(
        names(r#"{"dependencies":[],"optionalDependencies":"","peerDependencies":7}"#).is_empty()
    );
    // A list or a text in place of a table, a need that is not text, and a
    // release that carries its own list of what it needs.
    for bad in [
        r#"{"dependencies":["a"]}"#,
        r#"{"optionalDependencies":"b"}"#,
        r#"{"dependencies":{"a":{"v":1}}}"#,
        r#"{"dependencies":{"a":"1"},"_hasShrinkwrap":true}"#,
    ] {
        let manifest: Manifest = serde_json::from_str(bad).unwrap();
        assert!(needs(&manifest).is_err(), "{bad}");
    }
    assert_eq!(alias("npm:@s/n@^1"), Some(("@s/n", "^1")));
    assert_eq!(alias("npm:n"), Some(("n", "")));
    assert_eq!(alias("^1"), None);
    for name in ["a", "@s/n", "JSONStream", "a.b-c_d~e"] {
        assert!(name_ok(name), "{name}");
    }
    for name in [
        "", ".a", "_a", "@s", "@/n", "a/b", "a b", "a%2fb", "é", "a?b",
    ] {
        assert!(!name_ok(name), "{name}");
    }
}
