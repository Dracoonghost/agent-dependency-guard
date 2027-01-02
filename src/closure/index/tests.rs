use super::{super::spec, *};

const FILES: &str = r#"{"meta":{"api-version":"1.4"},"name":"Demo.Pkg","files":[
  {"filename":"demo.pkg-0.9.tar.gz","url":"https://files.pythonhosted.org/packages/a/demo.pkg-0.9.tar.gz","yanked":false,"upload-time":"2020-01-01T00:00:00Z","core-metadata":false},
  {"filename":"demo_pkg-1.0-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/b/demo_pkg-1.0-py3-none-any.whl","yanked":false,"upload-time":"2021-01-01T00:00:00.5Z","core-metadata":{"sha256":"x"}},
  {"filename":"demo_pkg-1.0.tar.gz","url":"https://files.pythonhosted.org/packages/b/demo_pkg-1.0.tar.gz","yanked":false,"upload-time":"2021-01-01T00:00:01Z"},
  {"filename":"demo_pkg-1.1-cp312-cp312-macosx_11_0_arm64.whl","url":"https://files.pythonhosted.org/packages/c/demo_pkg-1.1-cp312-cp312-macosx_11_0_arm64.whl","yanked":false,"upload-time":"2022-01-01T00:00:00Z","core-metadata":true},
  {"filename":"demo_pkg-1.1-cp313-cp313-macosx_11_0_arm64.whl","url":"https://files.pythonhosted.org/packages/c/demo_pkg-1.1-cp313-cp313-macosx_11_0_arm64.whl","yanked":false,"upload-time":"2022-01-01T00:00:00Z","core-metadata":{"sha256":"y"}},
  {"filename":"demo_pkg-1.1-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/c/demo_pkg-1.1-py3-none-any.whl","yanked":false,"upload-time":"2022-01-01T00:00:00Z","core-metadata":{"sha256":"y"}},
  {"filename":"demo_pkg-1.2-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/d/demo_pkg-1.2-py3-none-any.whl","yanked":"broken","upload-time":"2023-01-01T00:00:00Z","core-metadata":{"sha256":"z"}},
  {"filename":"demo_pkg-2.0rc1-py3-none-any.whl","url":"https://example.com/packages/e/demo_pkg-2.0rc1-py3-none-any.whl","yanked":false,"upload-time":"2024-01-01T00:00:00Z","core-metadata":{"sha256":"w"}},
  {"filename":"demo_pkg-3.0-py3.egg","url":"https://files.pythonhosted.org/packages/f/demo_pkg-3.0-py3.egg","yanked":false,"upload-time":"2025-01-01T00:00:00Z"},
  {"filename":"other-9.0.tar.gz","url":"https://files.pythonhosted.org/packages/g/other-9.0.tar.gz","yanked":false,"upload-time":"2025-01-01T00:00:00Z"}]}"#;

/// The releases that pip could settle on under one Python, or under any of
/// those that the project tells apart. `limits` is what the command asks
/// for, then `|`, then what each package that needs it asks for.
fn under(index: &Index, limits: &str, pre: bool, mark: Option<Mark>) -> String {
    let (root, groups) = limits.split_once('|').unwrap();
    let root = (!root.is_empty()).then(|| spec::parse(root).unwrap());
    let groups: Vec<Spec> = groups
        .split('&')
        .map(|text| spec::parse(text).unwrap())
        .collect();
    let asked = Asked {
        root: root.as_ref(),
        groups: if root.is_some() && limits.ends_with('|') {
            &[]
        } else {
            &groups
        },
        pre,
    };
    let worlds = mark.map_or_else(|| marker::worlds(&index.marks), |mark| vec![mark]);
    let mut all: Vec<&str> = Vec::new();
    for python in worlds.into_iter().filter_map(Python::at) {
        match span(index, &asked, &python) {
            Ok(found) => all.extend(found.iter().map(|r| r.version.as_str())),
            Err(gap) => return format!("{gap:?}"),
        }
    }
    if mark.is_some() {
        return all.join(" ");
    }
    // The highest first.
    let versions = index.releases.iter().map(|r| r.version.as_str());
    let versions: Vec<&str> = versions.filter(|v| all.contains(v)).collect();
    versions.join(" ")
}

fn picked(index: &Index, limits: &str, pre: bool) -> String {
    under(index, limits, pre, None)
}

#[test]
fn the_pick_follows_pip() {
    let index = read("demo-pkg", FILES.as_bytes()).unwrap();
    assert_eq!(index.first, 1577836800);
    let versions: Vec<_> = index.releases.iter().map(|r| r.version.as_str()).collect();
    assert_eq!(versions, ["2.0rc1", "1.2", "1.1", "1.0", "0.9"]);
    for (limits, pre, versions) in [
        // Not the withdrawn 1.2, and not the pre-release.
        ("|", false, "1.1"),
        ("|", true, "2.0rc1"),
        ("|>=1", false, "1.1"),
        ("|<1.1", false, "1.0"),
        ("|~=0.9", false, "0.9"),
        // The one limit there is names a pre-release.
        ("|>=2.0rc1", false, "2.0rc1"),
        ("==2.0rc1|", false, "2.0rc1"),
        // pip can settle on 1.1 before it meets the second limit.
        ("|>=1&<1.1", false, "1.1 1.0"),
        ("|>=0.9&!=1.1", false, "1.1 1.0"),
        (">=1.0|<1.1", false, "1.1 1.0"),
        // What the command asks for holds from the start.
        ("<1.1|", false, "1.0"),
        ("<1.1|>=0.9", false, "1.0"),
        ("|>=3", false, ""),
        ("|==1.0&>1.0", false, ""),
        // A withdrawn release that is named exactly.
        ("==1.2|", false, "Unresolved"),
        ("|==1.2&>=1", false, "Unresolved"),
        // Whether the pre-release counts depends on the release of pip.
        ("|<3.0a0", false, "Unresolved"),
        ("|<2.0a0", false, "1.1"),
        // pip can meet the first limit before the second.
        ("|<3.0a0&<2", false, "Unresolved"),
        ("<2|<3.0a0", false, "1.1"),
        // Only a pre-release fits, and releases of pip differ on taking it.
        ("|>1.2", false, "Unresolved"),
        ("|>=2.0rc1&>=1", false, "Unresolved"),
    ] {
        assert_eq!(picked(&index, limits, pre), versions, "{limits:?} {pre}");
    }
    // The one that suits everything comes first.
    assert_eq!(under(&index, "|>=1&<1.1", false, Some((12, 0))), "1.0 1.1");
    let metadata = |version: &str| {
        let release = index.releases.iter().find(|r| r.version == version);
        release.unwrap().metadata.clone()
    };
    // One address for each wheel that says something else.
    let wheel = "https://files.pythonhosted.org/packages/c/demo_pkg-1.1-";
    assert_eq!(
        metadata("1.1").unwrap(),
        [
            format!("{wheel}cp312-cp312-macosx_11_0_arm64.whl.metadata"),
            format!("{wheel}py3-none-any.whl.metadata")
        ]
    );
    // No wheel, and a wheel on another host.
    assert_eq!((metadata("0.9"), metadata("2.0rc1")), (None, None));
    for bad in [
        r#"{"name":"other","files":[]}"#,
        r#"{"name":"demo-pkg","files":[]}"#,
        r#"{"name":"demo-pkg","files":[{"filename":"demo_pkg-1.0.tar.gz","url":"u","upload-time":"soon"}]}"#,
        "<html>",
    ] {
        assert!(read("demo-pkg", bad.as_bytes()).is_err(), "{bad}");
    }
}

fn files(all: &[(&str, &str)]) -> Index {
    let files: Vec<String> = all
        .iter()
        .map(|(file, python)| {
            format!(
                r#"{{"filename":"{file}","url":"https://files.pythonhosted.org/packages/a/{file}","upload-time":"2020-01-01T00:00:00Z","requires-python":{python},"core-metadata":{{"sha256":"{file}"}}}}"#
            )
        })
        .collect();
    let body = format!(r#"{{"name":"demo","files":[{}]}}"#, files.join(","));
    read("demo", body.as_bytes()).unwrap()
}

#[test]
fn an_older_python_can_get_an_older_release() {
    let index = files(&[
        ("demo-1.0.tar.gz", "null"),
        ("demo-2.0.tar.gz", r#"">=3.8""#),
        ("demo-2.5.tar.gz", r#"">=3.9,!=3.9.0""#),
        ("demo-3.0.tar.gz", r#"">=3.11""#),
        ("demo-3.1.tar.gz", r#"">=3.11,<3.14""#),
        ("demo-4.0rc1.tar.gz", r#"">=3.13""#),
        ("demo-5.0.tar.gz", r#"">=3.99""#),
        ("demo-6.0.tar.gz", r#""python 4""#),
    ]);
    assert_eq!(
        Vec::from_iter(index.marks.clone()),
        [(9, 0), (11, 0), (13, 0), (14, 0)]
    );
    for (limits, pre, versions) in [
        // 6.0 asks for a Python in words that are not read here. pip may
        // take it, or the release below it.
        ("|", false, "6.0 3.1 3.0 2.5 2.0"),
        // 3.14 and 3.15 get 3.0, 3.11 to 3.13 get 3.1, 3.9.0 gets 2.0.
        ("|<5", false, "3.1 3.0 2.5 2.0"),
        ("|<5", true, "4.0rc1 3.1 2.5 2.0"),
        ("|>=3,<5", false, "3.1 3.0"),
        ("|<2", false, "1.0"),
        ("|==5.0", false, ""),
        // Nothing but the release that may not install.
        ("|>=6", false, "Unresolved"),
    ] {
        assert_eq!(picked(&index, limits, pre), versions, "{limits:?} {pre}");
    }
    // Each Python gets its own answer, so a limit that only an older
    // release of another package sets is not held against a newer Python.
    for (limits, mark, versions) in [
        ("|<5", (9, 0), "2.0"),
        ("|<5", (9, 1), "2.5"),
        ("|<5", (12, 0), "3.1"),
        ("|<5", (15, 0), "3.0"),
        ("|<2.5&<5", (9, 1), "2.0 2.5"),
        ("|<2.5&<5", (12, 0), "2.0 3.1 3.0 2.5"),
        // 6.0 may install here, in words that are not read.
        ("|>=3", (9, 0), "Unresolved"),
        ("|>=3,<6", (9, 0), ""),
        ("|>=3", (15, 0), "3.0 6.0"),
        ("|>=6", (15, 0), "Unresolved"),
        ("|>=6", (9, 0), "Unresolved"),
    ] {
        assert_eq!(
            under(&index, limits, false, Some(mark)),
            versions,
            "{limits:?} {mark:?}"
        );
    }
}

#[test]
fn a_release_without_a_file_for_every_system_may_not_install() {
    let index = files(&[
        ("demo-1.0-py3-none-any.whl", "null"),
        ("demo-2.0-py2.py3-none-any.whl", "null"),
        ("demo-3.0-cp312-cp312-manylinux_2_28_x86_64.whl", "null"),
        ("demo-3.0-cp313-cp313-win_amd64.whl", "null"),
        ("demo-4.0-py312-none-any.whl", "null"),
        ("demo-5.0-py3-none-any.whl", r#"">=3.9""#),
        ("demo-5.0.tar.gz", r#"">=3.10""#),
    ]);
    let unsure: Vec<_> = index
        .releases
        .iter()
        .map(|r| (r.version.as_str(), r.unsure))
        .collect();
    assert_eq!(
        unsure,
        [
            ("5.0", false),
            ("4.0", true),
            ("3.0", true),
            ("2.0", false),
            ("1.0", false)
        ]
    );
    // The files of 5.0 do not say the same about Python.
    assert_eq!(index.releases[0].python, "?");
    assert_eq!(picked(&index, "|", false), "5.0 4.0 3.0 2.0");
    assert_eq!(picked(&index, "|<4", false), "3.0 2.0");
    assert_eq!(picked(&index, "|>=3", false), "Unresolved");
    // pip reads these file names in ways that are not read here.
    for file in [
        "demo-9.0+local.tar.gz",
        "demo-9.0 .tar.gz",
        "demo-9.0-py3.9.tar.gz",
        "demo-9.1234567890123456789.tar.gz",
        "demo-9.0+local-py3-none-any.whl",
        // Older releases of pip read `_` in a version as `-`.
        "demo-9.0_1-py3-none-any.whl",
        "demo-9.1234567890123456789-py3-none-any.whl",
    ] {
        let index = files(&[("demo-1.0.tar.gz", "null"), (file, "null")]);
        assert_eq!(picked(&index, "|", false), "Unresolved", "{file}");
    }
    // Below the release that suits everything, such a file is never taken.
    for file in [
        "demo-0.9+local.tar.gz",
        "demo-0.9-py3.9.tar.gz",
        "demo-0.9_1-py3-none-any.whl",
        "demo-0.9+fix-cp27-cp27m-win32.whl",
    ] {
        let index = files(&[("demo-1.0.tar.gz", "null"), (file, "null")]);
        assert_eq!(picked(&index, "|", false), "1.0", "{file}");
    }
    // Every release of pip reads these as the same version.
    for file in [
        "demo-9.0.0_rc_1-py3-none-any.whl",
        "demo-9.0.0_dev0-py3-none-any.whl",
    ] {
        let index = files(&[("demo-1.0.tar.gz", "null"), (file, "null")]);
        assert_eq!(picked(&index, "|", false), "1.0", "{file}");
        assert_eq!(picked(&index, "|", true).split(' ').count(), 1, "{file}");
    }
    // A file that pip does not install changes nothing.
    for file in [
        "demo-latest.tar.gz",
        "demo-9.0+local.egg",
        "demo-9.0-py3.9.exe",
        // A build number starts with a digit.
        "demo-9.0-b1-py3-none-any.whl",
        "demo-9.0-py3-none-any-extra-more-parts.whl",
    ] {
        let index = files(&[("demo-1.0.tar.gz", "null"), (file, "null")]);
        assert_eq!(picked(&index, "|", false), "1.0", "{file}");
    }
}

#[test]
fn a_wheel_for_no_known_python_is_a_release_that_may_not_install() {
    let index = files(&[
        ("demo-1.0.tar.gz", "null"),
        ("demo-9.0-py36+-none-any.whl", "null"),
    ]);
    assert_eq!(picked(&index, "|", false), "9.0 1.0");
}

#[test]
fn a_file_name_that_pip_reads_in_its_own_way_is_a_gap() {
    let answer = |name: &str, all: &[&str]| {
        let files: Vec<String> = all
            .iter()
            .map(|file| {
                format!(
                    r#"{{"filename":"{file}","url":"https://files.pythonhosted.org/packages/a/{file}","upload-time":"2020-01-01T00:00:00Z","core-metadata":true}}"#
                )
            })
            .collect();
        let body = format!(r#"{{"name":"{name}","files":[{}]}}"#, files.join(","));
        picked(&read(name, body.as_bytes()).unwrap(), "|", false)
    };
    // pip reads the Kelvin sign as `k`, and a digit of another script as a
    // build number.
    let low = "pk-1.0-py3-none-any.whl";
    for odd in [
        "p\u{212a}-2.0-py3-none-any.whl",
        "pk-2.0-\u{661}-py3-none-any.whl",
    ] {
        assert_eq!(answer("pk", &[low, odd]), "Unresolved", "{odd}");
    }
    // `-py` in a project's own name is no Python. After the name it is one.
    let own = [
        "markdown_it_py-3.0.0-py3-none-any.whl",
        "markdown-it-py-3.0.0.tar.gz",
    ];
    assert_eq!(answer("markdown-it-py", &own), "3.0.0");
    assert_eq!(answer("pk", &[low, "pk-2.0-py3.tar.gz"]), "Unresolved");
}

#[test]
fn needs_are_not_taken_from_wheels_that_no_python_installs() {
    // Each release has a source archive. pip builds it where no wheel fits.
    let known = |wheel: &str| {
        let wheel = format!("demo-1.0-{wheel}.whl");
        let index = files(&[(&wheel, "null"), ("demo-1.0.tar.gz", "null")]);
        index.releases[0].metadata.is_some()
    };
    for wheel in [
        "py2-none-any",
        "py27-none-any",
        "cp27-cp27mu-manylinux1_x86_64",
        "cp36-cp36m-win_amd64",
        "cp316-cp316-win_amd64",
    ] {
        assert!(!known(wheel), "{wheel}");
    }
    for wheel in [
        "py3-none-any",
        "py2.py3-none-any",
        "py38-none-any",
        "cp39-cp39-win_amd64",
        "cp315-cp315-macosx_11_0_arm64",
        "cp36-abi3-manylinux2014_x86_64",
    ] {
        assert!(known(wheel), "{wheel}");
    }
    // Without an archive the release is one that may not install.
    let index = files(&[("demo-1.0-py2-none-any.whl", "null")]);
    assert!(index.releases[0].metadata.is_some() && index.releases[0].unsure);
}

#[test]
fn file_names_give_versions() {
    for (name, file, expected) in [
        ("a", "a-1.0-py3-none-any.whl", Some(("1.0", Some(true)))),
        (
            "a-b",
            "a_b-1.0-1-py2.py3-none-any.whl",
            Some(("1.0", Some(true))),
        ),
        ("a", "a-1.0-cp312-abi3-any.whl", Some(("1.0", Some(false)))),
        ("a", "a-1.0-py39-none-any.whl", Some(("1.0", Some(false)))),
        (
            "a",
            "a-1.0-py3-none-macosx_11_0_arm64.whl",
            Some(("1.0", Some(false))),
        ),
        ("a-b", "A.B-1.0.tar.gz", Some(("1.0", None))),
        ("a-2", "a-2-1.0.zip", Some(("1.0", None))),
        ("a", "a-1.0.post1.tar.bz2", Some(("1.0.post1", None))),
        ("a", "a-1.0.tbz", Some(("1.0", None))),
        ("a", "b-1.0-py3-none-any.whl", None),
        ("a", "a-1.0-py3-none.whl", None),
        ("a", "a-1.0-x-py3-none-any.whl", None),
        ("a", "a-1.0.egg", None),
        ("a", "a-1.0.exe", None),
        ("a", "a-latest.tar.gz", None),
        ("a", "a.tar.gz", None),
    ] {
        assert_eq!(version_of(name, file), expected, "{file}");
    }
}
