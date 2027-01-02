use super::*;

#[test]
fn limits_take_the_versions_that_pip_takes() {
    // Each row is checked against the `packaging` library, 26.0 and 26.1.
    for (spec, yes, no) in [
        ("", "1 1.0a1 0.0.1.dev1", ""),
        (
            "==1.0",
            "1.0 1 1.0.0 1.0+local",
            "1.0.1 1.0a1 1.0.post1 1.0.dev1",
        ),
        ("==1.0.*", "1.0 1.0.5 1.0a1 1.0.post1 1.0.dev1 1", "1.1 2.0"),
        ("!=1.4.*", "1.3 1.5", "1.4 1.4.9 1.4rc1"),
        ("!=1.0", "1.0.1", "1.0 1.0.0"),
        (">=2,<3", "2.0 2.9.9 2.0.post1", "1.9 3.0 3.0a1 3.0.dev0"),
        (" >= 2 ,\t< 3 ", "2.5", "3"),
        ("<=1.0", "1.0 1.0a1 0.9", "1.0.post1 1.0.1"),
        (">1.7", "1.7.1 1.8", "1.7 1.7.post2 1.7.0"),
        (">1.7.post2", "1.7.post3 1.7.1", "1.7.post2 1.7.post1"),
        ("<2.0", "1.9 1.9.post1", "2.0 2.0a1 2.0.dev1 2.0rc1"),
        ("<2.0a.0", "1.9 2.0.dev1", "2.0a0 2.0a1 2.0"),
        ("~=2.2", "2.2 2.9 2.2.post1", "3.0 2.1"),
        ("~=1.4.5", "1.4.5 1.4.99", "1.5.0 1.4.4"),
        ("~=2.2.post3", "2.2.post3 2.9", "2.2.post2 3.0"),
        ("~=1.4.5a4", "1.4.5a4 1.4.5 1.4.9", "1.4.5a3 1.5"),
        ("~=1!1.4.dev3", "1!1.4.dev3 1!1.9", "1.4 1!2.0"),
        ("==1!2.0", "1!2.0", "2.0"),
        ("==2.0", "2.0", "1!2.0"),
        (">=1.0a1", "1.0a1 1.0", "0.9"),
        (">=2.0.0,!=2.1.0,!=2.1.1", "2.0.0 2.1.2", "2.1.0 2.1.1"),
        ("==V1.0-R4", "1.0.post4", "1.0"),
    ] {
        let read = parse(spec).unwrap_or_else(|| panic!("{spec:?} not read"));
        for (text, want) in [(yes, true), (no, false)] {
            for version in text.split_ascii_whitespace() {
                let k = key(false, version).unwrap();
                assert_eq!(read.admits(&k), want, "{spec:?} {version}");
            }
        }
    }
    assert_eq!(parse(" <3 , >=2,>=2 ").unwrap().text, "<3,>=2");
    assert_eq!(parse("== 1.0RC1").unwrap().text, "==1.0rc1");
    assert!(parse(">=1.0a1").unwrap().early() && !parse(">=1.0").unwrap().early());
    assert!(!parse("!=1.0a1").unwrap().early());
    // pip 25 and the releases before it differ on this one.
    let below = parse("<2.0a0,>=1").unwrap();
    assert!(below.doubt() && !below.early() && !parse("<2.0,>=1.0a1").unwrap().doubt());
    let exact = key(false, "1.0").unwrap();
    assert!(parse("==1.0.0").unwrap().pins(&exact) && !parse(">=1.0").unwrap().pins(&exact));
    // Not read: what pip does not take, and what its releases read in
    // more than one way.
    for bad in [
        "~=1",
        ">=1.*",
        "==1.0a1.*",
        "=1",
        "1.0",
        ">=",
        "==x",
        "==1.0;x",
        "(>=1",
        "(>=1.9,<2)",
        "<>1",
        "===",
        "===1.0",
        ">=1 or <2",
        ">=1,,<2",
        ">=1,",
        ",",
        ">= 1 .0",
        ">=1.0+local",
        ">=1.0\n",
        ">=1.0\u{a0}",
        ">1.0a1",
        ">1.0.dev1",
        "<1.0.post1",
        "~=1.0c1",
        "~=1.0.RC1",
        "~=1.0-r4",
        "~=1.0rc",
        ">=1.1234567890123456789",
        "~=1.4.a1",
        "~=1.4post2",
        "~=1.4rc1.post2",
    ] {
        assert!(parse(bad).is_none(), "{bad:?}");
    }
    // The Python that a release accepts may hold an empty item.
    assert_eq!(python(">=3.9,").unwrap().text, ">=3.9");
    assert_eq!(python(" , ").unwrap().text, "");
    assert!(python("python 3").is_none() && python(">=3.9,,x").is_none());
    // A condition compares with one version.
    assert!(one(">=", " 3.9").is_some() && one("==", "3.*").is_some());
    assert!(one(">=", "3.9,<4").is_none() && one(">=", "").is_none() && one("in", "3").is_none());
    let named = |text: &str| -> Vec<Vec<u64>> {
        let spec = python(text).unwrap();
        spec.named().map(<[u64]>::to_vec).collect()
    };
    assert_eq!(
        named(">=3.9,!=3.9.0,==3.12.*,~=3.10.4"),
        [vec![3, 9], vec![3, 9], vec![3, 12], vec![3, 10, 4]]
    );
}

#[test]
fn a_requirement_is_read_as_pip_reads_it() {
    let read = |line: &str| {
        let r = requirement(line).unwrap_or_else(|| panic!("{line:?} not read"));
        let marker = r.marker.unwrap_or_else(|| "-".into());
        let place = if r.elsewhere { "elsewhere" } else { "registry" };
        format!(
            "{}|{}|{}|{place}|{marker}",
            r.name,
            r.extras.join(","),
            r.spec.text
        )
    };
    for (line, expected) in [
        ("requests", "requests|||registry|-"),
        (
            "Charset_Normalizer<4,>=2",
            "charset-normalizer||<4,>=2|registry|-",
        ),
        ("idna (>=2.5,<4)", "idna||<4,>=2.5|registry|-"),
        (
            "PySocks!=1.5.7,>=1.5.6; extra == \"socks\"",
            "pysocks||!=1.5.7,>=1.5.6|registry|extra == \"socks\"",
        ),
        (
            "\tuvicorn [standard, Extra_2] >=0.12 ; python_version >= '3.8' ",
            "uvicorn|standard,extra-2|>=0.12|registry|python_version >= '3.8'",
        ),
        ("a[]", "a|||registry|-"),
        ("a[ ]>=1", "a||>=1|registry|-"),
        // pip does not take an empty condition. It is kept, and not read later.
        ("a==1.0 ; ", "a||==1.0|registry|"),
        ("a @ https://example.com/a.whl", "a|||elsewhere|-"),
        ("a@file:///x ; extra == 'x'", "a|||elsewhere|-"),
        ("a [x] @ anything at all", "a|x||elsewhere|-"),
    ] {
        assert_eq!(read(line), expected, "{line}");
    }
    for bad in [
        "",
        "-a",
        "a[x",
        "a b",
        "a>=",
        "a ^1.0",
        "é",
        "a[x y]",
        "a[x,,y]",
        "a[,x]",
        "a[x,]",
        "a[x]]",
        "a>=1 # note",
        "a\n>=1",
        "a >=1\u{c}",
        "a ((>=1))",
        "a (>=1",
        "a >=1)",
        "a>=1,",
        "a===1.0",
        "a>2.0rc1",
    ] {
        assert!(requirement(bad).is_none(), "{bad:?}");
    }
}
