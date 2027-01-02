use super::*;

#[test]
fn a_condition_holds_unless_it_cannot() {
    use Holds::{Maybe, No, Yes};
    let (oldest, newest) = (Python::at((9, 0)).unwrap(), Python::at((15, 0)).unwrap());
    let mut marks = BTreeSet::new();
    // Each row: the condition, the extra, and the answer under Python
    // 3.9.0 and 3.15.0. Checked against the `packaging` library. A `No`
    // must be what every release of pip says.
    for (marker, extra, old, new) in [
        ("extra == 'socks'", "socks", Yes, Yes),
        ("extra == 'socks'", "", No, No),
        ("extra == \"Socks_5\"", "socks-5", Yes, Yes),
        ("(extra == \"Socks_5\")", "socks-5", Yes, Yes),
        ("extra != 'socks'", "", Yes, Yes),
        ("extra != 'socks'", "socks", Maybe, Maybe),
        ("extra == ''", "", Yes, Yes),
        ("extra == ''", "a", No, No),
        ("extra == 'a b'", "a", Maybe, Maybe),
        ("extra == '2'", "2", Maybe, Maybe),
        ("extra >= 'a'", "a", Maybe, Maybe),
        ("extra in 'a b'", "a", Maybe, Maybe),
        ("sys_platform == 'win32'", "", Maybe, Maybe),
        ("platform_system != \"Windows\"", "", Maybe, Maybe),
        ("platform.machine not in 'arm64'", "", Maybe, Maybe),
        ("platform_release ~= '5.4'", "", Maybe, Maybe),
        ("python_version < '3.8'", "", No, No),
        ("python_version < \"3\"", "", No, No),
        ("python_version <= '3.9'", "", Yes, No),
        ("python_version == '3.9'", "", Yes, No),
        ("python_version != '3.9'", "", No, Yes),
        ("python_version < '3.11'", "", Yes, No),
        ("python_version < '3.10'", "", Yes, No),
        ("python_version >= '3.8'", "", Yes, Yes),
        ("python_version > '3.9'", "", No, Yes),
        ("python_version >= '3.10'", "", No, Yes),
        ("python_version ~= '3.9'", "", Yes, Yes),
        ("python_version == '3.*'", "", Yes, Yes),
        ("python_version>='3.10'and extra=='a'", "a", No, Yes),
        ("python_full_version < '3.9.1'", "", Yes, No),
        ("python_full_version >= '3.15'", "", No, Yes),
        ("python_full_version == '3.9.0'", "", Yes, No),
        ("python_full_version > '3.13.0rc1'", "", Maybe, Maybe),
        ("python_version in '2.7 3.9'", "", Maybe, Maybe),
        ("python_version not in '2.7 3.9'", "", Maybe, Maybe),
        ("'3.8' > python_version", "", Maybe, Maybe),
        ("python_version >= 'three'", "", Maybe, Maybe),
        ("extra == 'a' and python_version < '3.11'", "", No, No),
        ("extra == 'a' and python_version < '3.11'", "a", Yes, No),
        ("extra == 'a' or extra == 'b'", "b", Yes, Yes),
        ("extra == 'a' or sys_platform == 'win32'", "", Maybe, Maybe),
        (
            "python_version >= '3.15' and platform_python_implementation != 'PyPy'",
            "",
            No,
            Maybe,
        ),
        (
            "(extra == 'a' or extra == 'b') and python_version >= '3.8'",
            "a",
            Yes,
            Yes,
        ),
        (
            "os_name == 'nt' and (python_version < '3.8' or extra == 'x')",
            "",
            No,
            No,
        ),
        ("implementation_name == 'cpython'", "", Maybe, Maybe),
    ] {
        let said = (
            holds(marker, extra, &oldest, &mut marks),
            holds(marker, extra, &newest, &mut marks),
        );
        assert_eq!(said, (Some(old), Some(new)), "{marker:?} with {extra:?}");
    }
    // The releases inside a line of Python that a condition names.
    assert_eq!(Vec::from_iter(marks), [(9, 0), (9, 1), (13, 0), (15, 0)]);
    // pip leaves out a release with a condition like these.
    for marker in [
        "",
        "extra == ",
        "extra == 'a' and",
        "(extra == 'a'",
        "extra == 'a')",
        "extra 'a'",
        "extra == 'a' extra == 'b'",
        "extra == a",
        "extra == 'a",
        "extra = 'a'",
        "extra <> 'a'",
        "extra ~= 'a'",
        "extra === 'a'",
        "os_name === 'nt'",
        "python_version ~= 'x'",
        "python_version === '3.9'",
        "'3.9' ~= python_version",
        "python_version notin '2.7'",
        "python_version not '2.7'",
        "python_version IN '2.7'",
        "extra == 'a' AND extra == 'b'",
        "extras == 'a'",
        "dependency_groups == 'a'",
        "python == '3.9'",
        "os_name.x == 'a'",
        "extra == 'a\\\\b'",
        "extra == 'a'\n",
        "'a' == 'a'",
        "extra == extra",
    ] {
        assert_eq!(
            holds(marker, "", &oldest, &mut BTreeSet::new()),
            None,
            "{marker:?}"
        );
    }
}

#[test]
fn a_python_is_tried_where_a_limit_starts() {
    let python = |minor, patch| Python::at((minor, patch)).unwrap();
    let newest = python(15, 0);
    assert_eq!(
        (newest.runs(">=3.9"), newest.runs(""), newest.runs("<3.9")),
        (Some(true), Some(true), Some(false))
    );
    // pip takes a release whose words about Python it cannot read.
    assert_eq!((newest.runs("three"), newest.runs("?")), (None, None));
    assert_eq!(newest.runs(">=3.99"), Some(false));
    for (wanted, first, second) in [
        ("!=3.9.0", false, true),
        (">3.9", false, true),
        (">=3.9", true, true),
    ] {
        let said = (python(9, 0).runs(wanted), python(9, 1).runs(wanted));
        assert_eq!(said, (Some(first), Some(second)), "{wanted}");
    }
    let mut all = BTreeSet::new();
    for numbers in [
        &[3, 9][..],
        &[3, 12, 4],
        &[3, 12, 4, 1],
        &[3],
        &[3, 8],
        &[3, 16, 1],
        &[2, 7, 3],
        &[3, 11, 999],
    ] {
        marks(numbers, &mut all);
    }
    assert_eq!(Vec::from_iter(all.clone()), [(9, 0), (12, 4)]);
    let lines = [(15, 0), (14, 0), (13, 0), (12, 0), (11, 0), (10, 0), (9, 0)];
    assert_eq!(worlds(&BTreeSet::new()), lines);
    assert_eq!(worlds(&all)[7..], [(9, 1), (12, 4), (12, 5)]);
}
