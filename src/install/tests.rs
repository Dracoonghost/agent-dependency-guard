//! Tests of how a plain install command is read.
use super::*;

#[test]
fn only_plain_installs_give_names() {
    let names = |raw| named(raw).map(|plain| plain.names().join(" "));
    for (raw, expected) in [
        ("npm install left-pad", "left-pad"),
        ("npm i -D @types/node@^20 zod@latest", "@types/node zod"),
        ("pnpm add 'react@>=18 <20' --save-exact", "react"),
        ("yarn add a b; ", "a b"),
        ("bun add x@ 2>&1", "x"),
        ("npm install b@1.x c@next", "b c"),
        (
            "pip install Flask_SQLAlchemy 'requests[socks,http2]>=2,<3'",
            "flask-sqlalchemy requests",
        ),
        ("python3 -m pip install --upgrade pip==24.0", "pip"),
        ("uv pip install --system 'numpy ~= 2.0'", "numpy"),
        ("poetry add 'django!=5.0.*' > install.log", "django"),
    ] {
        assert_eq!(names(raw).as_deref(), Some(expected), "{raw}");
    }
    assert_eq!(named("uv add a").unwrap().registry, Registry::PyPI);
    assert_eq!(named("bun i a").unwrap().registry, Registry::Npm);
    // What each name asks for goes to the registry with it.
    let asked = |raw| {
        let plain = named(raw).unwrap();
        let wants = plain.wants.iter();
        let all: Vec<_> = wants
            .map(|w| format!("{}|{}|{}", w.name, w.extras.join(","), w.spec))
            .collect();
        format!("{} {} {}", all.join(" "), plain.pre, plain.other_picks)
    };
    for (raw, expected) in [
        (
            "npm i @types/node@^20 zod@latest x",
            "@types/node||^20 zod||latest x|| false false",
        ),
        ("pnpm add 'react@>=18 <20'", "react||>=18 <20 false false"),
        ("bun add x@", "x|| false false"),
        (
            "pip install --pre 'Requests[Socks, http2] >=2,<3' idna==3.7",
            "requests|socks,http2|>=2,<3 idna||==3.7 true false",
        ),
        (
            "uv pip install --prefer-binary 'numpy ~= 2.0'",
            "numpy||~= 2.0 false true",
        ),
        ("pip install 'a[]'", "a|| false false"),
    ] {
        assert_eq!(asked(raw), expected, "{raw}");
    }
    for raw in [
        "npm install",
        "npm ci",
        "npm install ./a",
        "npm install ../a",
        "npm install ~/a",
        "npm install /a",
        "npm install a/b",
        "npm install a.tgz",
        "npm install a@a-1.0.0.tgz",
        "npm install a@1.0.tar",
        "npm install a@.",
        "npm install a@..",
        "npm install --force true",
        "npm install a false",
        "npm install a@npm:b@1",
        "npm install a@github:b/c",
        "npm install a@file:../b",
        "npm install a@https://example.com/a.tgz",
        "npm install git+ssh://example.com/a",
        "npm install Upper",
        "npm install a --registry=https://example.com",
        "npm install a --registry https://example.com",
        "npm install --prefix /tmp a",
        "npm install -w app a",
        "npm install -- a",
        "npm install $A",
        "npm install \"$A\"",
        "npm install `a`",
        "npm install a &",
        "npm install a | cat",
        "npm install a && npm test",
        "npm install a > package.json",
        "npm install a <<< b",
        "(npm install a)",
        "A=1 npm install a",
        "sudo npm install a",
        "env npm install a",
        "/usr/bin/npm install a",
        "npx a",
        "yarn install a",
        "yarn global add a",
        "pip install -r requirements.txt",
        "pip install -e .",
        "pip install .",
        "pip install ./a",
        "pip install a.whl",
        "pip install a-1.0.tar.gz",
        "pip install 'a @ https://example.com/a.whl'",
        "pip install 'a; python_version<\"3\"'",
        "pip install git+https://example.com/a",
        "pip install a -i https://example.com/simple",
        "pip install a --index-url=https://example.com/simple",
        "pip install a --extra-index-url https://example.com/simple",
        "pip install --no-index a",
        "pip install -t dir a",
        "pip install 'a[b'",
        "pip install a>=1",
        "pip3.12 install a",
        "uv add --optional docs a",
        "uv add --index https://example.com/simple a",
        "poetry add --source private a",
        "pipx install a",
        "npm install a b c d e f g h i",
    ] {
        assert!(named(raw).is_none(), "{raw}");
    }
}

#[test]
fn answers_put_missing_before_new_before_known() {
    let now = 1_800_000_000;
    let old = Some(Fact::First(now - 400 * 86400));
    let new = Some(Fact::First(now - 29 * 86400 - 86399));
    let edge = Some(Fact::First(now - 30 * 86400));
    let text = |facts: &[Option<Fact>]| match words(Registry::Npm, facts, now) {
        Some(Seen::Refuse(refusal)) => format!("missing: {refusal}"),
        Some(Seen::New { ask, refuse }) => format!("new: {ask} | {refuse}"),
        Some(Seen::Known(question)) => format!("known: {question}"),
        Some(other) => format!("{other:?}"),
        None => "nothing".into(),
    };
    assert!(text(&[old, None, Some(Fact::Missing), new]).starts_with("missing: "));
    assert!(text(&[old, Some(Fact::Missing)]).contains("with name 2 of the 2."));
    assert!(text(&[new, None, old]).starts_with("new: "));
    assert!(text(&[old, new]).contains("Name 2 of the 2 in this command was first"));
    assert!(text(&[new]).contains("registry.npmjs.org 29 days ago."));
    assert!(text(&[Some(Fact::First(now - 86400))]).contains(" 1 day ago."));
    // A date after now is a clock difference, not an old package.
    assert!(text(&[Some(Fact::First(now + 60))]).contains("less than a day ago"));
    assert!(text(&[edge]).starts_with("known: "));
    assert!(text(&[old, edge]).contains("found both names in this command on registry.npmjs.org. The newest was first published 2026-12-16."));
    assert!(text(&[old, edge, old]).contains("found all 3 names in this command"));
    for facts in [&[None][..], &[old, None], &[]] {
        assert_eq!(text(facts), "nothing");
    }
}
