use super::*;

#[test]
fn each_settings_file_is_read_in_its_own_syntax() {
    use Says::{Elsewhere, Nothing, Scopes};
    let check = |kind: Kind, expected: Says, texts: &[&str]| {
        for text in texts {
            assert_eq!(says(kind, text), expected, "{text}");
        }
    };
    check(
        Kind::Npmrc,
        Nothing,
        &[
            "",
            "# registry=https://example.com/",
            "; @team:registry=https://example.com/",
            "save-exact=true\nstrict-ssl=false",
            "registry = \"https://registry.npmjs.org\"",
            "Registry=https://registry.npmjs.org/\n",
            "\u{feff}registry=https://registry.npmjs.org/",
        ],
    );
    check(
        Kind::Npmrc,
        Elsewhere,
        &[
            "registry=https://example.com/",
            "save-exact=true\n  registry = http://localhost:4873",
            "registry=${npm_registry}",
            "registry=https://registry.npmjs.org.example.com/",
            "registry=",
            // npm's own reader takes all three of these as `registry`.
            "\u{feff}registry=https://example.com/",
            "\"registry\"=https://example.com/",
            "a=b\rregistry=https://example.com/\rc=d",
            // Another settings file, a name that npm fills in, and escapes.
            "userconfig=./x",
            "globalconfig = /tmp/x",
            "regis${unset?}try=https://example.com/",
            "\"reg\\u0069stry\"=https://example.com/",
            "a=b\n\u{feff}userconfig=./x",
        ],
    );
    check(
        Kind::Npmrc,
        Scopes,
        &[
            "@team:registry=https://npm.pkg.github.com",
            "\"@team:registry\"=https://example.com/",
            "@team:registry=https://registry.npmjs.org/",
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
            "_auth=abc\nregistry=https://registry.npmjs.org/",
            "//npm.example.com/:_authToken=abc",
            "//registry.npmjs.org/:certfile=/x.pem",
        ],
    );
    let yarn = "nodeLinker: node-modules\nyarnPath: .yarn/releases/yarn.cjs\n";
    let public = "npmRegistryServer: \"https://registry.npmjs.org\"\n";
    let yarn1 = "registry \"https://registry.yarnpkg.com\"\n";
    check(Kind::Yarn, Nothing, &[yarn, public, yarn1]);
    check(
        Kind::Yarn,
        Elsewhere,
        &[
            "npmRegistryServer: \"https://npm.example.com\"\n",
            "registry \"https://npm.example.com\"\n",
        ],
    );
    check(
        Kind::Yarn,
        Scopes,
        &[
            "npmScopes:\n  team:\n    npmRegistryServer: \"https://npm.example.com\"\n",
            "npmAuthToken: abc\n",
            "npmRegistries:\n  \"//npm.example.com\":\n    npmAlwaysAuth: true\n",
            "unsafeHttpWhitelist:\n  - x\nnpmScopes:\n  team:\n    npmPublishRegistry: \"https://x\"\n",
            "\"@team:registry\" \"https://npm.example.com\"\n",
        ],
    );
    check(Kind::Pnpm, Nothing, &["packages:\n  - apps/*\n"]);
    check(
        Kind::Pnpm,
        Elsewhere,
        &[
            "registry: https://npm.example.com/\n",
            "registries:\n  default: https://npm.example.com/\n",
        ],
    );
    check(
        Kind::Bun,
        Nothing,
        &[
            "[install]\nexact = true\n",
            "[install]\nregistry = \"https://registry.npmjs.org/\"\n",
        ],
    );
    check(
        Kind::Bun,
        Elsewhere,
        &[
            "[install]\nregistry = \"https://npm.example.com\"\n",
            "[install]\nregistry = { url = \"https://registry.npmjs.org\", token = \"x\" }\n",
            "[install",
        ],
    );
    let scoped = "[install.scopes]\nteam = \"https://npm.example.com\"\n";
    check(Kind::Bun, Scopes, &[scoped]);
    check(Kind::Pip, Nothing, &["[global]\ntimeout = 60\n"]);
    check(
        Kind::Pip,
        Elsewhere,
        &[
            "[global]\nindex-url = https://pypi.org/simple\n",
            "[install]\nfind-links = /wheels\n",
            "[install]\nconstraint = c.txt\n",
            "[global]\npypi-url = https://example.com/simple\n",
        ],
    );
    check(
        Kind::Poetry,
        Nothing,
        &["[virtualenvs]\nin-project = true\n"],
    );
    check(
        Kind::Poetry,
        Elsewhere,
        &[
            "[repositories.private]\nurl = \"https://example.com\"\n",
            "[plugins.pypi_mirror]\nurl = \"https://example.com\"\n",
        ],
    );
    check(Kind::Uv, Nothing, &["native-tls = true\n"]);
    check(
        Kind::Uv,
        Elsewhere,
        &[
            "[[index]]\nurl = \"https://example.com/simple\"\n",
            "[pip]\nindex-url = \"https://example.com/simple\"\n",
        ],
    );
    check(
        Kind::Pyproject,
        Nothing,
        &[
            // Words in a name or a description are not settings.
            "[project]\nname = \"index-url\"\ndescription = \"tool.uv.sources\"\n",
            "[tool.uv]\ndev-dependencies = [\"pytest\"]\n",
            "[tool.poetry]\nname = \"x\"\n",
        ],
    );
    check(
        Kind::Pyproject,
        Elsewhere,
        &[
            "[[tool.uv.index]]\nurl = \"https://example.com/simple\"\n",
            "[tool.uv]\n  index = [{ url = \"https://example.com/simple\" }]\n",
            "[tool.uv]\nsources = { x = { path = \"../x\" } }\n",
            "[tool.uv]\nsources.x = { git = \"https://example.com/x\" }\n",
            "[tool]\nuv = { index-url = \"https://example.com/simple\" }\n",
            "[tool.uv.workspace]\nmembers = [\"packages/*\"]\n",
            "[tool.uv]\noverride-dependencies = [\"x @ https://example.com/x.whl\"]\n",
            "[tool.uv.pip]\nextra-index-url = [\"https://example.com/simple\"]\n",
            "[[tool.poetry.source]]\nname = \"private\"\n",
            "[tool.poetry]\nsource = [{ name = \"private\" }]\n",
            "[[tool.pdm.source]]\nname = \"private\"\n",
            "[project",
        ],
    );
}

#[test]
fn a_setting_that_changes_the_pick_is_seen() {
    let check = |kind: Kind, expected: bool, texts: &[&str]| {
        for text in texts {
            assert_eq!(picks(kind, text), expected, "{text}");
        }
    };
    check(
        Kind::Npmrc,
        false,
        &[
            "",
            "save-exact=true\nfund=false\naudit=false",
            "registry=https://registry.npmjs.org/",
            "# before=2020-01-01",
            "; tag=next",
            "overrides=",
            "engine-strict=true",
            "strict-ssl=true",
            "# cache=./cache",
        ],
    );
    check(
        Kind::Npmrc,
        true,
        &[
            "tag=next",
            "TAG = next",
            "before=2024-01-01",
            "\u{feff}before=2024-01-01",
            "a=b\rprefer-offline=true",
            "offline=true",
            "cache-min=9999",
            "min-release-age=7",
            "minimum-release-age=1440",
            "node-version=18.0.0",
            "npm-version=9.0.0",
            "use-node-version=20.0.0",
            "resolution-mode=lowest-direct",
            "prefer-dedupe=true",
            "\"tag\"=next",
            "pnpmfile=./x.cjs",
            "global-pnpmfile=/x.cjs",
            "cache=./cache",
            "cafile=./ca.pem",
            "ca[]=x",
            "strict-ssl=false",
        ],
    );
    check(Kind::Yarn, false, &["nodeLinker: node-modules\n"]);
    check(
        Kind::Yarn,
        true,
        &[
            "npmMinimalAgeGate: 3d\n",
            "enableOfflineMode: true\n",
            "plugins:\n  - path: .yarn/plugins/x.cjs\n",
            "--install.prefer-offline true\n",
        ],
    );
    check(Kind::Pnpm, false, &["packages:\n  - apps/*\n"]);
    check(
        Kind::Pnpm,
        true,
        &[
            "minimumReleaseAge: 1440\n",
            "resolutionMode: time-based\n",
            "catalog:\n  react: ^18\n",
            "catalogs:\n  a:\n    react: ^18\n",
            "packageExtensions:\n  a:\n    dependencies:\n      b: '1'\n",
            "overrides: {a: '1'}\n",
            "configDependencies:\n  a: 1.0.0\n",
        ],
    );
    check(
        Kind::Bun,
        false,
        &["", "[install]\nexact = true\n", "[run]\nprefer = 'x'\n"],
    );
    check(
        Kind::Bun,
        true,
        &[
            "[install]\nprefer = \"offline\"\n",
            "[install]\nminimumReleaseAge = 3\n",
        ],
    );
    check(
        Kind::Pip,
        false,
        &[
            "",
            "[global]\ntimeout = 60\nno-cache-dir = true\n",
            "# pre = true\n",
            "[install]\nno-deps = yes\nupgrade = true\n",
            "[global]\nrequire-virtualenv = true\nbreak_system_packages = 1\n",
            "[list]\nformat = columns\n[freeze]\nall = true\n",
        ],
    );
    check(
        Kind::Pip,
        true,
        &[
            "[global]\npre = true\n",
            "[install]\nPre: yes\n",
            "only-binary = :all:\n",
            "no_binary = numpy\n",
            "prefer-binary = true\n",
            "use-deprecated = legacy-resolver\n",
            "use-feature = fast-deps\n",
            "ignore-requires-python = true\n",
            "python-version = 3.9\n",
            "platform = manylinux2014_x86_64\n",
            "abi = cp39\n",
            "implementation = cp\n",
            "uploaded-prior-to = 2024-01-01\n",
            "only-final = :all:\n",
            "all-releases = numpy\n",
            "[global]\neditable = ./x\n",
            "[install]\ngroup = dev\n",
            "[global]\npython = ./x/bin/python\n",
            "[global]\ntrusted-host =\n    example.com\n",
            "[global]\rpre = true",
            "[list]\nformat = columns\n  [global]\npre = true\n",
            "[DEFAULT]\npre = true\n",
        ],
    );
    // A file of this kind changes what an install brings in by being there.
    check(Kind::Own, true, &[""]);
    // No command of uv or Poetry is cleared, so their files are not read for this.
    check(Kind::Uv, false, &["prerelease = \"allow\"\n"]);
    check(
        Kind::Pyproject,
        false,
        &["[tool.uv]\nresolution = \"lowest\"\n"],
    );
    check(Kind::Poetry, false, &["[virtualenvs]\ncreate = true\n"]);
}

#[test]
fn a_variable_of_pip_stops_a_pass_unless_it_is_known_to_change_nothing() {
    for (name, value) in [
        ("disable_pip_version_check", "1"),
        ("no_cache_dir", "off"),
        ("root_user_action", "ignore"),
        ("default_timeout", "100"),
        ("index_url", "https://pypi.org/simple/"),
        ("pypi_url", "https://pypi.org/simple"),
    ] {
        assert!(!pip_pick(name, value), "{name}");
    }
    for (name, value) in [
        ("editable", "./x"),
        ("group", "dev"),
        ("python", "./x/bin/python"),
        ("trusted_host", "pypi.org"),
        ("index_url", "https://example.com/simple"),
        ("config_settings", "a=b"),
        ("anything_later", "1"),
    ] {
        assert!(pip_pick(name, value), "{name}");
    }
}

#[test]
fn a_folder_that_a_prefix_names_is_read_too() {
    let (home, here, project) = (Path::new("/h"), Path::new("/p/.."), Path::new("/p"));
    let found = |text: &str| prefixed(text, home, [here, project]);
    let in_both = |a: &str, b: &str| Some(vec![PathBuf::from(a), PathBuf::from(b)]);
    assert_eq!(found("save-exact=true\n# prefix=./x"), Some(Vec::new()));
    assert_eq!(
        found("prefix = ~/.npm-global ; mine"),
        in_both("/h/.npm-global/etc/npmrc", "/h/.npm-global/etc/npmrc")
    );
    assert_eq!(
        found("a=b\r\"prefix\"=pre"),
        in_both("/p/../pre/etc/npmrc", "/p/pre/etc/npmrc")
    );
    // A folder that cannot be told.
    assert_eq!(found("prefix=${x}/y"), None);
}
