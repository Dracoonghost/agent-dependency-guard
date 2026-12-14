# Contributing to Agent Dependency Guard

You can help by proposing an import mapping, reproducing a false positive, improving documentation or writing tests. No Rust edits are needed for a mapping. Start with a trusted build of adg. In a checkout, use target/debug/adg in place of adg after running cargo build --locked.

## First contribution in three steps

1. Create an example in a scratch directory.

   ```sh
   adg contribute init candidate.toml
   adg contribute validate candidate.toml
   ```

   The fictional entry passes two synthetic policy checks. It grants no trust. For a shared namespace, start with `adg contribute init shared.toml --shared`. Existing files are never overwritten.

2. Replace the example values using an official project page and source repository. Follow the [entry format](registry/pypi/README.md). Check an already available, known benign wheel locally if possible.

   ```sh
   adg contribute validate candidate.toml --wheel /path/to/your-wheel.whl
   ```

   Use the actual wheel filename with its original tags. The validator checks the distribution, release, SHA-256 and allowed Python module against the wheel contents. It cannot verify that the project controls those imports, that the links are authentic or that the wheel came from PyPI. A reviewer must check those independently. Never submit credentials, private package names, real malware or wheel files.

3. Move the edited file into registry/pypi using the name distribution--namespace.toml, for example demo-sdk--demo_sdk.toml. Run `adg contribute validate registry/pypi` from the repository root. Include the upstream evidence, tested version, observed module paths and expected false-positive risks in your PR. Do not submit the example itself.

## Community rules

Use the [review rule walkthrough](rules/README.md) to propose a typed selector and its two regression cases. No Rust edits required.

## Other contributions

- For bugs, include a minimal inert reproduction, expected and actual decisions, tool version and platform. Redact identifying details.
- For documentation, verify all commands in a fresh directory and label planned features.
- For code, follow the [development checks](#development). Test ALLOW, REVIEW, UNKNOWN and BLOCK as appropriate. Keep scan paths free of package execution and avoid new network calls by default.
- For security-sensitive reports, follow [SECURITY.md](SECURITY.md). Never submit live malware or secrets in public issues.

Contributions use the repository's Apache-2.0 license. Keep one logical change per pull request. Include public attribution only with consent.

## Development

Python 3.10+ is used for development scripts and optional resolver checks. Rebuild the embedded demo data with `python3 examples/bundle_demo.py` after editing its synthetic inputs.

```sh
cargo fmt --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked --all-features
cargo build --locked --features mcp
python3 tests/test_cli.py
python3 tests/test_onboarding.py
python3 tests/test_review.py
python3 tests/test_targets.py
python3 tests/test_projects.py
python3 tests/test_resolver.py
python3 tests/test_mcp.py
cargo build --locked --release
python3 tests/bench.py
```

For the complete resolver suite, set ADG_TEST_PIP_WHEEL to the pinned local tool described in [project review](docs/projects.md). Without it four optional tests skip. The separate registry workflow performs the public lookup and offline replay on relevant pushes. It does not run on pull_request events.
