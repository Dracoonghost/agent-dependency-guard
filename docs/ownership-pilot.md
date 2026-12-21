# Compare offline Python ownership checks

This development exercise compares a review decision with the files written by an installation workflow. No package manager runs in the default test. The optional comparison invokes trusted, locally installed tools on newly generated wheels containing only inert comments and metadata. It never imports their modules or accepts third-party package inputs.

## Repeat the scanner checks

From the repository root with Python 3 and Rust 1.95 or newer, run the following.

```sh
cargo build --locked
python3 tests/test_ownership_pilot.py
python3 tests/ownership_pilot.py
```

The first script checks the eight expected decisions, matched controls and the same bytes under two different policies. The second emits JSON. Use an absolute `--adg` path to compare a specific release. Run twice with identical tools and compare the resulting JSON after excluding `elapsed_ms`.

## Optional comparison

Use a disposable macOS or Linux test environment with a trusted Python interpreter and absolute paths to trusted tools. Omit switches for tools you do not use. PMG requires a pip3 path. There is no need to set up a shell alias, daemon or system certificate.

```sh
python3 tests/ownership_pilot.py --adg "$PWD/target/debug/adg" \
  --pip "$(command -v pip3)" --uv "$(command -v uv)" --pmg "$(command -v pmg)"
```

Each fixture has a local ADG lock, fully pinned requirements with SHA-256 digests, and an explicit policy. Synthetic advisory responses are held in a temporary ADG cache. The fixture generator uses stored ZIP members and fixed timestamps. It creates no startup scripts. Each manager gets a new temporary home and target. No user project or live registry is needed.

Both pip and uv receive `--no-index`, `--only-binary=:all:`, `--require-hashes` and a local wheel directory. uv receives `--offline` as well. PMG wraps the selected pip3. Its update check and telemetry are disabled in temporary settings and checked before use. A registry proxy may have no package traffic to inspect in this configuration. No network isolation guarantee is provided by these flags. Use an independently isolated runner where required.

## Interpret a result

- **WROTE** means the expected inert Python files were observed in the temporary target. **HASH_REJECTED** means the tool reported a hash mismatch and left no package files. A uv lock marker is recorded separately.
- **UNTESTED**, **ENVIRONMENT_ERROR**, **INCONCLUSIVE** and **UNEXPECTED_WRITE** require inspection. Missing tool columns mean that tool was not requested. Never count these as successful checks.
- ADG reviews the lock without an installation target. A null target file count reflects that different role. The scanner never authorizes installation.
- The two helper cases use different valid hashes. The changed-bytes control instead substitutes another valid wheel under the original pinned digest. The custom policy alone reserves the fictional SDK. Default ADG has no such reservation.
- Results for missing or stale evidence test ADG alone. No live malware, reputation, online scanning, adversarial resistance or population-wide accuracy is measured.
