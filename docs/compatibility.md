# Local Python wheel compatibility · 13 December 2026

One frozen set of 39 cached wheels was run against both optimized macOS arm64 builds. Each wheel was reviewed individually with the built-in policy, no evidence cache and networking disabled.

| Static inventory outcome | Alpha 2 | Alpha 3 |
|---|---:|---:|
| Parsed with no additional findings beyond missing advisory data | 33 | 38 |
| Parsed with a remaining layout concern | 2 | 1 |
| Could not parse | 4 | 0 |

All 39 security decisions were UNKNOWN in both builds because mandatory advisory evidence was unavailable. No installation took place. A complete inventory does not establish safe behavior, provenance, target compatibility or malware detection quality.

## What changed

- colorama, requests-toolbelt and six used a combined py2.py3 wheel tag. ADG requires both corresponding metadata tags.
- pip and rich contained nested Python files with hyphens. ADG retains their literal names under the enclosing import prefix.
- setuptools contained resource names with internal spaces and parentheses. ADG can inspect its inventory now. A startup .pth file still triggers an incomplete layout decision.

## Method and limitations

The sample came from an existing local pip HTTP cache. Selection used a list of common public distribution names, numeric releases, py3 or py2.py3 pure wheel tags and an archive limit of 10 MiB for the experiment. For each available distribution, the highest available numeric version was used. Filenames were reconstructed from wheel metadata. No package was imported. The source of each cached file was not independently authenticated. These files are not an independently labeled benign corpus. The sample favors pure Python packages and was also used during development. It cannot establish general project compatibility, a false-positive rate or a release threshold.

[Manifest](../tests/corpus.sha256) pins all 39 filenames and digests. No third-party wheels are distributed. To repeat the test with matching files in a local directory, run the following from the repository root.

```sh
cargo build --locked --release --features mcp
ADG=target/release/adg python3 tests/compatibility.py /path/to/matching-wheels
```

The script does not download anything. It rejects missing or mismatched files and unexpected decisions. The normal test suite uses only synthetic fixtures.
