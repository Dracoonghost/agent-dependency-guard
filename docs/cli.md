# ADG command reference

Run these examples from the repository root after installing the CLI.

For your first check, run `adg check` in the directory containing the dependency files. Run `adg ui` to see the same inputs in a browser. The directory scan reads the four Python manifests, eleven [supported lockfile names](coverage.md), package.json, binding.gyp, setup.py, sitecustomize.py and usercustomize.py in that directory only. Select wheel files and ADG JSON locks explicitly.

The strongest decision across reviewed files sets the check exit code in order of BLOCK, UNKNOWN, REVIEW and ALLOW. Empty directories and unsupported or symlinked recognized inputs in a directory produce UNKNOWN unless another input blocks. Malformed npm data and incomplete static inspection return UNKNOWN. Invalid options and many unsupported single inputs exit 2. Check the expected files and scopes in automation. HTML export returns file creation status only.

Both commands accept `--wheelhouse DIR` with one explicit Python manifest, such as `adg check requirements.txt --wheelhouse ./wheels`. Both keep public lookups disabled. For a custom ownership policy, use `adg scan`, `adg plan` or `adg inspect` with an explicitly trusted policy.

Use one trusted npm integrity value for the same input in either view. The value must come from an independently verified source. Computing a digest from an untrusted download alone cannot establish trust.

```sh
adg check ./archive.tgz --integrity "$TRUSTED_SRI"
adg ui ./archive.tgz --integrity "$TRUSTED_SRI" --output review.html
adg check ./package.whl
```

Without a valid binding the archive stays unopened and the result is UNKNOWN. A mismatched digest blocks. The CLI and report prioritize the strongest decision. JSON preserves the original input order. Use each report’s `next_step` for guidance and its `decision` for automation.

## Commands

| Command | Coverage |
|---|---|
| `adg` or `adg init [PATH]` | Read-only discovery and next steps. No network or project changes. |
| `adg check [PATH]` | Review every supported input in one directory or select one manifest, source file, npm tarball, wheel or ADG lock. Offline, built-in policy. Use `--json` for the per-input reports or `--cache DIR` for local evidence. |
| `adg ui [PATH]` | [Open a local browser report](install.md#browser-reports). Use --demo for fictional examples or --output FILE.html to export without opening. |
| `adg inspect SOURCE` | [Static indicators](pre-push.md#inspect-a-file) for a Python, JavaScript, TypeScript or npm input. Use `--integrity SRI` for one compressed npm tarball. |
| `adg cache-npm NAME VERSION FILE.tgz --integrity SRI --cache DIR` | [Bind trusted bytes to an exact npm pin](agent-setup.md#supply-an-npm-archive) for later offline checks. Writes the private cache and returns the review exit code. |
| `adg sync [CLIENTS...]` | Preview project-local Git and agent hooks. Use `--git-only` for Git alone. Add `--verify` to check selected generated settings and cache directory without writing. See [setup and removal](pre-push.md). Requires the MCP build. |
| `adg head` | Review supported inputs in committed HEAD. No checkout or network access. |
| `adg pre-push [--strict]` | Read Git ref updates on stdin. Uses [hook exit codes](pre-push.md#set-up-a-project). |
| `adg audit [FILE]` | [Advisory inventory](coverage.md) for npm, pnpm, Yarn Classic, Gradle, Maven, RubyGems, Cargo, Go, Composer and NuGet. Omit FILE for a single unambiguous offline input. Public queries always require a filename. |
| `adg stage --vault DIR review` | [Experimental inactive tree](staging.md), Unix staging feature only. |
| `adg demo` | Run three offline ownership scenarios with a fixed demonstration policy. |
| `adg rules list` | Show the [embedded threat detection library](threat-library.md). Use `--json` for IDs, engine names, review guidance and references. |
| `adg rules validate FILE` | Check a community pack without activating it. |
| `adg status` | Show policy fingerprint, coverage settings, cache directory status and compiled MCP support for this invocation. |
| `adg doctor` | Run the offline self-test and check configuration. Does not test live service connectivity or cache freshness. |
| `adg contribute init FILE [--shared]` | Write a fictional TOML example to a new file. |
| `adg contribute validate PATH... [--wheel FILE]` | Test candidates together. Optionally match one against a local wheel. |
| `adg inspect FILE.whl ...` | Inspect supplied wheels together, check inventory and ownership, and compute SHA-256. No dependency resolution. |
| `adg plan LOCK.json` | Verify the supplied local hashes, check supplied versions against numeric dependency constraints and review the graph. Outputs a review digest, never an executable plan. |
| `adg scan .` | Discover one supported project manifest. Use --wheelhouse for local wheel bytes. |
| `adg diff` | Compare against Git HEAD. Pass --before OLD NEW to compare two paths offline. |
| `adg resolve SPEC` | Experimental offline dry run using a pinned tool and pre-inspected wheels. See [project review](projects.md). |
| `adg scan demo==1.0` | Use cached PyPI Simple metadata, wheel and OSV records for exact pins. Requires populated --cache or explicit --public. |
| `adg scan --requirements FILE` | Read one numeric exact pin per line, ignoring empty lines and whole-line comments. |
| `adg scan --project DIR` | Read only static project.dependencies from pyproject.toml. Optional, build and dependency groups are excluded. |
| `adg policy validate --policy FILE` | Check v1 TOML. No implicit project policy discovery. |
| `adg --public --cache DIR malware update` | Download OSV's public npm and PyPI exports and keep the packages recorded as malware in the cache. Name archive files instead of `--public` to stay offline. See [the local malware list](agent-setup.md#keep-a-local-malware-list). |
| `adg --cache DIR malware status` | Show when the list was built and how many packages it names. |
| `adg --public --cache DIR packages npm NAME...` | Print every package and version that a plain install of the names would bring in, as the registry lists them now. Use `pypi` for PyPI, and `--pre` to count pre-releases. Nothing is installed or downloaded. Exit 12 when the set is not complete. See [every package of an install](agent-setup.md#check-every-package-of-an-install). |
| `adg serve --lock LOCK.json` | Optional MCP feature. Offline, immutable startup snapshot over stdio. |

Use --json for machine-readable scan reports, --offline to explicitly forbid the network and --policy with a trusted file. Static scans do not invoke Python. Only resolve runs an explicitly chosen Python interpreter and pinned pip wheel. No command installs packages.

### Read the assessment

Use the top-level `decision` for enforcement. The CLI and local HTML report also show local findings, advisory status and the number of files checked by YARA-X. In JSON, read `assessment` on the individual report, including entries under `reports` or Git `inputs` where applicable.

| Field | Meaning |
|---|---|
| `local` | Strongest local result, including policy and inspection gaps. A null value means no local result. Check the scope and artifact digest before assuming the contents were inspected. |
| `local_incomplete`, `local_review` | Preserve evidence of gaps and review signals even when a stronger decision takes priority. |
| `advisories` | NOT_CHECKED, FRESH, STALE, UNAVAILABLE, INCOMPLETE or PARTIAL. PARTIAL means the report mixes statuses across pins. A valid response without a listed issue is FRESH. An unreadable or missing response cannot count as a successful query. |
| `advisory_decision` | Strongest advisory result, or null if unchecked. A required gap returns UNKNOWN unless a block takes precedence. A fresh response can still produce BLOCK. |
| `threat_library_version` | Version of the embedded detection library when a scan was recorded. Check the counts and any gaps for actual coverage. |
| `signatures` | Counts of nonempty files checked and matched, plus an incomplete flag for scanner errors and limits. `separated_dns_comments` counts [informational DNS matches](threat-library.md#scope-and-safeguards) included in the raw match total. Rejected archive members may never reach the signature scanner. |
| `findings_truncated` | The source collector or report omitted locations after reaching a display limit. The overall decision stays at least UNKNOWN. |

For example, a wheel with a local REVIEW and unavailable required advisories returns UNKNOWN. The local REVIEW remains visible. An exact registry query with no package bytes can only report the scope it checked. A standalone source or digest-bound npm scan may intentionally have no advisory check. Add `--cache DIR` to an npm archive scan to require cached advisories for its declared exact name and version. No result authorizes installation.

ADG evaluates the active records returned for each exact version. A malware identifier or score of at least 9.0 blocks. Conventional numeric scores and supported CVSS v3 and v4 vectors are evaluated locally. Other active vulnerabilities still require review, including unknown severity. ADG does not infer the vulnerable version range from package code.

### Public lookups

Only use --public for public names. It permits OSV queries for all supplied or inspected package names and versions. For scan it also permits PyPI index and wheel downloads. Do not apply it to private projects. The private cache is optional, persists until deleted and is trusted as local evidence. Use a separate empty directory under your control with mode 0700. No telemetry.

```sh
adg --public --cache "$HOME/.adg-cache" scan 'requests==2.32.4' --json
adg --offline --cache "$HOME/.adg-cache" scan 'requests==2.32.4' --json
```

This is an example query, not a recommendation or claim about the package. CI exercises live HTTP for a single fixed public wheel and verifies its offline replay. The offline suite exercises the adapters with synthetic cached responses. OSV records with MAL identifiers or aliases and numeric scores of at least 9 block. Other active advisories, including unscored CVSS vectors, require review. This preview does not calculate vector scores, guarantee MAL feed completeness or verify attestations. OSV queries follow up to eight pages. Missing, repeated or invalid continuation data yields UNKNOWN unless a stronger block applies. OSV cache lifetime is set by policy up to 24 hours, PyPI index lifetime is one hour. Cache hits recheck the recorded digest.

### Exit codes and JSON

| Code | Decision | Meaning |
|---|---|---|
| 11 | BLOCK | A hard violation takes precedence over other outcomes. |
| 12 | UNKNOWN | Required evidence is incomplete or an input is unsupported. |
| 10 | REVIEW | A finding requires human investigation. |
| 0 | ALLOW | The stated scope passed configured checks. Successful validation and server shutdown also use 0. |
| 2 | Input error | Invalid arguments, configuration or file access. |

Use the process exit code, verify schema_version 1 and require the intended scope and coverage. Scan reports include evaluation time in Unix seconds, scanner version, policy digest, decision, findings, per-source checks, inspected wheels and an optional graph. Findings include rule, subject, evidence and remedy. Treat filenames and identifiers as untrusted data. Do not share reports from private projects without review.

### Lock and policy format

The fixture generator writes an example review.json. Its schema_version is 1, roots are exact pins and wheels is an array of filename and lowercase sha256 objects. Files must be next to the lock. Supported pure wheel tags are py3-none-any and py2.py3-none-any. ADG checks unconditional Requires-Dist dependencies against the exact wheels supplied. It supports bare names, numeric ==, !=, <, <=, >, >= and ~= comparisons, comma-separated intersections, and numeric prefix wildcards with == or !=. It does not choose package versions. For conditional dependencies see the [target guide](targets.md). Direct references and nonnumeric releases remain unsupported. The scan command and root pins still require exact releases.

ADG reads Requires-Dist directly, traverses cycles with a visited set and rejects missing or unreachable nodes, conflicting providers and changed files. Unsupported edges cause UNKNOWN. The graph digest covers the lock, derived edges, policy digest and scanner version. It does not attest origin, verify target compatibility or prove that the lock itself was trusted.

Policy keys are schema_version, require_advisories, max_age_seconds, shared, owners and optional deny. Use canonical distribution names and lowercase import prefixes. Quote dotted TOML keys. Ownership comparisons conservatively fold ASCII case. The full policy replaces the default. Guard the policy outside the agent's writable area.

## Exceptions

`adg --cache DIR allow NAME@VERSION --ecosystem npm|pypi` lets the hook pass one exact version. It runs only at a terminal. `--list` shows the exceptions and `--remove` takes one back. See [accept one version yourself](agent-setup.md#accept-one-version-yourself). Project checks with `adg scan` and `adg check` do not use exceptions.

## Live requests and shell hooks

See [agent setup](agent-setup.md) for `adg setup`, `adg hook`, `adg request` and the opt-in `adg serve --live` mode. Live requests reevaluate each exact version using local evidence. Agent integration requires the CLI built with the `mcp` feature.

## Read-only MCP snapshots

The prebuilt CLI includes MCP. Run one of these commands in a trusted project with a supported lock file. Use the name suggested by adg init.

```sh
adg connect codex --audit Cargo.lock
adg connect claude --audit package-lock.json
adg connect cursor --audit pnpm-lock.yaml
adg connect gemini --audit gradle.lockfile
```

For Python, use `--lock review.json` instead of `--audit FILE`. To include locally cached evidence, add `--cache DIR`. These commands write only to stdout. Merge just the adg entry into trusted settings and restart the client. Remove that entry to disconnect. Avoid committing local paths.

| Client | Settings |
|---|---|
| Codex | [config.toml](https://developers.openai.com/codex/mcp/) under mcp_servers.adg |
| Claude Code | [.mcp.json](https://code.claude.com/docs/en/mcp) under mcpServers |
| Cursor | [mcp.json](https://cursor.com/docs/context/mcp) under mcpServers |
| Gemini CLI | [settings.json](https://geminicli.com/docs/tools/mcp-server/) under mcpServers |

The client launches the absolute executable with a fixed input and offline mode. Ask the agent to call get_policy_decision and explain missing evidence. The client can send returned metadata and package names to its model provider. Check your organization’s data policy first.

### Custom Python policy

Build with --features mcp. From a trusted MCP client configuration, set the executable to the absolute path of the built adg and pass separate arguments for --policy, the trusted policy path, serve, --lock and the fixed lock path. To try it with Codex, run `mkdir -p target && python3 examples/fixtures.py target/quickstart` once in a fresh checkout. The following command registers a local server in your client. Use only a trusted binary and paths you control.

```sh
codex mcp add adg-demo -- "$(command -v adg)" --policy "$PWD/examples/demo.toml" serve --lock "$PWD/target/quickstart/review.json"
```

The sole snapshot tool, get_policy_decision, takes an empty object and returns a JSON summary as text. Restart the process after any change or evidence expiry. The server accepts no caller-selected paths, network access, approval or install operations. Large reports set summary_only, retain the decision and input digest and return up to 25 versions and 12 findings. Use the CLI for all details. Limits are 64 KiB per summary, 100 successful calls and 1 MiB of inbound session data. A local protocol test covers initialization, listing, parity and rejected calls. Generated commands are tested over stdio. A Claude Code connection was verified with temporary settings. See the [client verification scope](agent-setup.md#verification-boundary) for live mode.
