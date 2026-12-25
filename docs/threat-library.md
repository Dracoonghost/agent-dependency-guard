# ADG threat detection library

The alpha.8 CLI embeds library **1.4.0**. Run these commands with no network or advisory cache.

```sh
adg --offline rules list
adg --offline --json rules list
adg --offline doctor
```

The catalog lists 12 YARA-X signatures and 33 Rust source indicators, including Python startup checks. Each entry gives a stable finding ID, engine, evidence description, review guidance and a public reference where applicable. The JSON field `match_decision` is REVIEW for every entry in this version. References provide historical context. ADG never opens them. A match cannot identify an attacker or establish that code ran.

`status` and `doctor` show the built-in counts separately from the enabled community rule count. The list excludes ownership, integrity, advisory, native binary, npm manifest and Git comparison policies. Community packs still require explicit selection. Package contents cannot supply executable rules, additional YARA sources or includes.

## Using a finding

Read the [overall decision and assessment](cli.md#read-the-assessment). Check the input digest and scope. Use the finding ID to look up the rule. Inspect the named member and any line numbers in a trusted viewer, and compare the package with the intended release. The report omits matched byte strings and argument values.

For example, `source.sensitive-url` means a recognized request URL appears to contain sensitive data. Check what gets logged and where the request goes. A normal authorization header alone does not meet that condition. It can still trigger `source.credential-and-network`, which only needs both kinds of operation in one file.

| Evidence | Examples of legitimate overlap |
|---|---|
| Several credential paths with DNS and encoding markers | Manuals, security scanners and networking test data |
| CI worker memory markers or sensitive values in logs | Runner diagnostics or debugging tools |
| Assistant invocations with wallet or key locations | Development tooling with broad filesystem access |
| Install hook and publish markers, or replacement of a manifest from a document | Packaging and release tooling |
| Writes to workflows or startup files | Project generators and shell completion installers |
| Wallet operations with browser networking hooks | Instrumentation and compatibility tests |

## Incident research

These reports informed general checks. An analogy to a reported behavior gives no guarantee of detecting the original distribution or other versions.

- [PyTorch nightly](https://pytorch.org/blog/compromised-nightly-dependency/) describes data leaving through DNS. ADG checks selected resolver arguments and a combination of byte markers.
- [Unit 42 on tj-actions](https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/) describes runner secrets exposed in build logs. ADG checks process memory markers and selected output calls.
- [ESLint](https://eslint.org/blog/2018/07/postmortem-for-malicious-package-publishes/) and [Codecov](https://about.codecov.io/security-update/) explain credential and environment exposure. ADG traces selected credentials and environment collections to requests.
- [Semgrep on Nx](https://semgrep.dev/blog/2025/security-alert-nx-compromised-to-steal-wallets-and-credentials/) and [Datadog on Shai-Hulud](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/) describe assistant use, credential discovery and changes to publishing or CI. ADG checks combinations of markers and selected local file operations.
- [Datadog on Axios](https://securitylabs.datadoghq.com/articles/axios-npm-supply-chain-compromise/) describes manifest replacement. [Check Point on the npm compromise](https://blog.checkpoint.com/crypto/the-great-npm-heist-september-2025/) describes browser interception. [LiteLLM](https://docs.litellm.ai/blog/security-update-march-2026) reports an unexpected Python startup file.

## Workflow changes

`source.workflow-write` also looks for repository operations that create, replace or delete a workflow. It checks a workflow path together with the operation and its arguments. Python calls can supply repository context through a short local binding from a repository lookup, explicit parameter names, or an API-style receiver name and positional arguments. JavaScript checks recognize selected repository methods, options and contents routes. HTTP checks require a recognized write method and a repository contents route. The scanner never contacts that service.

Inspect the client and destination in the source. A name such as `api` provides weaker evidence than a repository lookup. Unfamiliar clients, complex aliases and dynamically built routes can evade this check. A read or a filename in an unrelated parameter is insufficient. A finding does not establish that any workflow actually changed.

## Property and header checks

These JavaScript and TypeScript checks use the parsed source. Neither needs a package name, a release number, a file digest or a vulnerability feed to match. Archive integrity requirements still apply.

| Finding | What to review |
|---|---|
| `source.partial-path-guard` | A guard rejects two prototype-related keys, then an update uses the same key to read and write an object property. Check that all path segments are constrained and only own properties can be traversed. An earlier validation step or a dictionary with no prototype can change the risk. |
| `source.blob-header-reread` | A branch tests a blob's type and reads the property again for a Content-Type header. Verify the exact string passed to the header writer. A trusted immutable object or a writer that validates the value itself can change the risk. |

ADG checks nearby statements and selected direct expressions. Different control flow, renamed helpers, indirect calls, bundled code and values passed between files can escape these checks. A match warrants review. It does not establish a particular vulnerability, the origin of the input or the reachability of the code. A missing match provides no assurance that a version is patched. Other findings and missing evidence still count.

## Input handling and task runners

The following indicators request review of selected JavaScript and TypeScript expressions. Each depends on local syntax and relationships between operations. They do not assign a vulnerability identifier or severity.

| Rule | Evidence and suggested review |
|---|---|
| `source.indexed-traversal` | A property passes truthiness and object checks before reuse during traversal. Confirm ownership at each step. |
| `source.query-operator` | A fallback expression reuses an indexed object before setting a query operator. Review the accepted keys and object prototype. |
| `source.late-charset` | A charset check can exit after decoder setup and before a callback reads the same stream. Verify validation order and cleanup, including stream errors. |
| `source.byte-limit` | A conversion combines a truthy default with a numeric shortcut. Check how invalid, zero and non-finite limits are handled downstream. |
| `source.list-rescan` | A filter searches the same combined argument list for each value. Check bounds and deduplication costs. |
| `source.index-filter` | A filter over match positions tests the original input repeatedly. Check bounds and whether the test can be moved outside the loop. |
| `source.typed-task` | A Node launch passes a variable driver, a directory and a serialized task. Check the driver and the process restrictions. |

A bounded list, trusted driver or validation elsewhere can make a flagged operation legitimate. These checks cannot establish runtime isolation, input control or the cost of arbitrary parser code. Other syntax and indirect calls can be missed. Inspect the named files and use independent evidence before deciding.

## Scope and safeguards

YARA-X checks each nonempty, bounded file independently. Separate archive members cannot jointly satisfy a signature. Some rules require nearby operations. When the stored position list reaches its cap of 64, the affected proximity test conservatively accepts the available whole-file evidence. A shared timer can expire just after a scan starts. For a timeout in the first 100 ms, ADG tries the identical bytes once with a fresh scanner. The combined scan must finish within one second. Compilation failures, missing mappings, exhausted limits and unresolved errors produce incomplete evidence.

One narrow case keeps a raw DNS match as information only. A successfully parsed standalone JavaScript or TypeScript source must consist of one plain ASCII block comment of at most 4 KiB. All DNS mentions must appear in sentences separate from every encoding and credential marker. No other signature can match and no position list can be full. The raw match remains in `files_matched` and `separated_dns_comments`. Package members, mixed content, incomplete scans and same-sentence markers retain normal review behavior.

The [Rust checks](pre-push.md#behavior-indicators) use bounded static analysis. They recognize selected aliases, literal names and local assignments. Dynamic paths, indirection across functions, unrecognized API calls and unfamiliar wrappers can escape detection. Native code stays subject to the separate compiled-code limits. Git checks only the [documented inputs](pre-push.md#what-gets-checked). An offline scan cannot supply missing required advisory evidence. No decision grants installation authority.

## Maintaining the library

Record the rule ID and reasoning in [the catalog](../src/signals/library.rs). Keep byte signatures in [builtin.yar](../src/signals/builtin.yar) and value tracing in [behavior.rs](../src/signals/behavior.rs). The [guard checks](../src/signals/guards.rs) compare neighboring expressions in the parsed source. Change the library version when shipping revised semantics. Add inert positive and near-miss controls and check both the exact target rule and unrelated warnings. Never run fixture payloads. Compare previous and current results on the same locally verified inputs and preserve the first pass separately from any retest.

```sh
cargo test --locked --offline --all-features
cargo build --locked --offline --all-features
python3 tests/test_threat_library.py
python3 tests/test_remote_workflows.py
python3 tests/test_source_guards.py
python3 tests/test_behavior.py
python3 tests/test_indicator_accuracy.py
```
