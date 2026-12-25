# What the preview has been tested against

## Alpha.8 release checks

The macOS arm64 CLI ran on Apple silicon. The Linux x64 CLI ran under local emulation on Debian 12. Each installed ZIP passed 230 applicable tests across 24 modules in the final run. The binaries omit experimental staging, so 12 staging tests were excluded. Both builds reproduced the 15 historical inspections and hook denials described below. The local Mac run also passed 48 Rust tests.

Under concurrent build load, two Linux checks saw less detailed parser evidence than expected. Both returned UNKNOWN without authorizing installation. The full suite passed in isolation with the same limits. There was no hosted CI or native Linux run for this release.

## Historical npm comparisons

**Alpha.7 source preview · threat library 1.4.0 · 21 December 2026**

We selected seven changes from maintainer release histories across five npm projects, including five security changes and two hardening comparisons. We checked cached registry signatures, integrity values and archive digests, then scanned the archives offline without installing or executing their code. No advisory results were supplied to the scanner.

| npm package | Earlier | Later | Expected Rust finding on the earlier release | Other review on the later release |
|---|---|---|---|---|
| axios | 1.15.2 | 1.20.0 | `source.indexed-traversal` | Lifecycle and compact source |
| body-parser | 1.20.5 | 1.20.8 | `source.byte-limit` | Late charset validation |
| body-parser | 1.20.8 | 1.20.9 | `source.late-charset` | None |
| mquery | 6.0.0 | 6.0.1 | `source.query-operator` | None |
| postcss-selector-parser | 6.1.4 | 6.1.6 | `source.index-filter` and `source.list-rescan` | Lifecycle |
| postcss-selector-parser | 7.1.7 | 7.2.1 | `source.index-filter` | Lifecycle |
| @metaharness/darwin | 0.12.1 | 0.13.0 | `source.typed-task` | Credential and network operations |

The unit of scoring is the pair. The earlier releases triggered the target checks in all seven pairs. The later releases triggered none of those same checks. Five later releases still required review. The two body-parser pairs share 1.20.8, so these seven comparisons use 13 distinct archives. Version gaps can include other changes.

These are retrospective regression tests. We saw the examples while developing the rules, including a missed charset check that we fixed. The checks identify [source patterns](threat-library.md#input-handling-and-task-runners). They cannot confirm exploitability, identify a CVE or establish a general detection or false positive rate. None of the 13 historical archives matched a YARA-X signature.

## Custom YARA-X rules

We checked every [embedded signature](../src/signals/builtin.yar) against one inert marker combination and a paired control missing one required element. The test asserts the exact finding, completed signature coverage and overall decision. All 12 examples prompted REVIEW. All 12 controls returned ALLOW. These are synthetic checks of the signatures themselves. The [incident references](threat-library.md#incident-research) explain what inspired them.

To reproduce the signature checks on a trusted checkout with Python 3 and Rust 1.95 or newer, run the following.

```sh
cargo build --locked --features mcp
python3 tests/test_threat_library.py ThreatLibrary.test_every_embedded_signature_with_a_paired_control
```

## Agent checks

We replayed the 13 archives above plus body-parser 2.3.0 and 2.4.0 as exact npm requests through the Codex shell hook. The test supplied verified archives and withheld required advisory evidence. All 15 requests returned UNKNOWN and the hook denied all 15. This measures enforcement of the evidence requirement. Local inspection separately allowed 15 inert replacements using the same package names and versions.

## Archive replay

The local regression set contained 2,848 npm archives and 241 Python inputs, including 202 wheels rebuilt from cached file inventories and 39 original wheels. We used the same input digests for each run. Alpha.7 recorded 1,467 ALLOW, 824 REVIEW and 798 UNKNOWN. Alpha.8 recorded **1,467 ALLOW, 882 REVIEW and 740 UNKNOWN** across the same inputs, including 499 incomplete npm archives and 241 incomplete Python inputs. Improvements in bounded source inspection moved 58 inputs to REVIEW. No extra inputs received ALLOW. The sample comes from available caches and includes unlabeled inputs. It cannot estimate the prevalence of malicious packages or real-world accuracy.

## Earlier alpha.6 checks

Results for [99671cf](https://github.com/Dracoonghost/agent-dependency-guard/commit/99671cf54849f7fc8f345acfc3fd59e815953936) on 14 December 2026. Treat these as compatibility measurements. No independent production security audit has been completed.

## Can ADG read real inputs?

- **Public projects.** The [hosted run](https://github.com/Dracoonghost/agent-dependency-guard/actions/runs/49250682609/job/151519671609) requested 152 public root pyproject.toml files. It produced 140 offline reports, all UNKNOWN. Twelve files were unavailable. A report can include unsupported declarations. This measures the ability to return a bounded result, not completeness of extraction. We did not install the projects or judge their safety.
- **Distribution inventories.** From one local uv cache, we selected one py3-none-any build per project in reverse filename order, limited to readable RECORD inventories up to 12 MB of member data. We repacked the listed bytes as stored ZIP entries and scanned each in isolation with examples/demo.toml. Of 216 projects, 201 returned ALLOW within that inventory policy and 15 returned UNKNOWN for unsupported or invalid input. The policy disables advisories. Repacking changes ZIP metadata, so these results cannot describe original archive acceptance. See the [original wheel sample](compatibility.md) separately.

To repeat the live manifest check, build with Cargo and run `python3 tests/live_projects.py`. It downloads only the public files named in that script and logs SHA-256 values. Branch heads can change. Never add private repositories to this list.

## Does the ownership rule identify the expected provider?

Run `python3 tests/test_accuracy.py` after `cargo build --locked`. The same 25 synthetic modules occur at the wheel root or under relocated purelib, once with the declared owner and once with a different provider.

| Expected | ALLOW | BLOCK | Other |
|---|---:|---:|---:|
| Declared owner | 50 | 0 | 0 |
| Unexpected provider | 0 | 50 | 0 |

There were zero false blocks in 50 controls and zero missed blocks in 50 violations. The cases share a generator and exercise one rule. Real-world error rates, advisory recall and detection of malicious code remain unmeasured.

For a separate comparison of installation results and policy decisions on inert local wheels, see the [offline ownership comparison](ownership-pilot.md).

## Agent clients

| Client | Verified locally |
|---|---|
| Codex | Its app server discovered the MCP tool and called get_policy_decision for a synthetic Gradle lock. The response was UNKNOWN with installation authorization false. |
| Claude Code | Its MCP health check reported Connected using the generated local configuration. |
| Cursor | The generated command passed the stdio handshake and tool call in tests/test_connect.py. The Cursor application itself remains unverified. |

All checks used temporary settings. Restart the MCP server after changing the reviewed input.

## Review before production

An independent reviewer should record the reviewed commit, environment, scope, findings and remaining risk. Review [trust boundaries](../SECURITY.md), archive limits and path handling, policy and evidence provenance, the optional network path, report confidentiality, MCP permissions and installer integrity. Verify that incomplete inputs keep their uncertainty and that the distributed build excludes staging. File sensitive findings privately. Keep production enforcement separate from this preview.
