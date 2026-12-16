# What the preview has been tested against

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
