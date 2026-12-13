# Contributing a review rule

Start with [example.toml](example.toml). Copy it outside this directory, keep one rule and edit the fields. A pack is a UTF-8 TOML file of at most 64 KiB, with schema_version 1 and 1 to 64 [[rules]] tables. Unknown fields fail validation.

| Field | Requirement |
|---|---|
| id | Unique ADG-PY-NNN identifier within the pack, with three decimal digits. Keep the ID stable across edits. |
| scope | pypi, the only supported ecosystem |
| predicate | distribution, import_prefix or installed_path |
| value | A literal selector, up to 256 ASCII bytes |
| confidence | low, medium or high, indicating the contributor's assessment of the match |
| rationale and remedy | Separate nonempty strings up to 256 bytes each, with no control characters |
| positive and negative | Literal candidate values expected to match and not match the selector respectively |

Distribution compares a normalized distribution name exactly. Import prefix compares a dotted Python identifier or a descendant separated by a dot. For example, demo_sdk matches demo_sdk.client but does not match demo_sdk_tools. Installed path compares an exact, case-sensitive, forward-slash path after wheel relocation, excluding dist-info. Use only letters, digits, underscore, hyphen, plus and dots inside path segments. No wildcards, network references, executable actions or regular expressions.

## Validate and use

From the repository root, with the compiled adg binary on your path, run the commands below. Use a new directory for the optional synthetic wheel demonstration.

```sh
adg rules validate rules/example.toml
mkdir -p target
python3 examples/fixtures.py target/rule-demo
adg --policy examples/demo.toml --rules rules/example.toml inspect target/rule-demo/demo_sdk*.whl
```

The validation runs six selector examples and exits 0. The inspection adds a REVIEW for ADG-PY-001 and exits 10. The synthetic demo policy disables advisory requirements. Use the normal policy for real reviews.

Each pack is loaded only with an explicit --rules argument. Its content is included in the policy digest. The only possible effect on a successful scan is to request review. Missing evidence and built-in blocks keep precedence. Validation checks matching behavior, not whether the recommendation is accurate. Reports use fixed remediation text and include the matching rule ID. Contributor-authored prose is for human review only.

To submit a new pack, add one .toml file in rules/, explain the risk and likely false positives, and provide an independent reference. Include both examples. Changes require review under [governance](../GOVERNANCE.md). Never include private names, secrets or malware.
