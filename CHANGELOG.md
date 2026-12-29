# Changelog

## Unreleased

- Ask the person instead of refusing when a check is unfinished. **This loosens a default.** In Claude Code's `default`, `acceptEdits`, `plan` and `auto` modes, the hook now answers with a permission question and its reason for an install it cannot check, for an unconfirmed `npx` or `uv run` tool, and for an exact version with missing or old evidence and nothing found. Earlier versions refused all three. BLOCK and REVIEW results, evidence that is present but invalid, unreadable requests and `--hold` still refuse. So do Claude Code's `dontAsk` and `bypassPermissions` modes and every other client.
- Reword the hook's refusals. Each one now names the next step, such as the exact version form that ADG can check.
- Parse agent shell commands instead of matching words. Let commit messages, searches and printed text mention an installer. Keep the stop for anything ADG cannot parse.
- Let `npx`, `npm exec --`, `pnpm exec` and `uv run` start tools that are already installed in the project. Stop them when they could download a package.
- Score the install hook in CI on 67 commands that coding agents run. It now stops 0 of 18 harmless commands, down from 8. It still stops all 27 ordinary and lockfile installs in the list.
- Add 120 packages to that score: the 80 most downloaded npm and PyPI packages, 20 invented names and 20 packages that OSV records as malicious. The hook still stops all 80 popular installs. It stops the other 40 and names 12 of the 20 malicious ones as malware when OSV's answer is in the cache.

## 0.2.0-alpha.8 · Guided offline review and setup verification

- Guide the first offline check, show what remains unchecked and explain how to verify or undo agent and Git setup.
- Check generated hook files and cache setup with `adg setup --verify` or `adg sync --verify`. The read-only check exits 2 on missing or conflicting configuration.
- Show the overall decision in browser snapshots. Navigate between flagged inputs, filter findings and distinguish local inspection, advisory evidence and YARA-X coverage.
- Accept independently trusted npm archive integrity values in `check` and `ui` through the existing inspection path. Preserve offline defaults, decision precedence and exit codes.
- Extend bounded offline inspection of large npm sources and retain review evidence at syntax limits. Incomplete inspection still returns UNKNOWN unless a blocking finding takes precedence.

## 0.2.0-alpha.7 · Package detection and agent install review

- Add seven JavaScript and TypeScript checks for property traversal, query updates, byte limits, stream handling, repeated input scans and task runners. Library 1.4.0 contains 33 Rust indicators and 12 embedded YARA-X signatures.
- Report omitted source locations in `findings_truncated`, including when the source limit is reached before the report-wide limit.
- Refresh YARA-X to 1.25.0, Wasmtime to 48.0.12 and the MCP SDK to 3.16.0. Limit the SDK to the local server and standard input/output transport. Use time for date parsing. The minimum Rust version is now 1.95.
- Add paired offline regression checks for all 12 embedded signatures.
- Verify third-party notices against locked dependency archives and pinned upstream license texts. Stop packaging on incomplete attribution and remove local build paths from distribution builds.

- Flag selected JavaScript and TypeScript property updates and repeated blob type reads in header construction. Keep the primary agent denial reason and show up to three additional source findings.
- Review repository API operations that target workflow files. Keep isolated DNS documentation matches visible separately in standalone source reports.
- Add an offline threat library with `adg rules list`, versioned scan results, seven more YARA-X signatures and five new Rust source checks for sensitive output and file changes.
- Trace selected outbound data and downloaded programs across local assignments. Review startup writes, browser network hooks, fixed mail copies and inline npm commands.
- Flag added runtime dependencies in Git comparisons of stable npm patch releases.
- Report local findings and advisory availability separately. Score supported CVSS vectors in cached records and preserve required evidence checks.
- Inspect supported source and package bytes with embedded YARA-X signatures and check selected argument flows and npm install behavior.
- Add operator-only npm archive import for exact pins. Agent checks verify locally supplied archives without running their contents.

- Identify native initialization declarations and Windows TLS callbacks. Check WebAssembly start references and flag direct instantiation calls in JavaScript and TypeScript. These static observations never clear compiled-code gaps.
- Count native import references, including Windows delay imports, and flag selected API categories. Report WebAssembly memory limits, entry exports and function counts. Compiled packages retain their inspection gaps.
- Inspect additional npm archive members, including icons, Protobuf declarations and documentation. Report native header permissions, WebAssembly start and import indicators, and embedded lockfile evidence. Compiled behavior remains UNKNOWN.
- Inspect densely formatted JavaScript in bounded chunks, cover more TypeScript declarations and review simple build recipes. Report binary signatures and WebAssembly import counts while retaining incomplete coverage for compiled behavior.
- Check common npm metadata and older type-package layouts offline. Review extensionless Node.js commands and tool configuration that can select modules. Improve TypeScript declaration parsing and identify the reason for incomplete source inspection.
- Retain verified wheel findings for dotted distribution names and literal template directories. Keep these layouts ineligible for staging.
- Distinguish credential, shell and decoder operations from labels and help text. Cover more HTTP clients, direct imports and native loaders. Ignore empty lifecycle commands and indented path lines in Python startup files.
- Keep indicators visible on incomplete npm archives and verified wheels with unsupported data destinations. Preserve the incomplete decision and the existing inspection limits.
- Preserve hard findings alongside incomplete evidence. Check npm registry identity, optional and peer pins, archive layouts, and Python source encodings.
- Tighten Unix setup and cache permissions, recognize additional indirect install requests and stop both push modes when Git input budgets are exhausted.

- Review Python, JavaScript and TypeScript syntax for static indicators. Include source findings in wheel, CLI, MCP and hook decisions.
- Review npm lifecycle scripts, sources and lock metadata. Require a trusted digest before opening a local npm tarball.
- Add `adg sync`, `adg head` and `adg pre-push` for project setup and offline Git object review. Strict mode stops pushes on incomplete evidence and review findings.

- Review a new exact package on each read-only MCP call or with `adg request`.
- Preview, create and remove project-local MCP and hook files for five client formats. No existing configuration is overwritten.
- Stop recognized shell installs on missing evidence, a policy violation or a review finding. Optional hold mode stops all recognized direct installs.
- Add an operator veto to experimental staging and a separately gated disposable Linux handoff. Both stay outside the standard CLI build.

## 0.2.0-alpha.6 · Review real dependency files

- Open adg-review.html locally and select one of six dependency files. Compare changes against a previous version, inspect review notes and export a JSON report. No installation or network required.
- Run adg check to review supported inputs together in a single directory. Both check and ui accept a pure wheel directly or one Python manifest with --wheelhouse.
- Flag names resembling configured SDK owners in supported Python declarations before wheel bytes are available. These spelling findings require review. They do not establish package identity.
- Preserve UNKNOWN for incomplete inputs and missing evidence. Existing authorization, policy reservations and installer behavior are unchanged.

## 0.2.0-alpha.5 · Manual testing release

- Try the three ownership cases from a standalone, offline HTML demo without installing the CLI.
- Download a single flat ZIP for Apple silicon or Linux x86-64 with published SHA-256 checksums. The Mac build has no Developer ID signature or notarization.
- Install the tagged source with Cargo and follow the README checks for your first local report.
- Scanner behavior and policy defaults are unchanged from alpha.4.

## 0.2.0-alpha.4 · Installation and browser preview

- Build from Git in one Cargo command. Unpack a CI preview only once.
- Open a private, searchable offline report with adg ui. Export a standalone HTML snapshot or try a fictional example.
- Add a separate macOS release gate for Developer ID signing, notarization and Gatekeeper assessment. The preview remains unsigned.

## 0.2.0-alpha.3 · Developer preview

- Package the tested CLI with an offline installer for macOS arm64 and Linux x86-64.
- Read pnpm v9, Yarn Classic, RubyGems, Gradle and Maven JSON dependency inputs.
- Generate read-only MCP settings for four clients and support fixed advisory inventories.
- Test public OSV queries using fixed examples and Linux guest isolation using synthetic wheels.

## 0.2.0-alpha.2 · Workspace preview

- Run adg without arguments for offline project discovery and suggested commands.
- List versions and optionally query OSV for npm, Cargo, Go, Composer and NuGet inputs.
- Add an opt-in Unix staging experiment for verified, inactive Python files with short-lived, single-use receipts.

## 0.2.0-alpha.1 · Project review preview

- Discover supported Python project inputs with adg scan . and compare declarations or locked wheel hashes with adg diff.
- Check local wheel inventories against supported uv and Poetry lock records.
- Add an opt-in, offline pip dry run for numeric requirements with independent graph checks.
- Accept binary/octet-stream for hash-verified PyPI wheel responses and test live evidence against an offline replay.

## 0.1.0-alpha.4 · First public scanner preview

- Review pure Python wheels, reserved imports and shared namespaces with a local Rust CLI.
- Compare SHA-256 digests and dependency constraints against a supplied lock.
- Evaluate selected extras, common Python version conditions and platform comparisons.
- Run offline demonstrations, validate community identity proposals and opt into review-only rules.
- Offer a fixed, read-only MCP snapshot with the mcp feature.

The preview does not install software, verify all publisher identities or enforce a sandbox. See [security boundaries](SECURITY.md).
