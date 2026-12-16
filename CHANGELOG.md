# Changelog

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
