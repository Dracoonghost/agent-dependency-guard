<p align="center">
  <img src="docs/assets/adg-logo.png" width="94" height="94" alt="ADG owl guarding a software package">
</p>

<h1 align="center">Agent Dependency Guard</h1>

<p align="center">
  <strong>Check dependencies before your coding agent installs them.</strong><br>
  Review package contents, dependency changes and unexpected Python imports locally.
</p>

<p align="center">
  <a href="#try-the-alpha7-cli"><strong>Try alpha.7 from source</strong></a>
  &nbsp;·&nbsp; <a href="#real-packages-tested-offline">See test results</a>
  &nbsp;·&nbsp; <a href="https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.6/adg-review.html">Download the file reviewer</a>
  &nbsp;·&nbsp; <a href="https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.6/demo.mp4">Watch 18s demo</a>
</p>

## Inside the alpha.7 scanner

[![12 custom YARA-X rules look for patterns such as credential filenames alongside a webhook address. 33 Rust checks inspect behavior such as late charset validation. Both examples prompt review.](docs/assets/detection.svg)](docs/threat-library.md)

ADG runs [12 custom YARA-X rules](src/signals/builtin.yar) and [33 Rust checks](docs/threat-library.md) offline, without running package code. A match prompts review. Missing required evidence still prevents **ALLOW**.

## Real packages tested offline

We compared **13 historical npm archives from five projects** without an advisory feed. The targeted Rust checks flagged **7/7 earlier versions** and **0/7 later versions**. Five later versions still needed review for other reasons.

[![Seven of seven earlier releases had the expected finding. Zero of seven later releases had that same finding. Five later releases still raised other concerns.](docs/assets/history.svg)](docs/validation.md#historical-npm-comparisons)

| Separate tests | Result |
|---|---|
| [Custom YARA-X rules](tests/test_threat_library.py) · paired, inert examples | **12/12** expected matches · **0/12** control alerts |
| [Agent install checks](docs/validation.md#agent-checks) · required advisories unavailable | **15/15** requests stopped |
| [Broader archive replay](docs/validation.md#archive-replay) · npm and Python | **3,089** inputs · 1,467 ALLOW · 824 REVIEW · 798 UNKNOWN |

We used these examples to develop the rules. [See the test methods and limits](docs/validation.md) before drawing conclusions about new packages.

## Try the alpha.7 CLI

Use a trusted checkout on macOS or Linux with [Rust 1.95+](https://rustup.rs/) and a C compiler. The first build may need network access.

```sh
cargo install --path . --locked --features mcp
adg --offline doctor
adg --offline rules list
adg demo
```

**Public downloads still contain alpha.6.** [Install the published CLI](docs/install.md#prebuilt-downloads) or [compare files in your browser](#compare-files-in-your-browser). Those downloads predate the embedded rules, agent hooks and Git protection. The Mac preview lacks Apple Developer ID signing and notarization. Keep Mac protections enabled.

### Check your project

| What changed? | Run in a trusted project |
|---|---|
| Dependency files and pinned versions | `adg check` or `adg ui` |
| Python wheel contents | `adg --offline inspect ./package.whl` |
| npm archive with a trusted digest | [`adg --offline inspect archive.tgz --integrity "$TRUSTED_SRI"`](docs/pre-push.md#inspect-a-file) |
| Protect outgoing Git changes | [Preview Git protection](docs/pre-push.md) with `adg sync --strict` |

### Connect a coding agent

**Codex · Claude Code · Kiro · Cursor · Gemini CLI**

```sh
adg sync --strict          # Preview project-local hooks and Git protection
adg sync --strict --apply  # Apply only after reviewing the proposed changes
```

Restart your client and [verify the integration](docs/agent-setup.md). MCP lets an agent ask about a package. The shell hook can stop recognized install commands. Strict pre-push checks stop on **REVIEW**, **BLOCK** or **UNKNOWN**. Other shells and clients can bypass hooks.

| Decision | Exit | What to do |
|---|---:|---|
| 🟢 **ALLOW** | 0 | Confirm which files and checks the report covered. |
| 🟠 **REVIEW** | 10 | Inspect the flagged behavior. |
| 🔴 **BLOCK** | 11 | Resolve the conflict before proceeding. |
| ⚪ **UNKNOWN** | 12 | Supply missing evidence or inspect unsupported inputs. |

ADG never grants installation permission. Input errors exit with code 2. [Optional public lookups](docs/cli.md#public-lookups) can share package names and versions. An agent client may forward results to its model provider.

### Compare files in your browser

Save [adg-review.html](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.6/adg-review.html), open it locally, drop in a [supported dependency file](docs/coverage.md#standalone-browser-review) and choose **Add previous version**. The page compares six file formats. Use the CLI for package contents and advisories.

<details>
<summary><strong>See how a Python package can claim another package’s import</strong></summary>

The [offline demo](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.6/adg-demo.html) uses fictional packages. Both hashes match. The [example policy](examples/demo.toml) reserves the import for one provider.

![The expected owner demo-sdk passes. A second package adding a file under demo_sdk triggers BLOCK.](docs/assets/ownership.svg)

Run `adg ui --demo` or [reproduce the check with inert wheels](docs/ownership-pilot.md). [Ownership rules](docs/projects.md) express your policy and cannot verify a publisher’s identity.

</details>

[CLI guide](docs/cli.md) · [Coverage](docs/coverage.md) · [Security limits](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [Report a security issue](SECURITY.md#reporting-and-preview-limitations) · [Changelog](CHANGELOG.md) · [Governance](GOVERNANCE.md) · [Apache 2.0](LICENSE)
