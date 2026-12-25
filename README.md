<p align="center">
  <img src="docs/assets/adg-logo.png" width="94" height="94" alt="ADG owl guarding a software package">
</p>

<h1 align="center">Agent Dependency Guard</h1>

<p align="center">
  <strong>Check dependencies before your coding agent installs them.</strong><br>
  Review package contents, dependency changes and unexpected Python imports locally.
</p>

<p align="center">
  <a href="#try-adg-offline"><strong>Try ADG offline</strong></a>
  &nbsp;·&nbsp; <a href="#connect-a-coding-agent">Protect a project</a>
  &nbsp;·&nbsp; <a href="#real-packages-tested-offline">See test results</a>
  &nbsp;·&nbsp; <a href="https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.8/demo.mp4">Watch the demo</a>
</p>

## Try ADG offline

**No install required** to [compare dependency files in your browser](#compare-files-in-your-browser). For source, package contents and agent hooks, use the CLI.

**[Download alpha.8](https://github.com/Dracoonghost/agent-dependency-guard/releases/tag/v0.2.0-alpha.8)** for Apple silicon or Linux x64 and [verify the ZIP](docs/install.md#verify-and-install). To build this checkout on macOS or Linux, use [Rust 1.95+](https://rustup.rs/) and a C compiler. Cargo may download dependencies during the build.

```sh
cargo install --path . --locked --features mcp
adg doctor
adg demo
```

Expect **ALLOW → BLOCK → ALLOW**. The middle example shows a fictional package claiming a protected Python import. Nothing gets installed by the demo.

### Check your project

From the directory containing your dependency files, run **`adg`** to discover inputs, **`adg check`** to review them or **`adg ui`** for a browser report. Discovery looks at one directory. Choose each service separately in a monorepo.

| Decision | Check exit | What to do |
|---|---:|---|
| 🔴 **BLOCK** | 11 | Stop and resolve the blocking finding. |
| ⚪ **UNKNOWN** | 12 | Follow the missing evidence or coverage instructions. |
| 🟠 **REVIEW** | 10 | Investigate the flagged behavior. |
| 🟢 **ALLOW** | 0 | Confirm the checks covered what you expected. |

The strongest decision wins. Invalid input can exit 2. Use `adg check` for automation. **Saving an HTML report can succeed even when a dependency is blocked.** ADG never grants installation permission.

[Check an npm archive or Python wheel](docs/cli.md) · [Read the evidence](docs/cli.md#read-the-assessment) · [Troubleshoot missing results](docs/install.md#when-a-check-is-incomplete)

### Connect a coding agent

**Codex · Claude Code · Kiro · Cursor · Gemini CLI**

In a trusted Git root, choose a client and preview the files before applying.

```sh
adg sync codex --strict
adg sync codex --strict --apply
adg sync codex --strict --verify
```

The last command checks the generated files and private cache directory without making changes. Restart the client and [verify the hook](docs/agent-setup.md#verify-the-hook-without-installing-anything). To undo this example, run `adg sync codex --strict --remove --apply`. Use `adg sync --git-only --strict` to preview Git protection alone.

Recognized installs and strict pushes stop on **BLOCK**, **UNKNOWN** or **REVIEW**. Other commands and clients can bypass hooks. [Public lookups](docs/cli.md#public-lookups) can share names and versions. An agent may forward results to its model provider. Keep [Mac protections enabled](docs/install.md). The Mac preview lacks Developer ID signing and notarization.

## Inside the scanner

[![12 custom YARA-X rules look for patterns such as credential filenames alongside a webhook address. 33 Rust checks inspect behavior such as late charset validation. Both examples prompt review.](docs/assets/detection.svg)](docs/threat-library.md)

ADG runs [12 custom YARA-X rules](src/signals/builtin.yar) and [33 Rust checks](docs/threat-library.md) offline, without running package code. A match prompts review. Missing required evidence still prevents **ALLOW**.

## Real packages tested offline

We compared **13 historical npm archives from five projects** without an advisory feed. The targeted Rust checks flagged **7/7 earlier versions** and **0/7 later versions**. Five later versions still needed review for other reasons.

[![Seven of seven earlier releases had the expected finding. Zero of seven later releases had that same finding. Five later releases still raised other concerns.](docs/assets/history.svg)](docs/validation.md#historical-npm-comparisons)

| Separate tests | Result |
|---|---|
| [Custom YARA-X rules](tests/test_threat_library.py) · paired, inert examples | **12/12** expected matches · **0/12** control alerts |
| [Agent install checks](docs/validation.md#agent-checks) · required advisories unavailable | **15/15** requests stopped |
| [Broader archive replay](docs/validation.md#archive-replay) · npm and Python | **3,089** inputs · 1,467 ALLOW · 882 REVIEW · 740 UNKNOWN |

We used these examples to develop the rules. [See the test methods and limits](docs/validation.md) before drawing conclusions about new packages.

### Compare files in your browser

Save [adg-review.html](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.8/adg-review.html), open it locally, drop in a [supported dependency file](docs/coverage.md#standalone-browser-review) and choose **Add previous version**. The page compares six file formats. Use the CLI for package contents and advisories.

<details>
<summary><strong>See how a Python package can claim another package’s import</strong></summary>

The [offline demo](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.8/adg-demo.html) uses fictional packages. Both hashes match. The [example policy](examples/demo.toml) reserves the import for one provider.

![The expected owner demo-sdk passes. A second package adding a file under demo_sdk triggers BLOCK.](docs/assets/ownership.svg)

Run `adg ui --demo` or [reproduce the check with inert wheels](docs/ownership-pilot.md). [Ownership rules](docs/projects.md) express your policy and cannot verify a publisher’s identity.

</details>

[CLI guide](docs/cli.md) · [Coverage](docs/coverage.md) · [Security limits](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [Report a security issue](SECURITY.md#reporting-and-preview-limitations) · [Changelog](CHANGELOG.md) · [Governance](GOVERNANCE.md) · [Apache 2.0](LICENSE)
