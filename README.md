# Agent Dependency Guard

**See what a coding agent is about to install.** Agent Dependency Guard (ADG) reads Python wheels before installation, identifies which packages supply each import and flags conflicts with your ownership policy. It also inventories supported project files and checks locked versions against advisory data.

[Download the interactive demo](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.5/adg-demo.html) · [Watch the 18-second walkthrough](docs/assets/demo.mp4) · [Get the CLI](https://github.com/Dracoonghost/agent-dependency-guard/releases/tag/v0.2.0-alpha.5) · [Supported files](docs/coverage.md)

![ADG flags demo-helper because it puts helper.py under demo_sdk, an import reserved for demo-sdk.](docs/assets/ownership.svg)

Your app depends on `demo-helper`. Inside that package, ADG finds `demo_sdk/helper.py`. Only `demo-sdk` is allowed to supply that import under the example policy. ADG reports **BLOCK** even when no advisory identifies the conflict.

> **Testing prerelease · v0.2.0-alpha.5**
> ADG reports findings and exits with a status code. It does not intercept pip or grant permission to install. Scans are offline by default.

## Quickstart

### Try the report without installing anything

Download [adg-demo.html](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.5/adg-demo.html) and open the saved file in your browser. The example contains only fictional data. It cannot read your project.

1. Under **Review input**, the **Unexpected provider** case opens with **BLOCK**. Look for `import.reserved`.
2. Search the inventory for `demo-helper`. You should see one of the two dependencies.
3. Switch to **Expected owner** and then **Shared namespace**. Both show **ALLOW**. The first matches the owner, and the second explicitly permits sharing.

### Install the CLI on macOS or Linux

With [Rust and Cargo](https://rustup.rs/) 1.94 or newer, paste this into Terminal. Cargo builds the tagged source locally. The first build needs internet access.

```sh
cargo install --git https://github.com/Dracoonghost/agent-dependency-guard.git --tag v0.2.0-alpha.5 --locked --features mcp agent-dependency-guard
```

[Prebuilt downloads and checksums](docs/install.md#prebuilt-downloads) are available for Apple silicon and Linux x86-64. The Mac binary lacks Apple Developer ID signing and notarization. If macOS blocks it, keep protections enabled and use the Cargo command above.

### Check your installation

```sh
adg --version
adg doctor
adg demo
adg ui --demo
```

Expect version `0.2.0-alpha.5`, a **PASS** from the offline self-test and **ALLOW → BLOCK → ALLOW** in the terminal. The last command opens the browser example. The demo succeeds when it detects the intentional conflict.

### Review your own project

Open Terminal in the folder containing your manifest or lockfile.

```sh
adg init
adg ui
```

`adg init` lists recognized files and suggests commands. `adg ui` creates a searchable, local HTML snapshot. Choose the file under **Review input**. Rerun after edits. Reports may contain private dependency names.

| What you want to check | Command | What to look for |
|---|---|---|
| Python declarations | `adg scan .` | Packages, constraints and missing evidence |
| Local Python wheels | `adg inspect ./wheels/*.whl --json` | File collisions, ownership and RECORD checks |
| A lockfile from another ecosystem | `adg audit package-lock.json` | Listed versions and available advisory evidence |
| Changes in a trusted Git checkout | `adg diff` | Differences from HEAD for the selected Python input |
| Agent setup | `adg connect codex --audit Cargo.lock` | Read-only MCP configuration printed to the terminal |

Use your own supported filename with `audit` or `connect`. For Claude Code, Cursor or Gemini CLI, substitute `claude`, `cursor` or `gemini` for `codex`. [MCP setup](docs/cli.md#read-only-mcp) covers Python review locks and client settings.

**Why does my first project scan say UNKNOWN?** Required advisory evidence is often missing offline. A manifest also cannot show which files a wheel contains. Read the findings to see which checks need more information. The browser export can succeed even when a report contains a block.

## Understand the result

| Scan exit | Decision | Next step |
|---:|---|---|
| 0 | **ALLOW** | Check the report scope and coverage before relying on the result. |
| 10 | **REVIEW** | Investigate the finding and verify the expected package. |
| 11 | **BLOCK** | Stop the managed workflow and resolve the conflict. |
| 12 | **UNKNOWN** | Supply missing evidence or address unsupported input. |
| 2 | **Input error** | Check command arguments, policy and file access. |

For CI, require a valid report, the intended scope and a zero scan exit code. Every scan report sets `install_authorized` to `false`. A passing result cannot establish that code is harmless.

## Go further

- **Match a project to local wheels.** Run `adg scan . --wheelhouse ./wheels --json` for a supported Python manifest. Use `adg plan review.json --json` with an [ADG lock](docs/targets.md) to trace parents, version constraints, extras and supported markers. See [project review and offline resolution](docs/projects.md).
- **Protect an import.** Copy the [default policy](examples/default.toml), add an owner and select the trusted file with `--policy`. The sample reservations express policy choices. They do not prove publisher identity.
- **Check public packages.** [Public lookups](docs/cli.md#public-lookups) send package information to OSV and can fetch Python artifacts from PyPI. Keep private inputs offline. ADG requires no account or API key.
- **Check coverage.** Python artifact review supports selected pure wheels with numeric versions. Other [supported ecosystems](docs/coverage.md) get inventory and advisory checks only. Read the [validation results](docs/validation.md) and [security boundaries](SECURITY.md) before deployment.

## Give feedback

For a reproducible issue, include the output of `adg --version`, your OS and architecture, the command, the expected result and what happened. Use a fictional input and remove local paths, secrets and private package names. [Report sensitive issues privately](SECURITY.md#reporting-and-preview-limitations).

[CLI reference](docs/cli.md) · [Contribute](CONTRIBUTING.md) · [Identity proposals](registry/pypi/README.md) · [Review rules](rules/README.md) · [Changelog](CHANGELOG.md) · [Governance](GOVERNANCE.md) · [Apache 2.0 license](LICENSE)
