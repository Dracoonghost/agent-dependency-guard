<p align="center">
  <img src="docs/assets/adg-logo.png" width="112" height="112" alt="ADG owl guarding a software package">
</p>

<h1 align="center">Agent Dependency Guard</h1>

<p align="center">
  <strong>Review dependency changes from AI coding agents before installation.</strong><br>
  ADG compares lockfiles, checks for known vulnerabilities and flags unexpected Python import providers.
</p>

<p align="center">
  <a href="https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.6/adg-review.html"><strong>Download the offline reviewer</strong></a>
  &nbsp;·&nbsp; <a href="#install-the-cli">Install the CLI</a>
  &nbsp;·&nbsp; <a href="#connect-a-coding-agent">Connect an agent</a>
  &nbsp;·&nbsp; <a href="https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.6/demo.mp4">Watch the 18-second walkthrough</a>
</p>

<p align="center">
  <a href="https://github.com/Dracoonghost/agent-dependency-guard/releases/tag/v0.2.0-alpha.6">v0.2.0-alpha.6</a>
  &nbsp;·&nbsp; <a href="LICENSE">Apache 2.0</a>
  &nbsp;·&nbsp; Offline by default &nbsp;·&nbsp; No account or API key
</p>

## Why check before installing?

A coding agent can add one dependency and pull in several more. One of those packages could put files inside a Python library you trust, even if none of your `import` lines change.

A hash tells you whether the downloaded file matches the one you pinned. An advisory lookup tells you about known issues with that version. **ADG also asks whether that package is allowed to put code there.**

ADG inspects a supported Python package archive (a *wheel*) without running its code. If a package violates your ownership policy, the report identifies the unexpected provider, the file it ships and the expected owner. With an [ADG lock](docs/targets.md), you can trace the dependency back to the package that introduced it.

> In a [reproducible offline test](docs/ownership-pilot.md), both packages matched their pinned hashes. ADG flagged the conflict only when the ownership rule was enabled. The test uses inert packages and simulated advisory data.

## Start with your project

| What you want to know | Where to start |
|---|---|
| What did my agent change? | [Compare two dependency files](#compare-files-in-your-browser) locally. Review added packages, changed versions and recorded hashes. |
| What would a Python package put in my environment? | [Inspect the wheels](#check-your-project) for unexpected imports, overlapping files and hash mismatches. |
| Which versions need investigation? | [Check a lockfile](docs/coverage.md) against cached advisories or explicitly request public lookups. |
| Can my agent explain the findings? | [Share a read-only report over MCP](#connect-a-coding-agent) and ask which dependency needs attention. |

ADG reports a decision. You control installation. The current release does not intercept package managers or automatically approve installs.

## Compare files in your browser

1. Save [adg-review.html](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.6/adg-review.html) and open it in your browser.
2. Drop in the current file. Choose **Add previous version** and select the same filename from an earlier checkout.
3. Review the changes. Choose **Save JSON report** to keep a copy.

The page supports `requirements.txt`, `package.json`, `package-lock.json`, `go.sum`, `composer.lock` and `packages.lock.json`. It compares [selected fields](docs/coverage.md#standalone-browser-review) locally. Use the CLI for wheel inspection and advisory checks.

## Install the CLI

On macOS or Linux with [Rust and Cargo](https://rustup.rs/) 1.94 or newer, build the tagged prerelease. The first build needs internet access.

```sh
cargo install --git https://github.com/Dracoonghost/agent-dependency-guard.git --tag v0.2.0-alpha.6 --locked --features mcp agent-dependency-guard
```

Run `adg --version` and `adg doctor`. Look for `0.2.0-alpha.6` and a **PASS** from the offline self-test.

[Prebuilt ZIPs and checksums](docs/install.md#prebuilt-downloads) are available for Apple silicon and Linux x86-64. The Mac binary lacks Apple Developer ID signing and notarization. If macOS blocks it, keep protections enabled and use Cargo.

## Check your project

Run these commands in the directory containing your dependency files. For a monorepo, run them in each service directory.

```sh
adg check
adg ui
```

The terminal lists the files it reviewed. The browser lets you switch between them under **Review input**. Rerun after edits to refresh the snapshot.

<details>
<summary><strong>Choose a more specific check</strong></summary>

| Task | Command |
|---|---|
| Discover files without scanning | `adg init` |
| Match a Python manifest to local wheels | `adg check requirements.txt --wheelhouse ./wheels` |
| Inspect wheel files together | `adg inspect ./wheels/*.whl --json` |
| Verify a Python dependency graph and pinned hashes | `adg plan review.json --json` |
| Review versions in an npm lockfile | `adg audit package-lock.json` |
| Compare a Python manifest with Git HEAD in a trusted checkout | `adg diff` |

</details>

**Python** · ADG checks import ownership in [supported pure Python wheels](docs/projects.md). The [default policy](examples/default.toml) reserves `openai` and `anthropic` for the packages of the same name. To protect your own imports, copy the policy, add your owners and pass the trusted file to `adg inspect`, `adg scan` or `adg plan` using `--policy`. These rules express your expectations. They do not verify publisher identity.

**Other ecosystems** · For JavaScript, JVM, Ruby, Rust, Go, PHP and .NET projects, ADG lists locked versions and checks available advisory evidence. See [supported formats and limits](docs/coverage.md).

## Connect a coding agent

Give Codex, Claude Code, Cursor or Gemini CLI a read-only snapshot of one lockfile through the Model Context Protocol (MCP). In a trusted project, run the command that matches your client and input.

```sh
adg connect codex --audit Cargo.lock
adg connect claude --audit package-lock.json
adg connect cursor --audit pnpm-lock.yaml
adg connect gemini --audit gradle.lockfile
```

For a Python review, use `--lock review.json` in place of `--audit FILE`. The command prints configuration. Review it, add the ADG entry to your [client settings](docs/cli.md#read-only-mcp) and restart the client. Try this request in the agent.

> Call `get_policy_decision`. Explain the finding, what evidence is missing and what I should review before installing anything.

The server reads the selected input at startup. Restart it after changing the file. Your client may send package names and results to its model provider.

## Read a decision

<img align="right" src="docs/assets/adg-mascot.png" width="130" height="130" alt="The ADG owl inspecting a package">

**Why did my first scan return UNKNOWN?** A manifest alone cannot show the files a package ships. An offline scan may also lack fresh advisory data. Check the reported reason and supply the missing evidence.

[Optional public lookups](docs/cli.md#public-lookups) send package details to OSV and may fetch Python artifacts from PyPI. Keep private names and reports local.

<br clear="right">

| Scan result | Exit | Next step |
|---|---:|---|
| **ALLOW** | 0 | Confirm the report covers the intended inputs and checks. |
| **REVIEW** | 10 | Investigate the finding before proceeding. |
| **BLOCK** | 11 | Stop and resolve the conflict. |
| **UNKNOWN** | 12 | Supply missing evidence or address unsupported input. |
| Input error | 2 | Check arguments, policy and file access. |

In CI, require a valid report, the intended scope and a zero **scan** exit code. HTML export only confirms that the file was written. Scan reports set `install_authorized` to `false`. Read the [security boundaries](SECURITY.md) before relying on a result.

## See an ownership conflict

```sh
adg demo
adg ui --demo
```

The offline example uses fictional packages. `sample-app` depends on `demo-helper`, which includes a file under `demo_sdk`. The [example policy](examples/demo.toml) reserves that import for `demo-sdk`.

![The expected owner demo-sdk supplies demo_sdk/__init__.py and passes. The dependency demo-helper supplies demo_sdk/helper.py and triggers BLOCK.](docs/assets/ownership.svg)

The final case shows two packages sharing a namespace under an explicit rule. All three checks run without installing packages. You can also [open the interactive example](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.6/adg-demo.html) in your browser.

<details>
<summary><strong>Reproduce the block with actual wheel files</strong></summary>

From a trusted ADG source checkout with Python 3, generate inert wheels in a new temporary directory. The example policy turns off advisory lookups for these fixtures only.

```sh
wheels="$(mktemp -d)"
python3 examples/fixtures.py "$wheels"
adg --policy examples/demo.toml plan "$wheels/review.json"
```

Expect exit `11`. The report traces the dependency and explains the conflict.

```text
sample-app==1.0 -> demo-helper==1.0
[import.reserved] demo-helper — demo_sdk.helper reserved for demo-sdk
```

Compare that result with the expected owner by itself. This separate check should exit `0`.

```sh
adg --policy examples/demo.toml inspect "$wheels/demo_sdk-1.0-py3-none-any.whl"
```

To see **REVIEW** (exit `10`), enable the [example rule pack](rules/example.toml) on that same wheel. The rule asks a person to check the protected import even when its owner matches.

```sh
adg --policy examples/demo.toml --rules rules/example.toml inspect "$wheels/demo_sdk-1.0-py3-none-any.whl"
```

</details>

## Help improve ADG

[Contribute a test or mapping](CONTRIBUTING.md), [propose an import owner](registry/pypi/README.md) or [review a rule](rules/README.md). For a bug report, include your ADG version, OS, architecture, command and a minimal fictional example. Remove secrets and private paths. [Report sensitive issues privately](SECURITY.md#reporting-and-preview-limitations).

[CLI reference](docs/cli.md) · [Coverage](docs/coverage.md) · [Validation](docs/validation.md) · [Changelog](CHANGELOG.md) · [Governance](GOVERNANCE.md) · [License](LICENSE)
