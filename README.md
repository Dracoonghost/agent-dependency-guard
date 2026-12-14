# Agent Dependency Guard

**Which dependency put that file in your Python import path?** ADG shows which Python wheels supply an import and checks locked versions across JavaScript, TypeScript, Java, Kotlin, Ruby, Rust, Go, PHP and .NET. Start offline, with no account or API key.

[18-second demo](docs/assets/demo.mp4) · [Quickstart](#quickstart) · [Test results](docs/validation.md) · [Stack coverage](docs/coverage.md) · [CLI reference](docs/cli.md) · [MCP setup](docs/cli.md#read-only-mcp) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md)

![Sample dependency graph. ADG blocks demo-helper because only demo-sdk is allowed to supply files under demo_sdk.](docs/assets/ownership.svg)

In this example, the app never asks for a second SDK. A dependency brings in a file under a reserved import name. ADG spots the conflict from the wheel contents, even when no advisory is available and the expected owner is absent.

> **Scanner preview · 0.2.0-alpha.4**
>
> A block is a finding and a nonzero exit code. ADG does not intercept pip, approve an installation or prevent another process from installing software.

## Quickstart

Install from Terminal on macOS or Linux with [Rust and Cargo](https://rustup.rs/) 1.94 or newer. This builds the preview locally, with no ZIP or GitHub sign-in.

```sh
cargo install --git https://github.com/Dracoonghost/agent-dependency-guard.git --rev 99671cf54849f7fc8f345acfc3fd59e815953936 --locked --features mcp agent-dependency-guard
```

**Try the offline example** with `adg ui --demo`. Select the BLOCK result to see which dependency supplied the unexpected file. Then open your own report from a project directory.

```sh
adg ui
```

For a terminal-only example, run `adg demo`. The browser report is a local snapshot with searchable dependencies, findings and suggested actions. It makes no network requests. Rerun the command after changing your dependencies.

[Installation options and troubleshooting](docs/install.md) · The optional prebuilt Mac preview is unsigned. If macOS blocks it, leave system protections enabled and use the local build above.

| If you have | Start with | Result |
|---|---|---|
| A Python project | `adg scan .` | Dependency declarations and coverage gaps |
| npm, pnpm, Yarn Classic, Gradle, Maven, Ruby, Rust, Go, PHP or .NET | `adg audit Cargo.lock` using your own lock filename | Version inventory and any available advisory evidence |
| An unfamiliar repository | `adg init` | Suggested commands and framework hints |

**Use an agent?** Run `adg connect codex --audit Cargo.lock` to print offline settings for this checkout. Substitute `claude`, `cursor` or `gemini` and the file from your own project. [Agent setup](docs/cli.md#read-only-mcp) leaves your settings untouched.

**UNKNOWN on the first audit is expected** without advisory evidence. [Check supported files and how to use OSV](docs/coverage.md) before sharing any package names. Framework and service hints are informational.

The demo uses five fictional wheels and a temporary directory. It needs no Python installation, account, API key or internet connection. It exits successfully when all three expected outcomes match.

| Demo case | Expected result | Why |
|---|---|---|
| Trusted owner | **ALLOW** | The expected distribution supplies the SDK. |
| Unexpected provider | **BLOCK** | A transitive dependency adds a file under the protected name. |
| Shared namespace | **ALLOW** | Two packages contribute separate modules to an explicitly shared namespace. |

## Review your project

```sh
adg scan .
adg diff
adg scan . --wheelhouse ./wheels --json
```

Discover a supported uv.lock, poetry.lock, requirements.txt or pyproject.toml. Compare declarations and pure-wheel hashes against Git HEAD or use `adg diff --before ./old ./new`. Unpinned dependencies, missing wheels and unavailable mandatory advisory data return UNKNOWN unless blocked. The inventory covers one selected manifest.

See [project review and offline resolution](docs/projects.md) for supported formats, limits and the experimental `adg resolve` command. The resolver uses an explicitly supplied, hash-pinned pip tool and pre-inspected local wheels.

## Review a dependency

### Inspect local files

```sh
adg inspect ./wheelhouse/*.whl --json
```

Review the wheels together to catch file collisions, import conflicts and inconsistent metadata. ADG computes SHA-256 digests and checks the wheel’s RECORD inventory. It reads files without extracting them into your project.

**Why did I get UNKNOWN?** The default policy requires fresh advisory data. An offline scan without that evidence still reports local findings. A hard block takes precedence. To examine public packages with live lookups, opt in explicitly.

### Check a public pin

```sh
adg --public --cache "$HOME/.adg-cache" scan 'requests==2.32.4'
adg --offline --cache "$HOME/.adg-cache" scan 'requests==2.32.4'
```

This is an example pin, not a version recommendation. Public mode sends names and versions to OSV and uses PyPI for artifact lookups. **Keep private dependencies offline.** No telemetry or ADG account is required. The [registry smoke test](.github/workflows/registry.yml) checks one fixed public package and its offline replay. It does not establish complete advisory coverage.

### Trace the dependency graph

```sh
adg plan review.json --json
```

Use an [ADG lock](docs/targets.md) with exact local wheel hashes. ADG checks the selected versions, active extras and supported Python and platform markers. The report identifies the parent dependency and any missing or incompatible wheel. The plan command does not choose versions or perform an installation.

## Understand the result

| Exit | Decision | What to do |
|---:|---|---|
| 0 | **ALLOW** | The selected checks passed for this scope. Read the coverage fields before relying on it. |
| 10 | **REVIEW** | Investigate the finding and verify the expected package. |
| 11 | **BLOCK** | Stop the managed workflow and resolve the policy or integrity conflict. |
| 12 | **UNKNOWN** | Supply missing evidence or address an unsupported input. |
| 2 | **Input error** | Check the arguments, policy and file access. |

For CI, require a valid report, the expected scope and a zero exit code. Never grant install permission from a scan result alone. Every scan report sets `install_authorized` to `false`.

## Make it yours

- **Protect an import.** Copy the [default policy](examples/default.toml), add an owner and pass the trusted file with `--policy`. The sample reservations are policy choices, not proof of publisher identity.
- **Connect an agent.** [Serve one offline lock review over MCP](docs/cli.md#read-only-mcp). The client cannot select paths, change policy or install anything.
- **Contribute without Rust.** [Propose an identity mapping](registry/pypi/README.md) or [write a review rule](rules/README.md). Validate both locally. Contributions never become active automatically.

## Coverage and limitations

This preview focuses on pure Python wheels with numeric versions. Native wheels, source builds, editable installs, arbitrary URLs and unsupported conditions remain outside its scope. Compare the [39-wheel compatibility results](docs/compatibility.md) with the [trust boundaries](SECURITY.md). Matching a hash or finding no known advisory cannot prove code is harmless.

[Build and test](CONTRIBUTING.md#development) · [Dependency inventory](docs/dependencies.md) · [Governance](GOVERNANCE.md) · [Apache 2.0 license](LICENSE)
