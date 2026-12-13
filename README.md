# Agent Dependency Guard

**See which Python packages supply your imports before you install them.** ADG inspects wheels and dependency graphs locally, without running package code. Use it from a terminal, in CI, or through a read-only MCP tool for coding agents.

[Quickstart](#quickstart) · [CLI reference](docs/cli.md) · [MCP setup](docs/cli.md#read-only-mcp) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md)

![Sample dependency graph. ADG blocks demo-helper because only demo-sdk is allowed to supply files under demo_sdk.](docs/assets/ownership.svg)

In this example, the app never asks for a second SDK. A dependency brings in a file under a reserved import name. ADG spots the conflict from the wheel contents, even when no advisory is available and the expected owner is absent.

> **Scanner preview · 0.2.0-alpha.1**
>
> A block is a finding and a nonzero exit code. ADG does not intercept pip, approve an installation or prevent another process from installing software.

## Quickstart

Install from the repository with [Rust and Cargo](https://rustup.rs/) 1.94 or newer. This builds the CLI with MCP support. The initial build downloads Rust crates unless they are already cached.

```sh
cargo install --git https://github.com/Dracoonghost/agent-dependency-guard.git --locked --features mcp agent-dependency-guard
adg demo
adg doctor
```

Already cloned the repository? Run `cargo install --path . --locked --features mcp` instead.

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
