# Install Agent Dependency Guard

## Alpha.8 source candidate

Use this reviewed checkout to test the new offline scanner, hook and pre-push features. With Rust 1.95 or newer and a C compiler, run these commands from the source root.

```sh
cargo install --path . --locked --features mcp
adg --version
adg --offline doctor
adg --offline rules list
```

Check for `0.2.0-alpha.8` and threat library `1.4.0`. Building may require a download of locked crates. Add `--offline` to the Cargo command when all dependencies are cached. See [agent setup](agent-setup.md) and [pre-push protection](pre-push.md). The CLI does not change system security settings.

Run `adg demo` first. Expect ALLOW, BLOCK and ALLOW for three fictional Python examples. Run `adg` in one of your projects to discover supported inputs. The following downloads and Git tag refer to the published alpha.7 preview. To test candidate changes, use the source build above.

## When a check is incomplete

| What you see | Next step |
|---|---|
| No supported inputs | Choose the service folder with `adg check PATH` or select a supported file directly. |
| Missing Python artifacts | Supply matching pure wheels for exact pins with `adg check requirements.txt --wheelhouse DIR`. |
| Unopened npm archive | Use [an independently trusted integrity value](cli.md) for that exact archive. A mismatch blocks review. |
| UNAVAILABLE, PARTIAL or STALE advisories | Request current records from your trusted cache owner. Retry with `--cache DIR`. An empty cache provides no evidence. |
| Local checks incomplete | Inspect the indicated file, coverage limit or unsupported content separately. A fresh advisory cannot finish a local scan. |
| A manifest passes but strict push stops | [Review the committed tip](pre-push.md#before-your-first-push) to check lock pairing and evidence. |
| Setup conflict | Preview with `--json` and compare the generated entries. Keep existing settings and hooks intact. |

NOT CHECKED means the review did not attempt that check. A local ALLOW can coexist with missing required advisories and an overall UNKNOWN. [Read the assessment](cli.md#read-the-assessment) before acting.

## No installation required for file comparison

Download [adg-review.html](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.7/adg-review.html) and open the saved page in a browser. Select one supported dependency file or compare two versions privately. [Coverage](coverage.md#standalone-browser-review) describes the difference between this page and a CLI report.

## Install the published alpha.7 CLI from Git

With [Rust and Cargo](https://rustup.rs/) 1.95 or newer, run this in Terminal from any directory. Cargo fetches the public preview and builds ADG on your computer. You need internet access for the first build. No GitHub account, downloaded executable, administrator privileges or archive extraction is required.

```sh
cargo install --git https://github.com/Dracoonghost/agent-dependency-guard.git --tag v0.2.0-alpha.7 --locked --features mcp agent-dependency-guard
```

This command selects the v0.2.0-alpha.7 tag. From an existing checkout, use `cargo install --path . --locked --features mcp` instead.

Run `adg check` in a project directory for the terminal review or `adg ui --demo` for a local example. Run `adg ui` in a project directory for an offline inventory. If Cargo's installation directory is missing from PATH, try `"$HOME/.cargo/bin/adg" ui --demo` with the default Cargo settings. Use `cargo uninstall agent-dependency-guard` to remove the Cargo installation.

**If macOS reports an unverified developer**, leave system protections on. The prebuilt Mac binaries have no Developer ID signature or Apple notarization. Use the source command above. There is no trusted, double-clickable Mac installer in this preview.

## Prebuilt downloads

The [v0.2.0-alpha.7 release](https://github.com/Dracoonghost/agent-dependency-guard/releases/tag/v0.2.0-alpha.7) includes a ZIP for each tested platform. GitHub's two **Source code** archives contain the Rust project and require a build. The standalone [interactive demo](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.7/adg-demo.html) runs locally in a browser and only displays example data.

| Computer | CLI download |
|---|---|
| Apple silicon Mac, tested on macOS 15 | [adg-macOS-ARM64.zip](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.7/adg-macOS-ARM64.zip) |
| Linux x86-64, built on Ubuntu 22.04 with glibc 2.35 | [adg-Linux-X64.zip](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.7/adg-Linux-X64.zip) |

Both include read-only MCP support. Experimental staging is excluded. The Mac executable has no Developer ID signature or notarization. The local Cargo build is the recommended Mac route.

### Verify and install

Download the ZIP for your platform and [SHA256SUMS](https://github.com/Dracoonghost/agent-dependency-guard/releases/download/v0.2.0-alpha.7/SHA256SUMS) into the same folder. Open Terminal there. A matching checksum confirms that the bytes match the published file. It cannot authenticate the publisher.

On Apple silicon, run the following.

```sh
grep '  adg-macOS-ARM64.zip$' SHA256SUMS | shasum -a 256 -c -
```

On Linux x86-64, use this command.

```sh
grep '  adg-Linux-X64.zip$' SHA256SUMS | sha256sum -c -
```

Continue only if the matching ZIP reports **OK**. Extract it once into an empty directory. It contains `adg`, `install.sh`, `START.md`, `LICENSE`, `THIRD-PARTY-NOTICES.txt` and an internal `SHA256SUMS`. Open Terminal in that directory and run the installer.

```sh
sh install.sh
"$HOME/.local/bin/adg" doctor
"$HOME/.local/bin/adg" ui --demo
```

The installer checks the executable and runs a diagnostic before copying it to `~/.local/bin/adg`. It leaves other installations and shell settings alone. If it reports an existing, different copy, inspect it before deciding whether to move it. If macOS blocks the binary, stop and use the local source build. Do not disable system protections.

Run `"$HOME/.local/bin/adg" ui` in your project. To uninstall, remove only the copy installed by this script. Remove reports, MCP entries or caches you deliberately created separately.

### Test an unreleased build

From a trusted Git checkout with an authenticated GitHub CLI, `sh packaging/install-preview.sh` selects the successful upstream Check push run for the exact commit, downloads the matching build, compares the executable with the build log and uses your checkout's installer. GitHub Actions artifacts expire after 14 days. This optional route is separate from the versioned release downloads.

## Browser reports

`adg ui` in the candidate keeps the overall decision visible above each input. Use **Next issue** to move among inputs that need attention, then filter by rule or evidence. **Print view** prints the selected input and current filters. Demo examples stay separate from your project.

The report uses the built-in policy, reads compatible files from one directory and shows each input separately. Choose a specific path with `adg ui Cargo.lock`, `adg ui requirements.txt` or `adg ui review.json`. Use `--cache DIR` for previously collected evidence. Network lookups are disabled. UNKNOWN means evidence is incomplete.

The browser reads a self-contained HTML snapshot. It needs no account, background process, listening port or remote scripts. The default file is saved under the system temporary directory and its path is printed. If the browser does not open automatically, open the HTML file manually. To choose the destination and skip automatic opening, use `adg ui --output report.html`. Existing files are protected. Rerun to refresh. Delete reports after use, particularly if they contain private names. A successful export indicates file creation only. In CI use the scanner exit code and check the expected scope.

## Maintainer release gate

### Local Linux x86-64 release checks

Use an isolated Linux x86-64 GNU builder with networking disabled, Rust 1.95 or later, Python 3.11 or later, Node, Git, ZIP tools and a local Cargo cache. Set `ADG_TEST_PIP_WHEEL` to the absolute path of the wheel pinned in `tests/resolver-tool.txt`. Run `sh packaging/linux-x64.sh --check` for prerequisites. Run `sh packaging/linux-x64.sh` for the locked build, tests, native executable check and ZIP verification. The separate guest handoff test requires the disposable Linux CI runner.

The packaging scripts verify the locked crate archives and the additional upstream terms in `packaging/licenses`. For `ascii_tree` 0.1.1, the archived upstream source and matching registry package contain a manifest author and MIT declaration without a separate license file. The inventory credits that author and includes the standard SPDX MIT terms. The packaging scripts stop if dependency notices are missing or the supplemental license checksums change. The `--local-review` option on the Linux and preview bundle scripts permits local testing with a visibly incomplete notice inventory. Keep those outputs private. Review the collected notices before distribution.

### Mac installer

For a reviewed stable build on a trusted Mac, `packaging/macos-release.sh` expects the names of the Developer ID Application and Developer ID Installer identities in ADG_APP_ID and ADG_INSTALLER_ID and a keychain profile name in ADG_NOTARY_PROFILE. Keep secrets out of Git. Run only with authorization to send the signed installer to Apple's notary service. The script signs the CLI and package, checks the notary result, staples the ticket, validates it and runs Gatekeeper assessment before exposing a local package. It never publishes the package. Test the resulting installer on a clean Mac before release.
