# Install Agent Dependency Guard

## One command on macOS or Linux

With [Rust and Cargo](https://rustup.rs/) 1.94 or newer, run this in Terminal from any directory. Cargo fetches the public preview and builds ADG on your computer. You need internet access for the first build. No GitHub account, downloaded executable, administrator privileges or archive extraction is required.

```sh
cargo install --git https://github.com/Dracoonghost/agent-dependency-guard.git --branch feature/workspace-staging --locked --features mcp agent-dependency-guard
```

For a reproducible install, replace `--branch feature/workspace-staging` with `--rev` followed by a reviewed commit hash. From an existing checkout, use `cargo install --path . --locked --features mcp` instead.

Run `adg ui --demo` for a local example. Run `adg ui` in a project directory for an offline inventory. If Cargo's installation directory is missing from PATH, try `"$HOME/.cargo/bin/adg" ui --demo` with the default Cargo settings. Use `cargo uninstall agent-dependency-guard` to remove the Cargo installation.

**If macOS reports an unverified developer**, leave system protections on. The temporary CI binaries have no Developer ID signature or Apple notarization. Use the source command above. There is no trusted, double-clickable Mac installer in this preview.

## Without a Rust installation

From a trusted Git checkout with an authenticated GitHub CLI, run `sh packaging/install-preview.sh`. It selects the upstream Check push run for that exact commit, downloads the matching build, compares the binary with the build log and uses your checkout's installer. No older build is substituted. This is an optional preview path, subject to OS security checks. GitHub hosts both the artifact and its log. A checksum cannot authenticate a publisher.

To inspect the files manually, use a successful [Check run](https://github.com/Dracoonghost/agent-dependency-guard/actions/workflows/check.yml) for a reviewed commit. Select adg-macOS-ARM64 for Apple silicon or adg-Linux-X64 for Ubuntu 24.04 x86-64. Artifacts expire after 14 days. Extract the ZIP once. Match the hashes for adg and install.sh with the stable job's build log. Stop on any mismatch. From the extracted directory, run `sh install.sh`. The offline installer checks the executable and runs a diagnostic before placing it in ~/.local/bin. Existing installations and shell startup files stay untouched.

Run `"$HOME/.local/bin/adg" ui` from your project. To uninstall, remove only the copy installed under ~/.local/bin. Remove any reports, MCP entries or caches you deliberately created separately.

## Browser reports

`adg ui` uses the built-in policy, reads compatible files from one directory and shows each input separately. Choose a specific path with `adg ui Cargo.lock`, `adg ui requirements.txt` or `adg ui review.json`. Use `--cache DIR` for previously collected evidence. Network lookups are disabled. UNKNOWN means evidence is incomplete.

The browser reads a self-contained HTML snapshot. It needs no account, background process, listening port or remote scripts. The default file is saved under the system temporary directory and its path is printed. If the browser does not open automatically, open the HTML file manually. To choose the destination and skip automatic opening, use `adg ui --output report.html`. Existing files are protected. Rerun to refresh. Delete reports after use, particularly if they contain private names. A successful export indicates file creation only. In CI use the scanner exit code and check the expected scope.

## Maintainer release gate

For a reviewed stable build on a trusted Mac, `packaging/macos-release.sh` expects the names of the Developer ID Application and Developer ID Installer identities in ADG_APP_ID and ADG_INSTALLER_ID and a keychain profile name in ADG_NOTARY_PROFILE. Keep secrets out of Git. Run only with authorization to send the signed installer to Apple's notary service. The script signs the CLI and package, checks the notary result, staples the ticket, validates it and runs Gatekeeper assessment before exposing a local package. It never publishes the package. Test the resulting installer on a clean Mac before release.
