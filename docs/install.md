# Try the CLI without Rust

Preview builds are temporary, unsigned development artifacts. Use a successful push from the trusted repository and verify the exact commit. Do not use an unreviewed fork or a binary a project asks you to run.

## One command

From a trusted checkout with Git and an authenticated GitHub CLI, run `sh packaging/install-preview.sh`. It selects the upstream Check push run for the checked-out commit, verifies the archive against the GitHub build log and runs the local installer. It never falls back to an older build. The log and archive share the same trust boundary. If either expired or the build is still running, use a source build or wait for a fresh run.

## Manual download

1. Open [Check](https://github.com/Dracoonghost/agent-dependency-guard/actions/workflows/check.yml). Select a successful push with the commit you intend to test.
2. Download the artifact matching your machine. Use adg-macOS-ARM64 for Apple silicon or adg-Linux-X64 for Ubuntu 24.04 x86-64. Extract the outer ZIP in an empty directory.
3. Compare the hash with the value in the **Build and smoke-test the CLI preview** step of the stable job. A checksum in the same download alone cannot authenticate its source.

On macOS, run these commands from the extracted ZIP directory.

```sh
shasum -a 256 -c adg-Darwin-arm64.tar.gz.sha256
tar -xzf adg-Darwin-arm64.tar.gz
```

On Linux, use the corresponding archive.

```sh
sha256sum -c adg-Linux-x86_64.tar.gz.sha256
tar -xzf adg-Linux-x86_64.tar.gz
```

Stop on a checksum mismatch. After verifying the archive, run `sh install.sh`. No administrator access, Python or network is needed. The installer verifies the binary, runs a self-test and places it in ~/.local/bin. Existing installations are left alone. If the OS blocks the executable, use the source build in the README.

Try `"$HOME/.local/bin/adg" demo`. In your project, run `"$HOME/.local/bin/adg"` to discover supported checks. If ~/.local/bin is on PATH, simply run `adg`. To use the extracted copy without installing, run `./adg demo`.

To uninstall, remove only the copy you installed under ~/.local/bin, plus any MCP settings and caches you chose to add. No shell startup file is modified. Preview builds exclude experimental staging.
