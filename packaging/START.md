# Agent Dependency Guard • CLI preview

This is a terminal tool. Opening the executable in Finder does not install it. Preview builds do not have Apple Developer ID signatures or notarization. If macOS reports that the developer cannot be verified, stop and use the local build below. Keep system protections enabled.

With Rust 1.94 or newer, build from the pinned preview in Terminal.

```sh
cargo install --git https://github.com/Dracoonghost/agent-dependency-guard.git --tag v0.2.0-alpha.5 --locked --features mcp agent-dependency-guard
```

On a system that accepts the preview, verify the ZIP against the release checksums before extracting it. For temporary Actions builds, compare the hashes for adg and install.sh with the matching build log. Run `sh install.sh` in this directory. It checks the binary, runs the offline diagnostic and installs in ~/.local/bin without changing shell configuration or replacing another executable.

Run `"$HOME/.local/bin/adg" ui --demo` to try an example, then `"$HOME/.local/bin/adg" ui` in your project. The local report stays on this computer. No result authorizes installation.

To uninstall the preview remove only the copy installed by this script. For the Cargo build use `cargo uninstall agent-dependency-guard`.
