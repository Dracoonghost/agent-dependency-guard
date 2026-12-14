# Agent Dependency Guard • CLI preview

This is a terminal tool. Opening the executable in Finder does not install it. Preview builds do not have Apple Developer ID signatures or notarization. If macOS reports that the developer cannot be verified, stop and use the local build below. Keep system protections enabled.

With Rust 1.94 or newer, build from the pinned preview in Terminal.

```sh
cargo install --git https://github.com/Dracoonghost/agent-dependency-guard.git --rev 99671cf54849f7fc8f345acfc3fd59e815953936 --locked --features mcp agent-dependency-guard
```

On a system that accepts the preview, compare the SHA-256 hashes for adg and install.sh with the matching GitHub build log. Run `sh install.sh` in this directory. It checks the binary, runs the offline diagnostic and installs in ~/.local/bin without changing shell configuration or replacing another executable.

Run `adg ui --demo` to try an example, then `adg ui` in your project. The local report stays on this computer. No result authorizes installation.

To uninstall the preview remove only the copy installed by this script. For the Cargo build use `cargo uninstall agent-dependency-guard`.
