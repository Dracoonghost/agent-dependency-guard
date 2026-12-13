# Agent Dependency Guard preview

Use only a trusted archive for your OS and CPU. These development builds are unsigned. Verify the archive hash against the build log before opening it. The bundled checksum detects corruption and cannot authenticate the author.

Run `sh install.sh` from the extracted folder for a user-only installation. It checks the binary, runs the offline diagnostic and places adg in ~/.local/bin. It leaves existing executables and shell configuration untouched. Or run `./adg demo` directly without installing.

Try `adg` in a project directory, then follow its suggestions. `adg demo` runs offline with fictional packages. For a private project, keep public queries disabled. UNKNOWN usually means missing evidence. No result authorizes installation.

To uninstall, remove only the binary installed by this script at ~/.local/bin/adg. Remove any optional MCP configuration you added. Caches you selected remain until removed separately.
