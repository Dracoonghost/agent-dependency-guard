# Agent Dependency Guard · alpha.8 preview

ADG is a terminal tool. Leave Mac protections enabled. This preview lacks Apple Developer ID signing and notarization. If macOS rejects the binary, stop and use the matching reviewed source with Rust 1.95+ and a C compiler. From the source root, run `cargo install --path . --locked --features mcp`.

## Start in Terminal

Verify the ZIP against a trusted release checksum before extracting. For a temporary CI build, compare the binary and installer hashes against the trusted build log. In the verified preview directory, run the following commands.

```sh
sh install.sh
"$HOME/.local/bin/adg" doctor
"$HOME/.local/bin/adg" demo
```

The installer checks the executable, runs an offline diagnostic and places a copy in `~/.local/bin`. It preserves your shell configuration and existing executables. The fictional demo shows ALLOW, BLOCK and ALLOW. The second wheel claims a protected import.

## Review one service

In the directory containing dependency files, run the following commands individually.

```sh
"$HOME/.local/bin/adg"
"$HOME/.local/bin/adg" check
"$HOME/.local/bin/adg" ui
```

The first command discovers inputs without writing files. The second reviews them offline. The third opens a private HTML snapshot. To save without opening, add `--output review.html`. Delete reports after use if they contain private names.

| Check result | Action |
|---|---|
| BLOCK · 11 | Stop and resolve the blocking finding. |
| UNKNOWN · 12 | Supply missing evidence or review incomplete files separately. |
| REVIEW · 10 | Investigate the flagged behavior. |
| ALLOW · 0 | Check the reported scope. Installation requires separate permission. |

Use `check` for automation. Input errors can exit 2. Saving a report can succeed with any decision. Run `"$HOME/.local/bin/adg" rules list` to see the built-in checks.

## Optional project protection

In a trusted Git root, preview Codex and strict pre-push protection with `"$HOME/.local/bin/adg" sync codex --strict`. For Git alone use `--git-only` in place of `codex`. Check the paths and files. Add `--apply` only to make the reviewed changes. Replace `--apply` with `--verify` to check the selected files and private cache directory. Test live hook execution and cache freshness separately. Restart your client and review its trust prompts.

Missing required evidence stops recognized installs and strict pushes. An empty private cache supplies no evidence. See docs/agent-setup.md and docs/pre-push.md in the matching source for cache setup, hook tests and coverage limits.

Before removing or moving the binary, repeat the same setup options with `--remove --apply`. This preserves the cache and user-edited files. Remove only the installed copy. For a Cargo installation use `cargo uninstall agent-dependency-guard`.
