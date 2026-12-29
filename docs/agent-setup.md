# Check an agent's proposed dependency before installation

The MCP build includes an offline MCP tool and a shell hook. The agent can ask for a new package check each time. A client that runs the hook checks supported commands even if the agent never asks MCP. The hook cannot control a second shell, a missing integration or an agent that can edit its own settings.

## Set up a trusted project

Build from this checkout with Rust 1.95 or newer. Keep the binary outside the project you are reviewing.

```sh
cargo install --path . --locked --features mcp
```

For agent hooks and [Git pre-push protection](pre-push.md) together, use `adg sync` from the Git root. For agent setup alone, preview the detected clients and enable the ones you use.

```sh
adg setup codex claude
adg setup codex claude --apply
adg setup codex claude --verify
```

The last command verifies the selected generated files and private cache directory without writing. Exit 2 means the requested setup could not be verified. Repeat the original options, including client names, and use the same binary. Automatic discovery checks only clients currently detected. Check the client event separately using the [hook test](#verify-the-hook-without-installing-anything). To undo this example, run `adg setup codex claude --remove --apply` from the same project.

You can select `kiro`, `cursor` or `gemini` as well. Use `adg setup --apply` for detected clients or `adg setup --all --apply` for all five. Discovery checks command paths, project and home directories, and selected macOS applications. These are hints. It never launches a client. All generated settings apply only to the selected project.

1. Check the absolute command and cache paths in `adg setup codex --json`. Keep these machine-specific settings out of version control.
2. Restart your client, inspect its MCP and hook prompts and trust the integration only if the executable and project are trusted. Registration alone does not prove that hooks run.
3. Ask the agent to call `check_dependency` with ecosystem `PyPI`, name `six` and version `1.17.0`. An empty cache returns UNKNOWN. The agent should report missing evidence and stop.
4. For a known public pin only, a developer can run the following command outside the agent. This sends the package name and version to OSV and may download one pure Python wheel from PyPI. No package is installed.

```sh
adg request six 1.17.0 --public --cache "$HOME/.adg-cache"
```

5. Repeat the MCP request. The result reflects the current cache without restarting. Ask for the decision, its evidence, and what remains unchecked. The scanner does not guarantee an ALLOW.

Use `--policy /absolute/path/team.toml` during setup to apply a trusted Python ownership policy to both MCP and the hook. Keep the file outside the project and require fresh advisories. An explicit policy replaces the defaults. Retain any reservations you still need. Restart the client after editing it.

Choose a different private cache with `--cache /absolute/path` outside the reviewed project. Pre-create its parent. ADG creates the cache at setup time with private permissions. Only the operator should provide trusted evidence. Never send private coordinates to a public registry. The MCP client may forward names and results to its model provider.

## Verify the hook without installing anything

```sh
printf '%s\n' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pip install demo-helper"}}' | adg hook codex
```

Expect a denial asking for an exact version. This feeds text into ADG. Nothing invokes pip. Look for the same decision in the client's hook viewer when reviewing an install request in an isolated project. Check that the client actually loaded both configurations.

Claude Code names its permission mode in each event. Add it to see the question that ADG asks a person in place of that denial.

```sh
printf '%s\n' '{"hook_event_name":"PreToolUse","tool_name":"Bash","permission_mode":"default","tool_input":{"command":"pip install demo-helper"}}' | adg hook claude
```

Expect `"permissionDecision":"ask"`. Change the mode to `bypassPermissions`, or remove it, and the answer is `"deny"` again. See [Refuse or ask](#refuse-or-ask).

| Client | MCP file | Hook file and event |
|---|---|---|
| Codex | [.codex/config.toml](https://developers.openai.com/codex/mcp/) | [.codex/hooks.json](https://developers.openai.com/codex/hooks/) · PreToolUse for Bash |
| Claude Code | [.mcp.json](https://code.claude.com/docs/en/mcp) | [.claude/settings.local.json](https://code.claude.com/docs/en/hooks) · PreToolUse for Bash |
| Kiro | [.kiro/settings/mcp.json](https://kiro.dev/docs/mcp/configuration/) | [.kiro/hooks/adg.json](https://kiro.dev/docs/hooks/) · v1 PreToolUse for shell |
| Cursor | [.cursor/mcp.json](https://cursor.com/docs/context/mcp) | [.cursor/hooks.json](https://cursor.com/docs/agent/hooks) · beforeShellExecution |
| Gemini CLI | [.gemini/settings.json](https://geminicli.com/docs/tools/mcp-server/) | [Same file](https://geminicli.com/docs/hooks/reference/) · BeforeTool for run_shell_command |

On Unix, use a project and client directories owned by your account. Group or world write permissions on these directories cause a conflict. ADG opens each fixed directory component without following symlinks and creates files without replacing existing names. The executable and explicitly supplied policy must belong to you or root and exclude group and world writes. Use your own private cache directory. Hard-linked, foreign-owned or group or world-writable cache records cannot supply positive evidence.

A conflict stops setup before any planned settings are written. Existing files are never overwritten. Run with `--json` to see the entries to merge manually. To undo generated files, repeat the same client names, cache, policy, executable path and options with `--remove --apply`. ADG removes only byte-identical settings. It leaves cache contents and directories in place. Remove manually merged entries yourself.

## What a command check means

| Input | Scope |
|---|---|
| `pip install demo==1.0`, `python3 -m pip install demo==1.0`, `uv pip install demo==1.0`, `uv add demo==1.0` | PyPI numeric pin, fresh OSV data, cached index and one digest-verified supported wheel. Extra dependencies require a complete review. |
| `npm install demo@1.0.0`, `yarn add demo@1.0.0`, `pnpm add demo@1.0.0`, `bun add demo@1.0.0` | Exact npm pin, OSV evidence and a local archive check when the operator supplies a binding |
| `cargo add demo@=1.0.0`, `go get example.org/demo@v1.0.0`, `gem install demo -v 1.0`, `composer require vendor/demo:1.0`, `dotnet add package Demo --version 1.0` | Exact registry version, OSV advisory check only |

The hook treats input as data. It never executes a command or prints the original command in its responses. It cannot evaluate a recognized install request with flags, multiple packages, command chains or missing versions. It refuses these, or asks a person when [Claude Code can show the question](#refuse-or-ask).

Text that only mentions an installer passes when ADG can parse the whole command, for example a `grep`, an `echo` or a commit message. If ADG cannot parse a command that names an installer, or the text could reach a shell, it stops the command.

`npx`, `npm exec --` and `pnpm exec` pass when the tool is already in the project's `node_modules/.bin`. `uv run` passes when `uv.lock` matches `pyproject.toml` and `.venv` already holds every locked package. ADG compares versions and package names only. It does not verify the installed files. A project that uses `[tool.uv]` sources, workspaces or other settings outside this check is stopped. Use `uv run --no-sync` there for a tool that is already installed. ADG also stops these forms when an earlier part of the command could change the project, or when the client does not send its working directory. `bunx`, `uvx`, `pnpm dlx` and `uv tool run` always need review.

Aliases, scripts, other indirect execution, tools outside the configured event and arbitrary shell languages are not reliably covered. Clients can handle a missing hook or process timeout differently.

- BLOCK and REVIEW refuse the recognized request. If an owner is suggested, verify the distribution independently before proposing it. Suggestions come only from the configured policy.
- UNKNOWN means the check did not finish. The hook refuses the request, or asks a person when [Claude Code can show the question](#refuse-or-ask).
- ALLOW defers to normal client permissions. Only the named input was checked. An installer can resolve other dependencies or choose different bytes. A cached advisory result alone cannot check package contents.
- Use `adg setup codex --hold --apply` on a fresh setup to stop **every recognized direct install**, including ALLOW. A separate operator must review a complete, trusted lock for the [experimental Linux handoff](staging.md#isolated-linux-handoff). There is no direct install override or automatic forwarding of commands to that operator.

The denial message keeps the primary reason and can include up to three other distinct built-in source rule IDs. Check the full request report for all recorded findings and any coverage gaps. The hook does not include source text or matched values.

## Refuse or ask

A refusal goes to the agent with a reason and a next step. A question goes to whoever answers Claude Code's permission prompt. That is normally a person. Claude Code shows the question with ADG's reason, and the command runs only on a yes. A program that answers prompts for you, such as an SDK host or a permission prompt tool, also answers this one.

| What ADG found | Claude Code in `default`, `acceptEdits`, `plan` or `auto` mode | Every other mode and client |
|---|---|---|
| ALLOW | Normal client permissions | Normal client permissions |
| An install that ADG cannot check, such as a lockfile install, a missing version, flags, several packages or a command chain | Asks the person | Refuses |
| `npx`, `uv run` or a similar runner for a tool that is not known to be installed | Asks the person | Refuses |
| UNKNOWN for an exact version, with missing or old evidence and no finding against the package | Asks the person | Refuses |
| UNKNOWN together with a REVIEW finding, with evidence that is present but invalid, or with findings left out of a long report | Refuses | Refuses |
| BLOCK or REVIEW | Refuses | Refuses |
| A request ADG cannot read, a policy that does not load, or any recognized install under `--hold` | Refuses | Refuses |

Earlier versions refused every row except ALLOW. Asking is a looser default. A yes is the person's own decision. ADG has no result for the command, and its question says so. `--hold` refuses every recognized install, including ALLOW. No option restores only the earlier refusals.

In `default`, `acceptEdits` and `plan` modes a person approves each shell command. In `auto` mode Claude Code approves most commands itself, but it still puts a hook's question to the person. Claude Code's `dontAsk` and `bypassPermissions` modes are set up to run without questions, so ADG keeps its refusal there. It also refuses when the event names no mode or one it does not know. The other four clients always get a refusal.

Check which mode your session is in. Claude Code shows it below the prompt box. Hook events call manual mode `default`.

In a run with nobody to answer, such as `claude -p`, Claude Code refuses the command itself and gives ADG's question to the agent. Nothing runs.

ADG does not connect a question to an earlier refusal. After a BLOCK for `demo==1.0`, the command `pip install demo` names no exact version, so ADG cannot check it and asks. Read the command in the prompt before you answer.

## MCP and CLI scope

`adg connect kiro --live --cache DIR` prints only the MCP stanza. `adg serve --live --cache DIR` exposes only `check_dependency`. It accepts three strings, `ecosystem`, `name` and `version`. It accepts no path, command, policy, URL, credential or network option from the caller. Existing `--audit` and `--lock` modes still expose only their fixed snapshot. Both modes are read-only.

`adg request NAME VERSION --ecosystem npm --cache DIR` checks the same coordinate from the terminal. The CLI defaults to PyPI and also supports npm, crates.io, Go, Maven, NuGet, RubyGems and Packagist. The CLI accepts `--public` for explicit public data only. The agent server and hook stay offline. Python policy rules apply only to Python. A new live session is required after changing a trusted policy. Restart after 100 calls or 1 MiB of session input. Concurrent requests can return UNKNOWN if the scanner is busy.

## Verification boundary

On macOS arm64, Codex CLI 0.178.0-alpha.5 and Claude Code 2.1.312 made real MCP requests and stopped a disposable `./pip` stand-in through their native shell hooks. The clients received scripted tool calls from a loopback fixture. No live model, real installer or personal client settings were involved. The Codex test verified the exact generated hook and recorded its hash only in the temporary profile. Real users must review their own hook definitions. All five command adapters have simulated event tests. Native Cursor, Gemini and Kiro trials remain open.

A second Claude Code 2.1.312 trial used the same fixture with the interactive screen. In manual, `acceptEdits`, `plan` and `auto` modes the permission prompt showed ADG's question and its reason. Yes ran the stand-in and no did not. In `auto` mode the fixture received no extra model request before the prompt, so Claude Code's own approval check did not answer in the person's place. That version started new interactive sessions in `auto` mode. With nobody to answer under `claude -p`, Claude Code refused the command in each of those four modes and gave ADG's question to the agent. In `dontAsk` and `bypassPermissions` modes the agent received ADG's refusal. A program that answered prompts over the SDK stream received the question in manual mode. In `auto` mode it received no prompt in 130 seconds and the stand-in did not run, so that case remains open. The Codex trial predates the question and was not repeated.

To repeat the optional native trial from a trusted checkout with those CLIs installed and a local MCP build, run `python3 tests/native_clients.py claude codex`. The trial starts a loopback listener and uses disposable profiles. Client versions and their trust behavior can change. Keep the test separate from ordinary offline CI.

## Supply an npm archive

Use an existing private evidence directory outside the reviewed project. Supply an exact name and version plus an SRI digest obtained from an independently trusted source. Computing the digest from an untrusted download alone cannot authenticate it.

```sh
adg cache-npm demo 1.0.0 ./demo.tgz --integrity "$TRUSTED_SRI" --cache "$HOME/.adg-cache"
adg request demo 1.0.0 --ecosystem npm --cache "$HOME/.adg-cache" --json
```

Only the operator CLI imports files. The first command checks the compressed bytes and root manifest, adds one private record without overwriting an existing pin and returns the resulting review status. A successful import can return REVIEW, UNKNOWN or BLOCK. For a read-only check use `adg inspect demo.tgz --integrity "$TRUSTED_SRI"` instead.

Live MCP requests, the hook and the second command recheck available bound bytes. Malformed records, conflicting identities and changed bytes cannot pass. With no binding, the original advisories-only scope applies. Verify `scope`, `artifact_sha256` and [the assessment](cli.md#read-the-assessment) before relying on a content result. An installer can resolve additional packages or different bytes. Use the hook's `--hold` mode to stop recognized direct installs even after ALLOW.
