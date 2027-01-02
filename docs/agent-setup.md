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

## Claude Code plugin

The plugin wires ADG into every project without writing project files. Install `adg` first, with its `mcp` feature. Then, in Claude Code:

```
/plugin marketplace add Dracoonghost/agent-dependency-guard
/plugin install adg@agent-dependency-guard
```

It adds two things:

- A `PreToolUse` hook that runs `adg hook claude` on every Bash command, with `~/.adg-cache` as the cache. It creates that folder.
- The `check_dependency` tool.

The script in the plugin looks for `adg` in `~/.local/bin`, `~/.cargo/bin`, `/opt/homebrew/bin` and `/usr/local/bin`, and nowhere else. It does not search `PATH`, where a project could put a program of its own. Without an `adg` that has the hook, **nothing is checked**: a command that looks like an install is put to you (refused in modes that run without questions), and other commands run. That is a rough text match, so it can miss one. If `adg` is there and fails, or runs past Claude Code's time limit for hooks, the command is stopped.

The plugin has one option, `registry`, off by default. On, the hook [asks the public registry](#ask-the-registry-about-a-name) about the names in plain install commands. Set it in the plugin's options in `/plugin`. To have ordinary installs pass, also [keep a local malware list](#keep-a-local-malware-list) in `~/.adg-cache`.

Use the plugin or `adg setup claude`, not both: with both, every command is checked twice. The plugin covers the Bash tool on macOS and Linux. It does not stop a command that turns the plugin off.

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

An npm or PyPI version is checked as the public registry publishes it. Before such a version passes, the hook reads the settings that the command would use, with or without `--registry`. It asks the person, and refuses where nobody can be asked, with `install.source` when the command may fetch the version from another place or install more with it:

- a settings file or variable [names another registry or index](#ask-the-registry-about-a-name), or cannot be read
- for npm: the name is under a scope that has a login or a registry of its own, a package file takes the name from elsewhere, or `strict-ssl=false` or a project's own `cache` is set
- for pip: an `editable`, `group`, `python` or `trusted-host` setting

A private mirror counts, so each install through one is asked about. The settings of Cargo, Go, RubyGems, Composer and NuGet are not read.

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
| An exact npm or PyPI version that would be allowed, where [the settings could send the command elsewhere](#what-a-command-check-means) | Asks the person with `install.source` | Refuses with `install.source` |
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

## Accept one version yourself

When you know a package and want ADG to stop holding it back, add an exception for that exact version. Run it in your own terminal, with the cache that `adg setup` shows:

```sh
adg --cache "$HOME/.adg-cache" allow left-pad@1.3.0 --ecosystem npm
adg --cache "$HOME/.adg-cache" allow --list
adg --cache "$HOME/.adg-cache" allow --remove left-pad@1.3.0 --ecosystem npm
```

ADG shows what it holds against the version and asks you to type `NAME@VERSION` again. From then on the hook treats that version as passed, also when it arrives as a dependency of another package. `adg request` and `check_dependency` still report what they found, with `"exception": true`.

| An exception lifts | An exception does not lift |
|---|---|
| A REVIEW or BLOCK from ADG's own source checks | A malware listing, in the local list or an advisory |
| A vulnerability advisory in the cache, also one that appears later | The policy's `deny` list and protected imports |
| A first release less than 30 days ago | `--hold` |
| A check that could not finish | A setting or project file that fetches the command from elsewhere |

An exception names a registry, a name and one version. It applies to every project that uses the cache and does not expire. The version is a numeric release for PyPI, such as `2.9.0`, not `2.9.0.post0`.

The agent cannot add one. The hook refuses a shell command that runs `adg allow` or changes its file, `adg-allowed.json` in the cache. The command itself needs a terminal and refuses where `CLAUDECODE` is set. These stop an agent's ordinary commands. They are not a wall: a program that runs with your rights and outside the shell hook, such as a file editing tool you have approved, can change the file. Keep the cache outside the project and do not grant an agent write access to it.

## Ask the registry about a name

The hook stays offline unless you set it up with `--registry`.

```sh
adg setup claude --registry --apply
```

With that option the hook asks the public registry about each name in a plain install command: whether a package with that name exists, when it was first published, and [which packages come with it](#check-every-package-of-an-install). npm, pnpm, Yarn and Bun names go to `registry.npmjs.org`. pip, uv and Poetry names go to `pypi.org`. A request holds one package name and nothing else. ADG sends no credentials, follows no redirect and uses no proxy. An answer of "no package" is asked again each time, because the name may have been published since.

The date is that of the oldest release still on the registry. A name that changed hands and lost its old releases counts as new.

| What the registry said | Claude Code in `default`, `acceptEdits`, `plan` or `auto` mode | Every other mode and client |
|---|---|---|
| No package has one of the names | Refuses with `registry.missing` | Refuses with `registry.missing` |
| A package was first published less than 30 days ago | Asks the person with `registry.new` | Refuses with `registry.new` |
| Every name has a package and none is new | Goes on to [every package of the install](#check-every-package-of-an-install). If that check cannot finish, asks the person and says what it found | Goes on to the same check. If it cannot finish, refuses as before |
| No answer in 8 seconds, an answer ADG does not expect, an old answer with `--offline`, or a cache folder ADG cannot use | As without `--registry` | As without `--registry` |

A missing name is refused in every mode because nothing can be installed under it today, and an agent that made the name up should not leave it for someone else to register. A found name is not a checked package. A found name alone never lets an install pass. Malware that still has a package on the registry is found like any other name.

A plain install command is one `npm install`, `npm i`, `npm add`, `pnpm add`, `pnpm install`, `yarn add`, `bun add`, `bun install`, `pip install`, `python -m pip install`, `uv pip install`, `uv add` or `poetry add` with one to eight names. Each name can carry a version, a range or a tag. A few flags that take no value are allowed, such as `-D`, `--save-exact`, `-U` and `--pre`. ADG also asks about the name in an exact version command when its own check found nothing and lacked evidence. For an exact version that passes its own check, ADG does not ask whether the name exists or how old it is. It still looks at the packages that the version brings in.

ADG asks only where the package manager would ask the public registry too, so the name of a private package stays on your machine. In every case below the hook answers as it does without `--registry`.

- The command has a path, URL, Git source, alias, archive file, a flag outside the short list, a variable, a pipe, a chain or a redirect into a file.
- A settings file or an environment variable names another registry or index for every package. ADG looks at `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `bunfig.toml`, `pnpm-workspace.yaml`, `pyproject.toml`, `uv.toml`, `poetry.toml` and `pip.conf` in the command's folder and every folder above it, and at the same tools' files in your home folder and in system folders. For pip that includes the `pip.conf` beside each Python and pip on the `PATH` and in each pyenv version. For npm, ADG follows a `prefix` line to the settings file in that folder, and a `userconfig` or `globalconfig` line, or a name that npm fills in from a variable, counts as another registry. Variables such as `NPM_CONFIG_REGISTRY`, `PIP_INDEX_URL` (also written `PIP_PYPI_URL`) and `UV_DEFAULT_INDEX` count unless they name the public registry.
- For pip, uv and Poetry: a `pyproject.toml` or `uv.toml` sets uv sources, a uv workspace, an index, or a Poetry or PDM source, or a settings file or variable names a constraint, requirement or override file.
- For npm, pnpm, Yarn and Bun: the name has a scope such as `@team/ui`, and a settings file or variable holds a login or sets a registry for a scope. Names without a scope are still asked about.
- For npm, pnpm, Yarn and Bun: the name belongs to a package of the workspace, or a `package.json` in the command's folder or above it already takes the name from a folder, a repository or another package, or overrides it. pnpm overrides and catalog entries in `pnpm-workspace.yaml` count too.
- A settings or package file cannot be read, the event has no working directory, or the system is not macOS or Linux.

ADG reads those files only to make this decision. Know these limits before you turn the check on:

- ADG sees the environment of its own process. A registry or login that is set only in a shell startup file, which the client does not load for hooks, is not seen.
- A private package on `registry.npmjs.org` looks missing to a request without a login. If your login is in none of the files and variables above, the hook refuses that package as missing.
- ADG does not run Python or Node.js. It looks for `pip.conf` beside the Pythons on its own `PATH`, in the active environment, in `.venv` and in pyenv. A shell that adds folders to its `PATH` can run a Python that ADG did not look at. ADG does not read `.pnpmfile.cjs`.

A first answer takes from under a second to a few seconds, by the number of packages that come with the names. The hook stops asking after 8 seconds. An answer in the cache adds nothing you would notice. To replay recorded answers without the network, as the tests do, start the hook with `--registry --offline`.

## Keep a local malware list

OSV publishes every record it holds as one archive for each ecosystem. `adg malware update` reads the npm and PyPI archives and keeps the packages that OSV records as malware in one file in the cache. Run it yourself, outside the agent, with the cache that `adg setup` shows.

```sh
adg --public --cache "$HOME/.adg-cache" malware update
adg --cache "$HOME/.adg-cache" malware status
```

The two archives are about 265 MB together. ADG reads them as they arrive and stores only the list, about 10 MB. The requests name no package. ADG sends no credentials, follows no redirect and uses no proxy. On a machine that must stay offline, download `npm/all.zip` and `PyPI/all.zip` from `osv-vulnerabilities.storage.googleapis.com` somewhere else and name the files.

```sh
adg --cache "$HOME/.adg-cache" malware update npm.zip pypi.zip
```

ADG replaces the list only after it has read every archive to its end and checked every checksum. The old list stays in place when:

- a download fails, stops early or names far fewer packages than OSV lists
- more than 1 record in 100 of any one archive cannot be read
- the archives name no npm or PyPI package as malware

The update replaces the whole list with what the named archives hold. Name the archives of both ecosystems each time. ADG prints a note when the new list names fewer than half the packages of the one it replaced.

The list is not refreshed on its own. Run the update again to get new records, for example once a day. `status` shows the day the list was built, how many records ADG could not read, and how many it could read only in part.

The hook reads the list without the network, with or without `--registry`. So do `adg request`, `check_dependency` and every other exact check that is given the cache.

### What the hook answers

| The command | Answer |
|---|---|
| Installs a package of which OSV lists every version | Refuses in every mode and every client |
| Pins one exact version that OSV lists, such as `name@1.2.3` or `name==1.2.3` | Refuses in every mode and every client |
| Names a package that OSV lists from one release onward, and pins no exact version | Refuses in every mode and every client |
| Names a listed package, and ADG cannot tell whether the command would take that public package | Asks the person. Refuses where nobody can be asked |
| Names a package with listed versions and pins none of them | As without the list |
| Names no package on the list | As without the list |

A package that is not on the list has not been checked. On its own the list never lets an install pass. With `--registry` it is one of the two things a pass needs: see [Check every package of an install](#check-every-package-of-an-install).

Each answer carries `advisory.malware`, the OSV id and the day the list was built. It says which package in the command is meant by its position, such as "package 2 of the 3", and how many more are listed. It never repeats the package name.

A record counts as malware when its id or an alias starts with `MAL-`, or when it carries a CWE for malicious code, CWE-506 to CWE-512. The CWE adds advisories that have no `MAL-` id, such as the one for `event-stream`. A withdrawn record is left out.

### Which commands the hook reads

The hook reads every install command in the line, with any number of package names:

- `npm install`, `pnpm add`, `yarn add`, `bun add` and their short forms
- `pip install`, `python -m pip install`, `pipx install`, `uv add`, `uv pip install`, `uv tool install`, `poetry add`
- the first name after a tool runner: `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `uvx`, `uv tool run`, `pipx run`

It reads them behind `cd DIR &&`, `sudo`, `time`, `timeout N`, a `NAME=value` word and a path to the tool such as `.venv/bin/pip` or `python3.12`. It reads extras, such as `name[extra]==1.2.3`, with or without quotes.

A version counts as the listed one in any spelling the installer takes as equal. For npm that covers `name@v1.2.3` and `name@=1.2.3`. For PyPI it covers `1.0` and `1.0.0`, `1.0rc1` and `1.0.0-RC.1`, and `0!1.0`. npm versions are ordered as semver and PyPI versions by the PyPI version rules, with pre-, post- and development releases.

### When ADG asks and does not refuse

The list holds names of the public registries. The same name can mean another package in your project. ADG asks the person, and refuses where nobody can be asked, when the command has any of these:

- an option ADG does not know, such as `--registry URL` or `-r FILE`
- a variable in front of the command that ADG does not know, or a `$VALUE` among the arguments
- a tool runner, which takes the tool from the project when it is there
- registry settings that name another registry: `.npmrc`, pip and uv settings, or the environment
- a name that is a package of the workspace, or that the project takes from a folder or a repository
- a scoped npm name whose scope has a login
- a branch, a loop or a subshell, or an event without a project folder

This answer only replaces the words of an answer that already stops the command. A command that passes without the list still passes, for example `npx TOOL` for a tool in `node_modules/.bin`. A single package with an exact version is still checked as the public package, and refused, whatever the settings.

### Limits

- Without `--registry`, ADG does not work out which version a plain name, a range or a tag would install. A version that was added to a known package is then refused only when the command pins it. `npm install chalk` is answered as without the list, and `npm install chalk@5.6.1` is refused. [With `--registry`](#check-every-package-of-an-install) ADG works the version out.
- The list wins until you update it. A record that OSV withdrew after the list was built still refuses, so the answer shows the day of the list.
- OSV files some malicious releases as ordinary vulnerabilities, with no malware id and no CWE for malicious code. They are not on the list. `ctx` 0.2.2 and `ultralytics` 8.3.41 are two such releases.
- The word after an option ADG does not know may be that option's value, so ADG does not read it as a package: `npm install --tag NAME`. ADG does not read a package behind an alias such as `a@npm:NAME`, behind `env`, `xargs` or `sh -c`, or in a word the shell builds. These commands get the answer they get without the list, which is never a pass.
- A range is left out when an end is not a version, or when an end is below the start it follows. So is a package with more listed versions than fit on one line of the list. `status` counts these records as read only in part. Versions that the same record lists one by one still count.
- ADG uses the list only as a file of your own with a single name that nobody else can write, in the private cache folder. Anyone who can write to that folder can remove or replace the list, as with all other evidence there. Keep the cache outside the project, and do not let the agent run `adg malware update`.

## Check every package of an install

With `--registry` the hook works out every package that a plain install command would bring in: each named package at the version the registry would give today, the packages that version needs, and so on down. ADG reads what the registry says about each package. It does not run npm, pip or any code of a package, and it downloads no package archive.

For an npm package, ADG reads the package's document on `registry.npmjs.org`: its versions and tags, and for each version its `dependencies`, `optionalDependencies`, `peerDependencies`, `engines` and deprecation note. For a Python package, it reads the package's file list on `pypi.org` and the metadata file that PyPI publishes beside a wheel on `files.pythonhosted.org`. The requests name the packages in the command and the packages that those name as their needs. A cached answer is used for 10 minutes.

This check is the only way an install without an exact version passes, and it clears only two tools: `npm install` (also `npm i` and `npm add`) and `pip install` (also `pip3` and `python -m pip`). For pnpm, Yarn, Bun, uv and Poetry ADG works out the set and checks it, but never clears the install: they choose versions by rules of their own.

| What ADG found | Claude Code in `default`, `acceptEdits`, `plan` or `auto` mode | Every other mode and client |
|---|---|---|
| A package of the set is on the malware list, at the version that would be installed | Refuses with `advisory.malware` | Refuses with `advisory.malware` |
| Your policy denies a package of the set, or an advisory check already in the cache stands against its version | Refuses | Refuses |
| A package that comes with the named ones was first published less than 30 days ago | Asks the person with `registry.new` | Refuses with `registry.new` |
| The whole set of an npm or pip install is worked out, no package is new, none is on the list, the list was built less than 7 days ago, and the command installs nothing else | Passes | Passes |
| The same, but the cache has no malware list or the list is 7 days old or older | Asks the person, and says how to update the list | Refuses, and says how to update the list |
| The set cannot be worked out, or the tool is not npm or pip | As in [Ask the registry about a name](#ask-the-registry-about-a-name) | As there |

A pass means three things: every named package exists, no package of the set is younger than 30 days, and OSV listed none of them as malware when your list was built. A pass does not mean that ADG read the code of those packages, and it fetches no new vulnerability advisories for them. With `--hold` nothing passes.

A refusal or question about a package that only comes with the named ones gives that package's name and version, as the registry wrote them. The names in the command are still not repeated.

### Which versions count

ADG does not know which Node.js, npm or Python the install will run under. So the set holds every version that could be taken:

- **npm:** the version that npm picks under each Node.js from 20 to 28 and each npm from 9 to 13. npm prefers a release that says it supports the running versions. For pnpm, Yarn and Bun the set also holds the version that `latest` names when it fits, the highest that fits, and the highest that is not deprecated.
- **pip:** the set holds more than one version of a package when the packages that need it ask for different limits. pip takes limits one after another, and before it knows all of them it can settle on a higher version that suits only some. ADG counts every release from the highest that suits all limits up to the highest that suits any, with what each needs. It does this once for each Python from 3.9 to 3.15, and again for a release inside a line that a package names, such as 3.9.1. Needs for every operating system count.

The set can therefore hold more packages than one install takes. A listed version in the set refuses the install, also when your own Node.js or Python would take another version.

### An exact version

`npm install name@1.2.3` and `pip install name==1.2.3` are first checked as before. Then:

- A version that passes its own check is refused when it brings in a listed or denied package, and asked about when it brings in a new one. Otherwise it passes as before.
- A version whose own check found nothing and lacked advisory evidence passes when the whole set is worked out and clear, as an install without a version does. Without `--registry` that install is left to the person.

### When the install is not cleared

ADG then answers as it does for the names alone, which is never a pass. For both npm and pip:

- a needed package is not on the registry, or no version of it fits. An npm optional or peer package may be missing.
- a package names a Git repository, a web address or a file as the place of something it needs
- the set has more than 500 packages, or the registry did not answer everything within 8 seconds
- a setting or variable changes which version is picked, what npm believes, or adds packages. For npm: for example `tag`, `before`, `min-release-age`, `resolution-mode` and `overrides`, and a `cache`, `ca`, `cafile` or `strict-ssl=false` line in `.npmrc`. For pip: every setting and `PIP_` variable but those that ADG knows change nothing, such as `timeout`, `user`, `require-virtualenv` and `disable-pip-version-check`. So `editable`, `group`, `python`, `trusted-host`, `pre`, `only-binary` and any setting that pip adds later stop a pass
- the command has `--prefer-binary` or `--prefer-offline`

For npm:

- a release ships its own lockfile (`npm-shrinkwrap.json`), so npm takes what it needs from a list inside the archive
- a `package.json` in the command's folder or above it overrides one of the packages or takes it from somewhere else
- an npm package under a scope is in the set, and a settings file or variable holds a login or sets a registry for a scope

For pip, ADG asks rather than guess whenever releases of pip could read the same data in different ways:

- a release comes only as wheels for particular systems, as `tensorflow`, `torch` and `pywin32` do. ADG cannot tell whether pip will find a wheel for yours.
- a release has no wheel with published metadata, or has a source archive and wheels for Python 2 or for releases before 3.9 only, so pip would build the package to learn what it needs
- a package is asked for with extras, and more than one version of it is possible
- the command pins a release that was withdrawn, or only pre-releases fit
- a limit, a condition or a metadata field is written in a form that ADG does not read exactly, or a wheel's metadata names another package or version than its file does

`npm install NAME` also installs every package that the project asks for and does not hold yet. ADG has not looked at those, so it clears the command only when there are none: each package that a `package.json` in the command's folder or above it asks for must be in `node_modules` at a version that fits. A package that is asked for from a folder, a repository or under a tag only has to be there. With `-g` the project is not looked at. `pip install` installs only what the command names and what comes with it.

### Limits

- ADG works out what the registry would give to an empty environment. pip keeps a package that is already installed when it fits, and then takes what that version needs. npm keeps a version that the project or its lockfile already names. Those are not in the set.
- ADG does not compare a lockfile with what is installed, and it does not read the other packages of a workspace. An install from a lockfile such as `npm ci` is not read by this check.
- The registry can publish a release between ADG's answer and the install, and ADG uses an answer for 10 minutes. pip also caches index pages. The install then takes a version that ADG did not see.
- ADG trusts what the registry says a version needs. It does not see a package that sits inside another package's archive, such as an npm `bundleDependencies` entry.
- Where a release has a source archive and wheels for only some systems or Python releases, pip may build the archive. ADG takes what the wheels need to be what the archive needs, and does not see the packages that building it takes.
- ADG assumes pip 24.1 or newer, Node.js 20 to 28, npm 9 to 13 and Python 3.9 to 3.15, and no pre-release interpreters.
- ADG reads conditions on Python versions exactly. A condition on the operating system or the interpreter counts as met.

To see the set for yourself, run `adg packages`, outside the agent:

```sh
adg --public --cache "$HOME/.adg-cache" packages npm express
adg --public --cache "$HOME/.adg-cache" packages pypi "requests[socks]>=2"
```

It prints one package and version to a line and exits 12 when the set is not complete. Without `--public` it uses only answers that are already in the cache.

## MCP and CLI scope

`adg connect kiro --live --cache DIR` prints only the MCP stanza. `adg serve --live --cache DIR` exposes only `check_dependency`. It accepts three strings, `ecosystem`, `name` and `version`. It accepts no path, command, policy, URL, credential or network option from the caller. Existing `--audit` and `--lock` modes still expose only their fixed snapshot. Both modes are read-only.

`adg request NAME VERSION --ecosystem npm --cache DIR` checks the same coordinate from the terminal. The CLI defaults to PyPI and also supports npm, crates.io, Go, Maven, NuGet, RubyGems and Packagist. The CLI accepts `--public` for explicit public data only. The agent server stays offline. The hook stays offline unless it is [set up with `--registry`](#ask-the-registry-about-a-name). Python policy rules apply only to Python. A new live session is required after changing a trusted policy. Restart after 100 calls or 1 MiB of session input. Concurrent requests can return UNKNOWN if the scanner is busy.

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
