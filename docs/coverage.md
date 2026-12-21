# Choose a check for your project

Run `adg` in a project directory. The same discovery is available as `adg init PATH --json`. ADG checks the directory you selected. In a monorepo, run it separately for each service. No account, network, configuration file, package manager or editor change is needed. No scripts are run. Discovery skips symlinked files and reads at most 1 MiB of package.json for selected dependency names.

| Stack | Input | What ADG checks |
|---|---|---|
| Python | uv.lock, poetry.lock, requirements.txt, pyproject.toml | [Project declarations](projects.md), optional local wheel review |
| Python | ADG JSON lock and pure wheels | Hashes, imports, policy, selected dependencies, optional OSV evidence |
| JavaScript and TypeScript | package-lock.json or npm-shrinkwrap.json v2/v3 | Listed registry versions including nested and dev packages. Requires npm registry URLs. Workspace links and other registries fail. |
| pnpm | pnpm-lock.yaml v9 | Exact npm coordinates from standard block-style packages entries. No YAML evaluation, workspace reconstruction or snapshot resolution. |
| Yarn Classic | yarn.lock v1 | Standard npm and Yarn registry entries with resolved URLs. Berry, links and aliases are unsupported. |
| JVM including Java and Kotlin | gradle.lockfile | Maven group, artifact and version across configurations. No Gradle execution. |
| Maven | dependency-tree.json | Nested children from an existing dependency:tree JSON export. Excludes the root project. No POM evaluation. |
| Ruby | Gemfile.lock | Single rubygems.org GEM section and simple versions. No Git, path or platform-specific entries. |
| Rust | Cargo.lock v3/v4 | crates.io entries. Local workspace entries without a source are excluded. Other sources fail. |
| Go | go.sum | Unique module versions, including historical and go.mod records. This can include unused versions. |
| PHP | composer.lock | Packages and dev packages with numeric release versions, including a leading v |
| .NET | packages.lock.json v1/v2 | Direct, transitive and centrally pinned packages across targets. Project references are excluded. |

In alpha.7, `adg check` and `adg ui` also include [npm metadata and source indicators](pre-push.md#inspect-a-file). Partial npm lock inventories retain supported registry findings offline and report missing coverage.

The seven non-Python ecosystems share an **advisory-only** check through `adg audit`. It trusts the listed identities, performs no package downloads and cannot establish the active graph, package origin, hash integrity, import ownership or installation safety. Python policy and rule overrides are rejected for this check. Invalid or unsupported files return exit 2. Limit each input to 8 MiB and 5,000 unique versions.

## Try it offline

Run `adg audit` in a directory with one supported lockfile. If several are present, select one explicitly, for example `adg audit Cargo.lock`. Public queries always require a filename. The first run lists versions and returns UNKNOWN (exit 12) without evidence. Use `--json` to see the full list. This is also a way to review what would be sent before opting into network requests.

For a project where **every listed name and version is public**, run the following from a trusted shell. Replace Cargo.lock with the file suggested by discovery.

```sh
adg audit Cargo.lock --public --cache "$HOME/.adg-public"
adg audit Cargo.lock --offline --cache "$HOME/.adg-public"
```

The first command sends package ecosystems, names and versions to OSV. ADG creates the private cache directory if needed. Never use a repository-controlled cache or send internal coordinates. Each invocation makes up to 100 new requests, including pagination. Above 100 versions a cache is required. Repeat the first command to continue filling it. Offline replay uses evidence less than 24 hours old. If requests repeatedly fail, inspect the reported missing evidence before retrying.

ALLOW (0) means no active advisory was reported for those queries. REVIEW (10), UNKNOWN (12) and BLOCK (11) require investigation. A blocking finding takes precedence over missing evidence. Keep JSON reports private when they contain internal package names.

## What discovery means

A framework or service label only indicates a known filename or dependency declaration. Examples include Django, React, Next.js, Angular, Laravel, Docker, Vercel, Firebase, Supabase and Amazon S3. ADG does not connect to those accounts or inspect deployed services. Projects using those frameworks can use the supported inputs above. A pom.xml or Gradle build file by itself is a discovery hint. Bun, Swift, Dart and Elixir currently provide discovery only. Use `adg demo` to try the Python workflow with fictional packages if no compatible file is present.

## Standalone browser review

The downloadable adg-review.html reads one UTF-8 file up to 4 MiB and 5,000 entries, plus an optional previous file of the same name. Choose files from different directories. The table highlights additions, removals, and changes in the fields below. Exported JSON contains all rows, including package names and versions. Keep private reports local. Closing or clearing the page discards the in-memory selection.

| File | Selected information |
|---|---|
| requirements.txt | Simple requirements, version constraints, SHA-256 pins and spelling similar to openai or anthropic. Markers, extras, remote sources and includes are unsupported. |
| package.json | Direct, development, peer and optional declarations, plus selected installation and preparation scripts. Script bodies and nonstandard sources stay out of the report. |
| package-lock.json | Standard npm v2/v3 registry entries by installation path. Review changed integrity values, aliases, installation flags and unexpected origins. Linked workspaces are unsupported. |
| go.sum | Module and go.mod hashes by version. A new version appears as a removal and addition when the prior version disappears. |
| composer.lock | Regular and development package versions, source and distribution references and plugin flags. |
| packages.lock.json | NuGet v1/v2 resolved entries and content hashes by target, excluding project references. |

This page compares selected declarations and metadata only. A matching recorded hash does not verify the actual archive. Absence of flags says nothing about malware, advisory status or installation safety. There is no execution, advisory lookup, import inventory or policy approval in the standalone page. Use the Rust CLI for package inspection. The CLI's HTML snapshots are separate from this file picker.
