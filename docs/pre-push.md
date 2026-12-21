# Review package contents and outgoing Git changes

These commands require the alpha.7 CLI. Build from a trusted ADG checkout with Rust 1.95 or later and a C compiler. Install the binary outside the repository you intend to review.

```sh
cargo install --locked --path . --features mcp --root "$HOME/.local"
```

## Set up a project

At the root of a trusted Git checkout, run the first command to preview the selected clients, files, executable, cache and policy. Inspect the full generated settings with `--json`. The second command writes project files.

```sh
adg sync --strict
adg sync --strict --apply
```

- `adg sync` combines [agent setup](agent-setup.md) with a Git pre-push hook. Select clients explicitly with `adg sync codex claude` or use `--git-only`. Agent discovery is a local hint. Restart the client and review each trust prompt.
- `adg setup` keeps the agent-only workflow. Add `--git` to include Git. `--strict` implies Git and controls only push decisions. Use `--hold` for agent install requests.
- Add `--policy /trusted/team.toml` to use an external ownership policy requiring fresh advisories. The default private evidence directory is `$HOME/.adg-cache`. Keep it outside the project and protected from the agent. Choose an alternative with `--cache /trusted/cache`. No command in the hook enables network access.
- Repeating the same setup leaves matching files unchanged. To uninstall, repeat the original command with `--remove --apply`, including the original mode and client selection. Only matching, single-link files with the expected owner and modes are eligible on Unix. The cache and directories remain. Remove an existing generated setup before switching modes or moving the scanner.
- Review and exclude machine-specific client files from commits. ADG leaves existing settings, other hooks, Git configuration and client trust decisions alone. Setup attempts to undo completed file changes if a later write fails. Inspect the plan after an interruption. Do not run setup alongside other writers.

| Result | Default push | Strict push |
|---|---|---|
| ALLOW within the inspected scope | Continue | Continue |
| REVIEW or UNKNOWN | Warn and continue | Stop |
| BLOCK | Stop | Stop |
| Broken scanner, malformed ref input, unreadable tip, exceeded Git input budget or overall timeout | Stop | Stop |

A new branch gets a full tip review with no comparison. An unavailable nonzero base also produces UNKNOWN. ADG rejects incomplete records, inconsistent deletion markers and repeated destinations before scanning. Deleting a branch needs no tip scan. A push with no selected inputs is explicitly labeled. Git hook exits are 0 to continue, 1 to stop on a decision and 2 for invalid input or configuration. A missing executable also fails the hook. Use `adg head --json --cache "$HOME/.adg-cache"` for a full review of committed HEAD with the usual scanner exit codes.

### Hook managers and worktrees

Automatic installation requires an owned Unix repository root, a normal unshared `.git/hooks` directory and no configured `core.hooksPath`. ADG refuses conflicting files, symlinks and linked worktrees. With an existing manager, add an explicit invocation of the trusted absolute binary in its pre-push wrapper. Run it from the worktree root. Preserve the original arguments for the other hook and replay the full stdin separately for each reader. For example, adapt these paths in a trusted wrapper.

```sh
set -eu
umask 077
updates=$(mktemp)
trap 'rm -f "$updates"' EXIT
cat > "$updates"
/trusted/bin/adg pre-push --strict --offline --cache /trusted/cache < "$updates"
/trusted/bin/other-pre-push "$@" < "$updates"
```

### What gets checked

ADG reads each [pre-push update](https://git-scm.com/docs/githooks#_pre_push) and uses the proposed local object and supplied remote object, including on force pushes. It uses NUL-delimited Git trees and reads blobs by object ID without a checkout, text conversion, replacement refs or lazy fetching. Uncommitted edits do not change the check.

Each tip includes nested [supported manifests and locks](coverage.md), `package.json`, `binding.gyp`, `setup.py`, `sitecustomize.py`, `usercustomize.py`, `.pth`, `.whl` and `.tgz` files. Unchanged selected inputs still receive a current evidence review. The report includes changed paths, inventory counts, and samples of added and removed versions or constraints. Missing baselines mean the whole inventory is shown as new to the comparison. Removed inputs require review. Symlinked inputs, submodules, unsupported formats and reached limits give incomplete coverage. There is no arbitrary recursive source scan.

A Git comparison of two manifests for the same npm package can also flag a new runtime or optional dependency during a patch update. Both versions must be stable numeric releases with the same major and minor versions and a higher patch number. This check needs the previous manifest. A new branch or a single archive lacks that context. Verify the new dependency's purpose and inspect its exact bytes. A legitimate bug fix can add a dependency.

For npm, changes to lifecycle scripts, install flags, same-version integrity or source, aliases, weak or missing hashes, links, nonstandard sources and potential native builds warrant attention. A [lock flag](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/) cannot reveal the script. The Git check looks for a sibling lock when declarations exist. For npm v2/v3 it compares both sides of the root declarations, including optional and peer entries. It checks that each has a corresponding package and verifies exact direct versions. Missing entries or noncanonical registry tarball paths produce UNKNOWN. Review omitted platform-specific or optional dependencies independently. The checker does not resolve ranges, workspaces or the dependency graph. For Yarn and pnpm, the Git check requires exact declared versions in the sibling inventory. Ranges with no verified direct mapping produce UNKNOWN.

Limits per invocation include 64 KiB of Git input, 24 updates, 8 MiB per tree listing or blob, 1,024 selected paths per tree, 128 tip inputs, 32 MiB of distinct blob reads including comparisons, 100 displayed findings and 90 seconds overall. Exhausting a Git file or byte budget stops the push in both modes. A partial scan could miss a blocking input. Case variants of selected filenames get an ambiguity finding. The JSON change lists show up to 25 examples per direction and input. Review large changes separately. A local hook can be skipped or modified. It does not scan every intermediate commit, grant permission to install or replace independent CI and later advisory monitoring.

## Inspect a file

```sh
adg check package.json
adg inspect src/client.py --json
adg inspect archive.tgz --integrity "$TRUSTED_SRI" --json
adg inspect example-1.0-py3-none-any.whl --cache "$HOME/.adg-cache"
```

The alpha.7 build compiles 12 embedded YARA-X signatures locally. Run `adg rules list` to see the full [threat detection library](threat-library.md). They run on nonempty files reached during supported wheel and digest-bound npm scans, plus selected standalone source and npm metadata inputs. A match produces REVIEW even when syntax analysis is incomplete. The [standalone prose exception](threat-library.md#scope-and-safeguards) retains a DNS-only match as informational when all relevant terms appear in separate sentences of one plain comment. Documentation and data in archives can still match. Run `adg doctor` to test the embedded rules and scanner reset.

### Behavior indicators

ADG inspects selected Python, JavaScript and TypeScript expressions without executing them. It follows direct arguments and selected local assignments through simple containers, serialization and encoding. Findings point to source lines and omit the captured values.

| Observed behavior | What to check |
|---|---|
| Sensitive data in a DNS name, URL or log | Check the data source, redaction, destination and retention. |
| [Indexed updates and repeated header reads](threat-library.md#property-and-header-checks) in inspected source | Check path validation, property ownership and the final header string. |
| Local write or [repository API change](threat-library.md#workflow-changes) to a GitHub Actions workflow, or replacement of package.json from a document | Verify the generated contents, changed permissions and purpose of the operation. |
| Network call with a credential file's contents, an environment collection, or host and account details | Verify the destination, required fields and consent. A file reference elsewhere in the same source can also trigger a broader warning. |
| Network output used in an execution call or written to a path later used to launch a program | Verify the download, digest and program identity. Compare both operations in the source. |
| Write to a shell profile, startup file, SSH authorization file or Git hook | Check for a required setup step and limit changes to the intended environment. |
| Reassignment of both global fetch and an XMLHttpRequest prototype method | Check instrumentation and ensure requests cannot be redirected or altered unexpectedly. |
| A literal blind-copy address in a recognized mail call | Confirm who approved that destination. A legitimate archive mailbox may also match. |
| Inline interpreter flags, downloader and interpreter combinations, or a bootstrap with its companion file in an npm lifecycle | Review what runs and when. Publishing scripts can use the same mechanisms as automatic installs. |

The additional checks follow at most four assignments within a lexical block. Each trace is bounded to 96 visited expressions, eight levels and 4 KiB per expression. Other analysis and file limits still apply. Aliases, callbacks, other files, dynamic names and larger expressions can hide relationships. The engine does not observe actual network traffic or prove malicious intent.

For a tarball, supply a single independently verified SRI value such as `sha512-` followed by the base64 digest of the compressed bytes. SHA-256 and SHA-384 also work. A mismatch blocks before decompression. An unbound tarball stays unopened and returns UNKNOWN, including in Git. The reader accepts a single gzip stream containing regular files and directories under `package/` with a root manifest. Older type packages can use a single directory matching the unscoped name in an `@types` manifest with an exact version. That layout permits only non-executable declaration files, the manifest and selected metadata and documentation. Limits are 8 MiB compressed, 16 MiB expanded, 4,096 members and 10 seconds checked between members. Unsupported entries or formats may require separate inspection. No extraction or package execution occurs.

An oversized stream can still yield lifecycle or native build findings from complete entries in the bounded prefix. The stream remains incomplete. No source scan is attempted on an oversized stream. Truncated reports keep an example of each distinct rule when possible and include an incomplete finding. Non-executable UTF-8 license and notice files without a shebang or NUL are recognized as documentation regardless of filename case.

Selected non-executable editor, ignore, lint and build metadata must match bounded formats. Tool settings that can load external modules require REVIEW. An extensionless command with an exact Node.js launch line is inspected as JavaScript and requires REVIEW. Literal Makefile recipes require REVIEW. Dynamic Makefiles and shell scripts remain incomplete even when text matching finds additional indicators.

ADG looks for native and WebAssembly signatures in member bytes and records a SHA-256 digest. A noncanonical tar path remains incomplete, including when it resolves to the same destination as another entry.

- For supported Mach-O, ELF and PE headers, ADG reports CPU targets, writable executable mappings and ELF executable stack requests. It counts Mach-O undefined externals, ELF undefined global and weak dynamic symbols, and Windows standard and RVA-based delay imports. Counts include repeated references across architectures. Imports identified only by number are counted separately. Selected names suggest capabilities such as networking, script evaluation, clipboard access or process launch. A reference can be unused. Two names in one file do not establish data flow.
- The native reader reports selected program and module entry declarations, ELF dynamic initialization tags and array slots, Mach-O routine and initializer declarations, and PE thread-local storage (TLS) callback counts. Only unambiguous file-backed regions are used for PE address translation. Slots can be empty, repeated or relocated. These counts cannot tell you which imports an initializer uses.
- For supported WebAssembly modules, ADG reports import categories, a declared start function, function exports, framed code bodies and one 32-bit memory's origin, sharing, exports and page limits. A page is 64 KiB. An unspecified maximum means the module provided no explicit maximum. An exported `_start` or `_initialize` requires a caller. The start section can run during instantiation. ADG follows direct function references from that section within a limit of 1,024 functions and 512 KiB of instruction bytes. It reports selected memory and atomic operations. Indirect targets stay unresolved. Unsupported instructions or exhausted budgets leave the start analysis incomplete. Direct references include branches that might never run.
- In JavaScript and TypeScript, direct calls to `WebAssembly.instantiate`, `WebAssembly.instantiateStreaming` and `new WebAssembly.Instance` trigger REVIEW. Check which module is supplied and what its host bindings permit. A call alone cannot establish that it uses a particular sibling file. Aliases and shadowed globals can affect matching.
- For digest-bound npm JavaScript, the bounded syntax traversal continues to collect indicators on overlong lines within the file budget. A region exceeding the limit remains incomplete. A NUL byte still produces UNKNOWN. ADG can collect a host call from a same-length copy only if the syntax parses and every masked NUL falls inside an ordinary quoted string fragment.
- These bounded readers omit symbol names and user-defined export names from reports. Missing or malformed tables and unsupported layouts can leave the inventory incomplete. Static linking, runtime resolution and indirect operations can hide behavior. ADG never loads this code, validates its instructions or treats an empty import list as proof of safety. Compiled behavior stays UNKNOWN. Review the exact member digest, independent build provenance and behavior before approval.

ADG recognizes a limited subset of icon containers, grammar files, comments, release notes and manual pages. It checks image bounds and only decompresses supported PNG streams within a shared per-archive budget. Protobuf declarations, tool settings and Apple entitlement dictionaries can produce review findings. ADG never resolves schema imports, reads external XML definitions or runs a generator. For supported JavaScript filenames containing a literal dollar sign, the report uses a path digest and requires review.

An executable license still requires review even when the attribution format and normalized MIT grant and disclaimer match the reference. Other executable documents and configurations remain incomplete. Embedded Yarn locks, submodule URLs, environment settings and native build directives can supply additional evidence while the package stays incomplete. The enclosing archive digest does not verify referenced artifacts.

Supported pure wheels use the same archive bytes for source inspection, RECORD checks and inventory. Space-indented continuations are accepted only in the ignored License field of METADATA. Verified wheels with extra scripts or data destinations retain source findings and an unsupported layout warning. ADG omits those destinations from the import inventory. The CLI, Python MCP requests and agent hooks share those findings. npm agent requests can inspect the exact archive imported into the operator cache. Missing or invalid evidence remains visible. A Git tip alone does not supply a trusted digest for an npm archive. The standalone browser file picker has separate coverage.

Inspection can also retain verified inventory from a wheel with a dotted distribution name or a literal directory such as `{{folder}}`. ADG never expands a template. Both layouts remain incomplete and ineligible for staging.

Static checks use Tree-sitter for Python, JavaScript and TypeScript source. They flag selected credential and network operations, decoding with dynamic execution, networking with process or shell calls, native loading and Python startup indicators. Simple aliases and multiline calls are supported. Lifecycle command matching is textual. Findings identify locations without reproducing commands or source text. Co-occurrence within a file can be benign. Indirect calls, alias rebinding, dynamic imports and generated code can evade these checks.

The reader normalizes CR and CRLF line endings and a leading UTF-8 byte order mark. It reports unsupported Python encoding declarations as incomplete. In Python path files it inspects import lines beginning at column one and preserves line numbers. Selected checks recognize simple literal assignments, environment lookups, credential paths and explicit request fields. A name can be reused or shadowed and the checks do not track data flow across scopes.

When a TypeScript declaration fails to parse, ADG can retry module-qualified types, type queries, type-only wildcard exports, variance modifiers and anonymous default signatures. It checks each substitution against the resulting syntax tree, retains the first pass's findings and shares the time and node budgets across passes. A failed check leaves the file incomplete. Non-executable `.js.flow` files can receive a partial compatibility check with the TypeScript grammar. A successful parse still requires REVIEW.

Inside a digest-bound npm archive, JavaScript with a long physical line can receive an additional check. ADG feeds the full text to the parser in chunks of at most 32 KiB. Each region bounded by a newline or a semicolon token must also fit within 32 KiB. A semicolon inside a string or comment cannot split a region. Literal replacement characters in strictly decoded UTF-8 must be accounted for in comments or ordinary quoted string fragments. These exceptions require REVIEW even with a complete syntax tree. Unsupported forms, parser errors and exhausted budgets still produce UNKNOWN.

The source visitor allows up to 2,048 selected members, 16 MiB of source per package and 512 KiB per file. It bounds line length, line count, syntax tree depth and node count, parser time and retained indicators. Gaps return UNKNOWN. These are in-process limits. No isolation or general malware detection guarantee is implied.
