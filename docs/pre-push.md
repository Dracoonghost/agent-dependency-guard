# Review package contents and outgoing Git changes

Use a CLI built with the MCP feature for hook setup. Build from a trusted ADG checkout with Rust 1.95 or later and a C compiler. Install the binary outside the repository you intend to review.

```sh
cargo install --locked --path . --features mcp --root "$HOME/.local"
```

## Set up a project

At the root of a trusted Git checkout, run the first command to preview the selected clients, files, executable, cache and policy. Inspect the full generated settings with `--json`. The second command writes project files. The last command checks the selected configuration without making changes.

```sh
adg sync --strict
adg sync --strict --apply
adg sync --strict --verify
```

- `--verify` checks the selected files against the generated content, including scanner path and hook mode, and requires a private cache directory. It exits 2 if the setup cannot be verified. JSON reports include `settings_verified` and `cache_present` on a completed verification. Test the actual client and evidence freshness separately. Specify client names to check the same set across machines. Without explicit names only currently detected clients and the Git hook are checked.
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

### Before your first push

`adg check package.json` looks at the manifest alone. A strict pre-push hook also checks the committed lockfile and required advisory evidence. From the repository root, review the committed tip using the same private cache and policy as the hook. For the default cache and built-in policy, run the following command after committing.

```sh
adg head --cache "$HOME/.adg-cache"
```

| Finding | How to proceed |
|---|---|
| `npm.lock-unavailable` | Review and commit a supported lockfile alongside the manifest. |
| `npm.root-unverified` | Reconcile the committed dependency declarations with the lock. Check the [supported lockfile formats](coverage.md). |
| Missing or stale advisory evidence | Ask the cache owner for fresh evidence for the locked versions, then rerun the check. |

An uncommitted fix leaves the outgoing Git objects unchanged. The tip review cannot predict every result of a push. The actual hook also checks the proposed refs and available remote bases.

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

The scanner compiles 12 embedded YARA-X signatures locally. Run `adg rules list` to see the full [threat detection library](threat-library.md). They run on nonempty files reached during supported wheel and digest-bound npm scans, plus selected standalone source and npm metadata inputs. A match produces REVIEW even when syntax analysis is incomplete. The [standalone prose exception](threat-library.md#scope-and-safeguards) retains a DNS-only match as informational when all relevant terms appear in separate sentences of one plain comment. Documentation and data in archives can still match. Run `adg doctor` to test the embedded rules and scanner reset.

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

For a tarball, supply a single independently verified SRI value such as `sha512-` followed by the base64 digest of the compressed bytes. SHA-256 and SHA-384 also work. A mismatch blocks before decompression. An unbound tarball stays unopened and returns UNKNOWN, including in Git. The reader accepts a single gzip stream containing regular files and directories under `package/` with a root manifest. Older type packages can use a single directory matching the unscoped name in an `@types` manifest with an exact version. That layout permits only non-executable declaration files, the manifest and selected metadata and documentation. A directory such as `demo v1.2` requires `@types/demo` and a numeric `1.2.x` manifest version with an exact patch number. This layout triggers REVIEW. Limits are 8 MiB compressed, 16 MiB expanded, 4,096 members and 10 seconds checked between members. Unsupported entries or formats may require separate inspection. No extraction or package execution occurs.

An oversized stream stays UNKNOWN. ADG first checks signatures, manifest entries and native build markers in the bounded prefix. It then uses any remaining time to inspect complete source files in that prefix. A partial file cannot establish coverage or package identity. Truncated reports keep an example of each distinct rule when possible and include an incomplete finding. Non-executable UTF-8 license and notice files without a shebang or NUL are recognized as documentation regardless of filename case.

Selected non-executable editor, ignore, lint and build metadata must match bounded formats. Tool settings that can load external modules require REVIEW. So do `indent = off` in EditorConfig, boolean `instrumentation` in `.nycrc` and ESLint line comments following a comma outside a quoted string. Duplicate configuration keys in JSON remain unsupported. An extensionless command with an exact Node.js launch line is inspected as JavaScript and requires REVIEW. Literal Makefile recipes require REVIEW. Dynamic Makefiles and shell scripts remain incomplete even when text matching finds additional indicators.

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

The reader normalizes CR and CRLF line endings and a leading UTF-8 byte order mark. It reports unsupported Python encoding declarations as incomplete. In a wheel, a literal U+FFFD in valid UTF-8 Python source requires REVIEW if the parser accounts for every occurrence in comments or ordinary unprefixed strings and completes the file. Unsupported encodings, ambiguous text and incomplete syntax still produce UNKNOWN. In Python path files it inspects import lines beginning at column one and preserves line numbers. Selected checks recognize simple literal assignments, environment lookups, credential paths and explicit request fields. A name can be reused or shadowed and the checks do not track data flow across scopes.

When a TypeScript declaration fails to parse, ADG can retry module-qualified types, type queries, type-only wildcard exports, variance modifiers and anonymous default signatures. It checks each substitution against the resulting syntax tree, retains the first pass's findings and shares the time and node budgets across passes. Additional checked forms include `global` blocks directly inside declared modules, properties named `abstract` and optional mapped types with a space before the colon. These forms require REVIEW when the retry succeeds. A failed check leaves the file incomplete.

In `.ts`, `.cts` and `.mts` files, ADG counts a flat sequence of union types as one level of nesting. Every syntax node still counts toward the inspection limits below. Grouping and nested types count toward the 128-level limit. A flat union that takes the syntax tree beyond 128 levels requires REVIEW, and physical depth past 512 always returns UNKNOWN.

Non-executable `.js.flow` files can receive a partial compatibility check with the TypeScript grammar. A successful parse still requires REVIEW.

Inside a digest-bound npm archive, JavaScript with a long physical line can receive an additional check. ADG feeds the full text to the parser in chunks of at most 32 KiB. Each region must fit within 32 KiB. Boundaries are newlines, semicolon tokens and commas separating array or object entries. Punctuation in strings, regular expressions or comments cannot split a region. Literal replacement characters in strictly decoded UTF-8 must be accounted for in comments or ordinary quoted string fragments. These exceptions require REVIEW even with a complete syntax tree. Unsupported forms, parser errors and exhausted budgets still produce UNKNOWN.

### Large npm source files

The source visitor allows up to 2,048 selected members and 16 MiB of source per package. The usual per-file limits are 512 KiB and 100,000 syntax nodes. For larger JavaScript and TypeScript files inside a digest-verified npm archive, ADG can inspect up to 2 MiB in one syntax tree. This keeps call sites, import aliases and line numbers connected across reads. The extra pass applies to `.js`, `.mjs`, `.cjs`, `.ts`, `.mts` and `.cts` members. Standalone files and Python wheels retain their original limits.

| Check | Limit or required evidence |
|---|---|
| Input | Strict UTF-8 with no NUL bytes. The parser must read all normalized source bytes and reach the end. |
| Syntax | One complete tree with every node visited. Large declarations receive no grammar rewrite. |
| Complexity | At most 100,000 node starts in **any** 512 KiB span and 200,000 total. Existing depth and 32 KiB region limits apply. |
| Lines | Up to 30,000 lines outside verified documentation. At most 30,000 line starts in any 512 KiB span and 60,000 lines total. |
| Time and work | 500 ms per large file including any supplemental scan, 6,000 parser progress callbacks and a shared two-second budget for large source analysis within the archive deadline. |

For large files over 30,000 lines, ADG checks whether documentation accounts for the excess. Only lines starting with `/**` or `*` after spaces or tabs can count toward this exception. The parser must confirm a complete `/** ... */` comment with no other text on its opening or closing line. Code, blank lines and unverified text count toward the usual 30,000. The whole source stays in the parser, including every comment. Unusually dense lines, ambiguous Unicode line separators or any failed check keep the extended inspection incomplete.

Complete large files receive `npm.large-source` and require REVIEW. Missing coverage remains UNKNOWN. A finding from a partial scan can still help a reviewer. The scanner checks original member bytes with YARA-X independently of the syntax result.

For eligible large files, ADG checks the original bytes for selected WebAssembly, worker, dynamic code, native loading and child process patterns before the parser can exhaust the time budget. This lexical check shares the existing deadlines. A complete syntax scan uses only its normal findings. If a line, parser work, node or time limit prevents completion, ADG can also report the collected patterns as `npm.partial-*` review findings.

Each category reports at most one zero-based byte offset in the original archive member. ADG normally gives the first match. If the syntax visitor reaches a node limit, ADG prefers the last match at or beyond the stopping point. It suppresses a duplicate when the corresponding syntax finding already identifies the same call. Open the original file at the reported offset before formatting it.

These patterns are leads for review. A module reference may be unused, a name may refer to a local definition and the lexical check can misread regular expressions or miss aliases, computed names and encoded code. It can also stop early on malformed input, excessive template nesting or timeout. Heavy CPU load may reduce the evidence available before a deadline. The inspection gap stays UNKNOWN even when there are no matches or fresh advisory data is available.

For these oversized members, ADG also checks for quoted, contiguous base64 WebAssembly version 1 payloads, including selected data URLs. It checks up to four candidates per member and 2 MiB of encoded data per candidate. A matching header identifies bytes worth inspecting even if they appear in a comment. ADG reports a digest and available module details without running the module. Binary behavior stays UNKNOWN. Concatenated, escaped, compressed and dynamically generated payloads can escape this check.

These limits operate inside the scanner process. They provide no isolation or general malware detection guarantee.
