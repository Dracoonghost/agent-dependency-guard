# Security boundaries of the scanner preview

Run as an unprivileged user with a trusted executable, policy, clock, filesystem and cache. Restrict network access independently. Do not use this alpha as an approval authority, sandbox or malware verdict. It has not passed an independent security audit.

## Data and limits

- Inputs are treated as data. Local wheels are read into memory, then checked against a strict ZIP32 subset with stored or deflated members. Archive contents are never extracted to a workspace. Each central record must match its local header. Unsupported flags, special files, duplicate paths, traversal, comments, extra fields, directory entries and non-ASCII paths are rejected. Real packages outside this subset can return UNKNOWN.
- Per wheel limits are 50 MiB compressed, 200 MiB expanded, 25 MiB per entry, 2 MiB per metadata file, 10,000 entries and 512 path bytes. The 10-second check runs between entries. There is no OS-level CPU or memory isolation. The purpose-built ZIP subset needs independent fuzzing and review before production use.
- Accepts py3-none-any and py2.py3-none-any wheels with simple numeric release versions and strict metadata including SHA-256 RECORD rows. Supports .data/purelib and .data/platlib relocation. No native wheels, bytecode, source builds, editable installs, runtime import analysis or general marker evaluation. See [supported target conditions](docs/targets.md). Numeric version comparisons apply only to already supplied wheels. The CLI limits local reviews to 100 wheels and 500 MiB in aggregate, and pin scans to 10 pins. Inventory capacity is 25,000 paths and 500 displayed findings.
- [Behavior indicators](docs/pre-push.md#behavior-indicators) are bounded static observations. A match can describe legitimate instrumentation, compliance copies or installation steps. Absence of a match cannot establish safe execution. Only the Git check compares patch releases when a suitable previous manifest is available.
- YARA-X compiles only the embedded rules with file includes disabled. No package or agent can submit rule text. ADG passes file bytes in memory. A signature scan has a 16 MiB per-file limit and a one-second soft timeout. A reported failure leaves a local coverage gap. A member rejected earlier can remain entirely unscanned. Inspect the scope and gaps even if there are zero matches.
- The [npm cache import](docs/agent-setup.md#supply-an-npm-archive) requires an independently trusted digest. ADG verifies the bytes and manifest each time a binding is present. The cache itself belongs to the operator. A writer with the same permissions can replace both the digest and bytes or remove the binding. Registry-only results have narrower scope. Direct installs can fetch different bytes.
- The scanner checks supplied artifacts. It does not inspect installed distributions, runtime imports, target interpreter constraints, build environments or unrelated project files. A legitimate owner can publish compromised code. RECORD can be rewritten by a publisher. A trusted external lock matters.
- HTTPS traffic is opt-in and scoped to pypi.org, files.pythonhosted.org and api.osv.dev. No redirects or environment proxies. The host resolver and TLS trust chain remain part of the trust boundary. No independent IP-level egress control. Live validation is limited to a fixed public smoke test. Metadata responses are capped at 4 MiB each. Network errors are never evidence of a clean result.
- The cache is optional, plaintext, unbounded across runs and mutable by the current account. Checksums detect accidental corruption, not an attacker rewriting both bytes and digests. Delete the chosen cache directory to clear it. Do not share cache directories, use untrusted path ancestors or scan files that can change concurrently. File checks are not race-proof.
- CLI reports and MCP snapshots are advisory. A peer with the same OS privileges can replace the scanner, change inputs or install outside the workflow. Never accept an agent-supplied report as authorization. The optional [staging experiment](docs/staging.md) writes inactive files and mutable local receipts in an operator-controlled directory. It cannot authorize installation or enforce separation of users.

- Trusted users may opt into a restricted rule pack. It can request review only. The validator never executes supplied code or loads a pack by directory discovery. Verify rule recommendations independently before sharing.
- OSV pagination stops after eight pages per pin. Missing or malformed continuations preserve earlier findings and prevent a clean required check. Within a readable page, malformed records leave valid sibling findings intact. A withdrawal must have a valid timestamp no later than retrieval. A cached exact Python pin remains eligible for advisory review even when a sibling requirement is unresolved.

## Development source and Git checks

[Static indicators and Git reviews](docs/pre-push.md) run in process. The syntax parsers include native Tree-sitter code. Archive members, manifest data and shell events are never executed by these checks. Text matching and syntactic indicators can miss malicious behavior and flag routine maintenance. A tarball digest must come from an independently trusted source. Keep the scanner and policy outside the target repository.

Git protection reads selected tip objects only. A local user can bypass hooks. The default mode continues on ordinary UNKNOWN and REVIEW results. Malformed ref updates and exhausted Git file or byte budgets stop both modes. Use strict mode to stop these outcomes and retain independent CI checks. Review generated files before applying them. Do not publish machine-specific paths or trust prompts.

## Agent checks in alpha.8

[Dynamic MCP and hook checks](docs/agent-setup.md) use operator-selected local evidence. Missing evidence stops a recognized request. The shell hook does not parse every possible command, constrain a compromised client, or bind an external package manager to the reviewed bytes. The agent and its tools may be able to edit project settings. Protect the scanner, trusted policy and cache independently. Only use `--public` for intentionally public inputs. A client can forward local MCP responses to a remote model.

The [Linux handoff](docs/staging.md#isolated-linux-handoff) is an experiment for isolated disposable runners with inert input. No activation or independent authority is provided by the distributed scanner. Do not deploy this experiment in production.

Source rules flag selected operations. They do not cover every historical vulnerability, and a clean result cannot establish that a dependency is patched. Check the advisory status, input identity and missing evidence separately. The [threat library](docs/threat-library.md) explains when legitimate code can overlap these patterns.

## Local tools and project inputs

Discovery labels are hints. The [cross-ecosystem audit](docs/coverage.md) looks up listed names and versions only. A lock can omit dependencies, contain duplicate JSON fields or misrepresent package origins. Check the offline inventory before allowing any public queries. Never treat an advisory-only result as a full project check.

Only use the Git HEAD comparison in a trusted checkout. For untrusted inputs, use two explicit paths with --before to avoid launching Git. A manifest comparison does not establish that a lock is current or complete. Never use --public for unknown or private projects.

The experimental resolve command executes a trusted user-selected Python interpreter and one digest-pinned pip tool, outside the candidate directories. It uses isolated mode, a cleared environment, a private staging directory and a dry run. Python audit hooks are additional checks, not a sandbox. The process shares the caller’s privileges. No security boundary against a malicious interpreter, a compromised host, same-user modifications, resource exhaustion or a resolver defect is claimed. Use an independently isolated environment. The result cannot authorize an installation.

## Reporting and preview limitations

Review the actual dependency graph and advisories, license obligations and upstream SDK support. Run isolated parser fuzzing, Linux and macOS builds, benign opt-in API checks and a real agent integration test. Use GitHub’s private “Report a vulnerability” option under Security if available. Otherwise contact the owner privately through the [maintainer profile](https://github.com/Dracoonghost) or open a public issue requesting a private contact without disclosing the problem. Only use inert reproductions and redacted diagnostics. Never attach live malware or credentials.
