# Security boundaries of the scanner preview

Run as an unprivileged user with a trusted executable, policy, clock, filesystem and cache. Restrict network access independently. Do not use this alpha as an approval authority, sandbox or malware verdict. It has not passed an independent security audit.

## Data and limits

- Inputs are treated as data. Local wheels are read into memory, then checked against a strict ZIP32 subset with stored or deflated members. Archive contents are never extracted to a workspace. Each central record must match its local header. Unsupported flags, special files, duplicate paths, traversal, comments, extra fields, directory entries and non-ASCII paths are rejected. Real packages outside this subset can return UNKNOWN.
- Per wheel limits are 50 MiB compressed, 200 MiB expanded, 25 MiB per entry, 2 MiB per metadata file, 10,000 entries and 512 path bytes. The 10-second check runs between entries. There is no OS-level CPU or memory isolation. The purpose-built ZIP subset needs independent fuzzing and review before production use.
- Accepts py3-none-any and py2.py3-none-any wheels with simple numeric release versions and strict metadata including SHA-256 RECORD rows. Supports .data/purelib and .data/platlib relocation. No native wheels, bytecode, source builds, editable installs, runtime import analysis or general marker evaluation. See [supported target conditions](docs/targets.md). Numeric version comparisons apply only to already supplied wheels. The CLI limits local reviews to 100 wheels and 500 MiB in aggregate, and pin scans to 10 pins. Inventory capacity is 25,000 paths and 500 displayed findings.
- The scanner checks supplied artifacts. It does not inspect installed distributions, runtime imports, target interpreter constraints, build environments or unrelated project files. A legitimate owner can publish compromised code. RECORD can be rewritten by a publisher. A trusted external lock matters.
- HTTPS traffic is opt-in and scoped to pypi.org, files.pythonhosted.org and api.osv.dev. No redirects or environment proxies. The host resolver and TLS trust chain remain part of the trust boundary. No independent IP-level egress control. Live validation is limited to a fixed public smoke test. Metadata responses are capped at 4 MiB each. Network errors are never evidence of a clean result.
- The cache is optional, plaintext, unbounded across runs and mutable by the current account. Checksums detect accidental corruption, not an attacker rewriting both bytes and digests. Delete the chosen cache directory to clear it. Do not share cache directories, use untrusted path ancestors or scan files that can change concurrently. File checks are not race-proof.
- CLI reports and MCP snapshots are advisory. A peer with the same OS privileges can replace the scanner, change inputs or install outside the workflow. Never accept an agent-supplied report as authorization. The optional [staging experiment](docs/staging.md) writes inactive files and mutable local receipts in an operator-controlled directory. It cannot authorize installation or enforce separation of users.

- Trusted users may opt into a restricted rule pack. It can request review only. The validator never executes supplied code or loads a pack by directory discovery. Verify rule recommendations independently before sharing.
- OSV pagination stops after eight pages per pin. Missing or malformed continuations preserve earlier findings and prevent a clean required check.

## Local tools and project inputs

Discovery labels are hints. The [cross-ecosystem audit](docs/coverage.md) looks up listed names and versions only. A lock can omit dependencies, contain duplicate JSON fields or misrepresent package origins. Check the offline inventory before allowing any public queries. Never treat an advisory-only result as a full project check.

Only use the Git HEAD comparison in a trusted checkout. For untrusted inputs, use two explicit paths with --before to avoid launching Git. A manifest comparison does not establish that a lock is current or complete. Never use --public for unknown or private projects.

The experimental resolve command executes a trusted user-selected Python interpreter and one digest-pinned pip tool, outside the candidate directories. It uses isolated mode, a cleared environment, a private staging directory and a dry run. Python audit hooks are additional checks, not a sandbox. The process shares the caller’s privileges. No security boundary against a malicious interpreter, a compromised host, same-user modifications, resource exhaustion or a resolver defect is claimed. Use an independently isolated environment. The result cannot authorize an installation.

## Reporting and preview limitations

Review the actual dependency graph and advisories, license obligations and upstream SDK support. Run isolated parser fuzzing, Linux and macOS builds, benign opt-in API checks and a real agent integration test. Use GitHub’s private “Report a vulnerability” option under Security if available. Otherwise contact the owner privately through the [maintainer profile](https://github.com/Dracoonghost) or open a public issue requesting a private contact without disclosing the problem. Only use inert reproductions and redacted diagnostics. Never attach live malware or credentials.
