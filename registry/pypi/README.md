# Pending PyPI identity proposals · schema v1

This directory contains proposals only. ADG never auto-loads this directory into a scan. The typed TOML parser rejects unknown fields. Validate a flat directory or multiple files together. Each input must be a regular file up to 16 KiB. Directories include immediate .toml children only. Maximum 256 candidates, subject to the combined policy limit.

Start with the [exclusive](../../examples/identity.toml) or [shared](../../examples/shared.toml) example. Each field is required.

| Field | Value |
|---|---|
| schema_version | Integer 1 |
| registry, review | Literal strings pypi and pending |
| distribution | Canonical PyPI name in lowercase, using single hyphens between segments |
| namespace | Lowercase dotted import prefix. Shared proposals use a single top-level identifier. |
| ownership | exclusive or shared |
| contributor | Public handle with 1–64 ASCII letters, digits, hyphens or underscores |
| project_url | https://pypi.org/project/ followed by the canonical distribution name and a trailing slash |
| source_url | Separate HTTPS source link with a path, without credentials, query or fragment |
| version | Numeric release such as 1.2.3 |
| wheel_sha256 | 64 lowercase hex digits for the reviewed wheel |
| allow_module | Actual module or package provided by this wheel under the claimed prefix |
| block_module | For exclusive ownership, a module inside the protected prefix. For shared ownership, the root itself. |

Exclusive examples must allow the stated provider and block a different provider. Shared examples must allow disjoint child modules from two providers and block a package claiming the entire root. The tests use synthetic inventories. The optional --wheel check examines a single local artifact separately.

CI evaluates candidates together against the built-in reservations. Conflicting prefixes, duplicate exclusive claims and repeated shared providers fail. Independent review is required even after all tests pass. See [governance](../../GOVERNANCE.md).
