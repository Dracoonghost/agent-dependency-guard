# Experimental offline staging for Python

This Unix-only experiment prepares an **inactive file tree**. It is disabled by default. It cannot activate an environment, install into Python, enforce agent permissions or establish independent human approval. Only test with inert fixtures. Never add the resulting tree to a Python path or run it as part of this experiment.

## Trust boundary

Use a trusted, unprivileged operator account. Keep the executable, private vault, its ancestors, policy, clock and evidence outside any agent's control. The vault must have an absolute path, mode 0700 and the current user's ownership. No concurrent writer may change inputs. The same account can issue receipts and rewrite audit records. Directory permissions alone do not separate an agent running as that account. A separate runner, immutable inputs and independent review are still required before enabling real installation.

Build with `cargo build --locked --features staging`. Run `python3 tests/test_staging.py` from the checkout to exercise the full flow with synthetic data and no live requests.

## Operator flow

Prepare a private vault containing a trusted policy.toml with mandatory advisories, a review.json [lock with explicit target](targets.md), its local wheels, and a private cache directory named cache. Populate evidence independently using the trusted scanner, policy and public names only. Never accept an agent-provided cache. The stage commands reject network access and external configuration flags.

```sh
target/debug/adg stage --vault "$VAULT" review
# Inspect the graph, target, policy digest, findings, evidence and exact file hashes.
target/debug/adg stage --vault "$VAULT" approve "$PLAN_DIGEST"
# Use the receipt printed by approve within 15 minutes.
target/debug/adg stage --vault "$VAULT" prepare "$RECEIPT"
target/debug/adg stage --vault "$VAULT" verify "$RECEIPT"
```

Review requires a complete graph and an ALLOW result. The staging digest binds the vault path, scanner version and executable SHA-256, review graph including wheel digests and target, policy, evidence and expected files. The target is a declaration. No runtime image is verified. Approval records the operator UID and time. A receipt can be consumed once. A fresh approval is required after any failure or interruption.

Only simple Python module paths and METADATA, WHEEL and RECORD are accepted. Startup hooks, relocation, native code, data files and extra metadata are excluded. The Rust reader checks the bytes again before writing to a temporary directory. A separate pass rehashes each file from disk, checks for missing or unexpected files and rechecks the plan before renaming the directory to `$VAULT/$RECEIPT/tree`. No pip, Python, package scripts or network requests run during staging.

Verify rechecks the operator UID, receipt timeline, policy, current evidence, executable and tree. It rejects unexpected files, empty directories, changed hashes, hard links, symbolic links and unexpected file modes. Verification cannot renew an approval or activate a tree.

Each receipt directory retains approval.json, a consumed marker and a verification record or failure marker. A verification record alone does not indicate that the final rename succeeded. A crash can leave temporary files. Inspect the directory and remove it manually when no longer needed. No automatic cleanup, signing, rollback or tamper-resistant log is provided.

## Linux isolation experiment

The push workflow runs tests/isolated_linux.py on a disposable Linux runner with synthetic input only. An operator account prepares an inert tree in a separate network namespace. Python's ZIP reader independently compares every expected hash. A different unprivileged UID receives read-only access to a copy and write access to a throwaway project. A fixed probe checks file permissions, module discovery and the absence of external network interfaces. Only system utilities run with elevated privileges to set up the test.

This experiment does not provide an agent launcher, a general host sandbox, a separate human approver, protection against root or protection from executable files in the writable project. Do not run it on a workstation or use it as proof of production enforcement.
