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

Every review first checks that the embedded signatures match and reset correctly. This keeps one-time rule compilation outside the time allowed for inspecting wheel contents. If the self-test fails, staging stops. Review requires a complete graph and an ALLOW result. The staging digest binds the vault path, scanner version and executable SHA-256, review graph including wheel digests and target, policy, evidence and expected files. The target is a declaration. No runtime image is verified. Approval records the operator UID and time. A receipt can be consumed once. A fresh approval is required after any failure or interruption.

Only simple Python module paths and METADATA, WHEEL and RECORD are accepted. Startup hooks, relocation, native code, data files and extra metadata are excluded. The Rust reader checks the bytes again before writing to a temporary directory. A separate pass rehashes each file from disk, checks for missing or unexpected files and rechecks the plan before renaming the directory to `$VAULT/$RECEIPT/tree`. No pip, Python, package scripts or network requests run during staging.

Verify rechecks the operator UID, receipt timeline, policy, current evidence, executable and tree. It rejects unexpected files, empty directories, changed hashes, hard links, symbolic links and unexpected file modes. Verification cannot renew an approval or activate a tree.

Each receipt directory retains approval.json, a consumed marker and a verification record or failure marker. A verification record alone does not indicate that the final rename succeeded. A crash can leave temporary files. Inspect the directory and remove it manually when no longer needed. No automatic cleanup, signing, rollback or tamper-resistant log is provided.

## Reject or revoke a plan

Run `adg stage --vault "$VAULT" reject "$PLAN_DIGEST"` as the operator. This creates a durable veto for the specified digest in the vault. It also prevents existing receipts from preparing, verifying or publishing that plan again. It does not remove an already published tree. A vetoed plan requires a different reviewed plan or a new operator-controlled vault. Only approve complete ALLOW plans. A review, a receipt and a prepared tree are separate states.

## Isolated Linux handoff

The separate `managed` feature is for disposable Linux experiments with inert fixtures only. It is excluded from the distributed CLI and is never exposed via MCP. A trusted operator provisions a fresh parent directory (0711), a private child vault (0700), a separate unprivileged guest and a worker with no external network interfaces. The operator must control the vault, parent, all inputs, executable and evidence. Do not grant the guest access to the operator account or runner control plane.

1. Pin the system interpreter from outside the project. In the vault add `managed.json` with numeric `guest_uid`, the declared `python_full_version` and the SHA-256 of the resolved /usr/bin/python3 as `interpreter_sha256`. These values must come from the trusted operator. ADG checks the digest and compares the declaration to the lock. It never executes Python to discover its version.
2. Build with `cargo build --locked --features managed` and run the review, approve, prepare and verify sequence above in the isolated worker. Each recheck binds the guest, runtime digest, Linux target, destination, exact graph and evidence. Changing the target requires a fresh review.
3. Run `target/debug/adg stage --vault "$VAULT" publish "$RECEIPT"` once. This rechecks the receipt, its expiry and every file, prepares read-only contents inside the vault, and moves the operator-only directory to `site-packages` without replacing an existing entry. The operator grants the guest read-only access in the last step through the original directory handle. An interruption can leave an inaccessible directory at the destination. Discard the disposable target in that case. An existing destination or a repeated publication attempt is refused. A failed attempt needs a new approval. A publish intent file alone cannot establish success. Verify the destination independently.
4. The runner must separately launch the expected guest with a read-only dependency tree and writable workspace. The test in `tests/isolated_linux.py` compares the final inventory against the original ZIP using a separate reader and probes those permissions. It also checks a prohibited provider, changed binding, tampered tree, reused receipt and occupied destination. Run only on the disposable Linux CI worker.

The experiment materializes a limited pure Python tree. It does not configure an interpreter, launch an agent, isolate the host, attest a runner image or prevent code in a writable workspace from influencing imports. Read-only files are readable by other local users on that disposable runner. A UID in the plan is a binding to the operator's intended guest. The runner must independently establish the guest identity. It is unsuitable for a shared workstation or production enforcement. Independent review remains required.
