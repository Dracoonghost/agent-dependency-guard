# Community review policy

Maintainers review changes in public where safe. Participation is open. Contributors can propose evidence, tests, integrations and behavior changes. Project adoption, funding and popularity do not determine trust.

| Change | Required review |
|---|---|
| Documentation and inert fixtures | Maintainer review and relevant checks |
| Identity claims | Independent reviewer checks upstream ownership, version, digest, wheel contents, aliases and legitimate shared namespaces |
| Detection rules | Maintainer reviews rationale, false positives, remediation and positive and negative tests |
| Weaker protections, approval authority or installer changes | Two trusted reviewers independent of the author and a documented security review |

These are review requirements. Automated checks cannot enforce reviewer identity or validate upstream ownership. Until sufficient reviewers are available, hold sensitive changes. Public maintainers and a private reporting channel must be established before release.

Merging a pending proposal does not activate it. Adopting a verified reservation requires a separate reviewed policy change and regression tests. A contributor cannot mark their submission verified. Disputes should cite reproducible public evidence. Leave unresolved entries inactive. Give contributors credit through their chosen public handles in merged changes and release notes.
