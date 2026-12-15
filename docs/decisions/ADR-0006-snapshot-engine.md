# ADR-0006 — snapshot-and-check engine

Status • Accepted

The scanner collects one sanitized snapshot from the domain controller (LDAP, local registry, SYSVOL), then runs checks as pure functions over it. Reasons: each dataset is read once (low load on the DC), checks are testable without a directory, and a saved `snapshot.json` allows offline re-analysis and comparison.

`BaseCheck.run` now receives a `Snapshot` (the earlier `CheckContext` record stream is not used). Checks declare required datasets; a dataset that could not be collected yields `NOT_EVALUATED`, never PASS. The attestation-style rule catalogue from the first draft is kept in `rules/_legacy` for reference only.

The LDAP attribute whitelist replaced the five-attribute list from the first draft. Secret-bearing attributes stay excluded and are covered by a test.
