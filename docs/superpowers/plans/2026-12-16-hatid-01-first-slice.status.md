# Plan 1 status — paused 2026-12-16

Executed subagent-driven (Claude Haiku implementers, Codex gpt-6.2-sol task reviewers) on branch `sheepdog/plan1`.

| Task | State |
|---|---|
| 1 Workspace scaffold + CI | done, review clean |
| 2 Shared types | done, review clean |
| 3 Server config | done, review clean |
| 4 Storage (SQLite + Postgres) | done, review clean |
| 5 Master key, signing keys, bootstrap | implemented; fix round 1 of 5 left 3 findings open (below) |
| 6–11 | not started |

## Task 5 open findings (next: fix round 2)
1. Bootstrap reconciles the issuer before validating the keyring when an existing tenant has no keys yet (`bootstrap.rs` ~111–124); validate keys first in every path.
2. Postgres `add_signing_key_if_none` relies on READ COMMITTED; force `SET TRANSACTION ISOLATION LEVEL READ COMMITTED` (or a DB-enforced invariant) before the advisory lock.
3. `master.key` publish does not fsync the containing directory; sync it (and a newly created data dir) before returning.

Deferred minors: JWT `exp` equality boundary; `aud` arrays with non-string members; issuer-array test shape; see the local SDD ledger for the full list.

## Rulings taken during execution (summary)
- Runtime sqlx queries + shared contract tests on both backends (no compile-time macros); sqlx upgraded to 0.9 for RUSTSEC-2026-0459.
- Composite `(tenant_id, id)` foreign keys everywhere; secrets stored only as `SecretHash` (SHA-256 hex).
- Config diagnostics redact secrets; issuer with userinfo rejected; `issuer_str()` strips trailing `/`.
- `TokenResponse` Debug redacts tokens; absent optional OAuth fields are omitted, not `null`.
- Setup link is built from the tenant's stored issuer; JWT verification requires exact `iss`, `aud` when given, `exp` with zero leeway.
