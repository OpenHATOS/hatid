# Plan 1 status — paused 2026-12-16 after Task 5

Executed subagent-driven (Claude Haiku implementers, Codex gpt-6.2-sol task reviewers) on branch `sheepdog/plan1`, since fast-forwarded into `design/initial` and deleted.

| Task | State |
|---|---|
| 1 Workspace scaffold + CI | done, review clean |
| 2 Shared types | done, review clean |
| 3 Server config | done, review clean |
| 4 Storage (SQLite + Postgres) | done, review clean |
| 5 Master key, signing keys, bootstrap | done, review clean after 4 fix rounds (round 4 escalated to Sonnet) |
| 6–11 | not started |

## Task 5 resolution
All findings addressed: keys validated before any issuer write; Postgres `add_signing_key_if_none` forces READ COMMITTED before its advisory lock; `master.key` published via temp file + hard link with the data dir (required) and its ancestors fsynced; JWT `exp` (fractional allowed) rejected at or before a subsecond-precision now; `aud` arrays must be all strings.

Deferred minors are listed in the local SDD ledger.

## Rulings taken during execution (summary)
- Runtime sqlx queries + shared contract tests on both backends (no compile-time macros); sqlx upgraded to 0.9 for RUSTSEC-2026-0459.
- Composite `(tenant_id, id)` foreign keys everywhere; secrets stored only as `SecretHash` (SHA-256 hex).
- Config diagnostics redact secrets; issuer with userinfo rejected; `issuer_str()` strips trailing `/`.
- `TokenResponse` Debug redacts tokens; absent optional OAuth fields are omitted, not `null`.
- Setup link is built from the tenant's stored issuer; JWT verification requires exact `iss`, `aud` when given, `exp` with zero leeway.
- First-run provisioning is retry-safe under concurrent starts (insert-or-reread tenant, conditional first signing key) without a global lock.
