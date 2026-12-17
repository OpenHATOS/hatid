# Plan 1 status — complete 2026-12-17 (final review approved; PR next)

Executed subagent-driven (Claude Haiku implementers with Sonnet escalation after 3 fix rounds, Codex gpt-6.2-sol task reviewers) on branch `design/initial` (originally `sheepdog/plan1`, since fast-forwarded and deleted).
Final whole-branch review (Codex gpt-6.2-sol high reasoning, `main 347ecd7..design/initial`) plus five scoped fix rounds (`119f7c7`, `1995d26`, `54a4eee`, `a56b135`, `63a617d`) ended **Approved** with no open Critical/Important findings. Deferred minor findings are triaged in the local SDD ledger.

| Task | State |
|---|---|
| 1 Workspace scaffold + CI | done, review clean |
| 2 Shared types | done, review clean |
| 3 Server config | done, review clean |
| 4 Storage (SQLite + Postgres) | done, review clean |
| 5 Master key, signing keys, bootstrap | done, review clean after 4 fix rounds (round 4 escalated to Sonnet) |
| 6 Web shell, sessions, setup, passkey sign-in | done, review clean after 1 fix round + controller browser check |
| 7 OIDC discovery, authorize, token, userinfo | done, review clean after 3 fix rounds |
| 8 Minimal admin API | done, review clean after 1 fix round |
| 9 Client library | done, review clean after 5 fix rounds + controller adjudication |
| 10 CLI | done, review clean after 2 fix rounds + controller manual E2E both backends |
| 11 Container image + Compose + healthz | done, review clean after 1 fix round; container build and both Compose variants verified on 8080 (loopback), manual browser/CLI E2E done on both backends |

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
- Final review fixes: automatic startup setup links cannot create admins after the first admin (distinct from deliberate recovery links), setup completion checks the expected issuer atomically, confidential grants without PKCE reject supplied verifiers, ID token `auth_time` uses the stored session creation time, non-root issuer paths are rejected before bootstrap writes, CLI profile store kind persists and logout refuses success while any possible store may retain credentials, expired sign-in ceremonies are reaped in bounded batches with a `(tenant_id, expires_at)` index, and CLI TOML diagnostics redact input text.
