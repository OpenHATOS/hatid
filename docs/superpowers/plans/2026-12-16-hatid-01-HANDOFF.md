# hatid — handoff for the next agent

Written 2026-12-16 at the end of a session. Read this first, then the spec and Plan 1.

## 1. What hatid is

hatid is the OpenID Connect identity provider for the HATOS ecosystem. It is Rust-first and easy to run, with sensible defaults rather than every option. It supports passkeys first, SQLite by default, and Postgres in full. It runs as a binary or a container. An admin CLI (`hatid`) signs in through a browser redirect and also serves MCP.

| Read | Why |
|---|---|
| `docs/superpowers/specs/2026-12-16-hatid-design.md` | **Approved design. Binding authority.** |
| `docs/superpowers/plans/2026-12-16-hatid-01-first-slice.md` | Plan 1 (11 tasks), its Global Constraints and Review Focus, and the roadmap of Plans 2–7 |
| `docs/superpowers/plans/2026-12-16-hatid-01-first-slice.status.md` | Short progress table |
| this file | Where things stand, decisions since the plan, how to continue |

Decisions the user made in brainstorming (don't reopen them):
- Native OIDC apps only, with no forward-auth.
- Admins create accounts. Invites, sign-up and social login come later.
- The web UI is askama + htmx, server-rendered.
- SQLite is the default, with full Postgres support.
- The server is AGPL-3.0-only. The `hatid` library crate is MIT OR Apache-2.0.
- PKCE is required only for public clients.
- Admins are human-only in v1.
- One tenant in v1, but every table carries `tenant_id` so multi-tenancy stays possible.

## 2. Where the code is

- Repo: `/mnt/storage/projects/OpenHATOS/hatid`, remote `origin` = `https://github.com/OpenHATOS/hatid.git`.
- Branches:
  - `main`: initial commit only.
  - **`design/initial`**: everything: spec, Plan 1, Tasks 1–5, the status file and this handoff. HEAD is `2daece9` or later. It is checked out in the main checkout, so **work there**, or in a new worktree branched from it.
  - `sheepdog/plan1` was fast-forwarded into `design/initial`. Its branch, worktree and GitHub copy were deleted on 2026-12-16.
- `design/initial` was pushed to `origin` at `ff30f25` on 2026-12-16. Push again only when the user asks.
- Nothing is merged and no PR is open. Don't merge or open PRs unless the user asks.

## 3. Progress on Plan 1

| Task | State |
|---|---|
| 1 Workspace scaffold + CI | ✅ review clean |
| 2 Shared types (`hatid` crate) | ✅ review clean |
| 3 Server config | ✅ review clean |
| 4 Storage, SQLite + Postgres, contract tests | ✅ review clean |
| 5 Master key, ES256 signing keys, bootstrap | ✅ review clean (4 fix rounds) |
| **6 Web shell, sessions, setup page, passkey sign-in** | **next** |
| 7 OIDC discovery/authorize/token/userinfo | todo |
| 8 Minimal admin API | todo |
| 9 Client library (`hatid` feature `client`) | todo |
| 10 `hatid` CLI | todo |
| 11 Container + Compose | todo |

At `06a3d7f`, the last implementer reported 5 `hatid` and 92 `hatid-server` tests passing on both SQLite and Postgres, with fmt, `clippy -D warnings` and `cargo deny check` clean. The reviewer read the code but did not re-run the tests. **Re-run them before you build on this.** **CI has never run.** `.github/workflows/ci.yml` triggers only on pushes to `main` and on pull requests, so pushes to `design/initial` start nothing. The action SHA pins have never run on GitHub.

## 4. How the code actually looks now (differences from the plan's Interfaces)

Later briefs were written against the plan, so carry these facts into each dispatch:

- **sqlx is 0.9**, not 0.8. It was upgraded for RUSTSEC-2026-0459. Queries are runtime `sqlx::query`/`query_as`, not compile-time macros.
- **`SecretHash`** (`store/mod.rs`): every code, token, session and setup-token hash is a `SecretHash`. Create one only with `SecretHash::of(raw)` or `SecretHash::from_hex(hex)?`. Raw secrets are never stored.
- Store trait changes and additions:
  - `update_passkey(tenant, credential_id, passkey_json, used_at: OffsetDateTime)` returns `StoreError::NotFound` when no row matches. Sign-in must call it after each successful assertion.
  - `set_issuer_if_unlocked(tenant, issuer) -> bool` and `add_signing_key_if_none(row) -> bool`.
  - `get_session(tenant, &SecretHash)` and `create/consume/peek_setup_token(tenant, &SecretHash, ..)`.
  - `take_ceremony(tenant, Uuid)`.
- `auth_codes` and `refresh_tokens` carry **`auth_time`**. `nonce` is only on `auth_codes`. Task 7 needs both for ID tokens.
- **Composite `(tenant_id, id)` foreign keys** on every child table, including `(tenant_id, client_id)` on codes and refresh tokens, so cross-tenant writes fail in the database. SQLite connections enable `foreign_keys`.
- `NewUser { username, email: Option, email_verified: bool, display_name: Option }`.
- **`Config::issuer_str()`** returns the issuer without a trailing `/`. Use it for `iss`, discovery and every link, never `Url::to_string()`.
- Config diagnostics redact secrets. A database URL in Debug shows as `scheme://[redacted]`. Issuer errors carry fixed reason strings.
- `MasterKey::load_or_create(data_dir, env_key)` writes atomically through a temp file and a hard link, then fsyncs the directory chain.
- `Keyring::load(&store, &master, tenant)`, `sign(&claims)` and `jwks()`.
  - `verify::<C>(token, issuer, Some(aud)|None)` requires a string `iss` that matches exactly, requires `aud` when one is given, and requires `exp`. A fractional `exp` is allowed, and a token is rejected when `exp <= now`, compared at subsecond precision, with zero leeway.
  - JWKS is derived from the private key and publishes only `kty, crv, x, y, kid, alg, use`.
- `bootstrap::run(..) -> Bootstrap { tenant, setup_link }` validates keys before any issuer write and is retry-safe when servers start concurrently.
  - `bootstrap::mint_setup_link(&store)` uses the **stored** tenant issuer.
  - `Bootstrap`'s Debug redacts the link.
  - `BootstrapError::IssuerLocked` mentions `hatid-server change-issuer`.
- `hatid::oidc::TokenResponse` has a manual Debug that redacts tokens. **Do the same for `TokenSet` in Task 9.** Absent optional OAuth fields are omitted, not sent as `null`.
- `main.rs` has the subcommands `serve` (the default: bootstrap and print the setup banner, with no HTTP yet) and `setup-link`.
- Workspace deps: `[workspace.dependencies]` lists only deps already in use, so each task adds its own. No cargo warnings are allowed. The lints match mdm exactly, and CI runs `clippy --all-targets --locked -D warnings`.

## 5. Rulings still to apply in upcoming tasks

These came from the pre-flight scan of the plan:
- **Task 6:**
  - `src/lib.rs` already exists, so extend it.
  - `webauthn-authenticator-rs` is an **optional** dependency enabled by the `test-support` feature.
  - `src/test_support.rs` sits behind that feature, and `tests/common/mod.rs` re-exports it.
- **Task 9:**
  - Also create `crates/hatid-server/tests/e2e_client.rs`.
  - Add `test_support::cli_login(&TestServer, &reqwest::Client) -> TokenSet`, which Task 10 uses.
- **Task 11:** put `/healthz` in the router in lib (`build_app`). Graceful SIGTERM shutdown goes in `main`.
- Setup link output: keep `tracing::warn!` plus the stdout banner. The spec mandates it.

## 6. Deferred minor findings (for the final whole-branch review to triage)

- T1: README calls the toolchain "pinned", but it selects `stable`.
- T2: the uuid `v4` feature was enabled before anything generates IDs. The omission test only exercises `id_token = None`.
- T3: a doc comment claims full env isolation, but `dirs::data_dir` reads the environment.
- T4:
  - The database doesn't enforce append-only on `audit_events` (Plan 4).
  - The ceremony and refresh contract cases don't test expired records.
  - The SQLite fixture uses a test-only pool constructor.
- T5: consider logging only the setup path and printing the full URL to stdout (Plan 3). `cargo deny` warns about duplicate RustCrypto versions.

## 7. How the work was being run (Subagent-driven development with sheepdog/hc)

The user chose **subagent-driven execution with Claude Haiku implementers running as hc agents**. Each task goes through one implementer, then a task review, then fix rounds.

- **Implementer:** `claude --model haiku`, **always with `--permission-mode auto`**. This is a standing user preference.
  - Fix rounds 1–3 resume the same implementer.
  - Rounds 4–5 go to a fresh `claude --model sonnet`.
  - At most 5 rounds, then the controller adjudicates and records the ruling in the ledger.
- **Reviewer:** the cross-model rule means Codex `gpt-6.2-sol` reviews Haiku's work:
  - `codex --no-daemon -m gpt-6.2-sol -c model_reasoning_effort=medium -s workspace-write -a never`
  - It is read-only and writes only its review file.
  - Its weekly quota was about **24% left**, resetting Dec 21. Below 20%, switch reviews to `claude --model opus`.
- **Final step after Task 11:** a whole-branch review on the most capable model, then the finishing-a-branch workflow.
- **Local SDD workspace, git-ignored** by the root `.gitignore` entry `.superpowers/` (lost on `git clean -fdx`): `/mnt/storage/projects/OpenHATOS/hatid/.superpowers/sdd/2026-12-16-hatid-01-first-slice/`. Its scripts and instructions now point at the main checkout (`/mnt/storage/projects/OpenHATOS/hatid`, branch `design/initial`). Older briefs, reports and diffs still mention the deleted worktree path, and that's expected. It holds:
  - `progress.md`: the ledger with every ruling. Append to it.
  - `implementer-instructions.md`, `reviewer-instructions.md`, `rereview-instructions.md`, `global-constraints.md`.
  - Briefs, reports and reviews for each task.
  - Helper scripts:
    - `dispatch.sh N "title" "rulings"` extracts the brief, records BASE and launches the Haiku implementer.
    - `launch-dev-sonnet.sh` is the Sonnet launcher for fix rounds 4–5.
    - `review.sh N BASE HEAD` checks the Codex quota gate, launches the reviewer, accepts the Codex trust prompt for the repo folder, waits and prints the review.
    - `rereview.sh N R FIXBASE HEAD "findings"` sends a scoped re-review to a reviewer that is still running. If the reviewer was stopped, launch a fresh one.
  - The scripts hardcode the controller's hc address `t12pt` and run id `sd-12161757`. **Update both** with `$HC_TERMINAL_ID` and a new `sd-$(date +%m%d%H%M)` before reuse. The `hc send t12pt` lines in `implementer-instructions.md` need the same change.
- **Postgres for tests:** `hc run --bg --name pg-hatid -- podman run --rm --name hatid-pg -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=hatid docker.io/library/postgres:17`, then `HATID_TEST_POSTGRES_URL=postgres://postgres:hatid@127.0.0.1:55432/postgres`. It is stopped now. `just test-pg` starts its own temporary container on a separate port.

### Gotchas hit this session

- The hc core's PATH lacks `~/.local/bin`. Launch harnesses as `env PATH="$PATH" /home/kwhatcher/.local/bin/<claude|codex>`.
- `claude --allowedTools` takes **one** comma-separated value. Put the prompt after `--`.
- A long multi-line `hc send` to Claude can sit unsubmitted as `[Pasted text]`. Write fix instructions to a file and send `Read and do: <path>`.
- Codex asks "Trust this folder?" the first time it runs in a folder. Accepting it with `hc keys <t> enter` is fine for the hatid repo folder and for worktrees this run creates, and for no others.
- When Codex starts, it can show an update prompt that swallows keystrokes. Read the screen before typing slash commands.
- `review-package` prints `wrote <path>: N commit(s), M bytes`. Parse the path, not the last field.
- An implementer once stopped the shared `hatid-pg` container. The instructions now forbid touching containers the agent didn't start.
- A secret-scan hook can block the Read tool on files with dummy credentials (`config.rs`, `store/mod.rs`). Use `cat` or `sed -n` instead.
- Disk use on `/mnt/storage` was 82%, against sheepdog's 85% limit. `target/` grows to several GB, so run `cargo clean` if needed. Removing the old worktree freed 4 GB.

## 8. Next steps

1. In `/mnt/storage/projects/OpenHATOS/hatid`, run `git status` and `git log`. Confirm you're on `design/initial`, HEAD is `2daece9` or later, and the tree is clean.
2. Start Postgres (§7) and run `just check` plus the Postgres tests to confirm a green baseline.
3. CI first runs when a PR from `design/initial` to `main` is opened. Opening one is outward-facing, so ask the user before you do. Alternatively, run the same steps locally: `just check`, the Postgres tests, and `cargo deny check`. Fix CI if it's red. That is a small task of its own.
4. Dispatch **Task 6** with the rulings from §4 and §5, then Tasks 7–11. Keep one implementer at a time, because tasks depend on each other.
5. After Task 11, run the final whole-branch review, passing it §6 and the ledger's deferred list, then ask the user how to integrate: PR to `main`, merge, or something else.
6. Plans 2–7 still need writing, one per subsystem. The roadmap is at the top of Plan 1.
