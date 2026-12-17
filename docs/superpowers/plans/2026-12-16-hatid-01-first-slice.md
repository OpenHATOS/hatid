# hatid Plan 1 — Workspace and first end-to-end slice

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A working Cargo workspace in which a fresh `hatid-server` bootstraps itself, the first admin registers a passkey through the printed setup link, `hatid login` signs the CLI in through a browser redirect, and `hatid user add` creates a user, on SQLite and on Postgres.

**Architecture:** Three crates: `hatid` (MIT/Apache shared types + client), `hatid-server` (AGPL axum server with askama/htmx pages), `hatid-cli` (AGPL binary `hatid`). The server stores everything behind a `Store` trait with SQLite and Postgres implementations that pass one shared contract test suite. Every tenant-scoped row carries `tenant_id`; v1 uses one default tenant.

**Tech Stack:** Rust 1.100 / edition 2024, tokio, axum 0.8, sqlx 0.8 (sqlite + postgres), askama, htmx (vendored), webauthn-rs, webauthn-authenticator-rs (soft passkey, tests only), jsonwebtoken + p256, aes-gcm, sha2, clap, reqwest (rustls), keyring, time, url, tracing, assert_cmd, comfy-table.

**Spec:** `docs/superpowers/specs/2026-12-16-hatid-design.md`

## Roadmap (later plans, one per subsystem — not part of this plan)

1. **This plan** — workspace, storage, keys, bootstrap, passkey sign-in, auth-code+PKCE, minimal admin API, `hatid login` / `user add`, container.
2. OIDC completeness — device flow, client credentials, refresh rotation with reuse detection, introspection, revocation, RP-initiated logout, consent screen, key rotation, ES256+RS256, conformance suite in CI.
3. Accounts — password + TOTP, enrollment/reset links UI, recovery, rate limiting, "my account" page, `change-issuer`.
4. Admin — groups, clients (`hatid app add`), sessions, audit log; full admin API + OpenAPI; admin web console.
5. CLI completeness + `hatid mcp`.
6. Client crate for apps — axum token-validation layer and web-login helper.
7. Release — cargo-dist, deb/rpm, multi-arch GHCR image, Helm chart, release-plz, metrics/readiness.

## Global Constraints

- `rust-version = "1.100"`, `edition = "2024"`, `unsafe_code = "forbid"`, clippy `all` + `pedantic` warn (copy mdm's `[workspace.lints]`).
- Licenses: `hatid` = `MIT OR Apache-2.0`; `hatid-server`, `hatid-cli` = `AGPL-3.0-only`.
- Builds with `cargo build` only: no Node, no WASM, no CDN assets. htmx is vendored into `crates/hatid-server/assets/`.
- Config: optional TOML file + `HATID_*` env vars (env wins). Defaults: listen `0.0.0.0:8080`, issuer `http://localhost:8080`, database `sqlite://<data_dir>/hatid.db`. A plain-`http` issuer is refused unless the host is `localhost`, `127.0.0.1` or `::1`.
- PKCE `S256` required for public clients, optional for confidential; `plain` rejected.
- Signing: ES256. Token lifetimes: access 10 min, ID 10 min, refresh 30 days, session 14 days, auth code 60 s, setup token 1 h.
- Every tenant-scoped table has `tenant_id`; every `Store` method that touches such a table takes `TenantId`.
- Admin API requires a bearer access token whose scope contains `hatid:admin` and whose subject is a current member of `hatid-admins` (checked in the DB, not from a claim).
- Strict CSP on every HTML response: `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`.
- Queries use runtime `sqlx::query`/`query_as` (not the compile-time macros), because one crate targets two backends; the shared contract tests run against both. *(Deviation from spec §5.6 "compile-time checked queries", which was a builder's call; the contract suite is the replacement guarantee.)*
- Postgres tests read `HATID_TEST_POSTGRES_URL`; locally they skip with a printed notice when it is unset, in CI it is always set.

## Review Focus

1. **Loopback redirect ports** — `hatid-cli` is registered with `http://127.0.0.1/callback`; a request with `http://127.0.0.1:53817/callback` must be accepted (RFC 8252 §7.3), while `http://127.0.0.1.evil.com/callback` or a different path must be rejected, and non-loopback URIs must match exactly. Test in Task 7.
2. **Code reuse** — redeeming the same authorization code twice: the second attempt returns `invalid_grant`, and a wrong `code_verifier` also returns `invalid_grant`. Test in Task 7.
3. **Restart** — after a restart, tokens issued before it still validate, no new setup link is printed once an admin exists, and the master key is not regenerated. Test in Task 5.
4. **Non-admin token** — a valid access token for a user not in `hatid-admins` gets `403` from `/api/v1/users`; a token without `hatid:admin` scope gets `403`; no token gets `401`. Test in Task 8.
5. **Issuer lock** — starting with a different issuer after a passkey exists refuses to start with a message naming `change-issuer`. Test in Task 5.

---

## File structure

```
Cargo.toml                      workspace, lints, shared deps
deny.toml  justfile  rust-toolchain.toml  .github/workflows/ci.yml
LICENSE (AGPL, exists)  LICENSE-MIT  LICENSE-APACHE
crates/hatid/
  src/lib.rs                    re-exports
  src/ids.rs                    TenantId, UserId, GroupId, ClientId newtypes
  src/admin.rs                  admin API DTOs
  src/oidc.rs                   Discovery, TokenResponse, Jwks DTOs
  src/client/mod.rs             (feature "client")
  src/client/pkce.rs            verifier/challenge
  src/client/login.rs           loopback login
  src/client/store.rs           TokenStore, KeyringStore, FileStore
  src/client/admin.rs           AdminClient
crates/hatid-server/
  src/main.rs                   clap: serve | setup-link
  src/lib.rs                    AppState, build_app()
  src/config.rs
  src/store/{mod,sqlite,postgres}.rs  src/store/contract_tests.rs
  migrations/{sqlite,postgres}/0001_init.sql
  src/crypto/{mod,master_key,signing}.rs
  src/bootstrap.rs
  src/session.rs                cookie sessions
  src/web/{mod,csp,assets,setup,signin}.rs
  src/oidc/{mod,discovery,authorize,token,userinfo,redirect}.rs
  src/admin_api/{mod,auth,users}.rs
  templates/{base,setup,signin,message}.html
  assets/{htmx.min.js,passkey.js,hatid.css}
  src/test_support.rs           TestServer harness (feature "test-support")
  tests/common/mod.rs           re-exports test_support
  tests/e2e_first_slice.rs
crates/hatid-cli/
  src/main.rs  src/commands/{login,logout,whoami,user}.rs  src/profile.rs
deploy/compose/docker-compose.yml  deploy/compose/docker-compose.postgres.yml
Dockerfile
```

---

### Task 1: Workspace scaffold and CI

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`, `deny.toml`, `justfile`, `.github/workflows/ci.yml`, `LICENSE-MIT`, `LICENSE-APACHE`, `crates/hatid/Cargo.toml`, `crates/hatid/src/lib.rs`, `crates/hatid-server/Cargo.toml`, `crates/hatid-server/src/{main,lib}.rs`, `crates/hatid-cli/Cargo.toml`, `crates/hatid-cli/src/main.rs`
- Modify: `README.md`, `.gitignore` (add `/target`, `*.db`)

**Interfaces:**
- Produces: package names `hatid`, `hatid-server` (bin `hatid-server`), `hatid-cli` (bin `hatid`); `hatid` features `default = []`, `client`.

- [ ] **Step 1:** Write `Cargo.toml` with `members = ["crates/*"]`, `resolver = "3"`, `[workspace.package]` (version `0.1.0`, edition `2024`, rust-version `1.100`, repository `https://github.com/OpenHATOS/hatid`, authors `["OpenHATOS Contributors"]`), mdm's `[workspace.lints]` verbatim, and `[workspace.dependencies]` for every crate in the Tech Stack. Each crate sets its own `license` per Global Constraints and `lints.workspace = true`.
- [ ] **Step 2:** Copy mdm's `deny.toml`, add `AGPL-3.0-only` to `allow`. Add `justfile` recipes: `check` (fmt --check, clippy -D warnings, test), `test-pg` (starts `postgres:17` via podman/docker on port 55432 and runs tests with `HATID_TEST_POSTGRES_URL`), `deny`.
- [ ] **Step 3:** `ci.yml`: one job with a `postgres:17` service, sets `HATID_TEST_POSTGRES_URL`, runs `cargo fmt --check`, `cargo clippy --workspace --all-features -- -D warnings`, `cargo test --workspace --all-features`, `cargo deny check`. Pin actions by SHA.
- [ ] **Step 4:** Each binary's `main` prints its version for `--version` via clap.
- [ ] **Step 5: Verify:** `just check` → all green; `cargo run -p hatid-cli -- --version` prints `hatid 0.1.0`.
- [ ] **Step 6: Commit** `chore: scaffold hatid workspace`.

---

### Task 2: Shared types (`hatid` crate, no features)

**Files:**
- Create: `crates/hatid/src/{ids,admin,oidc}.rs`; tests inline (`#[cfg(test)]`).

**Interfaces:**
- Produces:
  - `pub struct TenantId(pub Uuid)`, `UserId(pub Uuid)`, `GroupId(pub Uuid)` (serde transparent, `Display`), `pub struct ClientId(pub String)`.
  - `admin::CreateUserRequest { username: String, email: Option<String>, display_name: Option<String> }`
  - `admin::User { id: UserId, username: String, email: Option<String>, email_verified: bool, display_name: Option<String>, is_admin: bool, created_at: time::OffsetDateTime }` (RFC 3339 serde)
  - `admin::CreateUserResponse { user: User, enrollment_url: Option<String> }` (enrollment links arrive in Plan 3; `None` for now)
  - `admin::WhoAmI { user: User, issuer: String }`
  - `admin::ApiError { error: String, message: String }`
  - `oidc::Discovery { issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, scopes_supported: Vec<String>, response_types_supported, grant_types_supported, code_challenge_methods_supported, id_token_signing_alg_values_supported, token_endpoint_auth_methods_supported, subject_types_supported }` — all `String`/`Vec<String>`.
  - `oidc::TokenResponse { access_token, token_type, expires_in: u64, id_token: Option<String>, refresh_token: Option<String>, scope: Option<String> }`
  - `oidc::OAuthError { error: String, error_description: Option<String> }`
  - `pub const ADMIN_SCOPE: &str = "hatid:admin"; pub const ADMINS_GROUP: &str = "hatid-admins"; pub const CLI_CLIENT_ID: &str = "hatid-cli";`

- [ ] **Step 1: Failing test** `user_roundtrips_json`: serialize a `User` with a fixed `created_at` of `2026-12-16T00:00:00Z`; assert the JSON has `"created_at":"2026-12-16T00:00:00Z"` and `"id"` as a bare UUID string; deserialize back and assert equality. Also `user_id_display_is_uuid`.
- [ ] **Step 2:** Run `cargo test -p hatid` → FAIL (types missing).
- [ ] **Step 3:** Implement the types above (derive `Debug, Clone, PartialEq, Eq, Serialize, Deserialize`).
- [ ] **Step 4:** Run `cargo test -p hatid` → PASS.
- [ ] **Step 5: Commit** `feat(hatid): shared admin and OIDC types`.

---

### Task 3: Server config

**Files:**
- Create: `crates/hatid-server/src/config.rs`

**Interfaces:**
- Produces: `pub struct Config { pub listen: SocketAddr, pub issuer: Url, pub database_url: String, pub data_dir: PathBuf }`; `impl Config { pub fn load(file: Option<&Path>, env: &HashMap<String, String>) -> Result<Config, ConfigError> }`; `pub enum ConfigError { Io(..), Parse(..), InsecureIssuer(Url), InvalidIssuer(String) }` (thiserror). Env keys: `HATID_LISTEN`, `HATID_ISSUER`, `HATID_DATABASE_URL`, `HATID_DATA_DIR`, `HATID_CONFIG` (path, read by `main`). TOML keys: `listen`, `issuer`, `database_url`, `data_dir`.
- `data_dir` default: `/var/lib/hatid` when `/.dockerenv` exists or `HATID_CONTAINER=1`, else `dirs::data_dir()/hatid`. `database_url` default: `sqlite://{data_dir}/hatid.db?mode=rwc`. Issuer has its trailing `/` stripped.

- [ ] **Step 1: Failing tests:**
  - `defaults_with_no_input` → listen `0.0.0.0:8080`, issuer `http://localhost:8080`, database_url ends with `hatid.db?mode=rwc`.
  - `env_overrides_file` → file sets `issuer = "https://a.example"`, env `HATID_ISSUER=https://b.example` → issuer `https://b.example`.
  - `rejects_http_non_localhost` → `HATID_ISSUER=http://id.example.org` → `Err(ConfigError::InsecureIssuer(_))`.
  - `allows_http_loopback` → `http://127.0.0.1:9000` and `http://[::1]:9000` are accepted.
  - `rejects_issuer_with_query_or_fragment` → `https://a.example/?x=1` → `InvalidIssuer`.
- [ ] **Step 2:** `cargo test -p hatid-server config` → FAIL.
- [ ] **Step 3:** Implement `Config::load`.
- [ ] **Step 4:** Tests → PASS.
- [ ] **Step 5: Commit** `feat(server): config loading with secure defaults`.

---

### Task 4: Storage layer (SQLite + Postgres) with contract tests

**Files:**
- Create: `crates/hatid-server/src/store/{mod,sqlite,postgres,contract_tests}.rs`, `crates/hatid-server/migrations/{sqlite,postgres}/0001_init.sql`

**Schema (both backends; UUIDs as `TEXT` in SQLite / `UUID` in Postgres; timestamps as `TEXT` RFC 3339 in SQLite / `TIMESTAMPTZ` in Postgres):**
- `tenants(id PK, slug UNIQUE, issuer, issuer_locked BOOL, created_at)`
- `principals(id PK, tenant_id FK, kind TEXT CHECK kind IN ('user'), created_at)` — groups reference principals so service accounts can be added later.
- `users(id PK FK→principals, tenant_id, username, email NULL, email_verified BOOL, display_name NULL, created_at, UNIQUE(tenant_id, username))`
- `external_identities(id PK, tenant_id, user_id FK, provider, subject, UNIQUE(tenant_id, provider, subject))` — empty in v1.
- `groups(id PK, tenant_id, name, UNIQUE(tenant_id,name))`; `group_members(group_id, principal_id, PK both)`
- `passkeys(id PK, tenant_id, user_id FK, credential_id UNIQUE, passkey_json, name, created_at, last_used_at NULL)`
- `clients(id TEXT, tenant_id, name, client_type CHECK IN ('public','confidential'), secret_hash NULL, redirect_uris_json, grant_types_json, scopes_json, skip_consent BOOL, PK(tenant_id,id))`
- `auth_codes(code_hash PK, tenant_id, client_id, user_id, redirect_uri, scope, nonce NULL, code_challenge NULL, expires_at, used_at NULL)`
- `refresh_tokens(token_hash PK, tenant_id, client_id, user_id, scope, expires_at, revoked_at NULL)`
- `sessions(id_hash PK, tenant_id, user_id, created_at, expires_at)`
- `setup_tokens(token_hash PK, tenant_id, expires_at, used_at NULL)`
- `webauthn_ceremonies(id PK, tenant_id, kind, state_json, user_id NULL, expires_at)`
- `signing_keys(kid PK, tenant_id, alg, sealed_private_key BLOB/BYTEA, public_jwk_json, created_at, retired_at NULL)`
- `audit_events(id PK, tenant_id, at, actor_principal_id NULL, action, detail_json)` — append-only.

All secrets (codes, refresh tokens, session ids, setup tokens) are stored as SHA-256 hex, never raw.

**Interfaces:**
- Produces in `store/mod.rs`:
  - `pub type DynStore = Arc<dyn Store>;` `pub async fn connect(database_url: &str) -> Result<DynStore, StoreError>` — picks backend by `sqlite:` / `postgres:` scheme, runs that backend's migrations (`sqlx::migrate!("migrations/sqlite")` / `("migrations/postgres")`).
  - `#[async_trait] pub trait Store: Send + Sync` with exactly these methods (records are plain structs in `store/mod.rs` named `TenantRow, UserRow, ClientRow, AuthCodeRow, RefreshTokenRow, SessionRow, PasskeyRow, CeremonyRow, SigningKeyRow`, fields = columns):
    - `default_tenant() -> Result<Option<TenantRow>>`, `create_tenant(slug, issuer) -> Result<TenantRow>`, `set_issuer(TenantId, issuer)`, `lock_issuer(TenantId)`
    - `create_user(TenantId, NewUser) -> Result<UserRow>` (also inserts the principal), `get_user(TenantId, UserId) -> Result<Option<UserRow>>`, `list_users(TenantId) -> Result<Vec<UserRow>>`, `count_users(TenantId) -> Result<u64>`
    - `ensure_group(TenantId, name) -> Result<GroupId>`, `add_member(GroupId, UserId)`, `is_member(TenantId, group_name, UserId) -> Result<bool>`, `user_groups(TenantId, UserId) -> Result<Vec<String>>`
    - `upsert_client(TenantId, ClientRow)`, `get_client(TenantId, &str) -> Result<Option<ClientRow>>`
    - `add_passkey(TenantId, PasskeyRow)`, `passkeys_for_user(TenantId, UserId) -> Result<Vec<PasskeyRow>>`, `all_passkeys(TenantId) -> Result<Vec<PasskeyRow>>`, `update_passkey(TenantId, credential_id, passkey_json)`, `count_passkeys(TenantId) -> Result<u64>`
    - `put_ceremony(CeremonyRow)`, `take_ceremony(TenantId, id) -> Result<Option<CeremonyRow>>` (delete-and-return; expired → `None`)
    - `create_session(SessionRow)`, `get_session(TenantId, id_hash) -> Result<Option<SessionRow>>` (expired → `None`)
    - `create_setup_token(TenantId, token_hash, expires_at)`, `consume_setup_token(TenantId, token_hash) -> Result<bool>` (atomic: true only once, only if unexpired), `peek_setup_token(TenantId, token_hash) -> Result<bool>`
    - `create_auth_code(AuthCodeRow)`, `consume_auth_code(TenantId, code_hash) -> Result<Option<AuthCodeRow>>` (atomic single use; expired or used → `None`)
    - `create_refresh_token(RefreshTokenRow)`, `consume_refresh_token(TenantId, token_hash) -> Result<Option<RefreshTokenRow>>` (marks revoked, returns row if valid — rotation; reuse detection is Plan 2)
    - `add_signing_key(SigningKeyRow)`, `active_signing_keys(TenantId) -> Result<Vec<SigningKeyRow>>`
    - `append_audit(TenantId, actor: Option<UserId>, action: &str, detail: serde_json::Value)`
  - `pub enum StoreError { Conflict(String), Db(sqlx::Error), Migrate(..) }`
- Atomic single-use is `UPDATE … SET used_at = now WHERE hash = ? AND used_at IS NULL AND expires_at > now RETURNING …` on both backends.

- [ ] **Step 1: Failing tests** in `contract_tests.rs`, written once as `async fn` taking `DynStore`, and instantiated by a macro for `sqlite::memory:` and for Postgres (fresh schema per test via `CREATE SCHEMA t_<uuid>` + `search_path` in the URL options; skipped with `eprintln!` if `HATID_TEST_POSTGRES_URL` is unset):
  - `users_are_tenant_scoped`: user created in tenant A is not returned by `list_users(B)`.
  - `duplicate_username_is_conflict` → `StoreError::Conflict`.
  - `auth_code_single_use`: first `consume_auth_code` → `Some`, second → `None`.
  - `auth_code_expired_is_none`: `expires_at` in the past → `None`.
  - `setup_token_single_use` and `setup_token_expired`.
  - `session_expired_is_none`.
  - `ceremony_take_removes_it`.
  - `membership_roundtrip`: `ensure_group` twice returns the same id; `is_member` true after `add_member`; `user_groups` returns `["hatid-admins"]`.
  - `refresh_token_rotates`: consume once → `Some`, again → `None`.
- [ ] **Step 2:** `cargo test -p hatid-server store` → FAIL. With `just test-pg` → FAIL on both.
- [ ] **Step 3:** Write both migrations and both implementations.
- [ ] **Step 4:** `cargo test -p hatid-server store` and `just test-pg` → PASS on both backends.
- [ ] **Step 5: Commit** `feat(server): tenant-scoped store for sqlite and postgres`.

---

### Task 5: Master key, signing keys, bootstrap

**Files:**
- Create: `crates/hatid-server/src/crypto/{mod,master_key,signing}.rs`, `crates/hatid-server/src/bootstrap.rs`; Modify: `src/main.rs` (subcommand `setup-link`)

**Interfaces:**
- Consumes: `DynStore`, `Config`.
- Produces:
  - `MasterKey::load_or_create(data_dir: &Path, env_key: Option<&str>) -> Result<MasterKey>` — env `HATID_MASTER_KEY` (base64, 32 bytes) wins; else file `<data_dir>/master.key` (created `0600` if missing). `seal(&self, &[u8]) -> Vec<u8>` / `open(&self, &[u8]) -> Result<Vec<u8>>` with AES-256-GCM, random 12-byte nonce prefixed.
  - `signing::Keyring` loaded per tenant: `Keyring::load(store, &MasterKey, TenantId) -> Result<Keyring>`, `fn sign<C: Serialize>(&self, claims: &C) -> Result<String>` (ES256, header `kid`), `fn verify<C: DeserializeOwned>(&self, token: &str, issuer: &str, audience: Option<&str>) -> Result<C>`, `fn jwks(&self) -> serde_json::Value`. `signing::generate_es256(&MasterKey, TenantId) -> SigningKeyRow` (kid = base64url SHA-256 thumbprint prefix, 16 chars).
  - `bootstrap::run(store, &MasterKey, &Config) -> Result<Bootstrap>` where `pub struct Bootstrap { pub tenant: TenantRow, pub setup_link: Option<Url> }`. Behavior:
    1. No default tenant → create tenant `default` with `cfg.issuer`, one ES256 key, group `hatid-admins`, client `hatid-cli` (public, redirect `["http://127.0.0.1/callback","http://[::1]/callback"]`, grants `["authorization_code","refresh_token"]`, scopes `["openid","profile","email","groups","offline_access","hatid:admin"]`, skip_consent `true`).
    2. Tenant exists, issuer differs: if `issuer_locked` → `Err(BootstrapError::IssuerLocked { stored, configured })` whose message contains `hatid-server change-issuer`; else `set_issuer`.
    3. If no user is in `hatid-admins` → mint a setup token (32 random bytes, base64url), store its hash with 1 h expiry, return `setup_link = {issuer}/setup?token=…`. Otherwise `None`.
  - `bootstrap::mint_setup_link(store, &Config) -> Result<Url>` used by `hatid-server setup-link` (works whether or not an admin exists — it is the local recovery path).
- `main serve` logs the setup link with `tracing::warn!` and also prints it to stdout in a boxed banner.

- [ ] **Step 1: Failing tests:**
  - `master_key_persists`: two `load_or_create` calls on one temp dir seal/open each other's output; file mode is `0o600`.
  - `master_key_env_wins` and `master_key_env_wrong_length_errors`.
  - `jwt_roundtrip_and_wrong_issuer_rejected`.
  - `bootstrap_fresh_creates_everything`: tenant, `hatid-cli` client, `hatid-admins` group, one signing key, `setup_link` is `Some` and starts with `http://localhost:8080/setup?token=`.
  - `bootstrap_restart_is_idempotent` *(Review Focus 3)*: run twice on the same file-backed SQLite + data dir; still one signing key, same master key file bytes, and a JWT signed after run 1 verifies with the keyring from run 2. After adding a user to `hatid-admins`, a third run returns `setup_link: None`.
  - `bootstrap_issuer_locked` *(Review Focus 5)*: lock the issuer, rerun with `https://other.example` → `Err` whose `to_string()` contains `change-issuer`.
  - `bootstrap_issuer_unlocked_updates`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run (SQLite and `just test-pg`) → PASS.
- [ ] **Step 5: Commit** `feat(server): master key, ES256 signing keys and first-run bootstrap`.

---

### Task 6: Web shell, sessions, setup page and passkey sign-in

**Files:**
- Create: `src/lib.rs` (`AppState`, `build_app`), `src/session.rs`, `src/web/{mod,csp,assets,setup,signin}.rs`, `templates/{base,setup,signin,message}.html`, `assets/{htmx.min.js,passkey.js,hatid.css}`, `src/test_support.rs` (behind cargo feature `test-support`, which the crate's own dev-dependency on itself enables), `tests/common/mod.rs` (`pub use hatid_server::test_support::*;`)

**Interfaces:**
- Consumes: Tasks 3–5.
- Produces:
  - `pub struct AppState { pub store: DynStore, pub tenant: TenantRow, pub keyring: Arc<Keyring>, pub webauthn: Arc<Webauthn>, pub config: Arc<Config> }`; `pub async fn build_app(config: Config) -> Result<(Router, Bootstrap)>`.
  - `Webauthn` built with RP ID = issuer host, origin = issuer origin, RP name `hatid`.
  - `session::SessionUser` axum extractor (`Option<SessionUser>` for optional): reads cookie `__Host-hatid_session` when issuer is https, `hatid_session` otherwise; `HttpOnly; SameSite=Lax; Path=/`, `Secure` when https. `session::start(state, user_id) -> Result<HeaderValue>` (Set-Cookie). 14-day expiry.
  - Routes (JSON bodies for WebAuthn ceremonies, consumed by `assets/passkey.js`):
    - `GET /setup?token=` → setup form (username, display name) if `peek_setup_token`, else `message.html` "This setup link is invalid or expired. Run `hatid-server setup-link` on the server to get a new one." (status 410)
    - `POST /setup/passkey/start {token, username, display_name}` → `CreationChallengeResponse`; stores a ceremony (`kind="register"`, 5-min expiry) and returns its id in the JSON.
    - `POST /setup/passkey/finish {token, ceremony_id, credential}` → consumes setup token (atomic), creates the user, adds to `hatid-admins`, stores the passkey, locks the issuer, audits `admin.bootstrap`, starts a session, returns `{redirect: "/"}`.
    - `GET /signin?return_to=` → sign-in page; `POST /signin/passkey/start` → discoverable-credential request challenge + ceremony id; `POST /signin/passkey/finish {ceremony_id, credential}` → session + `{redirect: return_to}`. `return_to` accepted only if it is a relative path starting with `/` and not `//`.
    - `GET /` → signed-in: "Signed in as {username}"; otherwise redirect to `/signin`.
    - `GET /assets/*` from `include_bytes!` with long cache headers.
  - CSP + `X-Content-Type-Options: nosniff` + `Referrer-Policy: no-referrer` layer on all responses.
  - `src/test_support.rs`: `pub enum Backend { Sqlite, Postgres }` (Postgres → `None` from `TestServer::try_start` when `HATID_TEST_POSTGRES_URL` is unset), `pub struct TestServer { pub base: Url, pub app_state: AppState, pub setup_link: Option<Url> }`, `TestServer::try_start(backend: Backend) -> Option<TestServer>` (binds `127.0.0.1:0`, issuer `http://localhost:{port}`), and `pub async fn register_admin_with_soft_passkey(&TestServer, username) -> (reqwest::Client /*with cookies*/, SoftPasskey)` that drives `/setup/passkey/*` with `webauthn-authenticator-rs` `SoftPasskey` (origin = issuer); and `pub async fn enroll_user_passkey(&TestServer, UserId) -> SoftPasskey` that runs a registration ceremony directly against `app_state.webauthn` and stores it with `Store::add_passkey` (enrollment UI is Plan 3); and `pub async fn signin(&TestServer, &mut SoftPasskey) -> reqwest::Client` (cookie-holding client after `/signin/passkey/*`).

- [ ] **Step 1: Failing tests** (`tests/e2e_first_slice.rs`, SQLite; Postgres variant via the same `Backend` enum):
  - `setup_page_rejects_bad_token` → `GET /setup?token=nope` = 410 and body contains `hatid-server setup-link`.
  - `setup_registers_first_admin`: helper succeeds; `GET /` with the cookie contains `Signed in as alice`; reusing the same setup token for `/setup/passkey/start` → 410.
  - `signin_with_passkey`: fresh cookie-less client signs in with the same `SoftPasskey` and gets a session.
  - `csp_header_present` on `/signin`: equals the Global Constraints string exactly.
  - `return_to_rejects_offsite`: `return_to=//evil.example` → redirect target is `/`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement; `passkey.js` handles base64url ↔ ArrayBuffer for `navigator.credentials.create/get` and posts JSON; no inline script.
- [ ] **Step 4:** Run → PASS. Manual check: `cargo run -p hatid-server`, open the printed link in a browser, register a real passkey, land on "Signed in as …".
- [ ] **Step 5: Commit** `feat(server): setup flow and passkey sign-in`.

---

### Task 7: OIDC discovery, authorize, token, userinfo

**Files:**
- Create: `src/oidc/{mod,discovery,redirect,authorize,token,userinfo}.rs`

**Interfaces:**
- Consumes: `SessionUser`, `Keyring`, `Store`.
- Produces:
  - `GET /.well-known/openid-configuration` → `hatid::oidc::Discovery` with endpoints `{issuer}/authorize`, `/token`, `/userinfo`, `/jwks`; `code_challenge_methods_supported = ["S256"]`; `grant_types_supported = ["authorization_code","refresh_token"]`; `id_token_signing_alg_values_supported = ["ES256"]`; `token_endpoint_auth_methods_supported = ["none","client_secret_basic","client_secret_post"]`.
  - `GET /jwks` → `Keyring::jwks()`.
  - `redirect::matches(registered: &[String], requested: &str) -> bool`: exact string match, except when the registered URI's host is `127.0.0.1` or `[::1]` with scheme `http` and no port, in which case scheme, host and path must match exactly and any port is allowed.
  - `GET /authorize` (`response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`): unknown client or bad redirect → HTML error page (never redirect). Other errors → redirect with `error=`. Public client without `S256` challenge → `invalid_request`. No session → 302 to `/signin?return_to=<original /authorize URL>`. Scopes are intersected with the client's allowed scopes; `hatid:admin` is dropped unless the user is in `hatid-admins`. Consent is skipped for `skip_consent` clients (the consent screen is Plan 2; non-skip clients get `consent_required` for now). Success → 302 with `code` and `state`.
  - `POST /token` (form): `grant_type=authorization_code` (`code`, `redirect_uri`, `client_id`, `code_verifier`) and `grant_type=refresh_token`. Returns `hatid::oidc::TokenResponse`; `Cache-Control: no-store`. Access token = JWT `{iss, sub, aud: client_id, exp, iat, scope, client_id, jti}`; ID token = JWT `{iss, sub, aud, exp, iat, nonce?, auth_time, preferred_username, name?, email?, email_verified?, groups?}`; refresh token (random) only when `offline_access` was granted. Errors are `hatid::oidc::OAuthError` with status 400.
  - `GET /userinfo` (Bearer) → claims per granted scope.
- Audit `token.issued` with client id.

- [ ] **Step 1: Failing tests:**
  - unit `redirect_matching` *(Review Focus 1)*: registered `http://127.0.0.1/callback` matches `http://127.0.0.1:53817/callback`; does not match `http://127.0.0.1:53817/other`, `http://127.0.0.1.evil.com/callback`, `https://127.0.0.1/callback`; registered `https://app.example/cb` does not match `https://app.example:443/cb/` or `https://app.example/cb?x=1`.
  - e2e `discovery_matches_issuer`: `issuer` field equals the test issuer string exactly.
  - e2e `auth_code_pkce_flow`: signed-in admin client, `/authorize` for `hatid-cli` with S256 challenge, scope `openid profile groups offline_access hatid:admin` → code; `/token` → access, ID and refresh tokens; ID token verifies against `/jwks` and has `groups == ["hatid-admins"]`; `/userinfo` returns `preferred_username == "alice"`.
  - e2e `code_reuse_and_bad_verifier` *(Review Focus 2)*: second redemption → 400 `invalid_grant`; a separate code with a wrong verifier → 400 `invalid_grant`.
  - e2e `public_client_requires_pkce`: no challenge → redirect carrying `error=invalid_request`.
  - e2e `unauthenticated_authorize_redirects_to_signin` with `return_to` preserving the query.
  - e2e `refresh_rotates`: refresh succeeds once; reusing the old refresh token → `invalid_grant`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run (both backends) → PASS.
- [ ] **Step 5: Commit** `feat(server): OIDC discovery, authorization code with PKCE, token and userinfo`.

---

### Task 8: Minimal admin API

**Files:**
- Create: `src/admin_api/{mod,auth,users}.rs`

**Interfaces:**
- Produces:
  - `admin_api::auth::AdminPrincipal { user_id: UserId }` extractor: Bearer JWT verified with `Keyring::verify(token, issuer, None)`; missing/invalid → 401 `ApiError{error:"unauthorized"}` with `WWW-Authenticate: Bearer`; scope lacks `hatid:admin` or `!is_member(tenant, "hatid-admins", sub)` → 403 `ApiError{error:"forbidden"}`.
  - `GET /api/v1/whoami` → `hatid::admin::WhoAmI`.
  - `GET /api/v1/users` → `Vec<hatid::admin::User>`.
  - `POST /api/v1/users` (`CreateUserRequest`) → 201 `CreateUserResponse` (`email_verified = true` when an email is given, `enrollment_url: None`); duplicate → 409 `ApiError{error:"conflict"}`; username must match `^[a-z0-9][a-z0-9._-]{0,63}$` else 422. Audits `user.create` with the actor.

- [ ] **Step 1: Failing tests** (e2e, both backends):
  - `admin_creates_and_lists_users`.
  - `duplicate_user_conflict` → 409; `bad_username` (`"Bob Smith"`) → 422.
  - `admin_api_authz` *(Review Focus 4)*: no token → 401; admin token without `hatid:admin` scope → 403; create user `bob` via the API, `enroll_user_passkey` for bob, `signin` as bob, get a token asking for `hatid:admin` → scope does not contain it and `/api/v1/users` → 403.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.
- [ ] **Step 5: Commit** `feat(server): admin API for users`.

---

### Task 9: Client library (`hatid` feature `client`)

**Files:**
- Create: `crates/hatid/src/client/{mod,pkce,login,store,admin}.rs`

**Interfaces:**
- Produces:
  - `pkce::Pkce { verifier: String, challenge: String }`, `Pkce::new()` (43-char base64url verifier from 32 random bytes; challenge = base64url(SHA-256(verifier))).
  - `#[derive(Serialize, Deserialize)] pub struct TokenSet { access_token, refresh_token: Option<String>, id_token: Option<String>, expires_at: OffsetDateTime, scope: String }`
  - `pub struct LoginOptions { pub issuer: Url, pub client_id: String, pub scopes: Vec<String> }`
  - `pub async fn login_loopback(opts: &LoginOptions, open: impl FnOnce(&Url) -> Result<(), ClientError>) -> Result<TokenSet, ClientError>`: fetch discovery, bind `127.0.0.1:0`, build authorize URL with `redirect_uri=http://127.0.0.1:{port}/callback`, PKCE, random `state`, call `open`, accept one request on `/callback` (serve a small "You can close this tab" page), verify `state`, exchange code. Times out after 5 minutes.
  - `pub async fn refresh(issuer: &Url, client_id: &str, ts: &TokenSet) -> Result<TokenSet, ClientError>`; `TokenSet::needs_refresh(&self) -> bool` (expires within 60 s).
  - `pub trait TokenStore { fn load(&self, profile: &str) -> Result<Option<TokenSet>>; fn save(&self, profile: &str, ts: &TokenSet) -> Result<()>; fn delete(&self, profile: &str) -> Result<()>; }`; `KeyringStore` (service `hatid`, account = profile); `FileStore::new(dir)` writes `<dir>/<profile>.json` with mode `0600`; `pub fn default_store() -> Box<dyn TokenStore>` tries keyring, falls back to `FileStore` at `dirs::config_dir()/hatid/tokens`.
  - `pub struct AdminClient { .. }`: `AdminClient::new(server: Url, access_token: String)`, `whoami() -> Result<WhoAmI>`, `list_users() -> Result<Vec<User>>`, `create_user(&CreateUserRequest) -> Result<CreateUserResponse>`; non-2xx decode `ApiError` into `ClientError::Api { status, error, message }`.

- [ ] **Step 1: Failing tests:**
  - unit `pkce_rfc7636_vector`: verifier `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk` → challenge `E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM`.
  - unit `file_store_roundtrip_and_mode_0600`.
  - server e2e (in `hatid-server/tests`, dev-dependency on `hatid` with `client`) `cli_loopback_login`: `login_loopback` with an `open` closure that GETs the URL using the signed-in admin's cookie client and follows the redirect to the loopback listener; result has a scope that contains `hatid:admin`; `AdminClient::whoami` returns `alice`.
  - e2e `loopback_state_mismatch_errors`: the `open` closure tampers with `state` → `ClientError::StateMismatch`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.
- [ ] **Step 5: Commit** `feat(hatid): client login, token storage and admin client`.

---

### Task 10: `hatid` CLI — login, logout, whoami, user add/list

**Files:**
- Create: `crates/hatid-cli/src/{main,profile}.rs`, `crates/hatid-cli/src/commands/{login,logout,whoami,user}.rs`

**Interfaces:**
- Consumes: Task 9.
- Produces commands (global flags `--profile <name>` default `default`, `--json`):
  - `hatid login --server <URL>`: saves `{server}` in `dirs::config_dir()/hatid/config.toml` under the profile, runs `login_loopback` with `CLI_CLIENT_ID`, scopes `openid profile email groups offline_access hatid:admin`, opens the browser with the `open` crate and also prints the URL; stores the `TokenSet`.
  - `hatid logout` deletes stored tokens. `hatid whoami`. `hatid user list`. `hatid user add <username> [--email] [--name]`.
  - Commands refresh the token when `needs_refresh()` and save the new set; when not logged in they exit with code 2 and `Not signed in. Run: hatid login --server <url>`.
  - Tables via `comfy-table`; `--json` prints the DTO JSON.
- (`--device` arrives with the device flow in Plan 2.)

- [ ] **Step 1: Failing tests** (`assert_cmd`, `crates/hatid-cli/tests/cli.rs`): `not_logged_in_exits_2` (temp `XDG_CONFIG_HOME`, `HATID_TOKEN_STORE=file` forces `FileStore`); `user_add_json`: spins up a `TestServer` (dev-dependency on `hatid-server` with feature `test-support`), pre-seeds a token file from an e2e login, runs `hatid --json user add carol`, asserts exit 0 and JSON `user.username == "carol"`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.
- [ ] **Step 5: Manual end-to-end:** fresh data dir → `cargo run -p hatid-server` → open the setup link → register passkey → `cargo run -p hatid-cli -- login --server http://localhost:8080` → browser sign-in → `hatid user add dave` → `hatid user list` shows `alice` and `dave`. Repeat with `HATID_DATABASE_URL=postgres://…`.
- [ ] **Step 6: Commit** `feat(cli): login, whoami and user commands`.

---

### Task 11: Container and Compose

**Files:**
- Create: `Dockerfile`, `.dockerignore`, `deploy/compose/docker-compose.yml`, `deploy/compose/docker-compose.postgres.yml`; Modify: `README.md` (quick start), `src/main.rs` (`/healthz` route + graceful shutdown on SIGTERM)

**Interfaces:**
- `GET /healthz` → 200 `ok` (no DB call). Container sets `HATID_CONTAINER=1`, data volume `/var/lib/hatid`, runs as non-root UID 65532, `EXPOSE 8080`.
- Dockerfile: `rust:1.100-bookworm` builder → `gcr.io/distroless/cc-debian12:nonroot`.
- `docker-compose.yml`: one service, named volume, `HATID_ISSUER` defaulting to `http://localhost:8080`. The Postgres variant adds `postgres:17` with a healthcheck and sets `HATID_DATABASE_URL`.

- [ ] **Step 1: Failing test** e2e `healthz_ok`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement route, Dockerfile, compose files, README quick start (3 commands: `docker compose up`, open the printed setup link from `docker compose logs`, `hatid login`).
- [ ] **Step 4: Verify:** `cargo test` PASS; `podman build -t hatid:dev .` succeeds; `podman compose -f deploy/compose/docker-compose.yml up -d` then `curl -fsS localhost:8080/healthz` → `ok` and `curl -fsS localhost:8080/.well-known/openid-configuration | jq -r .issuer` → `http://localhost:8080`; same for the Postgres compose file. Tear down.
- [ ] **Step 5: Commit** `feat: container image and compose deployment`.
