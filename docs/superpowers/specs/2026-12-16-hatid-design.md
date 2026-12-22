# hatid — design

Date: 2026-12-16
Status: approved 2026-12-16

## 1. Intent

hatid is the identity provider (IdP) for the HATOS ecosystem: a Rust-first
OpenID Connect provider in the same family as Zitadel, Keycloak, Authentik and
Authelia.

**Why it exists.** Those tools are hard to set up and run because they try to
fit every situation. hatid takes the opposite trade: very easy to set up and
operate, with sensible defaults, and it deliberately does *not* accommodate
every possible configuration.

**Who it serves.** Apps that speak OIDC natively — mostly apps the HATOS
project builds itself (for example OpenHATOS MDM, o2man, future HATOS tools),
plus off-the-shelf OIDC apps (Grafana, Gitea, …). The operators are small
organizations, families and homelabs (same audience as OpenHATOS MDM).

**What success looks like.**
- A new operator goes from nothing to "an app signs in with hatid" in minutes,
  without reading a long guide.
- Every HATOS Rust app/CLI gets hatid sign-in by adding one crate.
- hatid passes the OpenID Foundation conformance suite for the profiles it
  claims (Basic OP, Config OP; see §5.2).

## 2. Goals, non-goals, anti-goals

**Goals (v1)**
- Standards-compliant OIDC/OAuth 2.0 provider for native OIDC clients.
- One process, one optional config file; runs with zero config for local use.
- SQLite by default, **fully supported** PostgreSQL as the alternative.
- Runs as a plain binary or as a container (Compose, Kubernetes).
- Admin CLI (`hatid`) that also serves as an MCP server, signing in via OIDC
  browser redirect.
- Server-rendered web UI for sign-in, consent and administration.
- Passkey-first authentication.
- A published client crate that makes hatid sign-in trivial for HATOS apps.

**Non-goals (v1, but the design must leave room for them)**
- User invites, self sign-up.
- Multiple organizations (tenants) per instance.
- Service accounts / non-human admins.
- Social / upstream login (Google, GitHub). The user model keeps a place for
  linked external identities so adding this later needs no data migration.

**Out of scope (not planned)**
- Forward-auth / reverse-proxy gatekeeping (Authelia style).
- SAML, acting as an LDAP server, SCIM.
- Deep multi-tenancy (organizations within organizations, per-tenant
  customization of flows).
- Plugin, scripting or flow-builder systems.

**Anti-goals — it has failed if, even when every feature works:**
- An operator needs a long guide or many required settings to get a working
  sign-in.
- Insecure options exist that an operator can switch on.
- Building it needs anything beyond the Rust toolchain.

## 3. Constraints

- Rust (edition 2024), Cargo workspace. Builds with `cargo build` alone: no
  Node, no WASM toolchain.
- License: server under **AGPL-3.0-only** (repo `LICENSE`); the shared/client
  library under **MIT OR Apache-2.0** so any app can depend on it.
- CLI installable via `cargo install`, `cargo binstall`, `.deb` and `.rpm`.
- Server shippable as a binary and an OCI container image.
- Follow existing OpenHATOS conventions where they exist (o2man's
  `shared/cli/mcp` split; mdm's release-plz, packaging, deploy layout,
  `deny.toml`, workspace lints).

## 4. Approaches considered

**Web UI**
- *A. Nuxt (Vue) static build embedded in the binary.* Richest component
  ecosystem; but needs Node for every build (breaks `cargo install`), adds a
  second language and supply chain to an auth server, duplicates types.
- *B. Leptos (Rust → WASM, SSR + hydration).* All Rust, shares types; but needs
  `cargo-leptos` and a WASM build, slower builds, smaller ecosystem.
- *C. Server-rendered askama templates + htmx.* **Chosen.** One `cargo build`,
  compiler-checked templates embedded in the binary, tiny pages, easy strict
  CSP (important for sign-in pages). The admin console is CRUD forms and lists,
  which this does well; the CLI covers power use. If a genuinely interactive
  screen is needed later, a Leptos island can be added to that one page.

**Storage:** SQLite default, PostgreSQL fully supported (chosen by the user).

**License split:** AGPL server + MIT/Apache client library (chosen by the user).

## 5. Design

### 5.1 Workspace layout

```
crates/
  hatid/          lib   MIT OR Apache-2.0  — shared: protocol + admin-API types,
                                             client (login, token storage,
                                             token validation, admin API client)
  hatid-server/   bin   AGPL-3.0-only      — API + web UI; binary `hatid-server`
  hatid-cli/      bin   AGPL-3.0-only      — admin CLI + MCP; binary `hatid`
deploy/
  compose/        docker-compose.yml (SQLite) + variant with Postgres
  k8s/            Helm chart (mirrors mdm/deploy/helm)
  packaging/      deb/rpm metadata for the CLI
docs/
```

The single shared crate (`hatid`) is used by both binaries *and* published to
crates.io for other HATOS apps. Feature flags keep it light:
- default: types only (serde).
- `client`: OIDC login (auth code + PKCE with loopback redirect, device flow),
  token refresh, keyring storage, typed admin-API client.
- `axum`: a tower layer / extractor that validates hatid access tokens via JWKS
  (cached) for Rust APIs, **and** a server-side web login helper (confidential
  auth-code + PKCE, callback route, signed session cookie) so a Rust web app
  such as mdm's admin console gets hatid sign-in with a few lines.
  *(Builder's call: web-app login is in v1, because HATOS's own apps are the
  main audience. Moving mdm onto hatid is a separate follow-up project; mdm
  is the reference consumer the helper is designed against.)*

Server-only logic (storage, crypto key management, flows, templates) stays in
`hatid-server` and is never published as a library.

### 5.2 Protocol surface (v1)

- OIDC Discovery (`/.well-known/openid-configuration`), JWKS.
- Authorization Code. **PKCE (S256) is required for public clients** (no
  secret: CLIs, SPAs, native apps) and accepted but optional for confidential
  clients. *(User's decision: keeps compatibility with off-the-shelf apps,
  current mdm code and the conformance suite.)* `plain` PKCE is not accepted.
- Device Authorization Grant (RFC 8628) for headless/CLI.
- Client Credentials for service-to-service.
- Refresh tokens with rotation and reuse detection.
- UserInfo, Token Introspection (RFC 7662), Revocation (RFC 7009),
  RP-initiated logout.
- Scopes: `openid profile email groups offline_access`, plus `hatid:admin` for
  the admin API. Claims: standard profile/email claims and a `groups` claim.
- Not in v1: implicit/hybrid flows (never), password grant (never), dynamic
  client registration, PAR/JAR/DPoP (candidates for later).
- Conformance target: OpenID Foundation Basic OP and Config OP profiles.

### 5.3 Authentication

- **Passkeys (WebAuthn) are primary**, via `webauthn-rs`. Multiple passkeys per
  user.
- **Fallback: password (argon2id) + TOTP.** A password alone is never enough;
  TOTP is mandatory for password users. *(Builder's call taken here: no
  password-only accounts, consistent with "no insecure options".)*
- Recovery: an admin issues a one-time reset link via CLI or web UI; the user
  enrolls a new passkey or password+TOTP.
- Server-side sessions stored in the database; `Secure`, `HttpOnly`,
  `SameSite=Lax` cookie. Login rate limiting per account and per IP.

### 5.4 Users, groups, clients

- **Single tenant in v1, multi-tenant possible later.** v1 has one issuer and
  one user directory, and nothing in the UI, CLI or config mentions tenants.
  But nothing may make tenants impossible later *(user's decision)*. So: every
  tenant-scoped table (users, groups, clients, sessions, keys, audit) carries a
  `tenant_id` from the first migration, all pointing at one built-in default
  tenant. Storage queries take the tenant as a parameter. The issuer, signing
  keys and WebAuthn RP ID are resolved through the tenant record rather than
  read straight from global config. *(Builder's call on how.)*
- **No outbound email in v1.** Enrollment and reset links are shown to the
  admin to hand over. Admin-entered email addresses are emitted with
  `email_verified=true` (the admin vouches), with an admin toggle to mark one
  unverified. *(Builder's call.)*

- Users are created by admins only (CLI or web UI). Created users get a
  one-time enrollment link to register their passkey (or password+TOTP).
- Groups are flat; group membership is emitted in the `groups` claim. Apps map
  groups to their own roles (e.g. mdm `owner/admin/auditor/viewer`).
- The built-in group `hatid-admins` grants access to the admin API/UI.
- **Admins are humans only in v1** *(user's decision)*. Client Credentials
  tokens can call relying-party APIs but never the hatid admin API. Service
  accounts are a possible later addition; group membership references a
  principal id, so a non-human principal type can be added later
  without reshaping groups.
- User model includes an (empty in v1) `external_identities` table so social
  login can be added later without migration.
- Clients (relying parties): name, type (public / confidential), redirect URIs
  (exact match), allowed grants, allowed scopes, optional "skip consent"
  (default on for first-party clients created by an admin). Adding one is one
  command: `hatid app add grafana --redirect https://grafana.example/login/generic_oauth`
  prints the client id and secret.

### 5.5 Bootstrap (first run)

- On first start with an empty database the server creates signing keys, the
  `hatid-admins` group and the built-in public client `hatid-cli` (loopback
  redirect + device flow allowed), then logs a **one-time setup URL** with a
  random token (also printed to stdout).
- Opening it lets the operator create the first admin and register a passkey.
  The token expires after use or after 1 hour; `hatid-server setup-link`
  (run locally against the same database) mints a fresh one.
- **Issuer and passkeys.** Passkeys are bound to the issuer's host. The setup
  page shows the issuer prominently and warns when it is `localhost` but the
  page was opened from another host. The first start fixes the issuer that
  the default tenant stores in the database. Every later start must configure
  the same issuer. A differing one is refused before migrations and before any
  write of a tenant, key, group, client, setup token or issuer. A refused start
  can still create the data directory, the master key file if it is absent, and
  the SQLite lease file. One exception applies: two first starts racing on an
  empty database can both migrate before one is refused. Key checks come after the
  issuer check. A malformed `HATID_MASTER_KEY`, or an unreadable `master.key`, stops
  the start before migrations. A valid key that is wrong, and a new key that the start
  created because `master.key` was missing, stop it after the pending migrations
  commit. That refusal writes no database signing key, sealed copy, group, client,
  setup token or audit event. Releases from before the issuer change command check
  the issuer after migrations. `hatid-server setup-link` is not a start. It applies
  pending migrations and writes a setup token without the issuer or master key check.
  The first passkey still sets `issuer_locked`, which marks first setup apart from
  recovery.
  *(Builder's call.)*
- **Moving to a new issuer (issue #27).** Only the local command
  `hatid-server change-issuer --from <current> --to <new>` changes a stored
  issuer. It has no prompt and no force option, and it runs only while no hatid
  process holds the database lease. Both flags are required, and both are
  checked before the database is opened. The new issuer is an HTTPS origin with
  a domain name, and it has no path, query, fragment, credentials, IP address or
  port 0. The command takes the exclusive lease and applies pending migrations,
  which commit on their own. A wrong `--from`, and a repeat that finds the new
  issuer already stored, return before any pending migration runs. The command
  then makes the following changes in one
  transaction.
  - It sets `tenants.issuer` to the new issuer, and sets a fresh
    `tenants.issuer_epoch` (UUID v4) on each actual change, including a change of
    scheme or port. A repeat that finds the new issuer stored changes nothing.
  - It keeps users, groups, memberships, clients, secrets, subjects, password and
    authenticator pairs, user IDs, rate limits, revocation records and audit
    history.
  - It deletes every passkey when the host changes, sets
    `users.passkeys_retired_at`, and writes one `user.passkeys.retired` audit
    event per user. A change of port or scheme keeps the passkeys.
  - It ends sessions, refresh tokens and unused authorization codes. It marks
    unused setup tokens used, and unused enrollment and reset links revoked. It
    deletes every pending WebAuthn ceremony of any kind, which covers setup,
    sign-in, enrollment, reset, account, password, consent, device confirmation
    and logout ceremonies. It also deletes device grants, so a pending device
    sign-in must start again.
  - It writes one `issuer.change` audit event.

  The command never reads or creates the master key or a signing key. A tenant
  with an epoch stamps each signed token with the noncritical private header
  `hatid_issuer_epoch`, whose value is the canonical UUID string. After signature
  verification, the header must equal the tenant's epoch exactly. A tenant with a
  null epoch, which is a legacy tenant that has not changed, accepts only tokens
  that carry no such header. For a tenant with an epoch, a header that is absent,
  null or malformed is refused. Tokens from an earlier issuer period are therefore
  refused even after a return to that issuer, and clock skew does not decide the
  result. Offline verifiers keep accepting old-issuer tokens until they expire.
- **Recovery after a move.** A temporary administrator, created by
  `hatid-server setup-link` on the new issuer, deals with each original account by
  what it still stores. An account with a stored factor it cannot use is reset
  with `hatid user reset`. An account with no stored factor is enrolled with
  `hatid user enroll`. An account that holds a usable pair signs in with it and
  adds a passkey. The original accounts keep their user IDs and subjects. An
  original administrator deletes the temporary administrator once the original
  administrators can sign in.
- **Restoring a copy from before a move.** Such a copy holds the epoch it had when
  it was taken, so restoring it can revive tokens from before the move. It is never
  started directly with its old issuer. The operator guide's
  [Rollback](../../../deploy/compose/README.md#rollback) gives the procedure: change back
  from the new issuer when that is possible, or otherwise change the copy to a
  temporary same-host origin and back, in isolation, so that each change advances
  the epoch.
- This removes the chicken-and-egg problem: the CLI can only sign in once an
  admin exists, and the setup link is how the first admin comes to exist.

### 5.6 Server runtime

- `axum` + `tokio`; `sqlx` with SQLite and Postgres backends, compile-time
  checked queries, embedded migrations run on start. Migrations maintained for
  both backends and tested in CI against both.
- **Config:** optional TOML file plus `HATID_*` env vars (env overrides file).
  Only one setting matters in production: `issuer` (public URL). Defaults:
  listen `0.0.0.0:8080`, issuer `http://localhost:8080`, database
  `sqlite://<data_dir>/hatid.db`, data dir `/var/lib/hatid` (container) or the
  XDG data dir (binary). Plain HTTP issuer is refused unless the host is
  localhost.
- **TLS:** terminated by a reverse proxy or ingress in production; hatid serves
  HTTP. *(Builder's call: no built-in ACME in v1.)*
- **Keys:** signing keys stored in the database encrypted with a master key.
  The master key is auto-generated into the data dir on first run, or supplied
  via `HATID_MASTER_KEY` / a mounted secret file (needed for multi-replica on
  Kubernetes). ES256 is the default signing algorithm; RS256 is also published
  for clients that require it. Keys rotate automatically (default 90 days),
  old keys stay in JWKS until their tokens expire.
- **High availability:** SQLite ⇒ a single replica. Postgres ⇒ multiple
  replicas behind a load balancer (all state, including sessions and rate-limit
  counters, in the database).
- **Ops endpoints:** `/healthz`, `/readyz`, Prometheus `/metrics`. Logs via
  `tracing`, JSON when not on a TTY.
- **Audit log:** append-only table of admin actions and sign-in events,
  viewable in the web UI and via `hatid audit`.

### 5.7 Web UI

- askama templates + htmx, all assets embedded in the binary (no CDN).
- Strict CSP (no inline script); a small hand-written JS file for WebAuthn.
- End-user pages: sign-in, consent, device-code entry, enrollment/reset,
  "my account" (manage passkeys, sign out sessions).
- Admin console (for `hatid-admins`): users, groups, clients, sessions, signing
  keys, audit log.
- The admin console uses the same session cookie as sign-in; the server's
  JSON admin API is separate and bearer-token authenticated.

### 5.8 Admin API

- JSON REST under `/api/v1/…` (users, groups, clients, sessions, keys, audit),
  authenticated with hatid-issued access tokens carrying `hatid:admin` scope
  and `hatid-admins` membership.
- Request/response types live in the shared `hatid` crate so CLI, MCP and
  third-party tooling share them. An OpenAPI document is generated from the
  types (e.g. `utoipa`) and served at `/api/v1/openapi.json`.

### 5.9 CLI and MCP (`hatid`)

- `hatid login --server https://id.example.org`: opens the browser for
  Authorization Code + PKCE with a loopback redirect (RFC 8252). `--device`
  uses the device flow for SSH/headless sessions. Tokens stored in the OS
  keyring (`keyring` crate), falling back to a `0600` file under the XDG
  config dir. Refreshes silently.
- Multiple servers via named profiles (`--profile`).
- Commands: `login`, `logout`, `whoami`, `user`, `group`, `app` (clients),
  `session`, `key`, `audit`. Human-readable tables by default, `--json` for
  scripting.
- `hatid mcp`: runs an MCP server over stdio (`rmcp` crate) exposing the same
  admin operations as tools, using the stored login. Destructive tools
  (delete user, revoke sessions, rotate keys) are clearly marked so MCP hosts
  ask for confirmation.

### 5.10 Distribution and release

- **CLI:** cargo-dist builds release archives (Linux x86_64/aarch64, macOS,
  Windows) with binstall metadata; `cargo-deb` and `cargo-generate-rpm` build
  `.deb`/`.rpm` attached to GitHub releases. `cargo install hatid-cli` works
  from crates.io.
- **Server:** release archives plus a distroless OCI image on GHCR
  (multi-arch). Compose files and a Helm chart in `deploy/`.
- release-plz for versioning/changelogs, as in mdm. Publishing to an apt/dnf
  repository (vs. release assets only) is left for later.

### 5.11 Quality

- Workspace lints, `cargo deny`, clippy, and tests in CI on both SQLite and
  Postgres.
- Integration tests drive full flows with the `hatid` client crate against an
  in-process server.
- OpenID conformance suite run in CI (containerized) for the claimed profiles.
  Sign-in during these runs uses a browser with a WebAuthn virtual
  authenticator (Chromium/Playwright). Any test-only hooks sit behind a cargo
  feature that release builds never enable. *(Builder's call.)*

## 6. Left to the builder

- Exact crate versions and minor library choices (e.g. JWT/JOSE crate,
  rate-limiter implementation, CLI table formatting).
- Database schema details, token lifetimes (sensible defaults: access 10 min,
  ID 10 min, refresh 30 days sliding, session 14 days).
- Visual styling of the web UI (keep it simple, accessible, no external
  assets).
- CI workflow structure and which extra security scanners to mirror from
  sibling repos.
- Order of implementation, as long as an end-to-end slice (bootstrap → admin
  passkey → `hatid login` → `hatid user add`) comes first.
