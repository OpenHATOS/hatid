# Relying-party checks (issue #21)

This directory holds the checks that run a real, pinned off-the-shelf OIDC relying party (Grafana OSS)
against hatid. The existing recovery smoke in `../smoke/` is not changed by these files.

## CP1: HTTPS bring-up, admin, and a second user

`hatid-rp-bringup.cjs` runs the production image over HTTPS with a per-run local CA, for each store:

1. starts the Compose stack with `--no-build`, and checks both services report healthy;
2. bootstraps the administrator through the real setup page, with a Chromium virtual passkey, and
   checks the `__Host-` session cookie flags;
3. signs the administrator in through `/authorize` (PKCE, `max_age=0`), checks the ID token against
   `/jwks` and reads `whoami`;
4. creates a second user through `POST /api/v1/users` with a synthetic, verified email, and enrolls
   that user's passkey through the enrollment page in a separate browser context;
5. signs the second user in with its own passkey and checks `/userinfo` returns the same subject as the
   ID token;
6. checks the second user is refused the administrator API (`403`);
7. removes only this run's project, by compose label, and checks nothing is left.

No link, token, code, password, cookie or response body is printed. Output is stage markers and one
final `PASS` or `FAIL` line.

### Run

From the repository root, with the pinned image already pulled and Playwright 1.62.1 on `NODE_PATH`:

```sh
HATID_IMAGE=ghcr.io/openhatos/hatid@sha256:319b8a49a4ad6dc1a67079ea1a2cff607c075a1a3ca7adaac6ae1c4352fee93a \
HATID_SMOKE_CHROME=/usr/sbin/google-chrome \
HATID_SMOKE_TMPDIR="$HOME/hatid-rp-tmp" \
NODE_PATH=/path/to/node_modules \
node deploy/compose/rp/hatid-rp-bringup.cjs --engine podman-compose --store sqlite,postgres
```

Correction to the earlier claim: the bring-up script does not check that the PostgreSQL image is present, and it
does not pass `--pull=never` to Compose. `compose up --no-build` pulls a missing image itself. The operator must have
the pinned PostgreSQL 17 image from `docker-compose.postgres.yml` present before the run, or the run pulls it.

### Limits

- Podman with `podman-compose` is the only engine run here. The Docker engine is not exercised.
- Only the `hatid` image digest above is used. No rebuild.
- This stage does not include Grafana, refresh, logout, revocation, restart or restore. Those are in the sections below.

## CP2 to CP5: Grafana OSS as the relying party

`grafana-rp.cjs` (helpers in `lib.cjs`) runs CP1, then a pinned Grafana OSS 13.0.2 container as the OIDC client,
for each store. It is pinned by digest, `docker.io/grafana/grafana-oss@sha256:5dad0df181cb644a14e13617b913b261a54f7d4fd4510721dba420929f35bea2`,
and started with `--pull=never`, so the image must be present before the run.

- CP2: the administrator signs in to Grafana through Grafana's own callback (Hatid passkey, PKCE, id token validated
  against `/jwks`, `offline_access`).
- CP3: roles from Grafana's `/api/user/orgs` and UI for the administrator (Admin) and a second user (Viewer), and an
  unmapped user (no group) with no role and no `dashboards:create`. Negative checks: the Viewer gets no org user
  list as JSON and no server-admin list as JSON.
- CP4 (`--cp4`, about 12 minutes for each store): refresh after natural access-token expiry, refusal of a disabled user
  and a revoked refresh family, fresh sign-in after re-enable, logout. Not passed as one combined run yet, see the result.
- CP5 (`--cp5`, about 2 minutes for each store): recovery through the RP. Runs alone, without the CP4 wait.

### Run

```sh
HATID_IMAGE=ghcr.io/openhatos/hatid@sha256:319b8a49a4ad6dc1a67079ea1a2cff607c075a1a3ca7adaac6ae1c4352fee93a \
HATID_SMOKE_CHROME=/usr/sbin/google-chrome \
HATID_SMOKE_TMPDIR="$HOME/hatid-rp-tmp" \
NODE_PATH=/path/to/node_modules \
node deploy/compose/rp/grafana-rp.cjs --store sqlite,postgres --cp5
```

`--cp4` and `--cp5` cannot be combined. The CP4 state (a disabled user, a revoked family) would break CP5.
Output is stage markers and one final `PASS` or `FAIL` line. No link, token, code, password, cookie, email or response
body is printed.

### CP5: what it does

1. Baseline: `/jwks` is captured (only its SHA-256 prefix is printed). Each user signs in to Grafana through a real
   callback after its cookies are cleared, and the Grafana user id and org role are recorded. A direct Hatid passkey
   sign-in checks the id token subject, and `/userinfo` returns the same subject.
2. Restart: the Hatid service (and PostgreSQL) restart, and Grafana is stopped and started with the same data
   directory. `/jwks` must be byte-identical. Both users sign in again through fresh callbacks (cookies cleared).
3. Quiesced backup: Grafana is stopped. Hatid and PostgreSQL are stopped, and the stop is asserted. The project volumes
   (`hatid-data`, and `pgdata` on PostgreSQL) are archived with numeric owners into 0600 files. The owners are recorded.
4. Restore: a new project with new volumes, the same issuer (same app port and proxy), and the same image. The owners
   must match the source, PostgreSQL's `PG_VERSION` must be `17`, `/jwks` must be byte-identical, and the restored
   project must print no setup link. Grafana is started against its unchanged data directory. Both users sign in
   again through fresh callbacks. The restored project is torn down by its own label, even on failure.

What the archive covers: Hatid's state, including the master key kept with it. Grafana's own data directory is not in
the archive and is not restored from it. It is kept as it was, and Grafana is not restored from a database backup.

### Operator reproduction, production (not the test setup)

The test uses host networking for the Grafana container so it can reach the Hatid proxy on loopback. In production,
Grafana needs a route to the Hatid issuer, which must be the exact issuer URL in the Grafana configuration. The
configuration used here, with the keys that matter:

- `auth.generic_oauth`: `client_id`, `client_secret` (protected file), `scopes = openid profile email groups offline_access`,
  `auth_url`, `token_url`, `api_url` (`/userinfo`), `use_pkce = true`, `use_refresh_token = true`,
  `validate_id_token = true`, `jwk_set_url = <issuer>/jwks`, `login_attribute_path = preferred_username`,
  `email_attribute_path = email`, `groups_attribute_path = groups`.
- Trust: `tls_skip_verify_insecure = false`, `tls_client_ca` set to the private CA, and `SSL_CERT_FILE` set to the same
  CA for the Grafana process. No skip or ignore setting is used anywhere.
- Role mapping: `role_attribute_path` maps `grafana-admins` to `Admin`, `grafana-viewers` to `Viewer`, and anything else to
  `None`. Observed: a user with no group signs in with no org role. It does not get the Viewer default. Strict denial
  (`role_attribute_strict = true`) is not configured or tested, so an unmapped user can still sign in.
- Email: Grafana needs an email attribute. The test gives every user a synthetic, verified email through the admin API.
  A real deployment needs a real verified email per user.
- Client: confidential, with the `refresh_token` grant and the redirect URI `<grafana>/login/generic_oauth`.
- Sign-out: `signout_redirect_url` points at Hatid's `/end_session` with the client id and the post-logout redirect.

### Logout, refresh and revocation (what is and is not shown)

- Refresh: Grafana sent `refresh_token` requests with HTTP 200 after natural access-token expiry (CP4 run r4, both
  stores). A disabled user's refresh gets HTTP 400, and so does a revoked family's.
- Logout: the admin's Hatid session is ended by the logout check. The old local Grafana cookie is refused after that
  (logout-only runs 3 and 4, both stores). Hatid's refusal alone does not clear a local Grafana session. It takes effect
  at Grafana's next check, not instantly. This is the measured behaviour, not a guarantee of it.
- HTML endpoint: the org user list endpoint answers a Viewer with HTTP 200 HTML, not a JSON 403. The check is that the
  Viewer gets no user list as JSON, not that a 403 is returned.
- Not shown: the Viewer's and unmapped user's refresh and logout as a combined run (CP4 not passed as one run).

### Limits

- Podman with `podman-compose` is the only engine run. The Docker engine is not tested.
- Teardown uses `compose down -v` without `--remove-orphans`. The issue 20 smoke uses `--remove-orphans`. This is not
  changed here. Leftover checks match this project's labels only.
- `jsonRefused` was unused and has been removed. The Grafana stop is graceful (`podman stop` before `rm`).

## Upstream references

- Grafana Generic OAuth (the configuration reference for the relying-party stage):
  https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/generic-oauth/
