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

The host needs Podman, podman-compose, Node.js with the SQLite module, Chromium, Playwright 1.62.1,
`openssl`, and `certutil` (from `nss-tools` or `libnss3-tools`). From the repository root, with the pinned
image already pulled and Playwright on `NODE_PATH`:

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
  and a revoked refresh family, fresh sign-in after re-enable, logout. The full run passed on both stores.
- CP5 (`--cp5`, about 2 minutes for each store): recovery through the RP. Runs alone, without the CP4 wait.

### Run

```sh
HATID_IMAGE=ghcr.io/openhatos/hatid@sha256:319b8a49a4ad6dc1a67079ea1a2cff607c075a1a3ca7adaac6ae1c4352fee93a \
HATID_SMOKE_CHROME=/usr/sbin/google-chrome \
HATID_SMOKE_TMPDIR="$HOME/hatid-rp-tmp" \
NODE_PATH=/path/to/node_modules \
node deploy/compose/rp/grafana-rp.cjs --store sqlite,postgres --cp5
```

Replace `--cp5` with `--cp4` in the command to run the complete refresh and logout checks.
Run the two stages separately so recovery starts with live users and grants.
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

### Measured results

The complete CP4 run at `3df4240` passed all eight lifecycle checks on SQLite (723.6 s) and PostgreSQL
(727.5 s). CP5 passed on SQLite (121.0 s) and PostgreSQL (108.9 s). These runs used the pinned published
Hatid image and Grafana OSS 13.0.2 under rootless Podman.

- Refresh: after the 600-second access lifetime, Grafana successfully refreshed the enabled administrator's token.
  Hatid returned HTTP 400 for the disabled viewer and enabled user with a revoked family. Grafana returned 401 for
  their local requests. The viewer could sign in again after re-enable, and the enabled user could obtain a new
  session. The test parks browser pages during the expiry wait and observes grant types and statuses only.
- Logout: Grafana's sign-out redirect and Hatid's confirmation ended the administrator's specific session and
  preserved the unrelated session. The linked Hatid token and replayed old Grafana cookie were refused (401).
  An IdP refusal takes effect at Grafana's next refresh or authentication check, so local sessions may remain usable
  before that check.
- Recovery: both original user passkeys worked through fresh Grafana callbacks after restart and fresh-project
  Hatid restore, preserving verified subjects, Grafana IDs, roles and byte-identical JWKS.
- Compatibility: the tested Grafana UserInfo HTTP client needed the private CA in `SSL_CERT_FILE` in addition to
  `tls_client_ca`. The bootstrap administrator needed a verified email.
- Viewer refusals, measured on Grafana 13.0.2 from its real origin (corrected, see below): the Viewer's dashboard
  create and org user list return a JSON `403`. The server-admin user list returns a JSON `404` for the org Admin
  (who is not a server admin) and for the Viewer. The checks require these statuses and JSON, not an absent list.

### Defect found in review, and the correction

An earlier version of these checks reported Viewer requests as `HTTP 200` non-JSON responses, and CP3 read the
Viewer's permission listing as absent. Both were false. After the Viewer's direct Hatid passkey sign-in, the page
was left on the loopback callback stub, so its relative requests never reached Grafana. The `200` came from that
stub. The run at `a06942e` still passed, so the test was not valid for those checks. The fix:

- Every Grafana request goes to the exact Grafana origin, and is refused if the page is on any other origin.
- After the Viewer's direct sign-in, the page returns to Grafana, and the identity and Viewer role are read again.
- Permission listings count only as real JSON objects. A missing, redirected or HTML response fails.
- Refused sign-in (CP4): the passkey button must be clicked, and Hatid's finish response must be `401`. A
  silent timeout or a click failure now fails the check.
- Admin logout (CP4): the sid-named session must be the only one that ends. Every other session listed before
  logout must still be active after a fresh sign-in. The replayed old cookie must return `401` on Grafana.

The corrected quick run (CP2, CP3, logout) for both stores is in `../reports/issue-21-cr-fix-quick-logout-only2.log`.
The defect run at `a06942e` is in `../reports/issue-21-cr-baseline-head-logout-only.log`. It printed `LOGOUT-ONLY result=ok`
with the Viewer statuses above, which is the false pass.

### Limits

- Podman with `podman-compose` is the only engine run. The Docker engine is not tested.
- Teardown uses `compose down -v` without `--remove-orphans`. The issue 20 smoke uses `--remove-orphans`. This is not
  changed here. Leftover checks match this project's labels only.
- `jsonRefused` was unused and has been removed. The Grafana stop is graceful (`podman stop` before `rm`).

## Upstream references

- Grafana Generic OAuth (the configuration reference for the relying-party stage):
  https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/generic-oauth/
