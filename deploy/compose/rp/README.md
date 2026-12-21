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

The PostgreSQL store needs the pinned PostgreSQL 17 image from `docker-compose.postgres.yml` to be
present locally, because the script never pulls it.

### Limits

- Podman with `podman-compose` is the only engine run here. The Docker engine is not exercised.
- Only the `hatid` image digest above is used. No rebuild.
- This stage does not yet include Grafana, refresh, logout, revocation, restart or restore.

## Upstream references

- Grafana Generic OAuth (the configuration reference for the relying-party stage):
  https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/generic-oauth/
