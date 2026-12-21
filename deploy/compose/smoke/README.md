# Compose recovery smoke

`recovery-smoke.cjs` runs the production hatid image through the Compose files in
`deploy/compose/` and checks the recovery path end to end, for the SQLite and the PostgreSQL
stack, over plain HTTP (the local quick start) or HTTPS with a local CA (`--transport https`).

For each store:

1. the first administrator is created through the setup page with a Chromium virtual passkey;
   over HTTPS, the page and the `__Host-` session cookie (Secure, HttpOnly, `Path=/`) are checked
   before the first sign-in;
2. passkey sign-in through `/authorize` with PKCE and `max_age=0` (the sign-in page must appear),
   a real loopback callback, token redeem, and an ID token checked against `/jwks`
   (ES256 signature, `iss`, `aud`, `nonce`), then `whoami` returns a UUID;
3. `compose restart`: `/jwks` is byte-identical, the setup link is not printed again, and a fresh
   passkey sign-in gives the same admin subject;
4. quiesced backup: every service is verified stopped, then the data volumes are archived with
   `tar --numeric-owner` into 0600 files in a 0700 temp directory;
5. restore into a NEW project with new volumes, the same issuer and the same image. The restored
   project prints no setup link, `/jwks` is byte-identical, and a fresh passkey sign-in uses the
   preexisting credential. For PostgreSQL, `PG_VERSION` must be `17`.

Hardening is checked on the running containers: user 65532, read-only root filesystem, no
capabilities, `no-new-privileges` in the container's security options, and exactly one published
port bound to `127.0.0.1` on the port the run chose. Under Podman the effective and bounding
capability sets must both be empty (`top`); under Docker the requested drop list must contain
`ALL`. For PostgreSQL the check is `network=none`, no published port, and the socket mounted
read-only on hatid.

## HTTPS mode (`--transport https`)

- A CA and a leaf certificate (SAN `localhost`, ECDSA P-256, two days) are generated with
  `openssl` for each run, in a private directory under the run's temp directory. Keys are mode 0600.
- A Node TLS reverse proxy listens on a random loopback port and forwards to the app's loopback
  port. The issuer is `https://localhost:<proxy port>`. The proxy drops every incoming forwarding
  header (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`), sets `X-Forwarded-For` from the socket peer,
  sets `X-Forwarded-Proto: https`, and writes no request log. It is closed on every exit path, and a
  close failure fails the run.
- The browser's HOME is a temporary directory. Its NSS database (`$HOME/.pki/nssdb`) is created by
  `certutil` and holds only this run's CA, trusted for TLS servers (`C,,`). Your own trust store is
  never changed.
- Node clients verify the chain with that CA, with `servername: localhost` and
  `rejectUnauthorized: true` set explicitly. The run refuses to start if
  `NODE_TLS_REJECT_UNAUTHORIZED=0` is in the environment. No certificate error is ignored, and
  `ignoreHTTPSErrors` is not used.
- The proxy does not prove that a real proxy's peer address is trusted. That is the separate
  `HATID_TRUSTED_PROXIES` configuration, covered by the server's own tests (issue #17).

The plain HTTP mode is unchanged. It remains the local quick start, with `http://localhost:<port>`.

## Requirements

- rootless `podman` with `podman-compose` (the tested engine), or a Docker Compose setup
  (`--engine docker-compose`; not yet exercised);
- the hatid image, built or pulled and already present locally. Set `HATID_IMAGE` to a local
  qualified name (for example `localhost/hatid:dev`) or to the published digest after `pull`. The
  script never builds;
- the pinned PostgreSQL image from `docker-compose.postgres.yml` must already be present; the
  script refuses to pull it;
- Google Chrome, set through `HATID_SMOKE_CHROME` (for example `/usr/sbin/google-chrome`);
- for `--transport https`: `openssl` and `certutil` (NSS tools) on `PATH`;
- Node.js with `playwright` installed at the exact version `1.62.1` (`npm install --no-save
  playwright@1.62.1` somewhere) and visible through `NODE_PATH`.

## Invocation

```sh
HATID_IMAGE=localhost/hatid:dev \
HATID_SMOKE_CHROME=/usr/sbin/google-chrome \
HATID_SMOKE_TMPDIR="$HOME/hatid-smoke-tmp" \
NODE_PATH=/path/to/node_modules \
node deploy/compose/smoke/recovery-smoke.cjs [--engine podman-compose] [--store sqlite,postgres] [--transport http|https]
```

- `HATID_SMOKE_TMPDIR` is optional. It defaults to the system temp directory. The script creates a
  fresh 0700 directory inside it and deletes it on every exit path.
- `--store` selects `sqlite`, `postgres`, or both (default).
- `--transport` selects `http` (default) or `https`.
- Expect about 40 seconds for SQLite and about 2 minutes for PostgreSQL, per transport. Each Compose
  stack waits for its healthcheck.

## Output

Only stage markers with elapsed time, then `PASS stores=... transport=... engine=... elapsed=...`,
or `FAIL stage=... error=...`. The output never contains setup links, tokens, codes, passwords,
keys, cookie values, URLs or response bodies. Compose output is kept in memory only. Failure
messages are redacted before they are printed.

Exit status is 0 only when every lifecycle check passes and every claimed project is removed. A
cleanup failure is reported as `FAIL stage=cleanup` and fails the run.

## Resource ownership and cleanup

- Each store uses random project names `hatid-smoke-<store>-<8 hex>`, random loopback ports, and
  a private temp directory.
- Before a project is created, the script verifies it has no containers, volumes or networks.
  If any exist, the run stops and does not touch that project.
- Only projects the run has created are removed, by exact compose label. Helper containers are
  named and labelled with their project, so cleanup finds them after a timeout.
- Cleanup runs on every path, including failures. It closes the HTTPS proxy, and it deletes the temp
  directory, which contains the archives, the generated keys and the browser profile.

## Not covered

- Remote PostgreSQL over TLS (`verify-full`, a trusted and an untrusted CA, a wrong host name):
  a separate checkpoint (CP4c), with its own script on a private network.
- The Docker Compose engine (not yet exercised).
- A published image pulled from a registry. The run uses the local image only.
- Second-user enrollment, and the proxy's trusted peer address in a real deployment.
- The old-Compose baseline upgrade on the same `pgdata`.
