# Compose recovery smoke

`recovery-smoke.cjs` runs the production hatid image through the Compose files in
`deploy/compose/` and checks the recovery path end to end, for the SQLite and the PostgreSQL
stack:

1. the first administrator is created through the setup page with a Chromium virtual passkey;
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

It also checks the hardening of the running containers: user 65532, read-only root filesystem, no
capabilities (effective and bounding sets empty under podman), loopback-only publishing. For
PostgreSQL it checks `network=none`, no host port, and the socket mounted read-only on hatid.

Scope: plain `http://localhost` issuer on loopback. HTTPS with a local CA is not covered; it is
deferred to CP4b. Second-user enrollment is not covered either.

## Requirements

- rootless `podman` with `podman-compose` (the tested engine), or a Docker Compose setup
  (`--engine docker-compose`; not yet exercised);
- the hatid image, built or pulled and already present locally. Set `HATID_IMAGE` to a local
  qualified name (for example `localhost/hatid:dev`) or to the published digest after
  `pull`. The script never builds;
- the pinned PostgreSQL image from `docker-compose.postgres.yml` must already be present; the
  script refuses to pull it;
- Google Chrome, set through `HATID_SMOKE_CHROME` (for example `/usr/sbin/google-chrome`);
- Node.js with `playwright` installed at the exact version `1.62.1` (`npm install --no-save
  playwright@1.62.1` somewhere) and visible through `NODE_PATH`.

## Invocation

```sh
HATID_IMAGE=localhost/hatid:dev \
HATID_SMOKE_CHROME=/usr/sbin/google-chrome \
HATID_SMOKE_TMPDIR="$HOME/hatid-smoke-tmp" \
NODE_PATH=/path/to/node_modules \
node deploy/compose/smoke/recovery-smoke.cjs [--engine podman-compose] [--store sqlite,postgres]
```

- `HATID_SMOKE_TMPDIR` is optional. It defaults to the system temp directory. The script creates a
  fresh 0700 directory inside it and deletes it on every exit path.
- `--store` selects `sqlite`, `postgres`, or both (default).
- Expect about 2 minutes per store. Each Compose stack waits for the healthcheck (30 s interval).

## Output

Only stage markers with elapsed time, then `PASS` or `FAIL stage=... error=...`. The output
never contains setup links, tokens, codes, passwords, keys, cookies, or response bodies. Compose
output is kept in memory only.

Exit status is 0 only when every lifecycle check passes and every claimed project is removed. A
cleanup failure is reported as `FAIL stage=cleanup` and fails the run.

## Resource ownership and cleanup

- Each store uses random project names `hatid-smoke-<store>-<8 hex>`, random loopback ports, and
  a private temp directory.
- Before a project is created, the script verifies it has no containers, volumes or networks.
  If any exist, the run stops and does not touch that project.
- Only projects the run has created are removed, by exact compose label. Helper containers are
  named and labelled with their project, so cleanup finds them after a timeout.
- Cleanup runs on every path, including failures. It deletes the temp directory, which contains the
  archives.
