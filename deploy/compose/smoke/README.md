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
3. restart, in a fixed order (`restart-order.cjs`). SQLite: `compose restart` of `hatid`, then a
   strict health wait. PostgreSQL: `hatid` is stopped and verified stopped; only `postgres` is
   restarted, and it must become healthy; only then is `hatid` started, and it must become healthy.
   Stop, start and restart use the engine directly, by the exact container id of the project's
   service, so the order is the order of those calls and does not depend on how Compose orders
   dependent services on `restart`. Each restart must change the container's start time. A
   failing step stops the run; the failing service gets the same safe `DIAG` line as a first start.
   Then `/jwks` is byte-identical, the setup link is not printed again, and a fresh passkey sign-in
   gives the same admin subject;
4. quiesced backup: every service is verified stopped, then the data volumes are archived with
   `tar --numeric-owner` into 0600 files in a 0700 temp directory;
5. restore into a NEW project with new volumes, the same issuer and the same image. The restored
   project prints no setup link, `/jwks` is byte-identical, and a fresh passkey sign-in uses the
   preexisting credential. For PostgreSQL, `PG_VERSION` must be `17`.

Hardening is checked on the running containers: user 65532, read-only root filesystem, the bounded
`/tmp` tmpfs (`rw`, `noexec`, `nosuid`, `nodev`, 64 MiB), no capabilities, `no-new-privileges` in
the container's security options, and exactly one published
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

Right after the first `up -d`, and before the health wait, the run checks the numeric owner and mode
of its `hatid-data` volume. It must be `65532:65532 700`, or the run fails. This is not a check
before the start: on Podman a named volume takes the image directory's owner and mode only when a
container first starts. If a first start fails, one `DIAG` line is printed with fixed fields only: container
status, exit code and restart count; failure categories (`loader`, `key`, `read-only`,
`permission`, `ownership`, `database`, `config`, or `unknown`) matched in memory against the
server's own error wording; the volume's numeric owner and mode; and the image's data directory
owner and mode. No log text is printed.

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
- SIGINT and SIGTERM are handled as an orderly stop. The first signal stops the children this run
  started and closes the browser, so pending waits end. It refuses new work, but the teardown of the
  projects this run claimed still runs, from the same `finally` blocks as a failure. No signal stops a
  cleanup command, and a second signal changes nothing. The process does not exit early, so the
  temp directory is removed. Exit status is 130 for SIGINT and 143 for SIGTERM, whatever the cleanup
  result. Children are started in their own process group, so a terminal's Ctrl-C reaches only the
  smoke, which then handles it.

`signal-cleanup-test.cjs` checks this with the real smoke, unchanged. It runs against a mock `docker`
and a stub `playwright`, so it needs only Node.js, with no engine, image or browser. It waits for the
first project to be claimed, sends SIGINT or SIGTERM, and checks the exit status, that no resources
or temp directory remain, that `compose down` ran, and that no setup link is printed. It also sends a
second signal while `compose down` is running, to check that cleanup finishes. It does not show that a
real engine stops a real container. That needs an engine run, which the hosted CI does not do for
signals.

```sh
node deploy/compose/smoke/signal-cleanup-test.cjs
```

`restart-order-test.cjs` checks the restart order from step 3 against `restart-order.cjs` itself,
with fake operations and no engine, image or timer. It checks that PostgreSQL's `hatid` is not
started while `postgres` is unhealthy, that a failed step stops the plan and names its service once,
that a restart which does not change the start time fails, that SQLite restarts only `hatid`, and
that the failure text carries no raw operation output.

```sh
node deploy/compose/smoke/restart-order-test.cjs
```

It does not show that a real engine restarts the containers in this order. That needs a hosted or
local engine run of the smoke.

## Remote PostgreSQL over TLS (`remote-pg-tls.sh`)

`remote-pg-tls.sh` is a separate script. It does not use the Compose files. It runs the hatid image
against a PostgreSQL 17 container on a private bridge network, where hatid reaches the server by a
non-loopback name. Nothing else is needed on the host except the two images.

- A CA and a server certificate with the single name `postgres-tls` are generated for each run, with
  the same `openssl` commands as `scripts/test-pg-tls.sh`. Keys are mode 0600 in a private directory.
- The server's `pg_hba.conf` has `local all all trust`, for the image's initialisation over the
  Unix socket inside that container only, and `hostssl all all all scram-sha-256` for TCP. No socket
  is shared, and no port is published.
- The server has two aliases: `postgres-tls`, which the certificate names, and `postgres-wrong-host`,
  which it does not.
- Checks, in order: a helper connects with `verify-full` (readiness) and with `sslmode=disable`
  (the server must refuse the cleartext connection); hatid starts with the trusted CA mounted
  read-only, and `hatid-server healthcheck`, `/readyz` (through a loopback port) and `/jwks` all
  succeed; three further hatid starts must fail, each with a fixed refusal:
  - wrong CA (`UnknownIssuer`);
  - wrong host, the `postgres-wrong-host` alias (`NotValidForName`);
  - `sslmode=disable` (`insecure database connection refused`, before any connection).
- The database URL is percent-encoded. The password is random, and it holds characters that need
  encoding. It is kept only in 0600 env files and in a helper's environment, never in an argument.
- Refusal and secret checks read the containers' output from private files with fixed strings read
  from a 0600 file. Nothing from a container is printed.
- Every resource carries the label `hatid.smoke.run=<run id>`. Cleanup removes only names with
  this run's label, then checks that each name is gone, including on failure.

Invocation, from the repository root:

```sh
HATID_IMAGE=localhost/hatid:dev \
deploy/compose/smoke/remote-pg-tls.sh --engine podman
```

Output is stage markers and one final line. A passing run ends with
`PASS remote-pg-tls engine=podman image=localhost/hatid:dev pg=17 elapsed=...s`. A failing run
prints `FAIL stage=<stage> error=<category>`, and the exit status is nonzero. The PostgreSQL image
must already be present, and it is never pulled.

Recorded runs with this image (podman 6.2.1, `localhost/hatid:dev` ID `163ae7180114`): two passes,
both with `PASS remote-pg-tls ... elapsed=6s` and 14 stage markers, with no container, network,
volume or temporary directory left behind.

## Hosted CI (Docker engine)

These checks run in GitHub Actions, not on a developer machine. The Docker engine has not been run
locally here, so the hosted results are the only evidence for it until a run is recorded.

- `ci.yml`, job `deployment` (pull request and main, read-only, no secrets): builds `hatid:ci` from
  the commit with `docker build -t hatid:ci .`, pulls the PostgreSQL image pinned in
  `docker-compose.postgres.yml`, then runs `recovery-smoke.cjs --engine docker-compose` over HTTP and
  HTTPS for both stores, and `remote-pg-tls.sh --engine docker`.
- `publish-image.yml` (manual, `main` only): see the operator guide. Its verify job runs the same
  recovery smoke and remote TLS smoke on a new runner, against the pushed digest, with no build.
- `scripts/ci-smoke-setup.sh` installs `libnss3-tools`, and `playwright@1.62.1` into a temp directory
  with `--ignore-scripts`. It uses the runner's `google-chrome`, or the pinned Playwright Chromium.

No hosted run is recorded in this file yet.

## Not covered

- The Docker Compose engine on a developer machine (checked only by the hosted jobs above).
- A published image pulled from a registry, until the publish workflow and its verify job have run.
- Second-user enrollment, and the proxy's trusted peer address in a real deployment.
- The old-Compose baseline upgrade on the same `pgdata`.
