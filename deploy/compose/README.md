# Operator guide: deploying and recovering hatid with Compose

This guide covers running hatid with the files in this directory: how to start it, how to pin an
image, how to keep its secrets, how to put HTTPS in front of it, how to upgrade and roll back, and
how to back up and restore. The short start is in the [repository README](../../README.md#quick-start).
Settings are listed in [Images and settings](../../README.md#images-and-settings).

Run every command from the repository root unless a step says otherwise. The commands assume a
POSIX shell with `openssl`, `tar`, `mktemp`, `stat` and `date`.

## What is and is not published yet

No hatid image is published by this guide's examples until the publish workflow
(`.github/workflows/publish-image.yml`) has run successfully on `main` and its clean-runner verify
job has passed. Until then, the `ghcr.io/openhatos/hatid` names below do not resolve. Build the image
locally (`up --build`) or use a local image such as `localhost/hatid:dev`.

The workflow is started by hand, only on `main`. Each run pushes one new, immutable preview tag and
never a `latest` or stable tag. The tag combines the version, the full commit SHA, and the run ID and
attempt, so a re-run cannot overwrite an earlier tag:

```text
ghcr.io/openhatos/hatid:0.1.0-preview.<full commit SHA>.<run ID>.<run attempt>   (tag form)
ghcr.io/openhatos/hatid@sha256:<digest of that tag>                              (pin form, preferred)
```

The run's job summary prints the exact tag and digest. Use the digest form for installs.

Package visibility: the first GHCR package for a repository is private by default, and making the
repository public does not make its package public. Anonymous pull works only after an organization
owner sets the package to public in the package settings. The workflow does not change visibility.
Until that has been done and checked, pulling needs a token with `read:packages` for an account that
can read the package (`docker login ghcr.io`).

Never use `latest` or another floating tag. A digest pin does not change when the tag is moved.

## Local start, no build

Build once, or load an image you already have, then start without building. `--no-build` makes
Compose use the image named by `HATID_IMAGE` and fail if it is missing, so it cannot silently build
or retag:

```sh
HATID_IMAGE=localhost/hatid:dev docker compose -f deploy/compose/docker-compose.yml up -d --no-build
HATID_IMAGE=localhost/hatid:dev docker compose -f deploy/compose/docker-compose.yml ps -a
```

The same form works for a published image after `pull`. Use a tag only after its run has passed the
verify job. The push step's summary records a tag and digest as published, verification pending. Its
verify job then writes a "Verified preview image" summary with the digest, version and revision. Do not
install a digest before that second summary exists:

```sh
export HATID_IMAGE=ghcr.io/openhatos/hatid:0.1.0-preview.<full commit SHA>.<run ID>.<run attempt>
docker compose -f deploy/compose/docker-compose.yml pull hatid
docker compose -f deploy/compose/docker-compose.yml up -d --no-build
```

Do not run `up --build` with a published `HATID_IMAGE`. It would retag the local build under that
name.

## Pinning the version and the digest

1. Choose the exact tag, then record its digest, with `docker buildx imagetools inspect <tag>` or
   `docker image inspect --format '{{index .RepoDigests 0}}' <tag>` after `pull`.
2. Put the digest form in `HATID_IMAGE`, either in your shell or in a `.env` file next to the
   Compose files. A `.env` file that holds only the image name and digest holds no secret, so it may
   be kept under version control. Never put a secret in a file under version control. Alternatively,
   record only the digest in your change log.
3. Run `docker compose -f deploy/compose/docker-compose.yml config --images` and check that the line
   it prints carries the `@sha256:` form. Do not run the full `config` command to check this: it
   prints the resolved environment, including any password or database URL in your override files.
   `config --images` prints only the image names. After the stack has started, also check the image
   that the engine actually runs, with `docker image inspect --format '{{index .RepoDigests 0}}'`
   on the image name, or the equivalent for your engine.
4. Run `up -d --no-build`. Compose then runs the same bytes on every start, until you change the pin.

The image user is fixed: the container runs as UID and GID `65532`. Its root filesystem is read-only,
it has no Linux capabilities, and `no-new-privileges` is set. Its writable paths are the data
volume and a bounded `/tmp`: a 64 MiB in-memory tmpfs with `noexec`, `nosuid` and `nodev`, set in
the Compose files and in every direct `docker run` example here. Nothing else is writable. The root
filesystem and the image owner are unchanged. The `/tmp` tmpfs is ephemeral: it is erased when the
container stops, it holds no data and no backups, and the backup helpers never archive it. Your
data and its backups live only in the named volumes.

## Secrets and files

There are three kinds of secret. Keep each in its own file, mode `0600`, owned by the account that
runs Compose. Create files with a restrictive umask, and write secrets to a file, never to a
terminal or a log:

| Secret | Where it lives | What it is for |
| --- | --- | --- |
| PostgreSQL bootstrap password | `deploy/compose/secrets/postgres_password` (git-ignored), or `HATID_PG_PASSWORD_FILE` | Sets the `hatid` role when a `pgdata` volume is first created. |
| Master key (`HATID_MASTER_KEY`), optional | `deploy/compose/secrets/master.key`, or your secret store | Seals data at rest. See below. |
| Database URL with a password, remote PostgreSQL only | A protected override file | Connects hatid to a database on another host. See the PostgreSQL section. |

Create the PostgreSQL password file, and check its mode:

```sh
umask 077 && mkdir -p deploy/compose/secrets && openssl rand -base64 32 > deploy/compose/secrets/postgres_password
stat -c '%a %U' deploy/compose/secrets/postgres_password   # expect: 600 <your user>
```

On SELinux hosts, the PostgreSQL stack binds that one file into the container with `create_host_path:
false` and the SELinux `Z` label. A missing file is an error, not a created directory. The label
applies to that file only. If you keep the secret elsewhere, set `HATID_PG_PASSWORD_FILE` to its
path. The file must be readable by your account, and the label is relabelled to match the container.

**The password is not rotated automatically.** It applies only when `pgdata` is first created. An
existing `pgdata` volume keeps the password it already has, whatever the file now says. Changing
the file does not change the database, and hatid never rewrites the role password or `pg_hba.conf`.
To change the database password, change it inside PostgreSQL and then update the file to match, as a
planned step. Keep the file that matches the `pgdata` you restore, too: Compose refuses to start
without it.

**Master key.** By default hatid creates a random 32-byte key on the first start, in `master.key`
inside the `hatid-data` volume, mode `0600`. That file is the only copy, so it is part of every
backup of `hatid-data`. You may supply the key yourself instead. Generate it into a private file or
your secret store, not onto a terminal:

```sh
umask 077 && mkdir -p deploy/compose/secrets && openssl rand -base64 32 > deploy/compose/secrets/master.key
```

hatid has no file setting for the key, so it reaches the container only through the
`HATID_MASTER_KEY` variable. Surrounding whitespace is ignored, and any other length or encoding is
refused. When the variable is set, it wins over the file. Pass it from the file with a protected
override file that holds no value:

```yaml
# deploy/compose/override.master-key.yml  (keep it out of git only if it holds a value; this one does not)
services:
  hatid:
    environment:
      HATID_MASTER_KEY: ${HATID_MASTER_KEY:?read it from deploy/compose/secrets/master.key}
```

```sh
HATID_MASTER_KEY="$(cat deploy/compose/secrets/master.key)" \
  docker compose -f deploy/compose/docker-compose.yml -f deploy/compose/override.master-key.yml up -d --no-build
```

The value is then part of the container's configuration, which anyone who can inspect the
container can read. Limit who can run `docker inspect` or `podman inspect` on the host.

A key must be the same on every instance that uses one database. If you run more than one hatid
process against one PostgreSQL database, give all of them the same `HATID_MASTER_KEY`. A key that
differs between instances makes data sealed by one unreadable by the others. Do not generate a new
key on a restore: restore the original key with the data it sealed.

## HTTPS in front of hatid

The default stack serves plain HTTP on `127.0.0.1` only. For any other use, put a TLS-terminating
reverse proxy in front of it on the same host, and set `HATID_ISSUER` to the public `https://`
address before the first start.

- **Issuer.** `HATID_ISSUER` is the exact URL users type, for example `https://id.example.org`. It is
  fixed by the first start, which stores it in the database. Later starts must use the same value.
  Moving to another address is a separate, stopped-instance operation. See
  [Moving to a new address](#moving-to-a-new-address). Choose the public address before the first
  setup link is used. The examples in this guide use a host with no path.
  That is how this guide deploys hatid, not a general statement about issuer paths.
- **Passkeys and password sign-in** need HTTPS everywhere except `localhost`, so the public address must be `https`.
- **Trusted proxy.** hatid ignores `X-Forwarded-For` unless the TCP peer is a trusted proxy.
  `HATID_TRUSTED_PROXIES` is blank by default, which trusts no proxy. Leave it blank until you have
  verified the exact peer address that hatid sees from your proxy, and then set only that address or
  CIDR. The server does not log the peer address by default, and the peer is not guaranteed to be the
  network gateway under every rootless network mode. Verify it with your engine's network diagnostics,
  for example by checking the source address the engine presents for a connection from the proxy, on a
  disposable test deployment. Until then, blank means the rate limits count the proxy as the client.
  The server's own tests cover trust handling (issue #17). The smoke test in `smoke/` does not prove the
  peer address of your proxy.
- **The host is a trust boundary.** The published port is bound to `127.0.0.1`, so the reverse proxy
  can reach it, but so can every local user and process on that host. Do not rely on loopback to keep
  local users out. Trust the host itself, and nothing on it that you do not trust.

### Example Nginx server block on the same host

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name id.example.org;

    ssl_certificate     /etc/pki/tls/certs/id.example.org.fullchain.pem;
    ssl_certificate_key /etc/pki/tls/private/id.example.org.key;

    # Setup and recovery links carry a token in the query string. Keep query strings out of the
    # access log. Disable the access log, or use a private format that records only $uri.
    access_log off;
    # Restrict the error log to root (mode 0640). Errors can echo request lines, so keep it private.
    error_log /var/log/nginx/id.example.org.error.log warn;

    # The health routes are for monitors only. The aggregate readiness check runs a database query on
    # every call, so it is not served to the public. The image's own health check does not use this
    # proxy: it probes hatid directly inside the container. Add your monitor's address to the allow
    # list, or leave the list as it is for loopback monitors on this host. Everything else gets 403.
    location ~ ^/(readyz|healthz)$ {
        allow 127.0.0.1;
        allow ::1;
        # allow 203.0.113.10;   # example: an external monitor's address, one line per monitor
        deny all;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Host              $host;
        proxy_set_header Forwarded         "";
    }

    location / {
        # hatid is published on 127.0.0.1 only. Do not change this to a broader address.
        proxy_pass http://127.0.0.1:8080;
        # Overwrite, never append: a client cannot supply its own forwarding values.
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Host              $host;
        proxy_set_header Forwarded         "";
    }
}
```

Use `HATID_PORT=8080` and `HATID_ISSUER=https://id.example.org` for that proxy. The certificate
paths are examples. Check the configuration with `nginx -t` before reloading.

Only the reverse proxy may reach the published port. Do not publish the plain HTTP port on another
interface, and do not put the setup link, the logs or the `master.key` path into any page the proxy
serves. Setup links are printed to the container logs, so restrict who can read `docker compose logs`.

### Health checks

- `/healthz` answers when the process is alive. It is a liveness check only.
- `/readyz` runs a bounded database check, a short ping with a deadline. It shows that the database
  answered in time. It is not proof that every request or operation works. Use it for load balancers
  and for your own checks, and test real sign-ins as well.
- The container health check runs `hatid-server healthcheck`. It requests `/readyz` on the listening
  address, with no proxy and no redirect, and it exits 0 only for an exact `200` within 5 seconds.
  On failure it prints the single line `hatid-server: readiness probe failed: <category>` to stderr
  and exits 1. The category is one fixed word: `config`, `client`, `timeout`, `connect`, `redirect`,
  `status` or `request`. It never contains an address, status body, or setting value.
  `docker compose ps` shows `healthy` once it passes.

The example proxy above serves `/readyz` and `/healthz` only to the addresses on its allow list. Check
readiness inside the host, with `docker compose exec hatid /usr/local/bin/hatid-server healthcheck`
(exit 0 means ready) or from a loopback monitor. Check the public address with a real sign-in and
`/jwks`. Do not expose the raw app port to make checks easier.

## PostgreSQL

### Bundled PostgreSQL 17 (default for the PostgreSQL stack)

Start the stack with `docker-compose.postgres.yml`. The PostgreSQL container has no network at all.
It publishes no host port. hatid reaches it through a Unix socket in the `pgsocket` volume, which
only the two services mount, and which hatid mounts read-only. The bundled image's `pg_hba.conf`
trusts local socket connections, so the URL carries no password and needs no TLS. This is the
local-socket posture the image's defaults give, and nothing else can reach the database.

The PostgreSQL image is pinned by digest in the Compose file. Its major version is 17. A new major
version needs a logical dump and restore, not a changed pin.

### Remote PostgreSQL with verify-full

Use this only for a PostgreSQL server on another host. Do not use the bundled service for it. Start
from the SQLite base file, `docker-compose.yml`, which has no PostgreSQL service, and add a protected
override that sets the database URL. The override must not be in version control, because it holds a
password.

Use `sslmode=verify-full` for a remote server, and nothing weaker:

- `verify-full` is the default when `sslmode` is unset, and it is the only mode this guide documents
  for a remote server. It verifies both the certificate chain and the host name.
- Do not use `verify-ca` or `require` for a remote server. They verify less, and they are not what
  this guide sets up. The server accepts them with a warning, which is a server behaviour, not an
  endorsement.
- `disable`, `allow` and `prefer` are refused. They can send data in cleartext.
- A certificate that is not trusted by the bundled public roots needs your CA. Mount the CA read-only
  and point to it with `sslrootcert` in the URL. Do not disable checks to get past an error.

The `sslrootcert` path is the path inside the hatid container. The password is percent-encoded
(`%40` for `@`, `%2F` for `/`, `%3A` for `:`, `%25` for `%`). The bind mount carries the SELinux
`Z` label on SELinux hosts:

```yaml
# deploy/compose/override.remote-pg.yml   (mode 0600; keep it out of git, it holds a password)
services:
  hatid:
    environment:
      HATID_DATABASE_URL: postgres://hatid:<percent-encoded password>@db.example.org:5432/hatid?sslmode=verify-full&sslrootcert=/run/secrets/pg-ca.pem
    volumes:
      - ./secrets/pg-ca.pem:/run/secrets/pg-ca.pem:ro,Z
```

```sh
umask 077 && docker compose -f deploy/compose/docker-compose.yml -f deploy/compose/override.remote-pg.yml up -d --no-build
```

The `hatid-data` volume still holds the master key, so it stays in the stack. The database host name
must match the certificate's name. Use the server's name, not an IP address, unless the certificate
lists that address.

Verify the remote path before you rely on it: `hatid-server healthcheck` must exit 0 inside the hatid
container, `/jwks` must answer through your public URL, a real sign-in must succeed, and a wrong CA or a
wrong host name must fail. The committed smoke `deploy/compose/smoke/remote-pg-tls.sh`
tests this with the release image and a PostgreSQL 17 server on a private network, and it can be run
against your own image. See the smoke README for its checks and output. A passing run on this
repository's image is recorded there; it covers the container configuration and the network path,
not your certificates or your database host.

## Upgrades

hatid runs its database migrations at startup, from the image. Upgrade a deployment like this:

1. Read the release notes for the target version. Check whether it changes the database schema and
   whether it needs a manual step.
2. If you run more than one hatid instance against one database, all of them must run the same
   image digest (issue #19). Upgrade them together, not one at a time with mixed versions.
3. Record the live `/jwks` response and the issuer privately with the backup. Close the public listener and stop the stack so that the data is quiet and consistent. For the PostgreSQL stack, stop both
   services, with `docker compose -f deploy/compose/docker-compose.postgres.yml stop`, because the
   physical backup needs PostgreSQL stopped too. For SQLite, stop `hatid`. Confirm with `ps -a`.
4. Take a backup of the data volumes, as described below. Do this before every upgrade. In the same
   backup directory, record the current image digest and copy the exact Compose files, any override
   files and the reverse proxy configuration you run. A rollback needs these exact files, so keep
   them with the backup, not in the working tree.
5. Pin the new image by digest (see above), keep the volumes, and start with `up -d --no-build`.
6. Keep the public listener closed. Check readiness on the host with `hatid-server healthcheck`.
   For browser checks, bind the reverse proxy to loopback only and use a browser on the host
   with a temporary local hosts entry that maps the issuer hostname to `127.0.0.1`. Keep the
   configured issuer, port and trusted TLS certificate unchanged. Verify that the browser reaches
   the upgraded stack through this private route. Check `/jwks` and sign in with each method in use.
   The notes for your version say which methods apply.
7. If any check fails, keep traffic blocked and follow the rollback steps below. After all checks
   pass, remove the temporary hosts entry and restore the public listener.

**Downgrade is not supported.** An older binary must not run against a database that a newer
version has migrated. A failed upgrade is rolled back this way instead:

1. Stop the new stack.
2. Restore the backup taken in step 4 into a new project with new volumes, as in the restore section.
   The database and the master key come from the same backup. Restore both together, never one from
   the old backup and the other from the new.
3. Put back the exact Compose files, override files and proxy configuration recorded in step 4, and
   start the old image digest recorded there against that restored data.
4. Keep public traffic blocked while you check the old version through the private route in step 6.
   Restore traffic only after the checks pass. See the next
   section for images that predate the readiness probe.

Never point an old binary at an upgraded database, and never restore a database without the master
key it was sealed with.

### Upgrading from schema 0012 to 0017

This upgrade applies migrations `0013` to `0017` at one start. It needs downtime for the whole deployment. The prior release is source commit `ffe29ce554a4936a7c83522f0c0a8bb10048c2d4`, which has schema 0012. Rollback needs an image built from that commit, recorded by digest before the upgrade, as step 4 of [Upgrades](#upgrades) requires.

- **Replicas.** Stop every replica of the 0012 version, and confirm with `ps -a` or your orchestrator that none runs. The prior release takes no serving lease, so the new image cannot detect a 0012 process that still runs. Then start replicas of the new image only. A 0012 replica that still runs keeps the key set and rules it loaded, and it does not know the new tables and columns.
- **Start order.** A serving start runs these steps in this order.
  1. It uses `HATID_MASTER_KEY` if it is set. Otherwise it reads `master.key` in the data directory, and it creates a new random key when that file is missing. A malformed key stops the start here, before any database step. A new key cannot open data sealed by the old one.
  2. On an existing database, it refuses a stored issuer that differs from `HATID_ISSUER`, before any migration.
  3. It applies pending migrations. SQLite applies the pending migrations in one transaction. A failure inside that transaction leaves schema 0012 and the next start retries. PostgreSQL commits each migration on its own, so an interruption can leave some of `0013` to `0017` applied. The next start with the same image applies the rest.
  4. It opens the stored signing keys with the master key. If they do not open with the key from step 1, the start stops here, after the migrations of step 3 are committed. The refusal writes no database signing key, sealed copy, group, client, setup token or audit event.
- **Before the first start.** Confirm the original master key is available. When using file storage, keep the matching `master.key` in the volume. Without it, step 1 creates a new key, and step 4 refuses the start with the schema already at `0017`. The way back is then a restore, not a downgrade. Do not delete the data to get past the refusal.
- **Setup link.** `hatid-server setup-link` from the new image is not a start. It applies pending migrations, skips the issuer check, does not load or check the master key, and inserts a row in `setup_tokens`. The link expires one hour after it is issued. Run it only after the start above has passed, and keep the printed link secret.
- **Migrations.**
  - `0013` adds the device grant table. It adds the device grant to the built-in `hatid-cli` client only when that client still has its old default grants. Other clients keep their grants. No application other than the built-in CLI gets the device grant by default.
  - `0014` adds schema support for machine access. It adds a target column on clients and a table of revoked machine tokens. Revoked token IDs are stored as hashes. The migration inserts no client rows, so a machine application exists only after you register one.
  - `0015` adds the key windows, a `sealed_public_jwk` column that is empty after the migration, and an ID token algorithm for each application, which starts as `ES256`. For each algorithm of a tenant with more than one open key, it keeps the newest key open and ends each older one at the creation time of its successor. It reseals no private key. After the key check, the start seals a public copy for each key that has none, and it creates the RS256 key for the default tenant when that key is missing, with its `key.create` event.
  - `0016` adds the table of password and authenticator pairs and a view of factors. It adds no rows, so passkeys are unchanged.
  - `0017` adds `issuer_epoch` to tenants and `passkeys_retired_at` to users. Both start NULL. Tokens from before the upgrade carry no epoch header, so they still verify until they expire.
- **What survives.** The migrations delete no row. Users, subjects, user IDs, passkeys, groups, application secrets, sessions, refresh tokens and audit events stay as they were. Existing signing keys keep their bytes. The migrations do not invalidate authorization codes or pending ceremonies. Each expires by its own TTL, which is 60 seconds for a code and 5 minutes for a ceremony, so an unexpired code can be redeemed until its TTL passes. Apart from new columns, the migrations change two kinds of existing value. They change the grants of `hatid-cli` (`0013`), and they set an end time on older duplicate keys (`0015`).
- **What changes for relying parties.** The server signs each application’s ID tokens with `ES256` unless you select `RS256`. Access tokens stay `ES256`. A relying party that needs `preferred_username` must request `profile` and sign in again, as [claims](../../docs/claims.md#upgrade-and-relying-parties) describes.
- **Grants and revocation.** The migrations do not change how sessions, refresh tokens, authorization codes or access tokens end. The revocation and introspection rules of the new release apply from its first start, as the [revocation section](../../README.md#revoking-a-token-revoke) of the README describes.
- **Checks before traffic.** Use the private route in step 6 of [Upgrades](#upgrades) to sign in with each method in use. Check that `/jwks` lists the RS256 key next to the ES256 key, and that no setup link was printed.
- **Rollback.** There is no downgrade. To return to 0012, restore the backup from step 4 of [Upgrades](#upgrades), as [Rolling back to schema 0012](#rolling-back-to-schema-0012) describes. The 0012 image also refuses an upgraded database, because sqlx rejects applied migrations that it does not know. Do not rely on that refusal.

#### Rolling back to schema 0012

A backup can bring back a credential or grant revoked after the backup. Run the following checks with public traffic closed. Keep the new database intact and isolated until recovery is complete. If the issuer changed or a signing key was compromised, stop here. An 0012 server cannot enforce the new issuer epoch or the current key retirement policy.

1. **Establish the last authorized state.** Preserve the independent audit record from the backup through shutdown and the final user, group, membership and application inventories. Stop every new server. If the upgrade failed before serving, confirm from deployment records which changes, if any, could have occurred. Where the record is incomplete, require fresh authorization for affected access or keep it disabled.
2. **Allow short-lived credentials to expire.** Wait until at least one hour after both the backup and the final shutdown, plus any clock skew and verifier leeway. This covers the prior setup, enrollment and reset links, pending ceremonies, authorization codes and ten-minute access and ID tokens. A restored generation counter can repeat an old value. Do not rely on a single counter increment to invalidate tokens from the newer installation.
3. **Restore in isolation.** Use the stopped backup, its matching master key, the saved 0012 configuration and the prior image digest. Follow [Restore](#restore) using the same issuer and new volumes. Before signing in, compare the issuer and each published key by `kid` and public key material with the **pre-upgrade** record. The 0012 release has no `hatid key list`. Stop on unexplained differences. Back up the key set before upgrading even if the newer server never reaches readiness.
4. **Secure an administrator.** Independently verify a still-authorized administrator and an unretired passkey. Otherwise use the prior server’s local `setup-link` command to register a temporary recovery administrator privately. Retain this access until an authorized original administrator has signed in successfully. Never weaken the last-administrator check.
5. **End restored grants.** For every restored user, run `hatid session revoke-all <user ID>` before allowing access. This ends sessions, unused codes and refresh tokens, including those of an account disabled and later enabled after the backup. Revoking your own sessions requires signing in again. Keep the project isolated if any required revocation fails.
6. **Reconcile by ID.** Compare all restored records with the authorized inventory, including renamed or updated users, group memberships, administrator rights, application registrations and redirect URIs. Remove deleted records, keep disabled accounts disabled, and remove withdrawn permissions. Rotate any confidential application secret that may have changed, then provision the replacement privately. Records created since the backup are absent. Recreate only approved records supported by 0012 and account for changed IDs and subjects at relying parties. Keep unsupported clients and flows offline.
7. **Check restored passkeys.** For any account with replaced, removed or unverified passkeys, require a controlled reset while isolated. Use enrollment for accounts without a stored factor. Reissue only authorized links. An 0012 server cannot use a password and authenticator pair. Leave accounts disabled if recovery cannot be completed. Once the original administrator works, remove any temporary administrator.
8. **Verify before reopening.** Check readiness and discovery, sign in with a trusted passkey, verify the expected subject and memberships, and confirm revoked access still fails. Apply [Checks before traffic](#checks-before-traffic) using the 0012 key comparison in step 3. A relying party must discard stale cached keys and reconcile its own sessions. Restore traffic only when the checks pass and no access remains in doubt.

### Upgrading to the signing key lifecycle

This version adds migration `0015`, an RS256 key for each deployment, and key rotation. Read these points before you start it.

- **Migration.** `0015` adds the key windows, a column for a sealed public copy of each key, and the ID token algorithm of every application, which starts as `ES256`. For each algorithm of a tenant with more than one key without an end time, it keeps the newest key open and ends each older one at the creation time of its successor. No private key is resealed. Check the keys with `hatid key list` after the start.
- **Startup.** Migrations run first, as before. Then the start checks the existing key material with the master key before it writes any signing key, sealed copy or audit event. A wrong master key fails the start and writes none of them. With the right master key, the start creates the missing RS256 key for the default tenant, with its `key.create` event, and seals a public copy for each existing key that has none.
- **Overdue keys.** The hourly check also runs at start. If the ES256 key is already past its rotation period, the check rotates it, and the successor signs at least 24 hours after that scheduling decision, which is a floor on its activation time and not a guarantee of notice.
- **Older versions.** An older binary cannot start on the migrated database. To go back, use the rollback steps above.
- **Mixed versions.** Replace every replica before anyone selects RS256 for an application or rotates a key. An older replica keeps the key set it loaded when it started. It does not publish the RS256 key, it does not see rotations, and it issues ES256 ID tokens even for an application set to RS256. After a rotation it can keep signing with a key that has been erased from the database. On the new replicas, that key leaves `/jwks` 15 minutes after it stops signing, so tokens signed with it fail verification at relying parties once it has left. An old replica keeps that key in its own `/jwks` until it is replaced.
- **Clocks.** Replicas that share the database need clocks within 5 minutes of each other.
- **Checks.** After the start, `/jwks` lists an RS256 key next to the ES256 key. If passkeys are in use, verify a real passkey sign-in through the private route in step 6 of [Upgrades](#upgrades).

### Upgrading to password and authenticator pairs

- **Migration.** `0016` adds the table that holds each password and authenticator pair, and a view that lists every passkey and every pair. It adds no rows, so existing passkeys are unchanged.
- **Mixed versions.** Replace every replica before anyone sets up a pair. An older replica treats a user whose only factor is a pair as having none. It would issue an enrollment link to that user, and its reset would leave the pair in place.
- **Clocks.** Authenticator codes are accepted for the current 30-second step and one step either side of the server's time. A phone clock up to 30 seconds from the server's is always accepted. From 30 to 60 seconds, some codes are refused, depending on the moment, and at 60 seconds or more every code is refused. The 5-minute bound above is not enough for pairs. Keep every clock synchronized, for example with NTP.
- **Checks.** Each sign-in method in use must sign in for real through the private route in step 6 of [Upgrades](#upgrades) before traffic is restored. A method is in use only when an enabled account, cleared for public sign-in, holds it. A deployment may have no passkeys. Then the passkey check does not apply. Check a passkey sign-in only if such a user has a passkey, and check a password sign-in with a code from an authenticator app only if such a user has a pair. A method held only by disabled accounts is not checked, and do not enable an account to make the check possible. For each signed-in user, the new session must appear under that user's ID in `hatid session list`. Also check `/jwks` against the recorded keys, and check that no setup link was printed.

### Rolling back to an image without the readiness probe

The current Compose files run `hatid-server healthcheck` as the container health check. An image
built before that probe has no such command, so Compose marks the service unhealthy, and a
health-gated load balancer keeps it out of service even when it works. For an image older than the
readiness change, add an override file that turns the health check off for the `hatid` service, and
pass it after the Compose file:

```yaml
# deploy/compose/override.rollback-legacy.yml   (only for an image that has no hatid-server healthcheck)
services:
  hatid:
    healthcheck:
      disable: true
```

```sh
umask 077 && docker compose -f deploy/compose/docker-compose.yml -f deploy/compose/override.rollback-legacy.yml up -d --no-build
```

Use the recorded Compose files from step 4 when they match the old version. The override is still
needed if the current files are used. Do not treat `/readyz` as the check for such an image, because
the old version may not serve it. Verify a real passkey sign-in through the private route in step 6 of [Upgrades](#upgrades), and check that `/jwks`
answers for your configured issuer, before you send users to the old version.
Point any health-gated load balancer back at the instance only after that sign-in succeeds.

## Moving to a new address

This procedure uses `hatid-server change-issuer --from <CURRENT_ISSUER> --to <NEW_ISSUER>`, which
ships with issue #27. A release without that command cannot change the stored issuer, so these steps
do not apply to it. The move is local. It needs every hatid process stopped, it keeps every account,
user ID and subject, and no option forces it.

### What the move changes

- **Passkeys.** When the host name changes, every passkey is deleted, because a passkey works only on
  the host that created it. Each affected user is marked. `hatid user list` and `hatid user show`
  report that mark in text and `--json` output, until that user enrolls a passkey. A user
  with a password and authenticator pair keeps the pair and signs in with it at the new address. A
  user whose stored factor cannot be used gets a reset link from an administrator, with
  `hatid user reset`. Only a user with no stored factor at all gets an enrollment link, with
  `hatid user enroll`. When only the port or the scheme changes, the
  passkeys are kept.
- **Sessions and tokens.** Browser sessions end. Refresh tokens and unused authorization codes are
  revoked. Access tokens, ID tokens, machine tokens and logout hints issued for the old issuer are
  refused. That stays true if the instance later returns to the old issuer through this command. A restored
  copy from before the move does not keep it; see [Rollback](#rollback).
- **Pending setup and recovery state.** Unused setup tokens are marked used, and unused enrollment and
  reset links are revoked. Every pending WebAuthn ceremony is deleted, whatever its kind. That covers
  setup, sign-in, enrollment, reset, account, password, consent, device confirmation and logout
  ceremonies. Device grants are deleted too, so a device sign-in that is still waiting must start
  again. Any of these links or ceremonies that is used after the move fails.
- **Relying parties.** The `sub` claim does not change, but the pair of `iss` and `sub` does. An
  application that keys accounts on both sees new accounts until its operator relinks them. Point
  each application at the new issuer, its discovery document and its `/jwks`, then restart it. The
  [Grafana runbook](rp/README.md) gives one example of these settings.
- **Offline checks.** An application that verifies tokens without calling hatid keeps accepting
  old-issuer tokens until they expire. Access and ID tokens last at most 10 minutes, plus the
  application's own allowance.
- **Command-line users.** Each profile signs in again with `hatid login --server <NEW_ISSUER>`.
- **No undo by command.** The command cannot return to an `http://` issuer, and it does not
  restore deleted passkeys. Go back as [Rollback](#rollback) describes. Do not start the backup from
  step 2 with its old issuer.

### Before you start

- The new address must be an `https://` origin with a domain name, such as `https://id.example.org`.
  It has no path, query, fragment, credentials or IP address. Set up its DNS, TLS and reverse proxy
  first.
- Keep the proxy's public listener closed until the checks in step 6 pass.
- Run the command with the same image digest that stopped the instance. An older binary holds no
  lock and cannot be fenced.
- Rehearse the move on a copy of the backup, in a new project with a test address and a closed public
  listener, before the real move.

### Steps

1. **Stop every hatid process.** While the instance still runs, create the backup directory as
   [Preparing a backup](#preparing-a-backup) describes, and record `/jwks` and the `hatid key list`
   output in it, as [Keys in a restored backup](#keys-in-a-restored-backup) describes. Then stop the
   hatid container. Stop any replica, other container or host
   process that uses the same database, including one from a release before this command. The command
   refuses while a current process holds the lock, but it cannot see a release that holds no lock, so
   stop those by hand.

   On the SQLite stack, run the following.

   ```sh
   docker compose -f deploy/compose/docker-compose.yml stop hatid
   ```

   On the PostgreSQL stack, run the following.

   ```sh
   docker compose -f deploy/compose/docker-compose.postgres.yml stop hatid
   ```

   Confirm with `ps -a` in the same Compose file. The PostgreSQL service may keep running for the
   command, but stop it too before a physical backup, as the [Backup](#backup) section says.

2. **Back up the data volumes.** Follow [Preparing a backup](#preparing-a-backup). Archive the data
   volumes of the stack from the same stopped state, and not the `pgsocket` volume, which holds a socket
   and no data. The SQLite stack has one volume, `hatid_hatid-data`, which
   holds both the database and the master key. The PostgreSQL stack has `hatid-postgres_pgdata` for the
   database and `hatid-postgres_hatid-data` for the master key. Record the image
   digest and the Compose files with the backup. Keep the master key in the backup. The command does
   not read it and does not create one. A start with no key file creates a new one, and that key
   cannot open the sealed data.

3. **Run the command.** Both flags are required. `<CURRENT_ISSUER>` must match the stored issuer
   exactly. Use the same Compose file as in step 1.

   On the SQLite stack, run the following.

   ```sh
   docker compose -f deploy/compose/docker-compose.yml run --rm hatid change-issuer --from <CURRENT_ISSUER> --to <NEW_ISSUER>
   ```

   On the PostgreSQL stack, run the following.

   ```sh
   docker compose -f deploy/compose/docker-compose.postgres.yml run --rm hatid change-issuer --from <CURRENT_ISSUER> --to <NEW_ISSUER>
   ```

   The command checks both arguments before it opens the database. It applies any pending schema
   migrations only after that, and only while it holds the exclusive lock. A wrong `--from`, and a
   repeat that finds `<NEW_ISSUER>` already stored, return before any pending migration runs. Those
   migrations commit on their own. A later failure of the issuer change does not undo them. The command prints the two
   issuers and the counts of what it changed, and no usernames. It exits 0 when the change is done. A
   repeat, when the stored issuer already is `<NEW_ISSUER>`, also exits 0 and changes nothing. It exits
   1 when it refuses or fails: a missing `--from` or `--to`, a malformed issuer, equal issuers, a
   `<CURRENT_ISSUER>` that does not match, a held lease, or a failed change. It exits 2 for a
   command-line usage error, such as an unknown flag.

4. **Set the new issuer and start.** Set `HATID_ISSUER` to `<NEW_ISSUER>` in your shell or in
   `deploy/compose/.env`. If the variable is unset, Compose uses `http://localhost:8080`. That value
   differs from the stored `<NEW_ISSUER>`, so a start with it is refused. Keep the proxy's public
   listener closed. Then start with the following.

   ```sh
   docker compose -f deploy/compose/docker-compose.yml up -d --no-build
   ```

   Use the PostgreSQL file for that stack. A start with the old `HATID_ISSUER` is refused, so it
   cannot serve the new data.

5. **Recover administrators if needed.** If no administrator can sign in, use the local recovery
   path. It creates a temporary administrator and leaves the original accounts unchanged. Run it on the
   server host.

   ```sh
   docker compose -f deploy/compose/docker-compose.yml exec hatid /usr/local/bin/hatid-server setup-link
   ```

   On the PostgreSQL stack, replace the file name with `deploy/compose/docker-compose.postgres.yml`.
   Open the printed link through a private route on the new address, and create a temporary
   administrator with an unused username and a passkey. Then sign in as that administrator with
   `hatid login --server <NEW_ISSUER>`. Each original account is then handled by what it still stores.

   - **A stored factor it cannot use.** An account that holds a factor but cannot use it, such as an
     administrator who lost the authenticator app of a pair, gets `hatid user reset <name>` from the
     temporary administrator. The reset keeps the account, its user ID, its subject and its
     administrator membership. The user opens the link and sets up a new factor. The account must be
     enabled, and `hatid user reset` refuses an account with no factor.
   - **No stored factor.** An account with no passkey and no pair gets `hatid user enroll <name>`.
     Enrollment is for that case only.
   - **A usable pair.** An account that still holds a pair it can use signs in with it and adds a
     passkey on the account page. It needs no link.

   Each original administrator then signs in and checks its username with `hatid whoami`. Only after
   every original administrator has done so, an original administrator runs
   `hatid user delete <temporary name>`. The original accounts keep their user IDs and subjects. The
   temporary administrator is a new account, and it is the only account this step deletes.

6. **Check before traffic.** Each check must pass before the public listener returns.
   - `hatid-server healthcheck` exits 0 inside the container.
   - Discovery at `<NEW_ISSUER>` names `<NEW_ISSUER>`. `/jwks` agrees with the values recorded in
     step 1, by `kid` and public key, and each difference is accounted for as
     [Keys in a restored backup](#keys-in-a-restored-backup) describes. The command does not change
     keys, but a key can still leave `/jwks`, or rotate, when the server starts.
   - A fresh sign-in through the private route, for each method in use, shows the new issuer in its
     tokens.
   - Each relying party and each CLI profile is updated and restarted.

   Then restore the public listener to the new address. Check `/jwks` and one fresh sign-in per method
   through the public URL to confirm the restored listener works.

### Same host, another host, and two copies

- **Same host.** A change of the port keeps the passkeys. Stop the old stack before a new one binds
  the same host port.
- **Another host.** Copy the database and the master key together. The copy on the old host still has
  the old issuer and runs on its own, so it must stay stopped or be removed. Restoring a copy from before the move is a rollback, not an ordinary restore: see [Rollback](#rollback). Never open one SQLite
  file from two hosts, and do not put SQLite on a network file system. For PostgreSQL, run the command
  only against the primary, and never during a failover.

### Limits

1. A release from before this command holds no lock and cannot be fenced. Stop it by hand.
2. A transaction-pooling proxy such as PgBouncer breaks session locks. Use a direct connection or a
   session-pooled one.
3. Advisory locks are not replicated. Run the command only against the primary.
4. If a hatid host vanished without closing its connection, PostgreSQL may keep that connection, and
   its lock, until TCP keepalive ends it. The command refuses while the lock is held. This read-only
   query finds the backend.

   ```sql
   SELECT l.pid, a.state FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid WHERE l.locktype = 'advisory' AND l.granted AND a.datname = current_database()
   ```

   Run it with `docker compose -f deploy/compose/docker-compose.postgres.yml exec postgres psql -U hatid -d hatid -c "<query>"`.
   It shows process IDs and states only. Stop the process that owns the lock, then run the command
   again.
5. For SQLite, a network file system, a bind mount of only the database file, a hard link to the
   database, and a deleted lease file all defeat the lock. The lease file is `<database>-hatid-lease`.
   On Unix, hatid creates it with mode `0600`. An existing lease file is used as it is, provided only
   its owner can read or write it, and a link is refused. Never delete it. On Windows, the lock is only as strong as the directory that holds it.
   Keep the database in a private directory that only the trusted operator and the hatid service can
   write, and set its ACLs to keep other users out. Windows has no Unix owner, mode or hard-link check,
   so hatid cannot verify those properties there. Do not replace or delete the lock file or the
   database while hatid may run, and do not reach either one through another path, such as an alias or
   a link.
6. A start that finds the serving lease held exclusively by a running change refuses with fixed text, and
   it does not wait past the bound. On SQLite the lease wait is 5 seconds. On PostgreSQL, the start
   retries its lease check until the pool's default 30-second acquire timeout ends, so a refusal there
   takes about 30 seconds.
7. Offline checks accept old-issuer tokens until they expire, as the list above says.
8. Clock skew does not decide which tokens hatid refuses. The check compares the epoch, and it reads no
   clock. Expiry of an offline token still depends on the application's clock.

### Rollback

A backup taken before a move holds the issuer and the issuer epoch from before the move. Tokens signed with keys that the backup holds still verify, as [Keys in a restored backup](#keys-in-a-restored-backup) describes. Started with its old issuer, the copy would accept those tokens again, including access tokens, machine tokens, ID tokens, logout hints, sessions, grants, pending links and old factors. Do not start such a copy directly.

A backup taken after a move holds the new issuer and its epoch. Restoring it is an ordinary restore, and it keeps refusing tokens from before the move.

Each actual change of the stored issuer gives a fresh epoch, including a change of port or scheme. Use one of the two procedures below.

#### Change back from the new issuer

Use this when the instance still runs on the new issuer with an intact database, and the old issuer is a valid `https://` origin. The command accepts only a valid HTTPS `--to`, so it cannot restore an `http://` issuer. Record the live keys, stop every hatid process and take a new backup as [Preparing a backup](#preparing-a-backup) describes, and run the command with the same image.

```sh
docker compose -f deploy/compose/docker-compose.yml run --rm hatid change-issuer --from <NEW_ISSUER> --to <OLD_ISSUER>
```

On the PostgreSQL stack, use `deploy/compose/docker-compose.postgres.yml`. The command must report a change and exit 0. A report that the issuer is already current means nothing changed, so the procedure stops until its cause is found. The change advances the epoch, so tokens and hints from before the move, and from after it, are refused.

Then set `HATID_ISSUER` to `<OLD_ISSUER>`, keep the public listener closed, and follow steps 4 to 6 of [Steps](#steps) with `<OLD_ISSUER>` in place of `<NEW_ISSUER>`. Point each relying party and CLI profile back at the old issuer after its checks pass.

If the host differs between the two issuers, the change deletes every passkey again. The passkeys deleted by the first move do not return. Each user with no usable factor then needs recovery, as step 5 of [Steps](#steps) describes. A change of port or scheme keeps the passkeys.

#### Restore a copy from before the move

Use this only when the change back cannot be used, for example after a committed or uncertain move that left the new host unusable. The copy needs an image of this release or later, the master key from the same backup, and a new isolated project as [Restore](#restore) describes.

Nothing may accept requests from the network while the copy is in this state. The Compose files publish the hatid port on `127.0.0.1` only, and the PostgreSQL service publishes no port. Use the `NEW` of the restored project from [Restore](#restore), and do not choose another name. Set `STACK` to the SQLite or PostgreSQL Compose file. Set `PGIMG` to the pinned image of [Preparing a backup](#preparing-a-backup), and set `EVIDENCE_DIR` to a new directory outside the volumes and distinct from the source backup, made with mode `0700` as that section describes. Run the commands below with `run --rm`, or with `up -d postgres` on the PostgreSQL stack, until step 6. Do not add a port mapping, and do not open a listener at the temporary address.

The steps below read the copy through the two helpers in this block. Both are read-only. On the SQLite stack, the pinned image reads the stopped volume with no network. Only `hatid.db` and any `hatid.db-wal` leave the volume, into a private temporary directory that the shell removes on exit. The master key is not copied. The host needs `sqlite3`.

```sh
sqlite_ro() {
  (
    inspect_dir="$(mktemp -d)" || return 1
    trap 'rm -rf "$inspect_dir"' EXIT
    docker run --rm --network none --user 0:0 -v "${NEW}_hatid-data":/data:ro --entrypoint sh "$PGIMG" \
      -c 'cd /data && if [ -e hatid.db-journal ]; then echo "hatid.db-journal is present; stop and check the copy" >&2; exit 1; fi && f=hatid.db && if [ -e hatid.db-wal ]; then f="$f hatid.db-wal"; fi && exec tar -cf - $f' \
      > "$inspect_dir/copy.tar" || return 1
    tar -xf "$inspect_dir/copy.tar" -C "$inspect_dir" && rm -f "$inspect_dir/copy.tar" || return 1
    sqlite3 -readonly "$inspect_dir/hatid.db" "$1"
  )
}
ro_query() {
  case "$STACK" in
    *postgres*) docker compose -p "$NEW" -f "$STACK" exec -T postgres psql -U hatid -d hatid -At -c "$1" ;;
    *) sqlite_ro "$1" ;;
  esac
}
```

1. **Read the stored issuer.** Confirm the origin that the copy stores. This section calls it `<RESTORED_ORIGIN>`. On the PostgreSQL stack, start the database service first with `docker compose -p "$NEW" -f "$STACK" up -d postgres`. Then run the following.

   ```sh
   ro_query "SELECT issuer FROM tenants WHERE slug = 'default'"
   ```

   If it is an `http://` origin, follow [If the old issuer is http](#if-the-old-issuer-is-http).
2. **Choose a temporary origin.** `<TEMP_ORIGIN>` is an `https://` origin with the same host and another valid port, such as `https://id.example.org:8443` for `https://id.example.org`. Nothing listens at that address at any point in this procedure.
3. **Record the existing audit events.** Save the IDs of the `issuer.change` events the copy already holds, before any change. They come from earlier moves, and step 5 ignores them. The `ORDER BY` only keeps the file stable, and matching uses IDs only. The PostgreSQL service must be running, as step 1 says.

   ```sh
   (
     ro_query "SELECT id FROM audit_events WHERE action = 'issuer.change' ORDER BY id" > "$EVIDENCE_DIR/issuer-change-before.txt" || exit 1
   ) || { echo "the before query failed; stop" >&2; false; }
   ```

4. **Change twice, in isolation.** Run each command separately, with `$STACK` set to the Compose file of the stack. Run them in this order. Both must exit 0 and report a change.

   ```sh
   docker compose -p "$NEW" -f "$STACK" run --rm hatid change-issuer --from <RESTORED_ORIGIN> --to <TEMP_ORIGIN>
   docker compose -p "$NEW" -f "$STACK" run --rm hatid change-issuer --from <TEMP_ORIGIN> --to <RESTORED_ORIGIN>
   ```

   On the PostgreSQL stack, `run` also starts the database service, and the secret file that matches `pgdata` must stay in place. Each change advances the epoch, so the copy's epoch from before the move is gone after the second change. A port change keeps the passkeys, because the host is the same.
5. **Compare only the new audit events.** Sort the IDs of the saved file and of a new query in the same locale, and list the IDs that are not in the saved file. Exactly two new IDs must appear, one for each change of step 4. Then read the details of the `issuer.change` events, and check that the `from` and `to` of each new event match its command. Then read the stored issuer. It must be `<RESTORED_ORIGIN>`.

   ```sh
   (
     ro_query "SELECT id FROM audit_events WHERE action = 'issuer.change' ORDER BY id" > "$EVIDENCE_DIR/issuer-change-after.txt" || exit 1
     LC_ALL=C sort "$EVIDENCE_DIR/issuer-change-before.txt" > "$EVIDENCE_DIR/issuer-change-before.sorted" || exit 1
     LC_ALL=C sort "$EVIDENCE_DIR/issuer-change-after.txt" > "$EVIDENCE_DIR/issuer-change-after.sorted" || exit 1
     LC_ALL=C comm -13 "$EVIDENCE_DIR/issuer-change-before.sorted" "$EVIDENCE_DIR/issuer-change-after.sorted" > "$EVIDENCE_DIR/issuer-change-new.txt" || exit 1
     wc -l < "$EVIDENCE_DIR/issuer-change-new.txt" || exit 1
     ro_query "SELECT id, detail_json FROM audit_events WHERE action = 'issuer.change' ORDER BY id" || exit 1
     ro_query "SELECT issuer FROM tenants WHERE slug = 'default'" || exit 1
   ) || { echo "the comparison failed; stop" >&2; false; }
   ```

   After the two changes of step 4, the `wc` line must print `2`. After the single HTTPS move of [If the old issuer is http](#if-the-old-issuer-is-http), it must print `1`. In the detail output, the rows whose IDs are listed in `issuer-change-new.txt` are the new events.

6. **Check the private route.** Before starting hatid, inspect the Compose configuration including any overrides. Only the hatid service may publish a port, with host address `127.0.0.1`. Keep the public listener down. Start the project as [Starting the restored project](#starting-the-restored-project) describes. Then run `docker compose -p "$NEW" -f "$STACK" port hatid 8080`. Stop the project if the binding is missing or differs from the expected loopback address and port.
7. **Reconcile accounts and secrets.** Apply [Users to reset](#users-to-reset) to the restored data before testing sign-in, including the passkeys that the move had deleted. Reconcile applications against an independent record.
   - An application whose secret changed or was revoked after the backup, as a `client.secret.rotate` event shows, is rotated again at the restored server with `hatid app rotate-secret <client ID>`. A record that is incomplete rotates every confidential application. Update the application with the new secret that the command prints, once. Do not reuse a secret from the snapshot or from before the move.
   - An application deleted after the backup, as a `client.delete` event shows, is deleted again with `hatid app delete <client ID>`.
8. **Check old artifacts before reopening.** Follow [Checks before traffic](#checks-before-traffic) in isolation. For each available pre-move artifact, use the same client and request as a successful check with a fresh equivalent. Keep credentials and tokens out of logs, shell history and command arguments.
   - For human access tokens, authenticate at `POST /introspect` as the owning confidential client. For machine tokens, use the issuing client or the exact target API. The fresh token must return HTTP 200 with `active` true. The old token must return HTTP 200 with exactly `{"active":false}`. An unrelated caller would always get an inactive answer. For a public client's human access token, use the same protected endpoint it could access before the move, such as `/userinfo` with `openid`. Expect 200 for the fresh token and 401 for the old one.
   - Redeeming an old refresh token at `/token` must return HTTP 400 with `invalid_grant`.
   - Posting an old ID token as `id_token_hint` with its `client_id` to `/end_session` must return HTTP 400 and leave the current session usable.

   An error authenticating the client, a rate limit or a server failure leaves the result unverified. Record any unavailable controls, including deleted clients. Point each relying party and CLI profile at `<RESTORED_ORIGIN>`, not at `<NEW_ISSUER>`. Reconfiguring an application does not change what it already accepts offline. Those tokens stay valid until they expire, at most 10 minutes plus the application's own allowance, and no setting ends them earlier.

#### If the old issuer is http

The command cannot restore an `http://` issuer, because `--to` must be a valid HTTPS origin. Keep the copy isolated and do not start it with that issuer. In the isolated project, run once `change-issuer --from <RESTORED_ORIGIN> --to <HTTPS_ORIGIN>`, where `<HTTPS_ORIGIN>` is a valid `https://` origin for this instance. Run step 3 before it, and step 5 after it. Exactly one new event must appear, and the stored issuer must be `<HTTPS_ORIGIN>` and not `<RESTORED_ORIGIN>`. A move away from `localhost` deletes its passkeys. Follow steps 6 through 8 with `<HTTPS_ORIGIN>` in place of `<RESTORED_ORIGIN>`. If no valid HTTPS origin is available, do not reopen the copy.

## Backup

Back up with the stack stopped, so the files are consistent. The project name comes from the
`name:` line in each Compose file: `hatid` for SQLite and `hatid-postgres` for the PostgreSQL stack.
Volumes are named `<project>_<volume>`. Check the names first.

### Preparing a backup

Create a unique backup directory with mode `0700`. `mktemp -d` creates it with a new name each time,
so an earlier backup is never overwritten:

```sh
umask 077
BACKUP_DIR="$(mktemp -d "$HOME/hatid-backup.XXXXXXXX")"
chmod 0700 "$BACKUP_DIR"
set -o noclobber   # a redirect may not replace an existing archive
PGIMG=docker.io/library/postgres:17@sha256:1b1eb5b6a5814539681da4115da7c68dba070af277f94e0a771b05d3b2ff4b3a
```

`$HOME/hatid-backup.*` is an example. Use storage you control.

While the stack still runs, record `/jwks` and the `hatid key list` output in `$BACKUP_DIR`, as [Keys in a restored backup](#keys-in-a-restored-backup) describes. After you stop the stack, in the sections below, record its stop time in UTC with `date -u +%Y-%m-%dT%H:%M:%SZ > "$BACKUP_DIR/stopped-at.txt"`. A restore uses that time as the start of the audit evidence.

### PostgreSQL stack

Stop both services, then confirm that both are stopped. `ps` alone hides exited containers, so use
`ps -a`:

```sh
docker compose -f deploy/compose/docker-compose.postgres.yml stop
docker compose -f deploy/compose/docker-compose.postgres.yml ps -a    # both services: exited, not running
docker volume ls --format '{{.Name}}' | grep '^hatid-postgres_'        # expect hatid-postgres_pgdata and hatid-postgres_hatid-data
```

Archive each volume with the pinned PostgreSQL image as the helper. The helper has no network, runs
only in its own container, and reads the volume read-only. Numeric owners are kept. Each archive is
written to a `.partial` name first, and is renamed only when `tar` succeeds, so a failed archive never
looks complete:

```sh
(
  for v in hatid-postgres_pgdata hatid-postgres_hatid-data; do
    found=$(docker volume ls -q --filter "name=^${v}\$") || exit 1
    [ "$found" = "$v" ] || { echo "volume $v is missing; stop and check the stack" >&2; exit 1; }
  done
  docker run --rm --network none --user 0:0 -v hatid-postgres_pgdata:/data:ro --entrypoint tar "$PGIMG" \
    -C /data --numeric-owner -cpf - . > "$BACKUP_DIR/pgdata.tar.partial" || exit 1
  mv "$BACKUP_DIR/pgdata.tar.partial" "$BACKUP_DIR/pgdata.tar" || exit 1
  docker run --rm --network none --user 0:0 -v hatid-postgres_hatid-data:/data:ro --entrypoint tar "$PGIMG" \
    -C /data --numeric-owner -cpf - . > "$BACKUP_DIR/hatid-data.tar.partial" || exit 1
  mv "$BACKUP_DIR/hatid-data.tar.partial" "$BACKUP_DIR/hatid-data.tar" || exit 1
) || { echo "backup stopped; the archives are incomplete, so do not use them" >&2; false; }
```

A missing source volume stops the backup before any helper starts. Without this check, Docker would
create an empty volume and archive it as if it were the data. Each archive is renamed only after its
`tar` succeeds.

Check that both `.tar` files exist and that no `.partial` file is left. Then start the stack again
if it should keep running: `docker compose -f deploy/compose/docker-compose.postgres.yml start`.

### SQLite stack

Only one volume is involved, and `hatid` is the only service:

```sh
docker compose -f deploy/compose/docker-compose.yml stop
docker compose -f deploy/compose/docker-compose.yml ps -a            # hatid: exited, not running
docker volume ls --format '{{.Name}}' | grep '^hatid_'               # expect hatid_hatid-data
```

Archive the volume with the helper. A missing volume or a failed archive stops the backup, and the
archive is renamed only after `tar` succeeds:

```sh
(
  found=$(docker volume ls -q --filter "name=^hatid_hatid-data\$") || exit 1
  [ "$found" = hatid_hatid-data ] || { echo "volume hatid_hatid-data is missing; stop and check the stack" >&2; exit 1; }
  docker run --rm --network none --user 0:0 -v hatid_hatid-data:/data:ro --entrypoint tar "$PGIMG" \
    -C /data --numeric-owner -cpf - . > "$BACKUP_DIR/hatid-data.tar.partial" || exit 1
  mv "$BACKUP_DIR/hatid-data.tar.partial" "$BACKUP_DIR/hatid-data.tar" || exit 1
) || { echo "backup stopped; the archive is incomplete, so do not use it" >&2; false; }
```

If the stack should keep running, start it again whether or not the archive succeeded:

```sh
docker compose -f deploy/compose/docker-compose.yml start
```

### Confidentiality

Any archive that holds the database also holds users' password hashes and their sealed authenticator keys, so treat it as secret as well. The `hatid-data` archive holds the master key, and the `pgdata` archive holds the database password
hash and the data. Treat both as secret. Keep `$BACKUP_DIR` at mode `0700`, and the archives at mode
`0600`. Encrypt them or keep them offline, and never copy them into a shared location. Never print
them. Do not archive the `pgsocket` volume: it holds a socket and no data.

Do not use `down -v`, `volume rm` or `system prune --volumes` on a stack that holds data. Those
commands delete the only copy of the master key and the database.

### Remote PostgreSQL backup

When the database is on another host, the physical volume copy above does not apply. Take a logical
dump. It must use the same role that hatid connects as, with the privileges hatid needs, over a
connection that is verified with `verify-full` and your CA. Keep the password out of the command line,
for example in `PGPASSWORD` or a `0600` `~/.pgpass`:

```sh
pg_dump --format=custom --no-owner \
  --file="$BACKUP_DIR/hatid.dump.partial" \
  "postgres://hatid@db.example.org:5432/hatid?sslmode=verify-full&sslrootcert=$HOME/hatid-pg-ca.pem" \
  && mv "$BACKUP_DIR/hatid.dump.partial" "$BACKUP_DIR/hatid.dump"
```

Stop hatid before the dump so the data is quiet. The dump holds the data, but not the master key.
Save the master key separately, in the same secret store or file as before, and keep the two
together. Restore with `pg_restore` into an empty database owned by the same role. Use the same
master key, and never generate a new one. A physical copy of a remote database is a separate
procedure, and only with a server that runs the same major version as the restore target.

## Restore

Restore into a new Compose project with new volumes, so the old stack is never touched. The issuer
must be the one the backup holds, the PostgreSQL major version must match, and the master key must be the one that
sealed the data.

Before you restore, the source stack must stay stopped. You may restore into a new project while it
is stopped, but do not start the restored project on the same published port while the source is
running. Do not run two copies of hatid that share an issuer and a port.

### Choosing a project name that is unused

Choose a random project name, and confirm that nothing carries its label yet: no containers, no
volumes and no networks. Any existing resource means the name is taken, so pick another:

```sh
NEW=hatid-restore-$(openssl rand -hex 4)
(
  ps_out=$(docker ps -aq --filter label=com.docker.compose.project="$NEW") || exit 1
  [ -z "$ps_out" ] || exit 1
  vol_out=$(docker volume ls -q --filter label=com.docker.compose.project="$NEW") || exit 1
  [ -z "$vol_out" ] || exit 1
  net_out=$(docker network ls -q --filter label=com.docker.compose.project="$NEW") || exit 1
  [ -z "$net_out" ] || exit 1
  # A volume or network with the expected name is also a taken name, labelled or not.
  for v in "${NEW}_pgdata" "${NEW}_hatid-data"; do
    names=$(docker volume ls -q --filter "name=^${v}\$") || exit 1
    [ -z "$names" ] || exit 1
  done
  names=$(docker network ls -q --filter "name=^${NEW}_default\$") || exit 1
  [ -z "$names" ] || exit 1
) && echo "project $NEW is unused" || { echo "project $NEW is in use or could not be checked; choose another name" >&2; false; }
```

Each check ends with `|| exit 1`, so the first failed check, or a failed `docker` command, stops the
subshell and the command reports failure. The explicit `exit` is needed: bash ignores `set -e` inside
a subshell that is the left side of `&&` or `||`. A failing `docker` command is never read as
"unused". Do not continue with the next steps unless this prints `is unused`.

### Restoring into the new volumes

Each new volume must be empty before the archive is extracted, so that nothing is overwritten. The
check lists every entry with `ls -A`, including hidden files and directories, and it stops the whole
restore at the first non-empty volume or failed command. Every listing and extraction ends with `|| exit 1`,
so a failed check, a missing archive or a failed extraction stops the restore before the next step
runs. The archives keep their numeric owners (`--numeric-owner`),
and `tar` keeps their modes (`-p`). Use the same archive names as the backup:

```sh
(
  docker compose -p "$NEW" -f deploy/compose/docker-compose.postgres.yml up --no-start --no-build || exit 1
  for v in "${NEW}_pgdata" "${NEW}_hatid-data"; do
    found=$(docker volume ls -q --filter label=com.docker.compose.project="$NEW" --filter "name=^${v}\$") || exit 1
    [ "$found" = "$v" ] || { echo "volume $v was not created for project $NEW; stop" >&2; exit 1; }
    listing=$(docker run --rm --network none --user 0:0 -v "$v":/data:ro --entrypoint sh "$PGIMG" -c 'ls -A /data') || exit 1
    [ -z "$listing" ] || { echo "volume $v is not empty; stop and choose another project name" >&2; exit 1; }
  done
  docker run --rm -i --network none --user 0:0 -v "${NEW}_pgdata":/data --entrypoint tar "$PGIMG" \
    -C /data --numeric-owner -xpf - < "$BACKUP_DIR/pgdata.tar" || exit 1
  docker run --rm -i --network none --user 0:0 -v "${NEW}_hatid-data":/data --entrypoint tar "$PGIMG" \
    -C /data --numeric-owner -xpf - < "$BACKUP_DIR/hatid-data.tar" || exit 1
) || { echo "restore stopped; do not start project $NEW, and choose another name for a new restore" >&2; false; }
```

A fresh volume created by `up --no-start` passes this check. When a container first mounts an empty
named volume, Docker and Podman copy in the image's content at that path. The `pgdata` and
`hatid-data` paths hold empty directories in their images, so no entries are copied and `ls -A`
prints nothing. If the check lists anything, the volume already holds data, and that is a reason to
stop, not to extract over it. The recovery smoke restores both stacks into volumes made this way and
starts the restored project successfully.

### Restoring the SQLite stack

The SQLite stack has one volume, `${NEW}_hatid-data`, and `hatid` as its only service. The source
stack must still be stopped. The block creates the project without starting it, checks that the
volume was created for this project, then runs the same empty check and extraction on that one
volume:

```sh
(
  docker compose -p "$NEW" -f deploy/compose/docker-compose.yml up --no-start --no-build || exit 1
  found=$(docker volume ls -q --filter label=com.docker.compose.project="$NEW" --filter "name=^${NEW}_hatid-data\$") || exit 1
  [ "$found" = "${NEW}_hatid-data" ] || { echo "volume ${NEW}_hatid-data was not created for project $NEW; stop" >&2; exit 1; }
  listing=$(docker run --rm --network none --user 0:0 -v "${NEW}_hatid-data":/data:ro --entrypoint sh "$PGIMG" -c 'ls -A /data') || exit 1
  [ -z "$listing" ] || { echo "volume ${NEW}_hatid-data is not empty; stop and choose another project name" >&2; exit 1; }
  docker run --rm -i --network none --user 0:0 -v "${NEW}_hatid-data":/data --entrypoint tar "$PGIMG" \
    -C /data --numeric-owner -xpf - < "$BACKUP_DIR/hatid-data.tar" || exit 1
) || { echo "restore stopped; do not start project $NEW" >&2; false; }
```

The SQLite volume holds the master key, and it is restored with its owner and mode unchanged.

### Starting the restored project

Start the restored project only when the source is stopped. Use the `HATID_ISSUER` that the backup stores. It equals the source's current issuer unless a move happened after the backup. Keep the `HATID_PORT` and the image digest of the source, and keep the secret file that matches `pgdata`. A backup taken before an issuer move is started only as [Rollback](#rollback) describes. Before you start the project, take the reverse proxy's public listener down, as [Checks before traffic](#checks-before-traffic) describes.

Set `STACK` to the Compose file for your stack. Then start the project with it.

```sh
STACK=deploy/compose/docker-compose.postgres.yml   # PostgreSQL stack
# STACK=deploy/compose/docker-compose.yml          # SQLite stack
docker compose -p "$NEW" -f "$STACK" up -d --no-build
docker compose -p "$NEW" -f "$STACK" ps -a
```

A healthy container is not enough to send users to the restored project. Only after the checks below pass, decide what to do with the old project. Remove it with `down` and by name, after you confirm you no longer need its volumes.

### Checks before traffic

Traffic stays closed until every check here passes. The restored project uses the issuer that its backup stores, and it is reached only privately, on the host or a private network, never through the public listener.

1. **Private access.** Stop the reverse proxy's public listener, or bind its server block to `127.0.0.1` only. Reach the restored project through a private route that presents the issuer's scheme, host and port. Do not change DNS, `HATID_ISSUER` or the issuer host.
2. **Ready.** `hatid-server healthcheck` exits 0 inside the container.
3. **Keys.** Each difference between the `/jwks` answer and the values recorded before the backup is accounted for by `kid`, public key values, `hatid key list` and the `key.*` audit events, as [Keys in a restored backup](#keys-in-a-restored-backup) describes. A key that the backup published, and that is still within its publication window, must be present with the same values.
4. **No setup link.** Read the container log without printing any part of it. The check passes only when the log can be read, is not empty, and contains no setup link. A log that cannot be read, or an empty one, fails the check.
5. **Accounts.** Reconcile every account as [Users to reset](#users-to-reset) describes, before any sign-in check. Finish each controlled reset or enrollment, or disable the account again. Opening does not wait for every user to return.
6. **Fresh sign-ins.** Each method in use has one fresh sign-in through the private route, made by a person who controls the passkey device or the authenticator app. A method is in use when an enabled account, cleared in step 5, holds a factor of that kind. If only disabled accounts hold a factor, that method has no sign-in check here, and do not enable an account to make the check possible. Use a user whose factor is current, and do not test a retired credential. For each sign-in, the new session must appear under that user's ID in `hatid session list <user ID>`, and the account page must show that user's username. This checks identity and the restored data for that user only. It does not clear any other user for traffic.
7. **Open.** Only when steps 1 to 6 pass, and every account that [Users to reset](#users-to-reset) selects has either finished its controlled reset or enrollment, or remains disabled or deleted, restore the public listener with its upstream on this project. Then check `/jwks` and one fresh sign-in per method in use through the public URL, as the upgrade checks above say. If any check fails, keep traffic closed and find the cause first.

### Users to reset

A pair can be replaced or removed after the backup, and a reset of any kind can retire it. The snapshot holds each pair as it was when the backup was taken, and it cannot tell which pairs were retired. This section covers the accounts that may hold a pair, and the factor each account needs.

No command or field reports which accounts hold a pair. `hatid user show` prints the enabled state and nothing about factors. So the pair holders are known only from the record, or from the conservative rule below.

- **Source-disabled accounts.** An account that the source disabled stays disabled. That covers an account disabled at backup time, and an account with a `user.disable` event after the backup. This procedure never enables it. An account that this restore disables may be enabled again, but only for its controlled reset.
- **Independent record.** Keep a record of every audit event from the backup stop time in `stopped-at.txt` onward. It must be kept outside the backup set and the restored project, and it must cover the whole interval, with every action and no filter. Keep it current as the events happen, by exporting with `hatid --json audit --from <stop time>` and paging with `--cursor` until no next cursor is returned, and store each export off the host at once. Do not depend on the source still being available. A gap in time, an export that failed, or a record that was filtered makes the record incomplete.
- **Complete record.** Read every event after the backup. Disable each account named by `user.password.set` or `user.password.remove`. Disable each account named by `user.reset.complete` with any method, because a passkey reset also retires a pair. Disable each account named by `user.enrollment.complete` with method `password_totp`. Each of these stays disabled until its controlled reset. A `user.delete` after the backup means the account is deleted again with `hatid user delete`.
- **Passkeys deleted by a move.** A `user.passkeys.retired` event after the backup means a move deleted that account's passkeys, but the snapshot still holds them. Disable each account it names as the actor, and keep it disabled until its controlled reset. The incomplete-record rule below covers this case too.
- **Incomplete or absent record.** No field reports pair holders, so treat every account that existed at backup time as a possible pair holder. Disable every account that the source did not already disable, and keep it disabled until its controlled reset.
- **Entitlement.** If you cannot establish whether an account is entitled to access, keep it disabled.
- **Administrators first.** Before you disable a restored administrator, confirm independently that another administrator is still authorized and controls a current passkey that has not been retired. A restored passkey may also have been retired, and a pair is not enough until its account has been reset. If no such administrator would remain, first run `docker compose -p "$NEW" -f "$STACK" exec hatid /usr/local/bin/hatid-server setup-link` on the host, with the public listener down. Open the printed link through the private route, and register a passkey for the new administrator. The recovery link works after the issuer is locked. The link is secret, so keep it out of logs and chat. Only then disable the last usable restored administrator, or continue with the resets.
- **Controlled reset, always in isolation.** A reset needs an enabled account with a factor, and a disabled account cannot get a reset link. So for each account to be reset, take the public listener down first, then enable the account with `hatid user enable`, issue the reset with `hatid user reset --id <user ID>`, and have the user set a new pair or passkey through the link. Use `hatid user show` to get the user ID. Issuing a link revokes nothing, and the old pair stays valid while the account is enabled, until the reset completes. So if the reset does not complete, disable the account again before the public listener comes back. This applies to the first reopen and to any later reset.
- **No factor.** An account with no passkey and no pair cannot be reset. `hatid user reset` refuses it with a conflict and issues nothing. If the account is entitled to access, enroll it in the same isolated way instead: take the public listener down, enable the account, run `hatid user enroll --id <user ID>`, and have the user register a factor through the link. Otherwise keep it disabled.
- **When access may return.** Only the accounts that the rules above select must finish a controlled reset or enrollment, or remain disabled or deleted. With a complete record, an enabled account that no event names keeps its pair and needs no reset. Restore the public listener only after each selected account has completed its reset or enrollment, or has been disabled again. Accounts that are still disabled stay disabled.

### When a restore refuses to start

A start with a `HATID_ISSUER` that differs from the stored one is refused, and the message shows the
stored issuer. In a release from before the issuer change command, migrations can run before that
check. Treat the volumes of that project as used, and restore again from the archives into a fresh
project with a new name, using the stored issuer.

In a release that ships the command, the refusal runs no migration and writes no signing key, tenant or
token. The one exception is two first starts racing on an empty database, which can both migrate
before one of them is refused. Before the refusal, a start can still create the data directory, the
master key file if it is missing, and the SQLite lease file. Then set `HATID_ISSUER` back to the stored value and start the same project. A move to another
address is a separate step, described in [Moving to a new address](#moving-to-a-new-address). `hatid-server setup-link` is not a start, and it skips the issuer and master key checks. It applies pending migrations and writes a setup token, so run it only after the start has passed the checks in [Upgrading from schema 0012 to 0017](#upgrading-from-schema-0012-to-0017).

A malformed `HATID_MASTER_KEY`, or a `master.key` file that cannot be read, stops the start before migrations. A valid key that is wrong stops it after the pending migrations commit. So does a new key that the start created because `master.key` was missing. The refusal writes no database signing key, sealed copy, group, client, setup token or audit event. A start that creates `master.key` on a volume that already holds data leaves a new key that cannot open that data. Put back the `master.key` file from the same backup, over the file that was created, and do not delete the data to get past the refusal.

### Keys in a restored backup

A backup holds the signing keys as they were when it was taken. Restoring it brings back keys that a later rotation ended, and it drops keys that were created after the backup. Tokens signed with a key created after the backup fail verification in the restored project, and relying parties that cached the key set may accept them until their cache expires. Keys erased after the backup are present again, with their sealed private bytes. Those bytes open only with the master key from the same backup, so restore both together, as the steps above say.

A restored key set verifies the same signatures as before. It does not end tokens from before an issuer move, because the issuer epoch does that, as [Rollback](#rollback) describes.

Compare `/jwks` with a value recorded earlier, by each key's `kid` and public key values, not by the raw response. Record `/jwks` and the `hatid key list` output in the backup directory while the instance still runs, before it stops, so there are values to compare. The set also changes without a rotation, and such changes do not by themselves mean the restore failed. Three kinds are expected:

- A key leaves `/jwks` at its `published until` time, 15 minutes after its database `retired_at`. Time alone removes it. The CLI's `signs until` shows the same `retired_at`. The hint window ends 14 days and 5 minutes after `retired_at`, and `hatid key list` does not show that time.
- Starting the restored server runs the scheduler at once. An overdue key rotates at start, which adds a pending key. The old key keeps signing until the pending key's activation.
- A manual rotation adds a key, ends the one it replaces at once, and erases its private bytes. A scheduled rotation ends the old key at the pending key's activation, and erases it later.

Treat a difference as a restore problem when a key that the backup published, and that is still within its publication window, is missing or has different key values. Also stop when `/jwks` shows an extra key that the audit log and `hatid key list` do not explain. Before you send traffic to the restored project, account for every change between the backup and the restored project, using the `key.create`, `key.rotate` and `key.retire` events and the `hatid key list` output. Restore traffic only when every change is accounted for.

### Passwords in a restored backup

A backup holds each password and authenticator pair with its key sealed under the master key. A pair opens only with the master key from the same backup, so restore both together, as the steps above say. A pair replaced or removed after the backup can be present again in the snapshot, and the snapshot cannot tell which pairs were retired. Handle the affected users as [Users to reset](#users-to-reset) describes. A pair set up after the backup is absent from the restored project, and its user may have other factors there, so check that user in isolation before relying on it.

## Upgrade and recovery checklist

- The public `https` issuer is set, and it is the same in every restore.
- Every replica runs the same version before any pair is set up.
- The issuer URL is the one the backup stores, and the restored project is reached only privately until the checks pass.
- The image is pinned by digest. The image user is 65532.
- The source stack is stopped before the restored project starts, and the public listener stays closed until every check in [Checks before traffic](#checks-before-traffic) passes.
- Both archives exist, mode `0600`, in a `0700` directory, and their key and database come from the
  same backup. No `.partial` file is left.
- The PostgreSQL password file in place matches the `pgdata` you restore.
- The restore has been tested into a new project before you rely on it.
- Every restored account named by the complete record, or every restored account when the record is incomplete, is disabled until its controlled reset or enrollment. Accounts the source disabled stay disabled. Deleted accounts are deleted again.
- Before any restored administrator was disabled, another administrator was independently confirmed as authorized with a current, unretired passkey, or was created by setup-link recovery. A new recovery administrator is not disabled by this procedure.
- Every controlled reset or enrollment was done with the public listener down. The public listener came back only after each selected account completed it or was disabled again.
- Each method in use, held by an enabled account cleared in the accounts step, has one fresh, trusted sign-in through the private route, and the identity, the keys and the absence of a setup link were checked. A method held only by disabled accounts has no sign-in check, and no account was enabled to make one possible.
- Every difference in `/jwks` from the recorded values is accounted for by `kid`, public key values, `hatid key list` and the `key.*` audit events, before traffic is restored.
- A copy taken before an issuer move was not started with its old issuer. Its issuer epoch advanced as [Rollback](#rollback) describes, and each new `issuer.change` event matched its command.
- Nothing from the restored data is printed to logs or chat.

## Real OIDC relying-party verification

The [Grafana integration runbook](rp/README.md) documents the pinned relying-party setup and the
verified SSO, role mapping, refresh, logout, disable, restart and restore checks for both databases.
