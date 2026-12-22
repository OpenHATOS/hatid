# hatid
An SSO system: a self-hosted OpenID Connect identity provider.

## Quick start

Prerequisite: the `hatid` command-line client. Install it once from this repository with `cargo install --path crates/hatid-cli`.

No hatid image is published yet. The quick start builds the image locally. For deployment, pinning, HTTPS in front of hatid, PostgreSQL over TLS, upgrades, backup and restore, read the [operator guide](deploy/compose/README.md). Its published-image examples are the planned form and do not resolve until the publish workflow has run and its clean-runner verify job has passed.

Run the server in a container (podman or docker), from the repository root:

```sh
docker compose -f deploy/compose/docker-compose.yml up -d --build
docker compose -f deploy/compose/docker-compose.yml logs hatid   # wait for the setup banner, then copy its link
hatid login --server http://localhost:8080
```

1. `up` builds the image and starts hatid on <http://localhost:8080>, with SQLite in the `hatid-data` volume. The port is published on `127.0.0.1` only.
2. `logs` shows the first-run setup banner once the server is ready. If it is not there yet, run the command again. Open the setup link in the banner to register the first administrator with a passkey. Setup accepts only a passkey, not a password, so the first administrator cannot use a password and authenticator app. The link is valid for one hour; for a new one, run `docker compose -f deploy/compose/docker-compose.yml exec hatid /usr/local/bin/hatid-server setup-link`.
3. `hatid login --server http://localhost:8080` signs in through the browser and saves the server for later commands. Run it after the administrator exists. On a machine without a browser, use `hatid login --device --server http://localhost:8080`. See [Signing in without a browser](#signing-in-without-a-browser).

To use PostgreSQL 17 instead of SQLite, create the bootstrap password file, then start `deploy/compose/docker-compose.postgres.yml` in place of the file above:

```sh
umask 077 && mkdir -p deploy/compose/secrets && openssl rand -base64 32 > deploy/compose/secrets/postgres_password
docker compose -f deploy/compose/docker-compose.postgres.yml up -d --build
```

hatid reaches that database over a Unix socket shared by the two containers. The PostgreSQL container has no network and publishes no port, so the stack needs no TLS setting and no network path to PostgreSQL. The password file sets the database password only when the `pgdata` volume is first created. An existing `pgdata` volume keeps the password it already has, and the file does not change it. Compose refuses to start while the file is missing, so keep it, and back it up with the database. `deploy/compose/secrets/` is git-ignored.

How the file reaches PostgreSQL: it is bind-mounted read-only at `/run/secrets/postgres_password` with `create_host_path: false`, so a missing file is an error and no directory is created. The mount carries the SELinux `Z` label, which relabels only that one file for this container. The PostgreSQL container starts its entrypoint as root, which reads the file and exports `POSTGRES_PASSWORD` before the image's own start-up runs. The image otherwise reads `*_FILE` secrets as the `postgres` user, which cannot read a `0600` file owned by your account under rootless Podman. The password is therefore present in the PostgreSQL process environment, though it is not in the container configuration that `podman inspect` shows. Keep the file at mode `0600`.

Inside the PostgreSQL container, the image's `pg_hba.conf` trusts loopback TCP (`host all all 127.0.0.1/32 trust`) and the socket. The container has no network, so only processes inside it can reach that TCP port. Trust on the socket is the same posture described above.

Run a published image instead of building one with the variables described in [Images and settings](#images-and-settings).

Notes for a real deployment:

- The default stack serves plain HTTP on loopback only. It is for local use. To reach it from other machines, put a TLS-terminating reverse proxy in front of it and set `HATID_ISSUER` to the public `https://` address. Do not publish the plain HTTP port broadly.
- `HATID_ISSUER` is the URL users type, and it must match what the browser sees. Set it to your public `https://` address. Passkeys need HTTPS everywhere except `localhost`.
- The issuer must be an origin with no path, such as `https://id.example.org`. The server serves every endpoint at the root, so it refuses to start with an issuer like `https://example.org/auth`. A reverse proxy must serve hatid at the root of its own host.
- The issuer is fixed by the first start. The first start stores the issuer in the database, for its default tenant. Every later start must use the same `HATID_ISSUER`. A start with a different issuer is refused, and the message shows the stored issuer. Set `HATID_ISSUER` before the first start. Releases from before the issuer change command can run migrations before that check, and the operator guide covers what to do with a refused restore. If a start is refused, set `HATID_ISSUER` back to the stored value and restart. To move an instance to a new address, stop every hatid process and run `hatid-server change-issuer --from <current> --to <new>`, as the [operator guide](deploy/compose/README.md#moving-to-a-new-address) describes. That command ships with issue #27, so a release without it cannot change the stored issuer. A backup taken before a move must not be started with its old issuer. See [Rollback](deploy/compose/README.md#rollback). The first passkey still locks the issuer, which decides whether a setup link is an automatic first-setup link or a recovery link.
- To use another host port, set `HATID_PORT` and `HATID_ISSUER` together, for example `HATID_PORT=18080 HATID_ISSUER=http://localhost:18080`.
- `down` keeps the volumes. The `hatid-data` volume holds the master key that seals your data; back it up. `down -v` deletes it. Without `HATID_MASTER_KEY`, a start on a volume with no `master.key` creates a new key, which cannot open data sealed by the old one.

## Images and settings

The Compose files read these variables from the shell or from a `.env` file next to them. All are optional except that the PostgreSQL stack needs its password file.

| Variable | Default | Meaning |
| --- | --- | --- |
| `HATID_IMAGE` | `hatid:dev` | The image to run. The default is the local build made by `up --build`. A published image must be an exact versioned tag such as `ghcr.io/openhatos/hatid:0.1.0-preview.<full commit SHA>.<run ID>.<run attempt>`, never `latest` or another floating tag. |
| `HATID_PORT` | `8080` | The host port, bound to `127.0.0.1`. |
| `HATID_ISSUER` | `http://localhost:8080` | The public URL users type. Set it before the first start. |
| `HATID_PG_PASSWORD_FILE` | `deploy/compose/secrets/postgres_password` | PostgreSQL stack only. The file that holds the bootstrap password for a new `pgdata` volume. The path is relative to `deploy/compose/`. |
| `HATID_TRUSTED_PROXIES` | blank (no proxy trusted) | Comma-separated peer addresses or CIDRs of the reverse proxy whose `X-Forwarded-For` hatid will read. Blank trusts nothing. Set it only when a proxy in front of hatid is the peer. |
| `HATID_LOG_LEVEL` | `info` | `error`, `warn`, `info`, `debug` or `trace`. See [Health checks and logging](#health-checks-and-logging). |
| `HATID_LOG_FORMAT` | automatic | `text` or `json`. Unset means JSON when stderr is not a terminal, which is the case in a container. The Compose files do not forward it, so set it in an override file as shown below. |

To set a variable that the Compose files do not forward, or to use a different PostgreSQL authentication setup, put it in an override file and pass both files with `-f`. The base files are not edited. For example, to log JSON and trust a proxy at `172.19.0.2`:

```yaml
# deploy/compose/override.yml (keep it out of git if it holds a password)
services:
  hatid:
    environment:
      HATID_LOG_FORMAT: json
      HATID_TRUSTED_PROXIES: 172.19.0.2
```

```sh
docker compose -f deploy/compose/docker-compose.yml -f deploy/compose/override.yml up -d --no-build
```

The built-in PostgreSQL URL uses the Unix socket with no password, which matches the image's default local `trust` rule. If you change `pg_hba.conf` to require a password for local connections (`scram-sha-256`), the URL must carry it. Put the full URL in a protected override file, with the password percent-encoded (for example `%40` for `@`, `%2F` for `/`), and keep the socket host: `postgres://hatid:<percent-encoded password>@localhost/hatid?host=/var/run/postgresql`. Do not put the password in the base file. Changing the authentication method of an existing `pgdata` volume is a manual step; hatid does not migrate it and never rewrites `pg_hba.conf` or the role password.

To run a published image without building (the image must already be published and verified: its run must have passed the publish workflow's clean-runner verify job, which writes a "Verified preview image" summary. A pushed tag alone is not enough. The image must also be pulled or present locally):

```sh
export HATID_IMAGE=ghcr.io/openhatos/hatid:0.1.0-preview.<full commit SHA>.<run ID>.<run attempt>
docker compose -f deploy/compose/docker-compose.yml pull hatid
docker compose -f deploy/compose/docker-compose.yml up -d --no-build
```

The same `--no-build` form works with `docker-compose.postgres.yml`. Do not use `up --build` with a published `HATID_IMAGE`: it would retag the local build under that name.

The `hatid` container runs as UID 65532 with a read-only root filesystem, no Linux capabilities and `no-new-privileges`. Its writable paths are the `hatid-data` volume and a bounded in-memory `/tmp` (64 MiB, `noexec`, `nosuid`, `nodev`), which SQLite and its helpers need for temporary files. Nothing else is writable. The `/tmp` tmpfs is ephemeral: it is erased when the container stops and holds no data or backups. In the PostgreSQL stack, hatid also mounts the `pgsocket` volume read-only: connecting to the socket does not need write access to the volume. Its health comes from `hatid-server healthcheck`, so `docker compose ps` shows `healthy` once `/readyz` answers. The PostgreSQL container is the official image and is not hardened in the same way, because its entrypoint needs root to initialise the data directory. Its health check probes TCP on `127.0.0.1` inside that container, so it reports healthy only after the real server starts, not during the temporary init server.

The base images are pinned by digest: the Rust builder and the distroless runtime in the `Dockerfile`, and PostgreSQL 17 in `docker-compose.postgres.yml`. The pins are the registry digests read on 2026-12-21. To update one, resolve the new digest, change the pin, and rebuild. The PostgreSQL pin does not move to a new major version by itself. A new major version needs a dump, a restore into a new volume, and its own test. A new digest of the same major version can be applied by changing the pin, but make that a deliberate change. Repeated builds from the same locked inputs use the same base and dependency inputs. They are not guaranteed to produce byte-identical images, because timestamps and layer metadata can differ.

Never run `docker compose down -v` on a stack that holds data. It deletes the volumes, including the master key in `hatid-data`. `down` alone keeps them.

## Creating and enrolling users

An administrator creates an account with `hatid user add <username>`, with optional `--email` and `--name`. The command prints a one-time enrollment link for the new user. Give the link to that user, who opens it in a browser and sets up a passkey, or a password with an authenticator app as described in [Passwords and authenticator apps](#passwords-and-authenticator-apps). After that the user signs in through the normal path, and is not an administrator. `hatid --json user add` prints the same link in the JSON as `enrollment_url`.

To issue a new link for a user who has no usable sign-in factor, meaning no passkey and no password and authenticator pair, run:

```sh
hatid user enroll <username or user ID>
hatid user enroll --username <username>
hatid user enroll --id <user ID>
```

The positional form resolves its argument as follows:

- An exact username match is used first.
- If the text is not a username but is a user ID, that user is used. A user ID that no user has is reported by the server as not found.
- If the text is both one user's username and a different user's ID, the command refuses it and names the two flags to choose from. Nothing is reissued in that case. Use `--username` for the account with that username, or `--id` for the account with that ID.

`--username` and `--id` each match only their own form. Give exactly one selector.

A reissued link works once and expires one hour after it is issued, like the first one. Reissuing revokes every earlier link for that user, so an earlier link stops working. A user who already has a passkey, or a password and authenticator pair, gets no link: the command reports a conflict, and the user recovers with a reset link instead (below).

Every link is a secret. Anyone who has it can set up a sign-in factor for that account until it is used or expires, so send it only to the user it names.

## Resetting a user's sign-in factors

A sign-in factor is either a passkey or a password and authenticator pair. When a user has lost every factor they can use, an administrator issues a reset link. The user opens it and sets up a new passkey or a new pair. Completing the set-up does not sign the user in: the user then signs in with the new factor from the normal sign-in page. Run:

```sh
hatid user reset <username or user ID>
hatid user reset --username <username>
hatid user reset --id <user ID>
hatid --json user reset <username or user ID>
```

The selectors work as they do for `hatid user enroll`, including the refusal of an ambiguous positional argument. The command prints a `Reset link:` line. With `--json` it prints the same link as `reset_url`, with its expiry as `expires_at`.

- **Who can reset.** Only an administrator can issue a reset link. The user must already have a passkey or a password and authenticator pair. A user with neither gets an enrollment link instead, and the command reports a conflict and issues nothing.
- **How long it lasts.** A reset link works once and expires one hour after it is issued. Reissuing revokes every earlier reset link for that user. Issuing a link removes no factor and ends no session, so the user keeps access until the link is used. Issuing a link alone does not revoke existing passkeys, pairs, sessions or tokens. They end only when the reset completes.
- **What opening it does.** The recovery page asks for a new passkey, or for a new password and authenticator pair. When the new factor is stored, every passkey and any pair the user had is deleted, the new factor is the only one, every browser session of the user ends, every refresh token and unused authorization code of the user is revoked, set-ups that the user began before the reset can no longer finish, and the user is sent to the sign-in page. If the set-up fails, for example because the passkey is already registered to another account, nothing changes and the link still works.
- **Audit.** Each issued link is recorded as `user.reset.issue` with the user's ID, and the completed reset is recorded in the audit log. No audit event holds a token.

Every reset link is a secret, like an enrollment link. Send it only to the user it names.

### Token lifetimes after a reset

hatid's access tokens and ID tokens are signed and last 10 minutes. The server checks an access token against the user's current state at its own endpoints: the user info endpoint and the admin API. There the user must be enabled, the token's access generation must equal the user's current generation, and the token's own `jti`, and its grant when it has one, must not be revoked. A reset advances the access generation. A relying party that verifies a token offline, by its signature and expiry, does not consult the server at all, so it keeps accepting the token until it expires.

- After a reset, the user's browser sessions end, every refresh token and unused authorization code of the user is revoked, and the user cannot get a new access token by refreshing or sign in with the old passkey or the old password and code.
- An access token minted before the reset is refused at the user info endpoint and the admin API at once. That includes an administrator's token: the reset also ends the administrator access that token gave.
- An ID token minted before the reset is not checked by the server against the user's state. It stays valid for relying parties that verify it offline until its 10-minute expiry.
- A token with no access generation claim, which is one issued before generations existed, counts as generation 0. The server accepts it only for a user whose generation is 0.

## Passwords and authenticator apps

A user who has no passkey can sign in with a password and a one-time code from an authenticator app. The two always go together. The sign-in form takes both in one request, and the server never starts a session from a password alone. Passkeys remain the preferred method, because a password and code can be typed into a fake site and relayed, and a passkey cannot.

hatid does not offer the OAuth resource owner password grant. An application never receives a user's password, and the password is typed only on hatid's own sign-in page.

The first administrator sets up a passkey only, and `hatid-server setup-link` creates an administrator with a passkey. A password and authenticator pair cannot be used for that setup.

Throughout this section, a **pair** is one password together with its authenticator key. A pair counts as one sign-in factor.

### Setting up a pair

An enrollment or reset link opens a set-up page that shows a key. Enter the key by hand in an authenticator app. The page shows no QR code and no `otpauth:` link in this release. The user then types a new password and the code the app shows. The server stores the pair only after that code is proved, so a set-up that is abandoned or expires changes nothing, and the old factors keep working until then.

The password must have at least 12 Unicode characters and at most 1024 bytes, and it must not be the username. Passwords of 64 characters or more are accepted. The server does not trim spaces or change characters, so the password is compared exactly as typed, and leading or trailing spaces are part of it.

Use an authenticator app that supports the common settings: SHA-1, 6 digits and a 30-second period. The server accepts the code for the current 30-second step and for one step either side of it. Keep the phone and the server clocks synchronized, for example with NTP. A difference of up to 30 seconds between them is always accepted. Between 30 and 60 seconds, some codes are accepted and others are refused, depending on the moment. At 60 seconds or more, every code is refused.

A wrong code keeps the set-up, so the user can try again with the same key. A password that breaks the rules keeps it too. A set-up lasts five minutes, and it allows five wrong codes. After the fifth, the next attempt is refused with status 410 without its code being checked, and the set-up ends. An expired set-up also ends. The user then asks for a new key from the same link while the link is still valid, and a new key starts a new count. After setup, the user waits for the next code before signing in, because a code used during set-up cannot also sign in.

### Signing in

The sign-in page takes the username, the password and the code in one submission. The passkey stays the first choice on the page.

Every refused credential gets the same answer: status 401 and the same message. That covers a wrong password, a wrong code, an unknown username, a user with no pair, a disabled user, a code that was already used, and a spent code budget. When the attempts for a username use up their window, the server answers 429 with a `Retry-After` header, as it does for other refusals. That answer does not show whether the password was right. When the server's password-hashing slots are all in use, it answers 503 with a `Retry-After` header of 2 seconds and the message "The server is busy with other sign-ins. Wait a moment and try again." Nothing is signed in and no code is charged. The attempt still counts toward the username's `password` count, which is charged before the password is checked, so wait for the header's delay and then try again.

A code signs in once. After a code is accepted, that code and any earlier code are refused, on every replica.

### Wrong codes

Each pair allows 20 wrong codes in 24 hours. The 24 hours start at the first charge against the pair and do not slide. A wrong password never uses one, and a correct code costs nothing. Only a correct password with a wrong code counts. Set-up allows 5 wrong codes, and they count toward the same 20, because the pair keeps the count its set-up made. A set-up can complete after at most four wrong codes, so at least 16 remain for sign-in. A reset starts a new count.

When the 20 are used up, password sign-in is refused until the 24-hour window ends. The user can still sign in with a passkey, and an administrator can reset the user.

### Changing and removing a pair

Setting, replacing and removing a pair need a sign-in from the last 5 minutes, as adding a passkey does. Setting a pair sets the password and the key together, so changing the password also means adding the new key to the app. These changes do not end other sessions. The account page shows whether a pair is set, and it never shows the key, the password or the hash.

The removal form carries one hidden field, `password_id`, with the ID of the pair the account page showed. The removal runs only if that ID is still the user's current pair. The check and the delete run under the same lock. A page that is stale, because the pair was replaced or removed after it was shown, gets the notice `missing` and changes nothing if the sign-in is recent. A completed reset ends every session, so the same stale form then redirects to sign-in. A removal body with any other field, or a repeated or differently written ID, is refused with status 400.

A user cannot remove the last usable factor. Either kind may be the last one. A user with only a pair can be made an administrator, and then counts as a usable administrator if the account is enabled, is in `hatid-admins`, and holds that pair.

A pair is removed when its user is deleted. Disabling a user keeps the pair and refuses password sign-in until the user is enabled again.

### What to do when a factor is lost

| What is lost | What still works | What to do |
|---|---|---|
| Password, or the authenticator app | A passkey | Sign in with the passkey, then replace the pair on the account page. |
| The passkey | A pair | Sign in with the password and code, then add a passkey on the account page. |
| A stored factor that cannot be used, or a pair that may be known to someone else | Nothing | An administrator runs `hatid user reset`, and the user sets up a new factor from the link. |
| No factor stored | Nothing | An administrator runs `hatid user enroll`, and the user registers a passkey from the link. |
| Every usable factor of the last usable administrator | Nothing | An operator on the server host runs `hatid-server setup-link` to create a temporary administrator with a passkey. That administrator runs `hatid user reset` for each original account that still stores a factor, and `hatid user enroll` only for an account with none. Each original account then checks with `hatid whoami`, and an original administrator deletes the temporary one. The [operator guide](deploy/compose/README.md#moving-to-a-new-address) gives the full order. |

A `user.signin.failure` event with the reason `code_budget_spent` means the password was right, and someone else may know it. Reset the user, because the reset replaces the pair.

### Upgrades, clocks and restores

Replace every replica before anyone sets up a pair. An older replica treats a user whose only factor is a pair as having none, so it would issue an enrollment link to that user, and its reset would leave the pair in place. See [Upgrades](deploy/compose/README.md#upgrades).

Replicas that share the database share the wrong-code counts and the codes already used. Keep their clocks synchronized, for example with NTP. A replica whose clock is a whole step (30 seconds) away from another can refuse, at the edge of its window, a code that the other accepts, until the next code.

A backup holds each pair with its key sealed by the master key. A pair opens only with the master key from the same backup. A restore can bring back a pair that was replaced or removed after the backup, and the snapshot cannot tell which pairs were retired. Disable the affected users until a controlled reset, as the operator guide describes. See [Passwords in a restored backup](deploy/compose/README.md#passwords-in-a-restored-backup) and [Users to reset](deploy/compose/README.md#users-to-reset). A backup taken before an issuer move is not started with its old issuer, because its tokens would verify again. See [Rollback](deploy/compose/README.md#rollback).

### Stored data and secrets

Passwords are stored as Argon2id hashes with 19 MiB of memory, two passes and one lane. Anyone who has a copy of the database can try guesses against those hashes offline. The TOTP key is sealed with the master key, so a copy of the database alone does not reveal it, but the database and the master key together do. Treat database archives as secret as the master key.

Password and code events never hold the password, a code, a key or the username typed. See [Audit log](#audit-log).

### Known gaps

- **Username lockout.** Someone who knows a username can use up its password budget, and block that person's password sign-in for up to 15 minutes at a time. Passkey sign-in and resets are not affected.
- **A known password.** Someone who knows the password can use up the 20 wrong codes and block password sign-in for a day. A reset stops this.
- **Phishing.** A password and code can be relayed by a fake site. Prefer a passkey where one is available.
- **Timing.** A correct password causes database writes that a wrong one does not. Over a network this is a weak signal. The server also runs the password check for an unknown username. Its timing has not been measured.
- **No common-password check.** Passwords are compared as the bytes typed, with no Unicode normalization.
- **Fixed hash cost.** Hashes are not rehashed when the cost changes.
- **No QR code.** Keys are entered by hand.
- **A lost response.** If a sign-in succeeds but the response is lost, that code is spent. The user waits for the next one.

## Showing, changing, disabling and deleting users

An administrator reads and changes an account with `hatid user`. Each command names the user the same way `enroll` does: a username or user ID as a positional argument, or with `--username <name>` or `--id <user ID>`. A positional argument that is one user's username and another user's ID is refused, so it never picks the wrong account.

```
hatid user show <username or user ID>
hatid user update <username or user ID> [--new-username <NAME>] [--email <ADDRESS> | --clear-email] [--name <NAME> | --clear-name] [--verify-email | --unverify-email]
hatid user disable <username or user ID>
hatid user enable <username or user ID>
hatid user delete <username or user ID>
```

`show` prints the username, ID, display name, email address, whether the address is verified, whether the user is enabled, whether the user is an administrator, and the creation time. `--json` prints the same user as JSON.

### Updating a user

`update` changes only the fields its flags name, and keeps the rest. It needs at least one change flag, so an update that names none is a usage error (exit 2).

- `--new-username` renames the user. The name must be unused, and the server refuses a name it does not accept (422) or one another user holds (409). The user ID, sign-in factors and group memberships stay the same.
- `--email` sets the address. A new address is verified unless `--unverify-email` is given. Setting the address it already has keeps its verification state.
- `--clear-email` removes the address. A removed address is not verified. It cannot be given with `--email` (exit 2), and combining it with `--verify-email` is refused by the server (422).
- `--verify-email` and `--unverify-email` set the verification state of the address. Verifying needs an address: with none, the server refuses with 422.
- `--name` sets the display name, and `--clear-name` removes it.

### Disabling and enabling

`disable` stops a user from signing in, at once. The user's sessions, unused authorization codes, refresh tokens, and outstanding enrollment and reset links end in the same change. The user's passkeys, password and authenticator pair, and group memberships are kept. Disabling a disabled user succeeds and changes nothing else.

`enable` restores sign-in with the same passkeys and pair. It does not bring back anything that `disable` ended: no session, code, refresh token, or enrollment or reset link. The server does not accept an access token issued before the disable, even after the enable: each disable advances the user's access generation, and the enable does not roll it back. The user signs in again to get a new session.

The last usable administrator cannot be disabled, and the server refuses with 409. A usable administrator is a member of the built-in `hatid-admins` group, enabled, and holding at least one usable factor, a passkey or a password and authenticator pair. An enabled administrator with no usable factor cannot sign in, so it does not count. The same rule applies to deleting, and to removing an administrator from the group (see Groups below).

### Deleting a user

`delete` removes the user, with the passkeys, the password and authenticator pair, sessions, authorization codes, refresh tokens, enrollment and reset links, group memberships and external identities that depend on it. The audit trail is kept: audit events that named the user stay in the log. The last usable administrator cannot be deleted (409). Later commands that name the deleted user fail: by user ID the server answers 404, and by username the CLI reports that no user has the name.

### Where a disable takes effect

Two different checks apply, and the difference matters for relying parties:

- **Immediately, at the server's own endpoints.** A disabled user cannot start or complete a browser sign-in, get or use an enrollment or reset link, change the account, create or redeem an authorization code, or refresh. The server's admin API, its user info endpoint and its introspection endpoint check the user's current state on every call, so an access token the user already holds is refused there at once.
- **Offline, at a relying party that verifies the token itself.** An access token and an ID token are signed JWTs that last 10 minutes. A relying party that checks only the signature and the expiry keeps accepting them until they expire, and that check does not consult the database. The disable therefore cannot revoke them early. The generation rule above applies only to the server's own endpoints, which is why the server refuses at once while an offline check does not.

A deletion follows the same split. The server's own endpoints refuse a deleted user's access token at once, because the user no longer exists, while an offline check accepts an access or ID token until it expires.

Removing a user from a group is different. The user info response reports the user's current groups at once. The admin API refuses at once when the removal takes the user out of `hatid-admins`, because it checks current membership. Other group changes do not change admin access. A relying party that reads the `groups` claim from an ID token it verifies offline keeps the old claim until that token expires.

## Groups and administrators

Administrators are the members of the built-in `hatid-admins` group. Membership is the only source of administrator rights. A new user is not an administrator until an administrator adds the user to that group. The built-in group cannot be renamed (409) or deleted (409), and its name cannot be given to another group (422).

```
hatid group list
hatid group add <name>
hatid group show <group name or group ID>
hatid group update <group name or group ID> --name <NEW NAME>
hatid group delete <group name or group ID>
hatid group members <group name or group ID>
hatid group add-member <group> <username or user ID>
hatid group remove-member <group> <username or user ID>
```

A group is named by its name, or by its ID when no group has that name. `--group-name <name>` and `--group-id <group ID>` name one kind each. A positional argument that is one group's name and another group's ID is refused, so it never picks the wrong group.

In `add-member` and `remove-member` the first positional argument is the group. So when you name the group with `--group-name` or `--group-id`, the user must be named with `--username` or `--id`:

```
hatid group add-member --group-name Engineering --username carol
hatid group remove-member --group-id <group ID> --id <user ID>
hatid group add-member Engineering carol
```

- **Names.** A group name is 1 to 64 characters, with no control characters and no leading or trailing whitespace. It must be unique within the tenant. A name the rules refuse is 422, and a name another group holds is 409.
- **Rename.** `update` keeps the group's ID and its members. Only the name changes.
- **Delete.** `delete` removes the group and its memberships. The users are kept.
- **Membership.** `add-member` and `remove-member` report whether the call changed anything, as the server reports it. Adding a member who already belongs, or removing one who does not, changes nothing and says so.
- **The last usable administrator.** Removing the last usable administrator from `hatid-admins` is refused with 409, and so is deleting or disabling that user. Usable means the definition above: a member of the built-in group, enabled, and holding a passkey or a password and authenticator pair. An administrator with no usable factor does not count, so it cannot take over from the last usable one.
- **Recovery.** If the usable administrators have all lost every factor, the recovery setup link in "Recovering the first administrator" creates a new one. The last usable administrator cannot be removed, disabled or deleted through these commands, so the setup link is the way back.

### What group changes take effect

The `groups` claim is written only when the token's scope includes `groups`. It goes into the ID token, which also needs `openid`, when the token is issued or refreshed. It goes into the user info response, which reads the user's current groups at each call. The access token has no `groups` claim.

A user removed from `hatid-admins` therefore sees the change in the user info response at once. The user info endpoint keeps answering that user, as long as the user is enabled and the token is at the current generation, because it does not require administrator rights. A relying party that reads the `groups` claim from an ID token it verifies offline keeps the old claim until that token expires, which is at most 10 minutes.

The admin API does not read the claim. On each call it checks that the access token carries `hatid:admin`, that the user is enabled and the token's generation is current, and that the user is a current member of `hatid-admins`. So an administrator removed from `hatid-admins` is refused by the admin API at once, even with an access token that still carries the administrator scope.

### Scope of this release

A client that requires consent shows its users a consent page on each authorization; see Consent under Registering applications. Tokens verified offline cannot be revoked before they expire; see Lifetimes of tokens.

## Registering applications

An administrator registers the OAuth applications that sign in through hatid with `hatid app`. hatid generates each application's client ID, and the ID is the only way to name an application. The name is a label, so two applications may share one.

```sh
hatid app add <name> [--type confidential|public] --redirect <URI> [--redirect <URI>]... [--grant <GRANT>]... [--scope <SCOPE>]... [--require-consent] [--id-token-alg ES256|RS256] [--post-logout-redirect <URI>]...
hatid app add <name> --resource-only
hatid app add <name> --target <ID> --scope <SCOPE>
hatid app list
hatid app show <client ID>
hatid app update <client ID> [--name <NAME>] [--redirect <URI>]... [--grant <GRANT>]... [--scope <SCOPE>]... [--skip-consent | --require-consent] [--id-token-alg ES256|RS256] ([--post-logout-redirect <URI>]... | [--clear-post-logout-redirects])
hatid app delete <client ID>
hatid app rotate-secret <client ID>
```

Every command accepts `--json` before `app`, for example `hatid --json app list`. Exit codes are 0 for success, 1 when the server refuses the request (the error names the HTTP status: 404 for an unknown application, 409 for a change that is not allowed, 422 for a value that fails validation), and 2 for a usage error, which is caught before any request, and when no sign-in is stored. `hatid app update` requires at least one change flag, so an update that names none is a usage error (exit 2).

For example, to register a confidential application, which is the default type:

```sh
hatid app add "Expense tool" --redirect https://expenses.example.test/callback
```

For a resource or machine caller, use `hatid app add <name> --resource-only` or `hatid app add <name> --target <ID> --scope <SCOPE>`. Repeat `--scope` for a caller. Neither form accepts `--grant`.

The command prints the client ID and the client secret. The secret is shown once. hatid stores only a hash of it, so copy it at once.

### Choosing the type

- **`confidential`** (the default) has one client secret. The application authenticates at `/token` with it. `hatid app rotate-secret` replaces the secret. The new secret is printed once, and the old one stops working when the rotation is committed. A refresh token that was issued before the rotation still works, when the new secret is presented.
- **`public`** has no secret, so the command prints none. Every authorization request from a public application must use PKCE with the `S256` method. Use `--type public` for a native or browser application that cannot keep a secret.

The type is fixed. To change it, delete the application and register it again.

### Redirect URIs

Each `--redirect` is one exact URI, and a repeated flag adds another. At least one is required for a human application. Resource and machine registrations use an empty redirect array. A requested redirect must match a registered one as a string.

- The URI must be in canonical form: a lower-case scheme and host, no default port, no `.` or `..` segments, and an explicit path. Write the root as `https://app.example.test/`. The server stores the text you give and redirects to it unchanged.
- `https` is accepted with any host.
- `http` is accepted only for the loopback hosts `127.0.0.1` and `[::1]`, and only as a numeric address. `localhost` and other spellings are refused.
- A loopback registration without a port, such as `http://127.0.0.1/callback`, accepts any port at sign-in. A registration with a port accepts only that port.
- A fragment, user information (`user@`), a wildcard, port 0, a space or a control character, an empty or duplicate entry, and any other scheme are refused.

### Post-logout redirect URIs

`--post-logout-redirect` registers the URIs that the browser may be sent back to after logout. Repeat the flag for each one. The rules are the same as for `--redirect`, and the matching is exact: a registered URI matches only as written, with no port wildcard and no loopback port matching. The list is separate from the sign-in redirects, so a sign-in redirect is never a post-logout target by accident. An application registered without the flag has no post-logout URI, so it cannot redirect after logout until one is configured.

When `update` names `--post-logout-redirect`, the list replaces the whole list, as with `--redirect`. `--clear-post-logout-redirects` removes every entry and cannot be combined with `--post-logout-redirect`. An update that names neither flag keeps the list. `hatid app show` prints the list under `Post-logout redirect URIs:`, and `hatid app list` shows it in its own column. The built-in `hatid-cli` has none.

### Grants and scopes

See [V1 API audiences](docs/api-audiences.md) for the machine-to-API contract. See [human scopes and claims](docs/claims.md) for disclosure and refresh behavior.

**Upgrade:** Relying parties that need `preferred_username` must register and request `profile` and obtain a new authorization. Newly issued ID tokens no longer include it for `openid` alone. See the [migration details](docs/claims.md#upgrade-and-relying-parties).

- `--grant` takes `authorization_code`, `refresh_token`, or the device grant `urn:ietf:params:oauth:grant-type:device_code`. For human applications, omission selects the first two. The device grant is never a default: name it to allow it, and see [Signing in without a browser](#signing-in-without-a-browser). Machine callers use the implied `client_credentials` grant.
- `--scope` takes one scope name. For human applications, omission selects the standard scopes `openid`, `profile`, `email`, `groups` and `offline_access`.
- `hatid:admin` is never granted by default. Name it with `--scope hatid:admin` to allow it. Even then, a user receives the scope only when that user is an administrator.
- An empty, duplicate or unknown value is refused with 422. The refusal lists every problem at once.

When `update` names a list flag, the list replaces the whole list. For example, `hatid app update <client ID> --redirect https://a.example.test/cb` leaves the application with that one redirect. Give every URI you want to keep.

### ID token algorithm

Each human application has an ID token algorithm, `ES256` or `RS256`. It signs the ID tokens that the authorization code, refresh and device grants issue to that application. Access tokens are always ES256, whatever the application selects. Discovery lists both values in `id_token_signing_alg_values_supported`.

- The value is case-sensitive. Any other value is refused with 422, as other invalid application fields are.
- `hatid app add <name> --redirect <URI> --id-token-alg RS256` sets the algorithm when the application is created, and `hatid app update <client ID> --id-token-alg RS256` changes it. An application that does not name it gets `ES256`, and so does every application that existed before this version. An update that does not name it keeps the current algorithm.
- `hatid app show` and `hatid app list` print the value.
- A change applies to the next ID token, and tokens issued earlier keep their algorithm. Change the relying party at the same time. The next sign-in produces an ID token with the new algorithm, and a relying party that accepts only the old one refuses it.
- Machine-only and resource-only applications have no choice. The field is refused on them with 422, including the value `ES256` and an update that repeats the current value.
- On `hatid app add`, `--id-token-alg` cannot be combined with `--target` or `--resource-only`. The command refuses the combination.
- The built-in `hatid-cli` application stays `ES256`. Every change to it is refused with 409, as the [built-in client](#updating-deleting-and-the-built-in-client) rules describe.

### Consent

For human applications, `skip_consent` is `true` by default, because a registered application is first-party (design §5.4), and such an application skips the consent page. `--require-consent` stores `false`. An application that requires consent shows the signed-in user a consent page on each authorization. The page names the application and lists the permissions it would get. The user chooses:

- **Allow** issues the code and sends the browser to the application's redirect URI with the `state` the application sent.
- **Deny** sends the browser to the same redirect URI with `error=access_denied` and the same `state`. No code is issued.

A consent request is one-shot and bound to the session that opened it. Its pending state, including the `state`, `nonce` and PKCE challenge, stays on the server. The browser sees only an opaque ID in the consent path. The request expires five minutes after it is made. The first successful decision, Allow or Deny, ends it, so a repeated decision gets no code and no redirect. If the session ends, is revoked or changes before the decision, the request is refused with a local page and no redirect, and the application must start the sign-in again. Nothing is remembered: an approval is not stored, so the next authorization asks again. A consent decision is not written to the audit log in this release.

Allow and Deny are checked differently:

- **Allow** is accepted only if the request still matches the current state. The granted scopes are recomputed from the application's current registration and the user's current administrator membership, and they must equal the scopes shown on the page. The consent setting must be unchanged, the redirect URI and grant must still be registered, and the sign-in must still satisfy `max_age`. Otherwise the request is refused with a local page and no redirect.
- **Deny** is accepted as long as the session is still live and bound to the request, and the redirect URI is still registered with a canonical origin. A change to the grant, scopes, consent setting, administrator membership or `max_age` does not block a denial, because a denial issues no code and grants nothing.

A consent request needs a redirect URI with a canonical origin, which is HTTPS, or HTTP on a numeric loopback address. Any other redirect gets a local error page and no redirect. A failure to store the request is a local `500` page, also with no redirect. The consent page is served with `Cache-Control: no-store`. Its form always posts to this server's own consent endpoint. The page's Content Security Policy allows the canonical origin of the redirect URI only, so the browser can follow the redirect after the decision. It does not allow the form to post to any other origin.

The `prompt` and `max_age` parameters of `/authorize` behave as follows:

- `prompt=none` never shows a sign-in page or a consent page for a valid, trusted request. Without a live session that satisfies `max_age`, it answers `login_required`. For an application that requires consent, it answers `consent_required`. Both go to the redirect URI with the `state`. A request that cannot be routed safely, such as an unknown client or an unregistered or non-canonical redirect, still gets a local error page. `prompt=none` cannot be combined with another prompt value, and doing so is `invalid_request`.
- `prompt=login` requires a fresh sign-in even when a session exists, and that sign-in completes the request.
- `prompt=consent` shows the consent page even to an application that skips it. `prompt=login consent` signs in once and then shows the consent page.
- `max_age` works as before. A session older than `max_age` seconds signs in again, and `max_age=0` always requires a fresh sign-in.
- Other `prompt` values are ignored.

**Rolling upgrade.** `prompt=login`, `prompt=consent` and their combinations are reliable only when every replica that shares the database runs this version. A replica from before this version ignores both values. It reuses a live session for `prompt=login`, and it can issue a code directly to an application that skips consent, even when the request carried `prompt=consent`. Finish the upgrade on every replica before you rely on these prompts. Mixed versions do not support them. Across versions, use what both sides honor: `max_age=0` forces a fresh sign-in on old and new replicas alike. An application that needs an interactive consent page should set `skip_consent=false`, which an old replica refuses with `consent_required` and does not turn into a code.

Change consent back with `hatid app update <client ID> --skip-consent`. Given alone, `--skip-consent` or `--require-consent` changes only the consent setting.

### Updating, deleting and the built-in client

`hatid app update` changes only the fields that its flags name. Every other field is kept, so an update that renames an application keeps its redirects, grants, scopes and consent setting.

`hatid app delete` removes the application with its authorization codes and refresh tokens. From that moment, a new sign-in, a code exchange, or a refresh with that application is refused. The deletion does not revoke the access and ID tokens it already issued. The user info and admin endpoints do not check the application, so an access token stays valid there until it expires. Deleted client credentials yield 401 at `/introspect`, and no other caller may inspect its human tokens. For machine access, the surviving issuer or exact target can still ask after the other is deleted, and it receives HTTP 200 with `active` set to false. An ID token is checked only offline until it expires, and `/introspect` never reports one as active. Access and ID tokens last at most 10 minutes.

The built-in `hatid-cli` application, which the command-line client uses to sign in, is shown by `hatid app show hatid-cli` and listed by `hatid app list`. It cannot be updated, rotated or deleted, and each of those commands is refused with 409.

### Secrets in the output

A client secret appears in exactly two places: the output of `hatid app add` for a confidential application, and the output of `hatid app rotate-secret`. The text output and the `--json` output both show it there, once. No other command prints a secret or a hash, and the responses that carry a secret are not cached. `list`, `show`, `update` and `delete` never print one. An audit event never holds one either.

### Lifetimes of tokens

An authorization code lasts 60 seconds and works once. An access token and an ID token last 10 minutes. A refresh token lasts 30 days, and each refresh issues a new one. Access tokens are always signed with ES256. An ID token uses its application's [ID token algorithm](#id-token-algorithm).

`expires_in` in a token response is the access token's remaining lifetime in whole seconds, from 1 to 600. It is measured after the last database wait before the response is built, so a slow database shortens it. This applies to access tokens issued through the authorization code, refresh token, device code and client credentials grants. Refresh tokens are opaque and do not expire after 600 seconds. The `exp` claim of an access token stays 600 seconds after `iat` in every case.

Authorization codes and refresh tokens are opaque, and the server checks them against the database. A change made in the admin takes effect at the next use. A deleted application ends its codes and refresh tokens. A grant type removed from an application is refused at the next code exchange or refresh, and a scope removed from it is refused at the next refresh. At `/introspect`, such a refresh token is inactive, and it becomes active again when the grant or scope is restored. A disabled or deleted user's codes and refresh tokens end at once. A rotated secret does not end a refresh token that was issued before the rotation, as the application section explains.

Access tokens are signed JWTs. The server's own admin API, user info endpoint and `/introspect` check a human access token against the database on each call. The subject must exist and be enabled, and the token's access generation must equal the user's current one. The admin API also requires the `hatid:admin` scope and current `hatid-admins` membership. So a deleted or disabled user's access token is refused there at once. At the admin API, an administrator's token is also refused after the administrator leaves `hatid-admins`, but `/introspect` does not check membership. Changing or deleting an application does not revoke its access tokens at the admin API or the user info endpoint, and neither does rotating its secret. `/introspect` answers 401 to a deleted application's credentials, as described under [updating, deleting and the built-in client](#updating-deleting-and-the-built-in-client). The admin API and the user info response follow current group membership, not the membership at the time of issue.

`/introspect` never reports an ID token as active. Offline, a relying party checks its signature and expiry, and the token keeps its claims until it expires. Logout reads an ID token as `id_token_hint`, which is a separate use, described under [ending the browser session](#ending-the-browser-session-end_session). A relying party that verifies an access or ID token itself keeps accepting it until its 10-minute expiry. hatid does not revoke such tokens before they expire.

## Ending browser sessions

An administrator lists and ends a user's browser sessions with `hatid session`. Each command names the user the way `hatid user show` does: a username or user ID as a positional argument, or with `--username <name>` or `--id <user ID>`. A positional argument that is one user's username and another user's ID is refused as ambiguous.

```sh
hatid session list <username or user ID>
hatid session revoke <username or user ID> <session ID>
hatid session revoke --username <name> <session ID>
hatid session revoke --id <user ID> <session ID>
hatid session revoke-all <username or user ID>
```

`list` shows the sessions that are not ended, with each public session ID, when it began and ends, and its status. `active` means the session is unexpired. `expired (linked grant remains live)` means it has expired but still holds an authorization code or refresh token that has not been used up or ended. An ended session is not listed. With `--username` or `--id`, `revoke` takes the session ID as its only argument.

`revoke` ends one session. It spends the session's unused codes, revokes its linked refresh tokens, and refuses the access tokens minted in that session. Ending a session that has already ended changes nothing, and the output says so. A single-session `revoke` writes an audit event only when it newly ends the session; an already-ended session writes none. `revoke-all` ends every session of the user, spends all unused codes, revokes every current refresh token of the user, and advances the user's access generation. It is audited on every call, and it succeeds even when the user has no live session. The last usable administrator may be ended this way.

Token policy, by command:

- `revoke` of one session: access tokens minted in that session are refused by the admin API, the user info endpoint and `/introspect`, at once. Access tokens of the user's other sessions, and access tokens with no session link, keep working there until they expire. Refresh tokens that are linked to that session end; refresh tokens with no session link are not affected.
- `revoke-all`: every access token of the user is refused by the admin API, the user info endpoint and `/introspect`, at once, because the generation advances. This includes the stored sign-in of an administrator who revokes their own sessions, whose next command exits 1 with the 401 refusal. Sign in again to continue.
- Under both commands, an access token or ID token that a relying party verifies offline by signature and expiry stays valid until it expires.
- A fresh sign-in works after a revoke, so the user can sign in again at once.
- A token from a [device sign-in](#signing-in-without-a-browser) is linked to the browser session that approved it. `revoke` of that session, or `revoke-all`, ends that token under the rules above.

Every session command accepts `--json` before `session`. The JSON for `list` is the session list, with keys `id`, `created_at`, `expires_at`, `active` and `current`. No cookie value, token or hash is printed. The human line for `revoke` names the session by its public ID and gives the counts; the human line for `revoke-all` gives the counts and the offline caveat. Neither names the user, by username or by user ID.

## Revoking tokens and ending a relying party's logout

The discovery document at `/.well-known/openid-configuration` advertises three endpoints for applications: `/revoke`, `/end_session` and `/introspect`.

### Revoking a token (`/revoke`)

`POST /revoke` follows RFC 7009. The client authenticates as it does at `/token`: HTTP Basic, the form fields, or no secret for a public client. The token is then revoked by its kind:

- A signed access token for this client ends that one token, by its `jti`. Its refresh family keeps working.
- Any other token is treated as a refresh token. Its whole family ends: the current token, the tokens it was rotated to, and every access token the family issued.

A well-formed, authenticated token request gets `200` with an empty body, whatever became of the token: unknown, expired, already ended, an ID token, or another client's. That answer reveals nothing about the token. Other answers: `400` for a malformed request, `413` for an oversized body, `405` for a method other than `POST`, `401` for failed client authentication, and `500` for a storage failure. The `token_type_hint` parameter is ignored. Responses are `no-store`.

### Inspecting a token (`/introspect`)

`POST /introspect` follows RFC 7662. An application calls it to learn whether a token is usable now. The caller authenticates as it does at `/token`, with HTTP Basic or the form fields. A public client, including the built-in `hatid-cli`, cannot use it. The request is form-encoded, like `/revoke`, and is limited to 8 KiB. `token` is required. A repeated `token`, `client_id` or `client_secret` is refused. Unknown fields and `token_type_hint` are ignored.

The caller and the token are judged separately. The address gate and form parsing run first, so a throttled or malformed request gets 429 or 400 whatever its token. Then the caller authenticates: an unknown, public or otherwise unauthenticated caller gets 401 before any token is examined. Only then is the token checked, in one snapshot that also rechecks the caller. The full decision table and the rules behind it are in [V1 introspection and lifecycle](docs/api-audiences.md#v1-introspection-and-lifecycle). In brief:

- A refresh token is active only if `/token` would accept it now. Restoring a removed grant or scope makes it active again.
- A human access token stays active while its user, generation and session are valid. It stays active even after its application loses a scope or grant, or its user leaves `hatid-admins`, because `active` reports token state and not authority. The admin API still checks membership.
- A machine access token needs its issuing client's current machine shape and an eligible target, and the issuer's secret rotation does not affect it.

| Condition | Answer |
| --- | --- |
| Not `POST` | 405 `invalid_request`, with `Allow: POST` |
| Wrong content type, a repeated `token`, `client_id` or `client_secret`, or a Basic secret and a form secret together | 400 `invalid_request` |
| Body over 8 KiB | 413 `invalid_request` |
| Unknown, deleted, wrong-secret, rotated-secret, missing-credential or public caller | 401 `invalid_client`. `WWW-Authenticate: Basic` is sent only when Basic was attempted, as RFC 6749 §5.2 describes. |
| Authenticated confidential caller, with `token` missing or empty | 400 `invalid_request` |
| Rate limited | 429 `temporarily_unavailable`, with `Retry-After` (see [Rate limits](#rate-limits)) |
| Store failure at any step | 500 `server_error`. The answer is never `active: false`. |
| Any other token, for this caller | 200 with exactly `{"active":false}` |
| Active for this caller | 200 with the fields below |

A 401 says nothing about the token, because no token is examined before the caller authenticates. Every answer carries `Cache-Control: no-store`. The active fields are:

- **Human or machine access token:** `active`, `iss`, `sub`, `aud`, `client_id`, `scope`, `token_type` (always `Bearer`), `iat` and `exp`.
- **Refresh token:** `active`, `iss`, `sub`, `client_id`, `scope` and `exp`. A refresh answer has no `aud` or `token_type`.

The answer omits `jti`, `username`, `sid`, `grant`, `access_generation` and all profile, email and group data. An ID token, a forged, malformed, expired, unknown or rotated token, and a token of another client all get the same `{"active":false}` body. A machine token is active for its owner and for its exact audience, B, and for no other client. Inspecting a rotated refresh token is not a replay: its successor stays active, and the family is not ended. Introspection writes no audit event and changes no state, apart from the rate-limit charges.

**Consumer rules.** Treat any HTTP error, including 401, 429 and 500, as "not verified", never as inactive. Accept a token only when `active` is `true`, `token_type` is `Bearer`, `aud` is the API's own identifier and `scope` covers what the call needs. A refresh answer fails the `token_type` and `aud` checks, so a refresh token is never accepted as an API bearer token, whatever `token_type_hint` was sent. Caching an active answer delays revocation for as long as the cache keeps it, so keep the cache short and never beyond the token's `exp`.

`/introspect` shares the token-address bucket and the caller's client bucket with `/token`, `/revoke` and `/device_authorization`. With the defaults, that is 120 requests per client and 300 per client address in each 15-minute window. A busy API that introspects through one client can use up its 120, and then that client's requests to `/token`, `/revoke`, `/device_authorization` and `/introspect` are refused until the window ends.

Clients behind the same IP address share its limit. Size `rate_limit_token_ip` for their combined traffic and leave room for revocation. If introspection uses up that budget, another client’s `/revoke` can return `429` and leave the remote refresh family unchanged. `hatid logout` still removes the local sign-in and reports that revocation was unconfirmed (`remote_revocation` is `unconfirmed` in JSON). An administrator can [end the affected session](#ending-browser-sessions) separately.

The discovery document advertises `introspection_endpoint` as `{issuer}/introspect`. Its `introspection_endpoint_auth_methods_supported` are `client_secret_basic` and `client_secret_post`. It does not advertise `none`, so a public client cannot introspect.

**Upgrade.** Advertise and use `/introspect` only once every replica serves it. A reverse proxy in front of hatid must forward `/introspect` as it forwards `/token`. Rust code that builds the `Discovery` type of the `hatid` crate with a struct literal must supply the two new fields. A client that reads discovery must treat a document without `introspection_endpoint` as having no introspection endpoint.

### Ending the browser session (`/end_session`)

`GET` and `POST` `/end_session` follow OpenID Connect RP-Initiated Logout 1.0.

- A `GET` ends the browser's session at once only when its `id_token_hint` is an ID token this server signed, names that very session by its `sid`, and matches the live session in the browser's cookie by subject and `auth_time`, with `aud` set to the client that asks. An ID token with no `sid` never does this.
- Any other `GET`, and every `POST`, first asks the user on a confirmation page. A `POST` never ends a session by itself. A `POST` from another site does not see the browser's cookie, so it cannot end the session before the user confirms.
- A `GET` with no live session in the browser shows the local signed-out page and redirects nowhere.
- A redirect goes only to a post-logout redirect URI that the client registered exactly (see Post-logout redirect URIs). `state` is added once. The registration is read again when the redirect is built, so a URI removed in the meantime gets the signed-out page instead.
- Ending a session here follows the same token policy as `hatid session revoke`, above. Logout is not subject to the last-administrator rule.
- The raw `id_token_hint` is never stored, echoed, logged or audited.

## Managing sign-in factors on the account page

A signed-in user manages their own sign-in factors at `/account` on the issuer, for example <http://localhost:8080/account>. The page lists each passkey's name and when it was added or last used. It also lets the user add a passkey and remove one. It shows whether a password and authenticator pair is set, and lets the user set, replace or remove that pair. See [Passwords and authenticator apps](#passwords-and-authenticator-apps).

- Adding, removing and setting a factor need a recent sign-in: the session must have begun within the last 5 minutes, checked when the change starts and again when it is saved. Otherwise the page hides the change controls and offers **Sign in again**.
- The last usable factor cannot be removed, including when a removal races a reset.
- Each add, removal, pair change and reset is audited. No audit event holds a credential, a password, a code or a token.

## Recovering the first administrator

If the only administrator has lost every factor, an operator on the server host creates a recovery setup link. It works while an administrator exists, and it lasts one hour:

```sh
docker compose -f deploy/compose/docker-compose.yml exec hatid /usr/local/bin/hatid-server setup-link
```

Open the printed link in a browser. It creates a new administrator account, with the username you choose and a new passkey. The existing administrator account is not changed.

To replace the sign-in factors of an existing administrator instead, sign in as another administrator with `hatid login --server https://id.example.test` and run `hatid user reset <username>`. The reset replaces that account's passkeys and any password and authenticator pair, and keeps the account, its administrator membership and its data. An account with no factor stored cannot be reset, so it gets `hatid user enroll` instead.

Run `hatid-server setup-link` only where you control the server's data. Anyone who can run it can create an administrator.

## Signing keys

Access tokens are signed with ES256. An ID token is signed with its application's [ID token algorithm](#id-token-algorithm). Keys are stored in the database. Each sign, verify and `/jwks` request reads the current keys, so a rotation reaches every running replica on its next request, with no restart.

Replace every replica before anyone selects RS256 for an application or rotates a key. The [operator guide](deploy/compose/README.md#upgrading-to-the-signing-key-lifecycle) gives the upgrade steps, and its [restore section](deploy/compose/README.md#keys-in-a-restored-backup) covers a backup taken before a rotation.

### Keys and statuses

Each algorithm has its own keys. The first start creates one ES256 key and one RS256 key for the default tenant, and both sign at once. A database from the previous version gains its RS256 key at the first start of this version. Each new key has a `key.create` audit event in the same transaction as the key. The event holds only the key's public ID and algorithm, never key material. A start that finds a key without an end time for an algorithm creates no key and writes no event for it. If the event cannot be stored, the key is not stored either, and the start fails. Fix the cause and start again.

Run `hatid key list` to see every key. Each key has one status.

| Status | Signs | In `/jwks` | Verifies `id_token_hint` values | Meaning |
| --- | --- | --- | --- | --- |
| `pending` | no | yes | yes | Waits to sign. It is published before its signing starts. |
| `signing` | yes | yes | yes | The one key of its algorithm that signs new tokens. |
| `published` | no | yes | yes | Has stopped signing. It still verifies the tokens it signed. |
| `logout_only` | no | no | yes | Verifies logout hints only, until its hint window ends. |
| `retired` | no | no | no | Verifies nothing. |

The list shows `created`, `signs from`, `signs until` and `published until`. Three times mark the end of a key. Each means something different.

- `signs until` is the database's `retired_at`. Signing stops then. It is empty while the key has no end time.
- `published until` is `retired_at` plus 15 minutes, when the key leaves `/jwks`. The API derives it from `retired_at`, and the database does not store it.
- The hint window ends at `retired_at` plus 14 days and 5 minutes. The list does not show it.

With `--json`, times are RFC 3339, and the fields are `kid`, `alg`, `status`, `created_at`, `activates_at`, `signing_ends_at` and `published_until`. `signing_ends_at` is the same value as `signs until`.

The admin API gives the same keys. `GET /api/v1/keys` returns every key, newest first. `POST /api/v1/keys/{kid}/rotate` rotates the key that signs now, and returns the new key and the replaced key. Both need an administrator, and both answer with `Cache-Control: no-store`. An administrator whose authority goes stale while the rotation waits for its lock, for example after being demoted or disabled, gets 403, and nothing rotates.

```sh
hatid key list
hatid key rotate <kid>
```

### Rotating keys

**By hand.** `hatid key rotate <kid>` replaces the key that signs now, so `<kid>` must name that key. Any other key is refused with 409, an unknown `kid` gets 404, and an administrator whose authority has gone stale gets 403. The new key signs from the moment of the rotation. The replaced key stops signing in the same transaction, and its private bytes are erased in that transaction too. A pending key of the same algorithm is closed without signing. The command prints the new `kid`, and one line saying that apps which cached the key set may refuse sign-ins until they fetch it again.

**On schedule.** Each algorithm rotates on its own period, set by `key_rotation_days`. The server checks every algorithm once at start and then every hour. When a key has 24 hours or less left in its period, the check adds its successor as a pending key. The successor signs at the later of the period's end and 24 hours after the locked scheduling decision. That 24 hours is a floor on the activation time, not a guarantee of notice. Publication starts only when the pending row commits, so a slow commit leaves relying parties with less than 24 hours to fetch the new key before it signs. Nothing announces a scheduled rotation to relying parties or administrators.

| TOML key | Environment variable | Default | Allowed |
| --- | --- | --- | --- |
| `key_rotation_days` | `HATID_KEY_ROTATION_DAYS` | 90 | 7 to 365 |

Rotation cannot be switched off. A changed period applies at the next check, and a key that is already past a shorter period rotates at that check. The Compose files do not forward the variable, so set it in an override file, as [Images and settings](#images-and-settings) describes.

**Concurrent rotations.** Replicas that share a database settle races in the database.

| Situation | Outcome |
| --- | --- |
| Two manual rotations of the same key | One succeeds. The other gets 409. |
| Two scheduled runs | One rotates. The other changes nothing. |
| A manual rotation, then a scheduled run | The scheduled run changes nothing. |
| A scheduled run, then a manual rotation | The manual rotation succeeds and closes the pending key without signing. |

Every outcome leaves exactly one key without an end time for each algorithm.

**Failure.** A rotation that fails at any step is rolled back completely. The current key keeps signing with no end time, and sign-in keeps working. A scheduled run tries again at its next check.

**Timing.** A replica that read its keys just before a rotation committed may sign with the replaced key for a short time afterwards. The replaced key stays in `/jwks` for 15 minutes after it stops signing. That covers the 10-minute life of its tokens, with a 5-minute margin for clock skew and relying-party leeway. Replicas that share a database need clocks within 5 minutes of each other. hatid does not detect a larger difference.

### Logout after a key retires

A key stays in `/jwks` for 15 minutes after it stops signing, which covers the 10-minute life of its tokens. Then it leaves `/jwks`. Its public copy keeps verifying `id_token_hint` values until 14 days and 5 minutes after it stopped signing. After that the key is retired, and its hints are refused.

A `GET` ends the browser session at once only when the hint names that live session by `sid`, subject and sign-in time. Sessions last 14 days from sign-in and never slide. A hint is issued after its session began, so a hint from a key that stopped signing can name a session only during the 14 days after that stop. The 5 minutes cover clock skew.

An expired hint ends the session only when it names the live session. A `GET` with an expired hint that does not name the live session gets a 400 page, and the session stays.

### Erasing private keys

When a key stops signing, its stored private bytes are erased. A manual rotation erases them in its transaction. The hourly check erases a scheduled key's bytes 5 minutes after it stopped signing, so erasure happens 5 to 65 minutes later, or later when no server runs. A scheduled erasure runs on its own, so its `key.retire` event can appear in a pass that writes no `key.rotate`. The sealed public copy stays, so an erased key still verifies its tokens and hints.

Erasure has these limits.

- **Earlier copies.** A backup, archive or replica taken before erasure still holds the sealed private bytes. Those bytes open only with the master key, so protect the master key as the [operator guide](deploy/compose/README.md#secrets-and-files) describes. hatid cannot reach these copies.
- **Database storage.** Write-ahead logs, replication streams and storage snapshots can keep old values until the database or the storage removes them.
- **Process memory.** Each replica caches unsealed key material, and each cache entry is validated against its stored row. A reused entry must match the row's sealed bytes, algorithm, public material, timestamps and tenant. The next key read drops the cached private material of a key whose row no longer holds it. Dropping it does not overwrite the memory that held it. A replica that reads no keys keeps the cached material until it reads again or stops. Every sign, verify and `/jwks` request reads keys, so on a busy replica the cached copy is held briefly. hatid does not control swap, core dumps or other operating system copies of process memory.
- **Database administrators.** Whoever administers the database can read or change rows directly, as the [audit log](#audit-log) section also notes.

### Suspected compromise

hatid has no command that revokes a key. Manual rotation stops a key from signing at once. Tokens it already signed stay valid for their normal life, which is 10 minutes for access and ID tokens, and relying parties that check signatures alone accept them until they expire. Online checks, in the admin API, UserInfo and `/introspect`, still apply the revocation rules in this README. Offline checks do not see those rules.

- **A running replica's memory.** A replica holds the unsealed private material of each key it signs with, and of a key whose erasure is still pending. A memory dump of that replica can show that plaintext without the master key. hatid drops its cached copy at the replica's next key read, and a restart ends the process. hatid does not promise that the memory which held the bytes is overwritten.
- **The database alone.** Private keys are stored sealed with the master key. A copy of the database does not give the private key of any key that still holds its bytes, and an erased key has no bytes to give.
- **The database and the master key.** Together they open the sealed private bytes of every key that still holds them, and of any erased key whose bytes survive in a backup, archive, replica or write-ahead log, as [Erasing private keys](#erasing-private-keys) lists. Treat this as a wider incident. hatid does not yet provide a way to change the master key or to revoke a key for compromise.

### Limits

- **Availability.** Every key read is a database read. When it fails, each endpoint that uses keys answers 500, and never 401, `invalid_token` or `active:false`. `/revoke` needs no key read for an issued opaque refresh token, so an authenticated client can still revoke one while keys are unreadable. Any other value, such as a signed JWT, is judged with the keys first, so while the key read fails `/revoke` answers 500 and revokes nothing. Retry it once the keys can be read. `/jwks` needs the database too, so a relying party that starts during an outage cannot fetch keys. hatid keeps no last-known-good copy.
- **One unreadable key fails every key read.** A key read opens each key the tenant still has in its windows. If any one of them cannot be opened, such as RS256 material that the master key cannot open, the whole read fails. ES256 issuance, verification and `/jwks` then fail too, even when no application selects RS256. Admin authorization fails as well, so an administrator cannot list or rotate keys through the authenticated API to repair it. Restore database access, or restore a backup that matches the master key, as [keys in a restored backup](deploy/compose/README.md#keys-in-a-restored-backup) and [secrets and files](deploy/compose/README.md#secrets-and-files) describe.
- **Relying parties.** A relying party that caches the key set for more than 24 hours and ignores unknown `kid` values fails at a scheduled rotation too. A manual rotation gives relying parties no warning. One that ignores unknown `kid` values fails until its cache expires, which is at most 5 minutes if it honors the 300-second `max-age`. A consumer must refetch `/jwks` on an unknown `kid` whatever its cache age. It retries a bounded number of times, then rejects the token, and it never accepts a token on a key it does not hold. See [API audiences](docs/api-audiences.md#signing-algorithms-and-key-rotation).
- **Hint size.** An RS256 signature adds about 256 characters to a hint. The 4 KiB limit on a logout hint is unchanged, so users in many groups reach it sooner.
- **Repeated rotations.** Each manual rotation adds a key. The key set grows until each key's windows end, and no cap limits it.

## PostgreSQL connections

hatid chooses how to secure each PostgreSQL connection from the destination sqlx will dial. sqlx resolves the URL and the environment first (`PGHOST`, `PGHOSTADDR`, `PGSSLMODE`, `PGSSLROOTCERT` and the URL's parameters), and the policy checks the result.

| Destination | Policy |
| --- | --- |
| Unix socket | Local, so TLS is not required. |
| Loopback TCP: `127.0.0.0/8`, `::1`, or a name that resolves only to loopback | Used as configured; sqlx's default is `prefer`. A name is pinned to one loopback address: the first, in resolver order, that accepts a connection. A host with only IPv6 or only IPv4 loopback works, and sqlx does not resolve the name again. |
| Any other TCP address, or a name that does not resolve | Requires TLS with `sslmode=verify-full`, which is the default when `sslmode` is unset. Both the host name and the certificate chain are verified. |

A remote server accepts these explicit `sslmode` values:

- `verify-full`: accepted.
- `verify-ca`: accepted with a warning. The chain is verified, but the host name is not.
- `require`: accepted with a warning. The traffic is encrypted, but the server is not verified, so an attacker on the network path can impersonate it.
- `disable`, `allow` and `prefer`: refused. Each can send data in cleartext.

Precedence and overrides:

- A URL parameter wins over the matching environment variable. Duplicate parameters take the last value. `ssl-mode` is the same setting as `sslmode`.
- `hostaddr` (or `PGHOSTADDR`) is the address that is dialed, so the remote rule applies to it. The host name is what TLS checks. A socket `host` (a path) wins over every TCP setting.
- An unparseable `PGSSLMODE` falls back to `prefer` in sqlx, but it still counts as an explicit setting. Against a remote server it is refused.

Custom CA: put `sslrootcert=/path/to/ca.pem` in the URL, or set `PGSSLROOTCERT`. The certificate is checked against the bundled public roots plus this CA. A host name that the certificate does not cover fails with `not valid for name`. A certificate from an unknown CA fails with `invalid peer certificate: UnknownIssuer`. A refused connection reports `insecure database connection refused` and the rule. It never shows the URL, the host or a password.

## Signing in without a browser

`hatid login --device` signs in on a machine without a browser, such as a headless server or an SSH session. It uses the device grant of RFC 8628. The command prints a link and a code. You approve the sign-in in a browser on any other device, and the command then saves it. It opens no browser on the machine and starts no local listener.

```sh
hatid --profile work login --device --server https://id.example.test
```

```text
To sign in, open this link on any device:
https://id.example.test/device
and enter this code: ABCD-EFGH
The code expires in 600 seconds.
```

The prompt goes to stderr. Stdout carries `Signed in.` once the sign-in is approved and saved. With `--json` before the command, stdout carries one JSON object with `profile` and `server`, and the prompt still goes to stderr, so a script can read stdout alone. The sign-in is saved under the profile named by `--profile`, and other profiles are not changed. `--server` is required. It must be `https://`, or `http://` on `localhost`, `127.0.0.1`, or `[::1]`.

### Approving the sign-in

Open the link in a browser, then:

1. If you are not signed in, sign in with your passkey, or with your password and the code from your authenticator app. The page then returns to the code form. It acts only on a code you type there, never on one in a link, and hatid never puts a code in a link.
2. Enter the code as the command printed it. Hyphens and spaces are ignored, and lower case is read as upper case. The look-alike letters are read as the code's alphabet reads them: `I` and `L` as `1`, and `O` as `0`. After that, the code must have eight characters.
3. Check the page. It names the application and your account, and lists the permissions the sign-in will get. Choose **Allow** to approve or **Deny** to refuse. If nothing can be approved, the page offers only **Deny**.

**Approve only a code that you started yourself, on the device you are signing into.** An approved code gives the device waiting for it a sign-in to your account. If someone else gave you the code, or you did not start a sign-in, choose Deny or close the page.

- **Administrator access.** The command line asks for administrator access, as the browser sign-in does. If your account is not an administrator, the page leaves that permission out and says so. Nothing else is left out or added: the sign-in gets exactly the permissions the page lists. Administrator commands then refuse it.
- **Timing.** Once you submit a code, the confirmation page is valid for at most five minutes, and never past the code's own expiry. If it lapses, submit the code again while the command is still waiting.
- **Results.** Allow and Deny keep the browser on a local page, and neither sends it anywhere else. The command learns the result from its next poll.
- **Other codes.** An unknown, expired or already used code gets the same page, which says the code cannot be used.

A denied code cannot be approved later. The command stops with a denial, and a new sign-in needs a new `hatid login --device --server https://id.example.test`.

### How the command waits

The command reads the server's discovery document at `/.well-known/openid-configuration`, as RFC 8628 §4 describes, and takes the device authorization endpoint from its `device_authorization_endpoint`. The document must also list `urn:ietf:params:oauth:grant-type:device_code` in `grant_types_supported`. The device endpoint and the verification address must lie under the server's origin and path, as the browser sign-in requires. If the document does not publish them, the command stops before it shows any code, with `the discovery document is invalid`.

The command then requests a code from `POST /device_authorization`. The answer carries the device code and the user code. The command shows only the user code and the link. It sends the device code only to `POST /token`, with `grant_type` set to the device grant, on each poll. The first poll comes one interval after the code is issued.

- **Interval.** The server sets 10 seconds. The first poll comes one interval after the code is issued, and the command waits one interval after each answer. A poll that arrives early while the grant is pending receives `slow_down` (RFC 8628 §3.5). An approved grant can be redeemed immediately, but clients must still wait the prescribed interval in all cases. Each `slow_down` adds 5 seconds, and the server never asks for more than 120 seconds.
- **Lifetime.** A code lasts 600 seconds. The command stops at that deadline, even if the server has not answered.
- **Network.** A request with no answer within 30 seconds is a timeout. Each timeout doubles the wait. The fourth timeout in a row stops the command.
- **Stopping answers.** `access_denied` and `expired_token` stop the command at once, and so does a `429` answer. The command does not retry.
- **Budget.** Each request is charged as described under [Rate limits](#rate-limits). The shared limit is intentional. The CLI spends one request to obtain a code, then one for each poll. Discovery is a `GET` and does not spend this budget. An approval before the first poll costs two requests. A sign-in that waits the full ten minutes makes at most 60 requests: the code request and up to 59 polls at 10-second intervals. The built-in `hatid-cli` is one OAuth client, so every command-line sign-in, and every other token request of that client, shares one `rate_limit_client` budget, 120 per 15 minutes by default. Two sign-ins that both wait the full ten minutes can consume the entire default budget, and other command-line token requests in that window are then refused with `429` until it ends. On a server where several people sign in at the same time, a higher `rate_limit_client` gives more room.

### Scopes and changes during the sign-in

The command asks for `openid`, `profile`, `email`, `groups`, `offline_access` and `hatid:admin`, which the built-in client registers. The token carries exactly the scopes that were approved, and the token response names them.

- **Session.** The approval is tied to the browser session that approved it, and to that account's access generation at approval. If the session ends, the account is disabled, or its generation changes before the command polls, the poll is refused with `access_denied`, and no token is issued.
- **Membership and registration.** The approval records the scopes the page showed. If, at poll time, the client's registered scopes and the account's administrator membership no longer produce exactly those scopes, the poll is refused with `invalid_scope`, and no token is issued. This covers an administrator who left `hatid-admins` after approving, and a non-administrator who joined it after approving. Start the sign-in again.
- **Later.** A token from a device sign-in is linked to the approving browser session, so `hatid session revoke` on that session, or `revoke-all`, ends it as it ends other tokens of that session.
- **Audit.** Approving and denying write no audit event in this release. A token issued to a poll is recorded as `token.issued`, for human token issuance.

### Applications and the device grant

The built-in `hatid-cli` has the device grant on a new install. No new application has it by default. To allow it for an application, name it with each `--grant` the application keeps, and register each scope it requests with `--scope`. `hatid app update` replaces the whole list, so repeat every grant the application keeps. Replace `example-client-id` with the client ID that `hatid app list` shows for the application:

```sh
hatid app update example-client-id --grant authorization_code --grant refresh_token --grant urn:ietf:params:oauth:grant-type:device_code
```

Another application can call `login_device` in the `hatid` crate, behind its `client` feature, or implement RFC 8628 against the same endpoints.

### Upgrading

Migration `0013` adds the device grant table at start, with the other migrations. Upgrade as the [operator guide](deploy/compose/README.md#upgrades) describes. A reverse proxy in front of hatid must forward `/device_authorization`, `/device` and `/device/decision` as it forwards `/token`.

On upgrade, the built-in `hatid-cli` gains the device grant only if its grants are still the old default, `authorization_code` and `refresh_token`. Other applications keep their grants. If the built-in client's grants were changed earlier, device sign-in is refused with `unauthorized_client`. `hatid app` cannot change the built-in client, so hatid has no command for that case.

### Output and secrets

- Failure messages are fixed text. The command never prints a server response body, an error description, a token, or a code other than the one it shows at the start. Control characters in the link and the code are escaped.
- The device code is never displayed or saved by the command. It arrives once, in the answer to the code request, and goes only to `POST /token` on each poll. The user code is shown once, on stderr. Neither code is written to `config.toml` or `tokens/`. The server stores only hashes of both codes. Only `POST /device_authorization` returns both codes to the client. In a device sign-in, `POST /token` returns tokens only in the answer to a poll that finds the sign-in approved. No other answer or error carries a code, a token or a response body, and the browser confirmation page never shows a code that was submitted to it.
- If the prompt cannot be written to stderr, the command stops before it polls, and nothing is saved.

Each outcome exits 0 when signed in and 1 otherwise. The failure is printed on stderr as `error: …`:

| Outcome | Message | Saved sign-in |
| --- | --- | --- |
| Approved | `Signed in.` on stdout | replaced for the profile |
| Denied, or the approval ended before polling | `device sign-in failed: the sign-in was denied` | kept |
| Code expired | `device sign-in failed: the device sign-in expired before it was approved` | kept |
| Refused by the server, such as `invalid_scope` | `device sign-in failed: the server refused the request (invalid_scope)` | kept |
| Rate limited | `device sign-in failed: the server is limiting requests; try again later` | kept |

## Command-line sign-in storage

The `hatid` command keeps its state in one directory: `hatid/` under the platform configuration directory (`$XDG_CONFIG_HOME` or `~/.config` on Linux, `~/Library/Application Support` on macOS). It holds `config.toml` (the server and the recorded token store of each profile, no secrets), a `tokens/` directory for file-store sign-ins, a `switch.journal` file while a sign-in change is being finished, and a `lock` file.

- **Profile names are lower case only.** A profile such as `Work` is refused with the lower-case name to use. A sign-in saved under an upper-case name is not used: sign in again as `work` with `hatid --profile work login --server <url>`. Two profiles whose names differ only by case (for example `Work` and `work`) fail closed until one of the entries is removed from `config.toml`, because they share a file on case-insensitive systems.
- **Where a sign-in is kept.** A new sign-in goes to the OS credential store when it works, otherwise to `tokens/`. The choice is recorded per profile, and later commands use the recorded store only. The keyring account is scoped to the configuration directory, so two directories under one OS account do not share entries.
- **`HATID_TOKEN_STORE=file`** makes new sign-ins use files, and reads only file sign-ins. A profile whose sign-in is in the keyring is refused under this override, and nothing is read from `tokens/` in its place. To move such a profile to files, sign in again with the override set: `HATID_TOKEN_STORE=file hatid --profile <name> login --server <url>`. The keyring sign-in is then removed.
- **Migration from earlier versions.** A sign-in stored in the keyring by an earlier version under the global account `default` is not adopted, because that account is shared by every configuration directory. Run `hatid login --server <url>` once for that profile. The old global entry is left in place; remove it with your OS keychain tool if you no longer need it. A sign-in stored in `tokens/` under the plain profile name is still read, and logout removes it.
- **Logout** (`hatid logout`) first asks the server to revoke the stored refresh token, then removes the local sign-in whatever the server answers. The revocation uses `/revoke` above, so the refresh token's whole family ends, and the access tokens that family issued are refused by the user info endpoint and the admin API. Only the selected profile is revoked. The saved server and the recorded store are kept, so `hatid login` still needs `--server`.
- **Remote status.** The output ends with one of these lines:
  - `Remote revocation: confirmed by the server.` The server answered the revocation request with `200`. That means the server accepted the request. It does not show that the token was still active.
  - `Remote revocation: not confirmed. The server may still accept the refresh token; the local sign-in was removed.` `unconfirmed` means the server was unreachable, timed out, or answered with a status other than `200`, or that the stored sign-in was refused before any request, so nothing was sent.
  - `Remote revocation: not applicable, no refresh token was stored.` No request was made.

  `hatid --json logout` prints `profile`, `signed_out` and `remote_revocation`, whose value is `confirmed`, `unconfirmed` or `not_applicable`. The exit code is 0 when the local sign-in is removed, whatever the remote status. A local failure is reported as before. A command that runs at the same moment as a logout can fail with `admin API error 401`, because the server has ended the access tokens of that refresh token's family.
- **Recovery and safety.** A sign-in change writes the new sign-in first, then names it in `config.toml` (the commit point), then removes the old one. If the process stops in between, the next `hatid` command finishes the cleanup. `switch.journal` holds profile names, store names and slot keys, never tokens. On Unix, `hatid` uses a configuration directory only when you own it and no other user can write to it (`chmod go-w` fixes the mode), and it refuses a journal that is a link or is readable by others. On Windows these owner checks are not made. Each command syncs the configuration directory and its parents to disk before it changes a sign-in, so a power loss does not lose the directory that holds it. A configuration directory that does not exist yet is made only inside a parent you can read; otherwise the command stops before it makes anything. A parent you can search but not read is skipped by that sync, because `hatid` never makes anything in it, and it is never changed. Your configuration directory itself must always sync. Windows has no directory sync, so that guarantee does not hold there.

## Audit log

Each recorded mutation in the table below writes its audit event in the same database transaction as the change. If the event cannot be stored, the change is rolled back, so the log never records a change that did not happen. Operations that the table does not list are not audited. A failed sign-in is the exception: its event is written after the refusal is decided, and a failure to store it does not change the response.

### Recorded events

| Action | When | Actor | Detail |
|---|---|---|---|
| `admin.bootstrap` | the first administrator is created during setup | the new administrator | `{"username"}` for the setup flow |
| `key.create` | a signing key is stored at start for an algorithm that has no key without an end time, including the first start | none (`-` in the table) | `{"kid", "alg"}` only, never key material |
| `key.rotate` | a signing key is rotated, by hand or on schedule | the administrator for a manual rotation, none for a scheduled one | `{"kid", "alg", "previous_kid", "trigger"}`, where `trigger` is `manual` or `scheduled` |
| `key.retire` | the private bytes of a key that stopped signing are erased | the administrator for a manual rotation, none for a scheduled erasure | `{"kid", "alg"}` |
| `issuer.change` | `hatid-server change-issuer` changes the stored issuer, one event per change | none (`-`), because the command is local | the `from` and `to` issuers and the counts of what changed, and no credential |
| `user.passkeys.retired` | a change of host deletes a user's passkeys, one event per user | the affected user, whose user ID is the actor | `passkeys`, the number of that user's passkeys the change deleted |
| `user.create`, `user.update`, `user.enable`, `user.disable`, `user.delete` | an administrator changes a user | the administrator | `user.create`: `{"user_id", "username"}`; `user.update`: `{"user_id", "fields"}`, where `fields` names the changed fields and never holds their values; the others: `{"user_id"}`. A deletion keeps the user's principal row, so earlier events still name the user |
| `user.enrollment.reissue`, `user.enrollment.complete` | an enrollment link is issued, or a sign-in factor is set up through it | the administrator, or the user | `{"user_id"}`, and a completed pair adds `"method": "password_totp"` |
| `user.reset.issue`, `user.reset.complete` | a recovery link is issued, or a reset completes | the administrator, or the user | `{"user_id"}`, and a completed pair adds `"method": "password_totp"` |
| `user.passkey.add`, `user.passkey.remove` | a user changes their own passkeys | the user | `{"user_id", "passkey_id"}`; `passkey_id` is the internal row ID, not the WebAuthn credential ID |
| `user.password.set` | a user sets or replaces a password and authenticator pair | the user | `{"user_id", "replaced"}`, where `replaced` says whether an earlier pair was replaced |
| `user.password.remove` | a user removes their password and authenticator pair | the user | `{"user_id"}` |
| `user.session.revoke`, `user.sessions.revoke_all` | a browser session or all of a user's sessions are ended | the administrator, or the user | `{"user_id", "session_id"}` for one session; `{"user_id"}` for all of them |
| `group.create`, `group.rename`, `group.delete`, `group.member.add`, `group.member.remove` | groups or their members change | the administrator | group ID, name, and user ID |
| `client.create`, `client.update`, `client.secret.rotate`, `client.delete` | an application changes | the administrator | `client.create`: `{"client_id", "name", "client_type"}`; `client.update`: `{"client_id", "fields"}`, where `fields` names the changed fields; the others: `{"client_id"}`. No secret is recorded |
| `token.issued` | a human token is issued | the user | `client_id` |
| `token.reuse_detected`, `token.family_revoked`, `token.access_revoked` | a human refresh token is reused, or a human token family or access is revoked | the user | `client_id`, and the revocation's safe fields |
| `token.service_issued`, `token.access_revoked` | a machine token is issued or revoked | none | `client_id`, `target_client_id` |
| `user.signin` | a passkey sign-in, or a password and code sign-in, succeeds | the signed-in user | `{"method": "passkey"}` or `{"method": "password_totp"}`, written with the new session |
| `user.signin.failure` | an admitted sign-in attempt is refused | the owner of the presented passkey, or the account the typed username matches, or none | `{"reason": ...}` (see below) |

Key events hold the key's public ID and algorithm, and never key material. Each one is written in the same transaction as the change it records. A scheduled run that neither rotates nor erases writes no event.

### Sign-in failures

A `user.signin.failure` is written only for a finish request that the rate limiter admitted and that the server then refused. Its reason is one of these fixed labels:

- `ceremony_expired`: the sign-in ceremony is unknown, expired, already used, or of the wrong kind.
- `unknown_credential`: the presented passkey matches no account.
- `invalid_assertion`: the assertion does not verify, or the user handle cannot be read.
- `user_handle_mismatch`: the assertion names someone other than the passkey's owner.
- `rejected`: the account is disabled, or the passkey state changed before the session was stored.
- `user_unavailable`: the matched account could not be read. This is rare.
- `unknown_account`: the typed username matches no account. Password sign-in only.
- `no_password`: the account has no password and authenticator pair. Password sign-in only.
- `invalid_password`: the password is wrong. Password sign-in only.
- `invalid_code`: the password was right and the code was wrong, and the code budget still had room. Password sign-in only.
- `code_replayed`: the code was already used, or is older than a code that was. Password sign-in only.
- `code_budget_spent`: the password was right, and the 24-hour code budget was already used up. Password sign-in only.

For password sign-in, `rejected` covers a pair that changed or a disabled account. Every one of these answers the client with the same 401, so the reason appears only in the audit log.

Nothing else is recorded. Refusals that the rate limiter makes before a sign-in is checked write no event, so the rate-limit behavior is unchanged (see Rate limits). A malformed request and the start of a sign-in write no event. A server error writes no failure event. A successful sign-in is stored with its session, so a server error after the session is stored can leave a `user.signin` event for a request that returned 500. A failure event holds no username, credential ID, cookie, token, IP address, return target or query string. Known and unknown accounts get the same response, so the sign-in response does not reveal whether an account exists. The audit log is an administrator's record, and a failure event names the owner that the presented passkey resolved to.

### Reading the log with `hatid audit`

```
hatid audit [--from <TIME>] [--to <TIME>] [--action <NAME>] [--actor-id <USER ID>] [--limit <N>] [--cursor <CURSOR>] [--json]
```

- It needs an administrator's sign-in. Without one it exits 2, as the other commands do.
- `--from` is inclusive and `--to` is exclusive. Both are RFC 3339 times with any offset, such as `2026-12-01T00:00:00Z` or `2026-12-01T01:00:00+01:00`, with whole microseconds at most. Both are UTC years 0000 to 9999. `--from` must not be after `--to`.
- `--action` matches the action name exactly, such as `user.signin`.
- `--actor-id` takes a user's ID. A username is not accepted, so the command cannot pick the wrong account. An event whose actor was deleted still matches by that ID.
- `--limit` is the events per page, from 1 to 200. The default is 50.
- Filters combine with AND. Results are oldest first, ordered by time and then by event ID, so events with the same time keep a fixed order.
- The text output is a table with the columns `at`, `action`, `actor` and `detail`. An event with no actor shows `-`. The detail is its compact JSON. Every field is escaped, so a control character cannot change the layout.
- When more events match, the output ends with `Next cursor: <CURSOR>`. Run the same command with `--cursor <CURSOR>` to read the next page. Keep the same filters, because the cursor marks a position in the time order and does not carry the filters. The last page has no next cursor.
- `--json` prints the page as `{"events": [...], "next_cursor": ...}`. Each event has exactly `id`, `at`, `actor_id`, `action` and `detail`. `actor_id` is `null` for an event with no user. `next_cursor` is `null` on the last page.

Exit codes: 0 when the page is read; 1 for an API refusal, such as a bad cursor (400), a non-administrator (403), or a failed request; 2 for a sign-in that is missing or a flag that is refused before anything is sent. A refused request prints the server's fixed error message, never the whole response body. Nothing printed contains a token, and a usage error never repeats the value it refused.

### Reading the log over the API

`GET /api/v1/audit` takes the same parameters, with the same names: `from`, `to`, `action`, `actor_id` (a user ID), `limit` and `cursor`. It answers `{"events": [...], "next_cursor": ...}`, with the same event fields as the JSON output. It needs a current administrator's access token. A missing or stale token gets 401, and a signed-in user who is not an administrator gets 403. A query the server cannot read gets 400, with a fixed message that never repeats the value. Every response is `Cache-Control: no-store`. The API takes no other parameter: an unknown or repeated name is a 400.

### Pagination and concurrent writes

- Pages are bounded. A page holds at most 200 events, and the server never returns an unbounded list.
- The cursor is an opaque, unsigned position: the time and event ID of the last event on the page. It is not signed, so any caller can submit any cursor, including one copied from another tenant. The tenant always comes from the server's configuration, so a cursor only selects a position among the current tenant's events and never reads another tenant's rows.
- Each page is read when it is requested. An event added after a page is read is returned by a later page if its position is after the cursor. This can happen when an event is written with a time that is later than the events already read. An event whose position is at or before the cursor is not returned by the rest of that walk. The log is not a snapshot, so a walk of several pages can miss an event that was written during the walk.

### Retention and the database boundary

- **There is no online deletion or edit.** The application has no API, command or background job that updates, deletes or truncates audit rows. The events a user sees are the ones kept.
- **The database blocks changes made through the application.** On SQLite, a trigger aborts any `UPDATE` or `DELETE` of an audit row, and any `INSERT` that would replace an existing row. On PostgreSQL, triggers abort `UPDATE` and `DELETE` of each row, and `TRUNCATE` of the table. A failed change leaves the rows as they were. Migration `0012` installs these guards, and the migration tests show that the existing rows survive the upgrade.
- **Whoever administers the database can change the log.** The database owner can drop or disable these triggers, and can change or remove rows directly. That is a deliberate boundary, so that retention, archival and correction are explicit actions by a database operator. hatid never runs such an action on its own.
- **The log only grows, so it needs capacity monitoring.** Each admitted refusal, failed sign-in and administrator change adds a row, and nothing removes one through hatid. A busy or abused deployment keeps growing the table. Operators should watch the database's size and free space, and plan retention as a privileged database action before the table becomes a capacity problem.
- **SQLite stores the audit table without a rowid.** Migration `0012` rebuilds `audit_events` as `WITHOUT ROWID` with `id` as the primary key, so no statement can address an existing event by rowid. Application code never uses a rowid, and every event ID is set. Database tools that rely on a rowid for this table will not find one.
- **Backups and archives hold the same events.** A backup keeps the events the database held when it was taken. Keep backups and any archive under the same access control as the database, because they contain every audit event.
- **This is not a tamper-evident log.** Events are not hashed, chained or signed, so a change made by someone with database administrator rights would not be detected by hatid. Protect the database and its backups accordingly.

## Service-to-service access

Confidential machine-only callers have one immutable API target and explicit allowed scopes. Human sign-in defaults are unchanged. See [V1 API audiences](docs/api-audiences.md) for registration, validation, revocation, introspection and upgrades. A resource server inspects a token at [`/introspect`](#inspecting-a-token-introspect). External SDK checks remain under [#31](https://github.com/OpenHATOS/hatid/issues/31).

## Rate limits

hatid limits the browser sign-in routes, for passkeys and for passwords with codes, and the token endpoints so that repeated guesses are refused. The counters live in the database, so every replica of the same database shares them.

### Configuration

Set the limits in the optional TOML file, passed as `hatid-server --config <path>`, or with an environment variable. An environment variable overrides the file. Each limit is a whole number from 1 to 10000. A value that is zero, negative, too large or not a number stops the server at start with a fixed message that names the setting.

| TOML key | Environment variable | Default | Charged by |
| --- | --- | --- | --- |
| `rate_limit_ip` | `HATID_RATE_LIMIT_IP` | 100 | Each browser passkey POST, each password route POST, and each `POST /device` and `POST /device/decision`, per client address |
| `rate_limit_account` | `HATID_RATE_LIMIT_ACCOUNT` | 20 | Each browser passkey POST that names an account, each password setup or account password POST, each password sign-in POST under the `password` count, and each `POST /device` and `POST /device/decision` from a signed-in session, per account |
| `rate_limit_token_ip` | `HATID_RATE_LIMIT_TOKEN_IP` | 300 | Each `POST /token`, `POST /revoke`, `POST /device_authorization` and `POST /introspect`, per client address |
| `rate_limit_client` | `HATID_RATE_LIMIT_CLIENT` | 120 | Each `POST /token`, `POST /revoke`, `POST /device_authorization` and `POST /introspect`, per OAuth client ID |

The TOML file can also set `trusted_proxies`, a list of IP addresses or CIDR ranges. The environment variable `HATID_TRUSTED_PROXIES` takes the same entries as a comma-separated list. Whitespace around an entry is ignored. A blank value trusts nothing and replaces the file list. An empty entry, or an entry that is not an address or range, stops the server at start with a fixed message that does not repeat the entry. The default is no trusted proxy.

```toml
rate_limit_ip = 100
rate_limit_account = 20
rate_limit_token_ip = 300
rate_limit_client = 120
trusted_proxies = ["10.0.0.1"]
```

### How windows count

- Each limit uses a fixed window of 15 minutes, except the code budget, which uses 24 hours. The first charge in a window starts it, and the window ends when its length has passed. A charge at or after the window end starts a new window, and its count begins again at 1.
- The client address is charged for each browser passkey ceremony POST, each password route POST (see below), each device page POST and each OAuth token, revocation, device authorization or introspection POST, including malformed and refused ones. The account and client charges apply only after the presented identity is parsed: the account once the credential, link or session user is known, the OAuth client once its ID is read. A request that fails before that point counts only against the address limit. If a device authorization form cannot be parsed, only the client address is charged, even when HTTP Basic credentials are present. A success does not reset a count. A correct code gives back only its own charge on the code budget, so it never clears a miss.
- With matching limits, each count stops at one more than its limit, so a refused attempt does not raise it further. Replicas with different configurations, for example during a staggered configuration change, can charge a bucket under different caps. A live count is never lowered by a charge: a charge under a lower cap keeps a count that is already above it, and only raises a count that is below its cap. Counts therefore only rise within a window.
- Requests that run at the same moment are counted one at a time, so exactly the limit's worth is admitted in a window.
- Replicas that share a database need synchronized clocks, because the window end is set from each replica's clock.
- Charges contend for the database writer lock on SQLite and the bucket row lock on PostgreSQL. Contention can delay requests, and a database timeout fails closed. The rate-limit store shares the available database capacity with other operations.
- The `rate_limits` table comes from migration 0011. It has no downgrade, and an older binary is not supported against the upgraded schema. Upgrade every replica before any replica restarts, using the existing migration framework.

### Which attempts are charged

- **Browser passkey routes.** The ceremony `start` and `finish` POST requests for sign-in, setup, enrollment, reset and passkey registration from the account page are charged to the client address before their bodies are read, so a malformed request counts too. Setup is charged to the address only, because no account exists yet.
- **Password routes.** `POST /signin/password`, the `start` and `finish` POSTs for password enrollment and reset, the `start` and `finish` POSTs for setting a password from the account page, and the removal form are charged to the client address before their bodies are read, as their passkey twins are. Password sign-in is charged to the `password` count for the typed username before the password is checked. That count uses the `rate_limit_account` limit and the 15-minute window, and an unknown username is charged to one of the `unknown` shards. Enrollment, reset and account set-up routes are charged to the account, as their passkey twins are. The removal form is charged to the client address only.
- **Code budget.** Each pair has a `totp` count of 20 wrong codes in 24 hours, and each set-up has 5 wrong codes that count toward the same 20 for the pair it makes. A set-up can complete after at most four of them. These limits are fixed and are not settings. A code is provisionally charged under lock, inside its transaction, before it is checked. A wrong code keeps its charge only when the transaction commits. A correct code, a failure before commit, and an interruption before commit roll the charge back. A spent count refuses the code before it is checked. A reset starts a new count, because the new pair has a new key. A wrong code that committed keeps its charge even if the response is lost afterwards, so an interrupted attempt is free only when it rolled back.
- **Account charge.** Sign-in finish is charged to the account that owns the presented credential, not to the user handle the client claims. Enrollment and reset, start and finish, are charged to the owner of the presented link. Account passkey registration, start and finish, is charged to the signed-in account. An unknown credential or link is charged to one of 256 shards, `unknown.000` to `unknown.255`, under the same threshold as a known account. A shard is chosen from the first two bytes of a SHA-256 over a fixed domain label, the flow name, a zero byte and the presented value, taken modulo 256. One value always lands in the same shard. Different values can share a shard, and each shard has its own count.
- **Token endpoints.** `POST /token`, `POST /revoke`, `POST /device_authorization` and `POST /introspect` are charged to the client address first, on every request, successful or not. The OAuth client is charged next, after its ID is read from the request and before its secret is compared or any grant, refresh token, family or device code is changed. A missing or unregistered client is charged to one of the same 256 shards. A registered and an unregistered client therefore face the same threshold. Each poll of a device sign-in is a `POST /token`, so it is charged too. A public caller of `/introspect` is charged to its client bucket before it is refused with 401.
- **Browser device pages.** `POST /device` and `POST /device/decision` are charged to the client address before their bodies are read, on every request, successful or not. A request that fails the same-origin check, or comes from a browser with no live session, is charged to the client address only, and never reaches the code lookup or the confirmation. A signed-in request is then charged to its account after the same-origin check and before its form is read, so before any code is looked up or any confirmation is consumed. `GET /device` is not charged.
- **Not charged.** Page renders, including GET reads and setup, enrollment and reset form-fallback requests. Passkey removal, the admin API, health checks, discovery, sign-out and session revocation are also uncharged.
- **`/authorize` and consent are not charged.** The built-in limiter does not count `/authorize` requests, the consent page, or its decision POST. Each valid interactive authorization that requires consent and has a live session stores one pending consent request. Requests without a live session, and requests with `prompt=none`, store no pending consent. A pending request stops being usable after five minutes. Expired rows remain until a later successful bounded cleanup, which imposes no hard cap on the number of rows. This release adds no admission limit for these routes. A deployment that needs one should apply it at the reverse proxy or edge.

### What a refusal does

A refused request gets status 429, a `Retry-After` header with the seconds to the window end, rounded up to a whole second and never below 1, and `Cache-Control: no-store`. The browser routes return `{"error":"Too many attempts. Wait before trying again."}`, including the client-address check on `POST /device` and `POST /device/decision`. After a person has signed in, a refusal of the account charge on those two device routes returns a fixed HTML page with the same status, the same `Retry-After` header and `Cache-Control: no-store`. The page names no code, account or limit. The token endpoints, including `/introspect`, return `{"error":"temporarily_unavailable","error_description":"Too many attempts. Wait before trying again."}`. The body never names the account, the client, the limit or the scope. A refusal sets no cookie. A refused password sign-in gets the same 429 response and headers. A spent code budget does not: it gets the same 401 as a wrong code, and the audit log records it as `code_budget_spent`.

A refusal spends nothing. A sign-in ceremony, enrollment or reset link, setup token, authorization code or refresh token is left unspent. If it is still valid when the window ends, it works then. If it has expired in the meantime, request a new one. A refusal does not extend or renew any of them. A refused device request spends no device code or confirmation, and does not renew the expiry of the device grant. A valid session cookie is not changed. A refused revoke leaves the token family usable on the server. `hatid logout` still removes the local sign-in when the server refuses or cannot be reached, so the remote token stays valid until it expires. If remote confirmation is needed, an administrator revokes the session.

If a charge cannot be written, the request fails closed, and nothing is spent or changed. A browser route returns status 500 with `{"error":"The server could not finish this request. Try again."}`. For the client-address check on the device routes, this is the same JSON. After sign-in, a device account charge that cannot be written returns a fixed HTML page with status 500 and `Cache-Control: no-store`. A token endpoint returns status 500 with `{"error":"server_error"}`. Both carry `Cache-Control: no-store`. A protected route that gets no peer address, which a correctly started server never does, fails before any key is made. Browser routes return plain text (`The request could not be processed.`) with status 500, and token endpoints return the `server_error` JSON response. Both carry `Cache-Control: no-store`.

### Client address and trusted proxies

The client address is the TCP peer, unless the peer is a trusted proxy. By default no proxy is trusted, so `X-Forwarded-For` is ignored and a client cannot change its budget by sending that header.

- Only when the peer is trusted is `X-Forwarded-For` read. Its entries are read from right to left. Trusted entries are skipped, and the first entry that is not trusted is the client.
- An entry on the left of that point is never parsed, so a value a client adds to the front of the header has no effect.
- If every entry is trusted, the leftmost entry is the client. If an entry the walk reaches is malformed, the peer is the client.
- A request with more than one `X-Forwarded-For` line has the header ignored, and the peer is the client. Other forwarding headers are ignored.
- IPv6 is keyed by its /64 network. An IPv4-mapped IPv6 address is keyed as its IPv4 address.
- Trust only the address of the proxy you run. Private address ranges are not trusted automatically. The proxy must set `X-Forwarded-For` itself and must not pass on a value from the client.

### What is stored

The table `rate_limits` holds one row for each scope and key, with the window end and the count. The keys are:

- `ip` and `token-ip`: a canonical client address, or the /64 of an IPv6 address.
- `account`: a canonical user ID, or `unknown.NNN`.
- `client`: `id.` followed by a 40-character hex digest of the client ID, or `unknown.NNN`.
- `password`: a canonical user ID, or `unknown.NNN`.
- `totp`: `id.` followed by a 40-character hex digest of the credential ID: the first 160 bits of a SHA-256 under a fixed domain label, so the credential ID itself is never stored.

No raw username, token, code, credential ID, client secret or token hash is stored, or appears in a log line or a response. Unknown shards store only the index.

The key count is bounded in part only:
- Unknown shards are bounded: at most 256 each for `account`, `password` and `client`.
- Known account and client keys take one row per identity.
- `ip` and `token-ip` keys take one row per observed address, or per IPv6 /64. Their number grows with the distinct sources seen in a window. A row is eligible for cleanup only after its window has ended, and it stays until a successful cleanup deletes it, so an address seen once can keep a row for longer than 15 minutes while cleanup is behind.

### Cleanup and residual risks

- Each protected request first deletes at most 100 expired rate-limit windows. It never deletes a live window. Retention is not a strict TTL: a window becomes eligible for deletion when its window end has passed, and it stays until a later successful cleanup deletes it. If the delete fails, a fixed message is logged, and the request is still checked and counted as normal. Enforcement does not depend on cleanup, so a stale row uses space but never changes a decision.
- Revocation tombstones have a separate bounded purge after successful revocation. The service implementation bounds cleanup independently for each of three revocation tables. The 100-window rate-limit bound does not apply to them.
- Each account has one budget. An attacker who presents credentials for a known account can use up its budget for the window and block that account's passkey attempts for up to 15 minutes. The address limit slows one source but does not stop a distributed attack.
- The `password` count works the same way for password sign-in only. Anyone who knows a username can block that person's password sign-in for up to 15 minutes, and passkey sign-in is not affected.
- The `totp` count is per pair. Anyone who knows the password can use up its 20 wrong codes and block password sign-in for up to 24 hours. A reset ends this, because it replaces the pair.
- Shards are shared across the flows that use them, and different values can share one. A refusal from a shard can therefore refuse an unrelated unknown request for the same window.
- Rate-limit refusals write no audit event in this release. A sign-in that the limiter admits and that then fails is recorded as `user.signin.failure` with a fixed reason and no request data; a successful passkey or password sign-in is recorded as `user.signin`, with its method.

## Health checks and logging

`GET /healthz` answers `ok` whenever the process runs. It reads no database, so it is a liveness check only.

`GET /readyz` runs one trivial query on the live database, bounded to 2 seconds. It answers `200` with `ready`, or `503` with `not ready`, and never caches the answer. It writes nothing and charges no rate limit. A probe that fails once does not change any state, so retrying is safe.

`hatid-server healthcheck` is the probe for container health checks. It reads the same configuration as the server, connects directly to the listening address (an unspecified address such as `0.0.0.0` probes loopback), and requests `/readyz` with no proxy and no redirect. It exits 0 only for an exact `200` within 5 seconds. On any other outcome it exits 1 and prints the single line `hatid-server: readiness probe failed` to stderr. It creates no files and opens no database.

Logs go to stderr. The following settings choose what is logged. An environment variable overrides the TOML file.

| TOML key | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `log_level` | `HATID_LOG_LEVEL` | `info` | The most verbose level for hatid's own crates: `error`, `warn`, `info`, `debug` or `trace`. Every other crate, such as the database driver, the HTTP stack and the HTTP client, is capped at `warn`, whatever the level. |
| `log_format` | `HATID_LOG_FORMAT` | automatic | `text` or `json`. Unset means JSON when stderr is not a terminal, and text when it is. |

An unknown level or format stops the server at start with a fixed message that names the setting and does not repeat the value. SQL statement logging is disabled, and dependency logging is capped at `warn` to avoid verbose database and HTTP diagnostics. The first-run setup link is printed once in a box on stdout, in the same form as before; the corresponding structured warning records only that a link was issued. Process output can contain operational error details and the bootstrap credential, so restrict access to it. Metrics are not part of this release.

## Crates

- `hatid` (MIT OR Apache-2.0): shared types and an optional client library behind the `client` feature.
- `hatid-server` (AGPL-3.0-only): the identity provider server.
- `hatid-cli` (AGPL-3.0-only): the `hatid` command-line client.

## Development

You need the Rust toolchain (development tracks the stable channel in `rust-toolchain.toml`; the container build uses the preinstalled Rust 1.100.x toolchain), [just](https://github.com/casey/just), and podman or docker for the PostgreSQL tests. `just test-pg-tls` also needs `python3` (to pick free ports) and the `openssl` command-line tool (to create the test certificates); it uses `ip` when present to find a LAN address.

```sh
just check     # format check, clippy with zero warnings, tests
just test-pg   # tests against a throwaway PostgreSQL 17 container
just test-pg-tls   # tests against TLS, socket and LAN-address PostgreSQL containers
just deny      # cargo-deny: licenses, advisories, bans, sources
```

See the [OpenID Connect conformance spike](deploy/conformance/README.md) for the opt-in profile inventory and runner.

### Rehearsing a populated upgrade

On Linux, run `bash scripts/test-upgrade.sh` from a clean checkout with Git history through [the schema 0012 baseline](https://github.com/OpenHATOS/hatid/commit/ffe29ce554a4936a7c83522f0c0a8bb10048c2d4). Run `cargo fetch --locked` first to cache the dependencies for the offline baseline build. Set `HATID_TEST_POSTGRES_URL` privately to a **disposable** PostgreSQL 17 server on loopback. Use a direct database URL without query parameters or fragments and a role with `CREATEDB`. Never point it at an operator database.

The script builds both servers and requires all five checks on both backends. Ordinary workspace tests alone do not exercise the prior release. The checks cover the starting schema, upgrade and two restarts, failure during migration 0015 and retry, startup refusals, and rollback using the prior server and matching key. The test copies a stopped SQLite directory or clones an idle PostgreSQL database with `TEMPLATE`. It uses software passkeys and a database trigger to interrupt a transaction. For deployment backups and volume restores, follow the [operator guide](deploy/compose/README.md#upgrades).

## License

`hatid-server` and `hatid-cli` are licensed under AGPL-3.0-only (see `LICENSE`).
`hatid` is licensed under MIT OR Apache-2.0 (see `LICENSE-MIT` and `LICENSE-APACHE`).
The container image carries these license texts under `/usr/share/licenses/hatid/`; see [container image licenses](docs/container-image.md).
