# hatid
An SSO system: a self-hosted OpenID Connect identity provider.

## Quick start

Prerequisite: the `hatid` command-line client. Install it once from this repository with `cargo install --path crates/hatid-cli`.

Run the server in a container (podman or docker), from the repository root:

```sh
docker compose -f deploy/compose/docker-compose.yml up -d --build
docker compose -f deploy/compose/docker-compose.yml logs hatid   # wait for the setup banner, then copy its link
hatid login --server http://localhost:8080
```

1. `up` builds the image and starts hatid on <http://localhost:8080>, with SQLite in the `hatid-data` volume. The port is published on `127.0.0.1` only.
2. `logs` shows the first-run setup banner once the server is ready. If it is not there yet, run the command again. Open the setup link in the banner to register the first administrator with a passkey. The link is valid for one hour; for a new one, run `docker compose -f deploy/compose/docker-compose.yml exec hatid /usr/local/bin/hatid-server setup-link`.
3. `hatid login` signs in through the browser and saves the server for later commands. Run it after the administrator exists.

To use PostgreSQL 17 instead of SQLite, start `deploy/compose/docker-compose.postgres.yml` in place of the file above. hatid reaches that database over a Unix socket shared by the two containers, so the stack needs no TLS setting and no network path to PostgreSQL. Change its development password before the stack is reachable from anywhere else.

Notes for a real deployment:

- The default stack serves plain HTTP on loopback only. It is for local use. To reach it from other machines, put a TLS-terminating reverse proxy in front of it and set `HATID_ISSUER` to the public `https://` address. Do not publish the plain HTTP port broadly.
- `HATID_ISSUER` is the URL users type, and it must match what the browser sees. Set it to your public `https://` address. Passkeys need HTTPS everywhere except `localhost`.
- The issuer must be an origin with no path, such as `https://id.example.org`. The server serves every endpoint at the root, so it refuses to start with an issuer like `https://example.org/auth`. A reverse proxy must serve hatid at the root of its own host.
- The issuer is fixed by the first start. The first start stores the issuer in the database, for its default tenant. Every later start must use the same `HATID_ISSUER`; a start with a different issuer is refused before it writes anything, and the message shows the stored issuer. Set `HATID_ISSUER` before the first start. Changing the issuer of an existing database is not supported yet; that migration is pending (issue #27). If a start is refused, set `HATID_ISSUER` back to the stored value and restart. The first passkey still locks the issuer, which decides whether a setup link is an automatic first-setup link or a recovery link.
- To use another host port, set `HATID_PORT` and `HATID_ISSUER` together, for example `HATID_PORT=18080 HATID_ISSUER=http://localhost:18080`.
- `down` keeps the volumes. The `hatid-data` volume holds the master key that seals your data; back it up. `down -v` deletes it.

## Creating and enrolling users

An administrator creates an account with `hatid user add <username>`, with optional `--email` and `--name`. The command prints a one-time enrollment link for the new user. Give the link to that user, who opens it in a browser and registers a passkey. After that the user signs in through the normal path, and is not an administrator. `hatid --json user add` prints the same link in the JSON as `enrollment_url`.

To issue a new link for a user who has no passkey yet, run:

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

A reissued link works once and expires one hour after it is issued, like the first one. Reissuing revokes every earlier link for that user, so an earlier link stops working. A user who already has a passkey gets no link: the command reports a conflict, and the user recovers with a reset link instead (below).

Every link is a secret. Anyone who has it can register a passkey for that account until it is used or expires, so send it only to the user it names.

## Resetting a user's passkey

When a user has lost every passkey, an administrator issues a reset link. The user opens it and registers a new passkey. Registering it does not sign the user in: the user then signs in with the new passkey from the normal sign-in page. Run:

```sh
hatid user reset <username or user ID>
hatid user reset --username <username>
hatid user reset --id <user ID>
hatid --json user reset <username or user ID>
```

The selectors work as they do for `hatid user enroll`, including the refusal of an ambiguous positional argument. The command prints a `Reset link:` line. With `--json` it prints the same link as `reset_url`, with its expiry as `expires_at`.

- **Who can reset.** Only an administrator can issue a reset link. The user must already have a passkey. A user with none gets an enrollment link instead, and the command reports a conflict and issues nothing.
- **How long it lasts.** A reset link works once and expires one hour after it is issued. Reissuing revokes every earlier reset link for that user. Issuing a link removes no passkey and ends no session, so the user keeps access until the link is used.
- **What opening it does.** The recovery page asks for a new passkey. When the new passkey is registered, every passkey the user had is deleted, the new one is the only passkey, every browser session of the user ends, every refresh token and unused authorization code of the user is revoked, and the user is sent to the sign-in page. If registration fails, for example because the passkey is already registered to another account, nothing changes and the link still works.
- **Audit.** Each issued link is recorded as `user.reset.issue` with the user's ID, and the completed reset is recorded in the audit log. No audit event holds a token.

Every reset link is a secret, like an enrollment link. Send it only to the user it names.

### Token lifetimes after a reset

hatid issues access tokens and ID tokens that it does not check against the database, so a reset cannot revoke them early. Their lifetime is 10 minutes, and that is the most a token minted before a reset stays usable:

- After a reset, the user's sessions and refresh tokens end at once. The user cannot get a new access token by refreshing, and cannot sign in with the old passkey.
- An access token or ID token minted before the reset still verifies for up to 10 minutes. The user info endpoint reads the user's account, not the passkeys, so such a token still returns the profile until it expires.
- An administrator's token minted before a reset still reaches the admin API until it expires, since the admin API checks the user and the `hatid-admins` membership, not the passkeys. Revoking such tokens before they expire is tracked in issue #16.

## Managing passkeys on the account page

A signed-in user manages their own passkeys at `/account` on the issuer, for example <http://localhost:8080/account>. The page lists each passkey's name and when it was added or last used. It also lets the user add a passkey and remove one.

- Adding and removing need a recent sign-in: the session must have begun within the last 5 minutes, checked when the change starts and again when it is saved. Otherwise the page hides the change controls and offers **Sign in again**.
- The last remaining passkey cannot be removed, including when a removal races a reset.
- Each add, removal and reset is audited. No audit event holds a credential or a token.

## Recovering the first administrator

If the only administrator has lost every passkey, an operator on the server host creates a recovery setup link. It works while an administrator exists, and it lasts one hour:

```sh
docker compose -f deploy/compose/docker-compose.yml exec hatid /usr/local/bin/hatid-server setup-link
```

Open the printed link in a browser. It creates a new administrator account, with the username you choose and a new passkey. The existing administrator account is not changed.

To replace the passkeys of an existing administrator instead, sign in as another administrator with `hatid login` and run `hatid user reset <username>`. The reset replaces that account's passkeys and keeps the account, its administrator membership and its data.

Run `hatid-server setup-link` only where you control the server's data. Anyone who can run it can create an administrator.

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

## Command-line sign-in storage

The `hatid` command keeps its state in one directory: `hatid/` under the platform configuration directory (`$XDG_CONFIG_HOME` or `~/.config` on Linux, `~/Library/Application Support` on macOS). It holds `config.toml` (the server and the recorded token store of each profile, no secrets), a `tokens/` directory for file-store sign-ins, a `switch.journal` file while a sign-in change is being finished, and a `lock` file.

- **Profile names are lower case only.** A profile such as `Work` is refused with the lower-case name to use. A sign-in saved under an upper-case name is not used: sign in again as `work` with `hatid --profile work login --server <url>`. Two profiles whose names differ only by case (for example `Work` and `work`) fail closed until one of the entries is removed from `config.toml`, because they share a file on case-insensitive systems.
- **Where a sign-in is kept.** A new sign-in goes to the OS credential store when it works, otherwise to `tokens/`. The choice is recorded per profile, and later commands use the recorded store only. The keyring account is scoped to the configuration directory, so two directories under one OS account do not share entries.
- **`HATID_TOKEN_STORE=file`** makes new sign-ins use files, and reads only file sign-ins. A profile whose sign-in is in the keyring is refused under this override, and nothing is read from `tokens/` in its place. To move such a profile to files, sign in again with the override set: `HATID_TOKEN_STORE=file hatid --profile <name> login --server <url>`. The keyring sign-in is then removed.
- **Migration from earlier versions.** A sign-in stored in the keyring by an earlier version under the global account `default` is not adopted, because that account is shared by every configuration directory. Run `hatid login --server <url>` once for that profile. The old global entry is left in place; remove it with your OS keychain tool if you no longer need it. A sign-in stored in `tokens/` under the plain profile name is still read, and logout removes it.
- **Logout** removes the sign-in the configuration names. The saved server and the recorded store are kept, so `hatid login` still needs `--server`.
- **Recovery and safety.** A sign-in change writes the new sign-in first, then names it in `config.toml` (the commit point), then removes the old one. If the process stops in between, the next `hatid` command finishes the cleanup. `switch.journal` holds profile names, store names and slot keys, never tokens. On Unix, `hatid` uses a configuration directory only when you own it and no other user can write to it (`chmod go-w` fixes the mode), and it refuses a journal that is a link or is readable by others. On Windows these owner checks are not made. Each command syncs the configuration directory and its parents to disk before it changes a sign-in, so a power loss does not lose the directory that holds it. A configuration directory that does not exist yet is made only inside a parent you can read; otherwise the command stops before it makes anything. A parent you can search but not read is skipped by that sync, because `hatid` never makes anything in it, and it is never changed. Your configuration directory itself must always sync. Windows has no directory sync, so that guarantee does not hold there.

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

## License

`hatid-server` and `hatid-cli` are licensed under AGPL-3.0-only (see `LICENSE`).
`hatid` is licensed under MIT OR Apache-2.0 (see `LICENSE-MIT` and `LICENSE-APACHE`).
