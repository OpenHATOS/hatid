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

To use PostgreSQL 17 instead of SQLite, start `deploy/compose/docker-compose.postgres.yml` in place of the file above. Change its development password before the stack is reachable from anywhere else.

Notes for a real deployment:

- The default stack serves plain HTTP on loopback only. It is for local use. To reach it from other machines, put a TLS-terminating reverse proxy in front of it and set `HATID_ISSUER` to the public `https://` address. Do not publish the plain HTTP port broadly.
- `HATID_ISSUER` is the URL users type, and it must match what the browser sees. Set it to your public `https://` address. Passkeys need HTTPS everywhere except `localhost`.
- The issuer must be an origin with no path, such as `https://id.example.org`. The server serves every endpoint at the root, so it refuses to start with an issuer like `https://example.org/auth`. A reverse proxy must serve hatid at the root of its own host.
- The issuer is locked when the first passkey is registered, so set it before setup.
- To use another host port, set `HATID_PORT` and `HATID_ISSUER` together, for example `HATID_PORT=18080 HATID_ISSUER=http://localhost:18080`.
- `down` keeps the volumes. The `hatid-data` volume holds the master key that seals your data; back it up. `down -v` deletes it.

## Crates

- `hatid` (MIT OR Apache-2.0): shared types and an optional client library behind the `client` feature.
- `hatid-server` (AGPL-3.0-only): the identity provider server.
- `hatid-cli` (AGPL-3.0-only): the `hatid` command-line client.

## Development

You need the Rust toolchain (development tracks the stable channel in `rust-toolchain.toml`; the container build uses the preinstalled Rust 1.100.x toolchain), [just](https://github.com/casey/just), and podman or docker for the PostgreSQL tests.

```sh
just check     # format check, clippy with zero warnings, tests
just test-pg   # tests against a throwaway PostgreSQL 17 container
just deny      # cargo-deny: licenses, advisories, bans, sources
```

## License

`hatid-server` and `hatid-cli` are licensed under AGPL-3.0-only (see `LICENSE`).
`hatid` is licensed under MIT OR Apache-2.0 (see `LICENSE-MIT` and `LICENSE-APACHE`).
