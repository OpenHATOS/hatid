# hatid
An SSO system: a self-hosted OpenID Connect identity provider.

## Crates

- `hatid` (MIT OR Apache-2.0): shared types and an optional client library behind the `client` feature.
- `hatid-server` (AGPL-3.0-only): the identity provider server.
- `hatid-cli` (AGPL-3.0-only): the `hatid` command-line client.

## Development

You need the Rust toolchain (pinned by `rust-toolchain.toml`), [just](https://github.com/casey/just), and podman or docker for the PostgreSQL tests.

```sh
just check     # format check, clippy with zero warnings, tests
just test-pg   # tests against a throwaway PostgreSQL 17 container
just deny      # cargo-deny: licenses, advisories, bans, sources
```

## License

`hatid-server` and `hatid-cli` are licensed under AGPL-3.0-only (see `LICENSE`).
`hatid` is licensed under MIT OR Apache-2.0 (see `LICENSE-MIT` and `LICENSE-APACHE`).
