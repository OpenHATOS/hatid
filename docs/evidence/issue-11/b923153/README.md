# Issue #11 evidence at b923153 (Linux)

Commands run from a detached checkout of `b923153`, with a cleared environment: HOME, XDG_* and
DBUS_SESSION_BUS_ADDRESS point at private paths and a bus socket that does not exist, so no user
session bus or keyring is reached. Shared locked target directory, `builds.slice`.

    cargo check --workspace --all-features --all-targets --locked
    cargo clippy --workspace --all-features --all-targets --locked -- -D warnings
    cargo test -p hatid-cli --bins --all-features --locked        # 128 passed
    cargo test -p hatid --all-features --locked --lib client::store   # 26 passed

These are Linux runs only. They are not Windows evidence. Local paths are replaced with `<repo>`,
`<scratch>` and `<home>`.
