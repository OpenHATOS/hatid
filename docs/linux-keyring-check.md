# Linux Secret Service round trip

`scripts/test-linux-keyring.sh` runs the `hatid` client against a real Secret Service on Linux. It
starts a throwaway D-Bus session bus and an unlocked gnome-keyring, and runs the opt-in test
`crates/hatid-cli/tests/linux_keyring.rs` with the real `hatid` binary. The user's session bus,
keyring, HOME and XDG directories are never read or written.

## Prerequisites

| Tool | Provided by (Fedora 45, verified on the reference host) | Debian/Ubuntu package |
|---|---|---|
| `dbus-daemon` | `dbus-daemon` | `dbus-daemon` |
| `gnome-keyring-daemon` | `gnome-keyring` | `gnome-keyring` |
| `secret-tool` | `libsecret` | `libsecret-tools` |

Also needed: a Rust toolchain (`cargo` and rustup under `CARGO_HOME`/`RUSTUP_HOME`, by default
`~/.cargo` and `~/.rustup`), `base64` and `head` from coreutils, and `systemd-run` if you want the
builds slice (optional). Check the prerequisites without starting anything:

    scripts/test-linux-keyring.sh --check

## Running it

    CARGO_TARGET_DIR=/path/to/shared/target scripts/test-linux-keyring.sh [LOG_DIR]

- `LOG_DIR` defaults to `<repo>/target/linux-keyring-check`. The run log is `cargo-test.log` there.
- The script re-runs itself under `systemd-run --user --scope --slice=builds.slice` when systemd-run
  exists. Set `HATID_KEYRING_NO_SLICE=1` to run without it. The scope is only started with your
  environment; everything the test sees is set again.
- Set `HATID_KEYRING_KEEP=1` to keep the throwaway root after a run, for diagnosis. The daemons are
  stopped either way.

Exit status: `0` the round trip passed; `1` the test failed, did not report `ok`, or the password
reached a log; `2` a prerequisite or the isolated setup is missing.

## What runs

1. A private root from `mktemp -d` with `home`, `config`, `data`, `cache`, `bin` and a `run` directory
   (mode 0700). Everything runs under `env -i`.
2. A `dbus-daemon --session` on `unix:path=<root>/run/bus`.
3. A `gnome-keyring-daemon --unlock --components=secrets` on that bus. The password is 32 random bytes
   from `/dev/urandom`, piped on stdin. It is never in argv, the environment or a log.
4. `cargo test -p hatid-cli --locked --test linux_keyring` with `HATID_TEST_LINUX_KEYRING=1` and
   `HATID_TEST_KEYRING_ROOT` set. The test refuses to run unless its HOME, XDG and bus address point
   into that root, and unless the Secret Service answers the keyring probe.
5. Cleanup: the script stops only the two daemons it started (matched by pid and by its own
   `XDG_RUNTIME_DIR`), then removes its root.

## What the test proves

- `hatid login` (the real binary, a real loopback callback, a stub `xdg-open`) stores the sign-in in
  the keyring. The config records `store = "keyring"` and a slot. No token file exists, and no file
  under the throwaway root holds the access token.
- `secret-tool` (an independent client of the same bus) sees exactly one `hatid` item holding a token
  set, and no `hatid` item after `hatid logout`.
- `hatid whoami` loads the sign-in through the keyring. No CLI output carries a token.
- `KeyringStore` and the `default_store()` policy save, load and delete through the same backend,
  with the item count checked at each step and no file written.

## Coverage and limits

- Covered: the Linux Secret Service through the CLI, the client library and the store policy, with
  the SQLite-backed in-process server.
- Not covered: PostgreSQL; macOS Keychain; Windows Credential Manager (the hosted Windows job does
  not run this test); other gnome-keyring or KWallet versions.
- `secret-tool search` prints each item's secret. The test counts `[/N]` headers and never prints
  the search output.

## CI

The test is not wired into hosted CI. Without `HATID_TEST_LINUX_KEYRING=1` it prints a skip line and
passes, so the default `cargo test` is unchanged. Wiring the script into a CI job is a separate
decision.
