# Security alert triage

This records how the open CodeQL alerts from `main` at base `62ccd73` were judged, what changed in
code, and what is still for the controller to decide in the hosted scanner. Locations are given
by file and item. Line numbers are those at the base.

**Status:** no alert is resolved yet. Each entry below stays open until a hosted rescan of `main`
after merge says so. Dismissals and rule changes are made by the controller, not in code.

## Non-HTTPS URL: `rust/non-https-url`

- **Location:** `crates/hatid/src/client/admin.rs`, `AdminClient::request_to` (line 563 at base).
  This is the production request path for admin calls. It is not the shared DTO module.
- **Rule:** the URL is built with an HTTP scheme.
- **Production reachability:** every admin request goes through `request`, which builds the URL
  with `join_path`. `join_path` runs `check_base`, so a server URL must be `https`, or `http` on
  `localhost`, `127.0.0.1` or `[::1]`, with no user information, query or fragment. `request_to`
  then checks the scheme again and requires `is_loopback` for plain `http`. Any other URL is refused
  before a request exists.
- **Transport:** loopback URLs use the `direct` client, which has `no_proxy()`. Remote URLs use the
  `proxied` client. Both clients use `Policy::none()` for redirects and a 30 second timeout, so a
  redirect is an error and is never followed with credentials.
- **Change in this commit:** the `proxied` client now also sets `https_only(true)`. A future caller
  that sent plain `http` to a remote host through that client would now fail before any connection.
  The `direct` client is unchanged, so approved loopback `http` still works.
- **Tests:**
  - `client::tests::the_proxied_client_never_sends_plain_http_to_a_remote_host` (new): the proxied
    client refuses a remote `http` URL while the request is built. It makes no connection, and the
    test fails without the change.
  - `client::admin::tests::the_request_guard_refuses_remote_http_and_builds_loopback_http` (new):
    `request_to` refuses remote `http`, and builds loopback `http` with the bearer token.
  - `client::admin::tests::a_plain_http_server_is_refused_before_any_request` (existing).
  - `client::proxy_tests::proxy_environment_is_scoped_by_destination` (existing): loopback requests
    never reach a configured forward proxy, and remote HTTPS still uses it.
  - `client::revoke_tests::a_redirect_is_not_followed` (existing): a redirect target is never
    requested.
- **Disposition recommended to the controller:** the plain-`http` path is a deliberate, policy-limited
  loopback transport (RFC 8252 native-app exception). Its guard, the no-proxy client, the no-redirect
  policy and the tests above all apply to it. Recommended: dismiss as a false positive with that
  reason. Do not add a rule suppression. Do not remove loopback `http`. If the hosted rescan still
  reports the alert after this change, the same dismissal applies.

## Hard-coded cryptographic value: `rust/hard-coded-cryptographic-value`

- **Location:** `crates/hatid-server/src/crypto/master_key.rs`, `publish_new_file` (line 148 at base).
- **Rule:** a constant is used as key material.
- **Production reachability:** `publish_new_file` runs only when no master key file exists yet. It
  creates a new key, which is never a constant.
- **Analysis:** the old code zero-filled the buffer and then called `rand::fill` before any use.
  The zero value was never used as a key, and only the filled value was encoded and published. The
  alert is a false positive on the logic.
- **Change in this commit:** `let key: [u8; KEY_LEN] = rand::random();`. In `rand` 0.10.5,
  `rand::random` calls `rng().random()`, and `rand::fill` calls `Fill::fill_slice(dest, &mut rng())`.
  Both draw from the same thread-local CSPRNG, and both produce 32 bytes. The zero-filled
  intermediate no longer exists.
- **Tests:** the existing `master_key` suite, including `concurrent_creators_agree_on_one_key`,
  `master_key_persists`, `master_key_debug_redacts`, `seal_uses_fresh_nonce_and_open_rejects_tampering`,
  and the child-process creation and permission tests. All pass.
- **Disposition recommended to the controller:** if the hosted rescan still reports the alert,
  dismiss it as a false positive. The reason is that the value is random and is never a constant
  key. The test fixtures with fixed bytes are deliberate and are not production keys.

## Cleartext logging: `rust/cleartext-logging`, token-set Debug test

- **Location:** `crates/hatid/src/client/mod.rs`, test `token_set_debug_redacts_tokens` (line 317 at
  base).
- **Rule:** a secret is written to a log.
- **Production reachability:** none. The alert is in a `#[test]`. The secrets are fixture strings.
  It was still a real diagnostic defect: a failing assertion printed the fixture secret and the
  whole Debug text.
- **Change in this commit:** the failure messages are fixed text with no operands. Every assertion
  is kept, and the positive `[redacted]` and scope checks are kept.
- **Tests:** `client::tests::token_set_debug_redacts_tokens` passes.
- **Disposition:** a test-hygiene fix. Once the rescan confirms it, the alert can be closed as fixed.
  Until then, leave it open.

## Cleartext logging: `rust/cleartext-logging`, CLI output check

- **Location:** `crates/hatid-cli/tests/cli.rs`, helper `assert_no_secrets` (line 509 at base).
- **Rule:** a secret is written to a log.
- **Production reachability:** none. This is a test helper that checks CLI stdout and stderr for
  fixture tokens.
- **Analysis:** the old message held only fixed stream and kind labels. CodeQL followed a taint
  path through the tuple that held the secret values, and flagged the format anyway.
- **Change in this commit:** one fixed failure message, `CLI output contains a token; output
  withheld`. The helper still checks both streams against all three token kinds, and no predicate
  is weakened.
- **Tests:** the `hatid-cli` test suite passes. PostgreSQL cases are skipped in this environment,
  because `HATID_TEST_POSTGRES_URL` is not set.
- **Disposition:** a test-hygiene fix, the same as the token-set case above. Close it only after
  the rescan.

## Verification in this commit

Run on Linux in an isolated environment: a private `HOME`, XDG tree and D-Bus address, with no real
session bus and no PostgreSQL URL. Cargo ran under the shared locked target and `builds.slice`.

- `cargo fmt --all --check`: clean.
- `cargo clippy --workspace --all-features --all-targets --locked -- -D warnings`: clean.
- `cargo test -p hatid --all-features --locked --lib`: 105 passed.
- `cargo test -p hatid --all-features --locked --test '*'`: 6 passed.
- `cargo test -p hatid-server --all-features --locked master_key`: passed.
- `cargo test -p hatid-cli --all-features --locked`: 128 + 51 + 1 passed, PostgreSQL cases skipped.

The new `proxied`-client test was run first against the unchanged client and failed, so it tests
the change itself.

## Hosted rescan and dispositions

The [Windows r4 CI run](https://github.com/OpenHATOS/hatid/actions/runs/50805354387) and its associated
PR #57 CodeQL analysis were checked on the draft head `ad3d8d9`. Alerts #3, #4 and #5 were absent from the
PR's open-alert list after the changes. The main-branch states will update after the merged revision is
analyzed.

[Alert #2](https://github.com/OpenHATOS/hatid/security/code-scanning/2) was dismissed as a narrowly reviewed
false positive for the intentionally supported loopback-only HTTP path. The guard, direct no-proxy client,
redirect refusal, HTTPS-only remote client and regression checks remain in place. A new
[alert #44](https://github.com/OpenHATOS/hatid/security/code-scanning/44) was dismissed as used in tests:
its HTTP URL is deliberately supplied to the HTTPS-only client to prove rejection before a connection can
be attempted. No credential is sent in that test. Both dispositions were independently reviewed. The
CodeQL rule remains enabled, and no in-source suppression was added.
