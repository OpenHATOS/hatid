# Duplicate crate versions (cargo deny bans)

Recorded at `b923153` (Windows r3 base). This checkpoint changes no dependency, version or lockfile, and adds no allowlist or suppression. Linux evidence for the same commit is in `docs/evidence/issue-11/b923153/`.

## Baseline (reproduce)

    cargo deny --locked check bans          # bans ok; 36 warning[duplicate] lines, 0 errors
    cargo tree --workspace --all-features --locked -d --depth 0   # host graph, 69 name@version lines
    cargo tree -i <crate>@<version> --workspace --all-features --locked -e normal,build --depth 2

The `windows-*` family (windows-sys, windows-link, windows-targets, windows_*) appears only in the
target-specific graphs checked by cargo-deny, not in the host `cargo tree -d` output.

`deny.toml` keeps `multiple-versions = "warn"`. Nothing is denied; the warnings are the record.

## Duplicate groups and why each exists

Direct = a version declared in a workspace manifest. Upstream = pulled by a third-party crate.

| Crate | Versions | Source of each version |
|---|---|---|
| aes | 0.8.4 / 0.9.4 | 0.8: secret-service 4 (keyring 3, upstream). 0.9: aes-gcm 0.11 (**direct**), via crypto-glue/pkcs5 |
| base64 | 0.21.7 / 0.22.1 / 0.23.1 | 0.21: webauthn-rs-core 0.6 (upstream). 0.22: **direct** (sqlx-core, hatid). 0.23: reqwest 0.13, jsonwebtoken 12, crypto-glue (upstream) |
| block-buffer | 0.10.4 / 0.12.2 | digest 0.10 (sha1/sha2 0.10, hmac 0.12) and digest 0.11 (sha2 0.11, md-5 0.11) |
| block-padding | 0.3.3 / 0.4.2 | via inout 0.1 (cipher 0.4, secret-service) / inout 0.2 (cipher 0.5, aes-gcm stack) |
| cbc | 0.1.2 / 0.2.1 | secret-service 4 / pkcs5 0.8 and crypto-glue 0.2 (aes-gcm stack) |
| cipher | 0.4.4 / 0.5.2 | aes 0.8 / aes 0.9 line |
| cpufeatures | 0.2.17 / 0.3.2 | aes 0.8, sha1, sha2 0.10 / aes 0.9, argon2 0.6, chacha20 0.10 |
| crypto-common | 0.1.7 / 0.2.2 | cipher 0.4 & digest 0.10 / digest 0.11 & cipher 0.5 |
| digest | 0.10.7 / 0.11.3 | hmac 0.12, sha1, sha2 0.10 (**direct** sha2) / sha2 0.11 (sqlx), crypto-glue |
| getrandom | 0.2.17 / 0.4.4 | rand_core 0.6 / crypto-bigint 0.7, crypto-common 0.2 (upstream) |
| hashbrown | 0.16.1 / 0.17.2 | sqlx-core 0.9 & hashlink / indexmap 2.15 (upstream) |
| hkdf | 0.12.4 / 0.13.0 | secret-service 4 / crypto-glue, elliptic-curve, sqlx-postgres |
| hmac | 0.12.1 / 0.13.0 | hkdf 0.12 / sqlx-postgres, crypto-glue, hkdf 0.13 |
| inout | 0.1.4 / 0.2.6 | cipher 0.4 / cipher 0.5, aead 0.6 |
| rand | 0.8.8 / 0.10.5 | zbus 4 & secret-service 4 / **direct** (hatid, hatid-server), crypto-glue, webauthn-rs-core |
| rand_core | 0.6.4 / 0.10.1 | rand 0.8, rand_chacha 0.3 / chacha20 0.10, crypto-bigint 0.7 |
| rand_chacha | 0.3.1 / 0.10.0 | rand 0.8 / webauthn-rs-core |
| sha1 | 0.10.7 / 0.11.0 | zbus 4 / crypto-glue, x509-cert 0.3 |
| sha2 | 0.10.9 / 0.11.3 | **direct** (hatid, hatid-cli, hatid-server), secret-service 4 / sqlx-core 0.9, crypto-glue |
| synstructure | 0.13.2 / 0.14.0 | asn1-rs-derive 0.6 / yoke-derive, zerofrom-derive |
| syn | 2.0.119 / 3.0.10 | most proc-macros (upstream) / askama_derive 0.16, clap_derive 4.6, darling 0.24 |
| thiserror | 1.0.69 / 2.0.21 | webauthn-rs-core 0.6 / **direct** (hatid, hatid-cli, hatid-server), sqlx-core, asn1-rs |
| thiserror-impl | 1.0.69 / 2.0.21 | matching the thiserror pair |
| security-framework, core-foundation | 2 entries | Apple-target graph only (keyring apple-native) |
| windows-* family | 2 entries each | target-specific graph (keyring windows-native, reqwest/tokio) |

## Trim decision

No direct duplicate was removed. Every pair has at least one side pinned by an upstream major that
the workspace cannot change without an upstream update, which this checkpoint excludes:

- `webauthn-rs 0.6` pins base64 0.21, thiserror 1, rand_chacha 0.10 and rand_core via its tree.
- `keyring 3` → `secret-service 4` pins the RustCrypto 0.10 line (aes 0.8, cbc 0.1, hkdf 0.12, sha1 0.10).
- `sqlx 0.9` and `crypto-glue 0.2` pull the 0.11/0.13 RustCrypto line and base64 0.23 / rand 0.10.
The direct copies this project declares (sha2 0.10, base64 0.22, rand 0.10, thiserror 2, aes-gcm 0.11)
are already the newest on their line; dropping their other copies needs upstream releases.

Accepted duplicates: 36 warnings, all recorded here. `cargo deny check bans` stays green (warnings only).
